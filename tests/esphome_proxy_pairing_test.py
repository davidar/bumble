# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#      https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""
Pairing in the ESPHome proxy app (apps/esphome_proxy.py): the passkey file and the
private bond store; central-side SMP against a peripheral set up the way an
nRF52 / Adafruit Bluefruit device with a static PIN is (legacy pairing only, display
only, MITM, bonding, random EDIV / Rand, characteristics that need an authenticated
link), over Bumble's LocalLink; and the same through the whole proxy with
aioesphomeapi's APIClient (pair, unpair, the pairing feature flag, the ATT retry on
reads, writes and descriptor writes). Every passkey here is a made-up test value.
"""

# -----------------------------------------------------------------------------
# Imports
# -----------------------------------------------------------------------------
import asyncio
import json
import logging
import os
import stat

import pytest

pytest.importorskip('aioesphomeapi')
pytest.importorskip('noise')

# pylint: disable=wrong-import-position
from aioesphomeapi import APIClient, BluetoothProxyFeature
from aioesphomeapi.core import BluetoothGATTAPIError

from bumble import smp
from bumble.apps import esphome_api as A
from bumble.apps import esphome_proxy as E
from bumble.controller import Controller
from bumble.core import AdvertisingData
from bumble.device import Device
from bumble.gatt import Characteristic, Descriptor, Service
from bumble.host import Host
from bumble.keys import JsonKeyStore, PairingKeys
from bumble.link import LocalLink
from bumble.pairing import PairingConfig, PairingDelegate
from bumble.transport.common import AsyncPipeSink

from .esphome_proxy_test import HOST_ADDRESS, VirtualH4Server, until

# -----------------------------------------------------------------------------
PIN = 482915  # made up; unlikely to appear in a log by accident
PIN_TEXT = f'{PIN:06d}'
CENTRAL_ADDRESS = 'F0:F1:F2:F3:F4:F5'
PERIPHERAL_ADDRESS = 'F5:F4:F3:F2:F1:F0'
PERIPHERAL = A.mac_int(PERIPHERAL_ADDRESS)
SVC = '6e400001-b5a3-f393-e0a9-e50e24dcca9e'
CHR = '6e400002-b5a3-f393-e0a9-e50e24dcca9e'
SECURE_DESCRIPTOR = '6e400009-b5a3-f393-e0a9-e50e24dcca9e'


def stored_key_values(bond_file):
    '''Every non-zero key value (hex) in a bond file.'''
    found = []

    def walk(node):
        if isinstance(node, dict):
            for name, value in node.items():
                if name == 'value' and isinstance(value, str):
                    if value.strip('0'):  # an all-zero placeholder proves nothing
                        found.append(value.lower())
                else:
                    walk(value)

    with open(bond_file, encoding='utf-8') as file:
        walk(json.load(file))
    return found


def host_side_log(caplog):
    '''
    The log the proxy's process writes: the records of the virtual controllers and
    link (test fixtures that dump every HCI packet) are left out.
    '''
    return '\n'.join(
        record.getMessage()
        for record in caplog.records
        if not record.name.startswith(('bumble.controller', 'bumble.link'))
    ).lower()


# -----------------------------------------------------------------------------
# Unit tests: passkeys, bond store, loggers
# -----------------------------------------------------------------------------
def test_passkey_book_entries_and_files(tmp_path, caplog):
    caplog.set_level(logging.DEBUG)
    pin = tmp_path / 'pin'
    pin.write_text(PIN_TEXT + '\n')
    os.chmod(pin, 0o600)
    loose = tmp_path / 'loose'
    loose.write_text('123456\n')
    os.chmod(loose, 0o644)
    book = tmp_path / 'passkeys'
    book.write_text(
        '# test\n'
        'AA:BB:CC:DD:EE:01  000042\n'
        f'aa-bb-cc-dd-ee-02  @{pin}   # a PIN file\n'
        f'AA:BB:CC:DD:EE:03  @{loose}\n'
        'AA:BB:CC:DD:EE:04  12x456\n'
        'AA:BB:CC:DD:EE:05  1234567\n'
        'AA:BB:CC:DD:EE:06\n'
        f'AA:BB:CC:DD:EE:07  @{tmp_path / "missing"}\n'
        'AA:BB:CC:DD:EE  000001\n'
    )
    os.chmod(book, 0o644)
    passkeys = E.PasskeyBook(str(book))
    assert passkeys.lookup('AA:BB:CC:DD:EE:01') == 42
    assert stat.S_IMODE(os.stat(book).st_mode) == 0o600  # the book is tightened
    assert passkeys.lookup(A.mac_int('AA:BB:CC:DD:EE:02')) == PIN
    assert passkeys.lookup('AA:BB:CC:DD:EE:02/P') == PIN  # Bumble's public spelling
    assert passkeys.lookup('AA:BB:CC:DD:EE:03') is None  # @file readable by others
    assert stat.S_IMODE(os.stat(loose).st_mode) == 0o644  # ...is left alone
    for last in ('04', '05', '06', '07'):
        assert passkeys.lookup('AA:BB:CC:DD:EE:' + last) is None
    assert passkeys.lookup('00:00:AA:BB:CC:DD') is None  # the short address
    assert not passkeys.has('AA:BB:CC:DD:EE:99')
    assert E.PasskeyBook(str(tmp_path / 'nope')).lookup('AA:BB:CC:DD:EE:01') is None
    assert E.PasskeyBook(None).lookup('AA:BB:CC:DD:EE:01') is None
    assert PIN_TEXT not in caplog.text and '123456' not in caplog.text


async def test_bond_store_is_private_whatever_the_umask(tmp_path):
    old = os.umask(0o022)
    try:
        path = tmp_path / 'state' / 'bonds.json'
        keystore = E.PrivateJsonKeyStore('ns', str(path))
        keys = PairingKeys()
        keys.ltk = PairingKeys.Key(value=bytes(range(16)), authenticated=True)
        await keystore.update('11:22:33:44:55:66', keys)
        assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
        assert stat.S_IMODE(os.stat(path.parent).st_mode) == 0o700
        assert not os.path.exists(str(path) + '.tmp')
        os.chmod(path, 0o644)
        again = E.PrivateJsonKeyStore('ns', str(path))  # tightened on open
        assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
        stored = await again.get('11:22:33:44:55:66')
        assert stored is not None and stored.ltk is not None
        assert stored.ltk.value == bytes(range(16))
        # Same format as the base class: either reads the other's file.
        plain = JsonKeyStore('ns', str(path))
        stored = await plain.get('11:22:33:44:55:66')
        assert stored is not None and stored.ltk is not None
        # What the base class does under the same umask (the reason for the subclass)
        await JsonKeyStore('ns', str(tmp_path / 'plain.json')).update('x', keys)
        assert stat.S_IMODE(os.stat(tmp_path / 'plain.json').st_mode) == 0o644
    finally:
        os.umask(old)


def test_secret_loggers_never_below_info(tmp_path):
    logging.getLogger('bumble.smp').setLevel(logging.DEBUG)
    logging.getLogger('bumble.hci').setLevel(logging.DEBUG)
    E.Pairing(None, str(tmp_path / 'bonds.json'))
    for name in E.SECRET_LOGGERS:
        assert logging.getLogger(name).getEffectiveLevel() >= logging.INFO


# -----------------------------------------------------------------------------
# A Bluefruit-style peripheral
# -----------------------------------------------------------------------------
class StaticPinDelegate(PairingDelegate):
    '''A static PIN shown on a "display" (what Bluefruit's setPIN configures).'''

    def __init__(self, pin, io=PairingDelegate.IoCapability.DISPLAY_OUTPUT_ONLY):
        super().__init__(io_capability=io)
        self.pin = pin

    async def generate_passkey(self):
        return self.pin

    async def display_number(self, number, digits):
        del number, digits


@pytest.fixture(autouse=True)
def random_ediv_rand(monkeypatch):
    '''
    Bumble's SMP distributes EDIV 0 / Rand 0 with a legacy LTK; a SoftDevice picks
    random ones, and the central must send them back in LE Enable Encryption. Every
    session in this module uses random ones.
    '''
    original = smp.Session.__init__

    def init(self, *args, **kwargs):
        original(self, *args, **kwargs)
        self.ltk_ediv = int.from_bytes(os.urandom(2), 'little') | 1
        self.ltk_rand = os.urandom(8)

    def get_long_term_key(self, rand, ediv):
        # The STK is asked for with EDIV 0 / Rand 0 (Core Vol 3, Part H, 2.4.4.1)
        if not self.sc and not self.completed:
            return self.stk if rand == bytes(8) and ediv == 0 else None
        return self.ltk

    monkeypatch.setattr(smp.Session, '__init__', init)
    monkeypatch.setattr(smp.Session, 'get_long_term_key', get_long_term_key)


def legacy_peripheral_ltk_lookup(device):
    '''
    Answer the LTK request as a legacy peripheral does: with its own distributed LTK,
    only for the EDIV / Rand it handed out. (Device.get_long_term_key answers a
    peripheral with the other side's key and ignores EDIV / Rand; the central role the
    proxy uses is not affected.)
    '''

    async def get_long_term_key(connection_handle, rand, ediv):
        connection = device.lookup_connection(connection_handle)
        if connection is None:
            return None
        ltk = device.smp_manager.get_long_term_key(connection, rand, ediv)
        if ltk is not None:
            return ltk
        keys = await device.keystore.get(str(connection.peer_address))
        if keys is None:
            return None
        if keys.ltk is not None:
            return keys.ltk.value if ediv == 0 and rand == bytes(8) else None
        own = keys.ltk_central  # the responder's own key (smp.Session naming)
        if own and own.ediv == ediv and own.rand == rand:
            return own.value
        return None

    device.get_long_term_key = get_long_term_key
    device.host.long_term_key_provider = get_long_term_key


class StaticPinPeripheral:
    '''
    Legacy pairing only, display only, MITM, bonding, a static PIN, random static
    identity; one characteristic and one descriptor that need an authenticated link.
    '''

    def __init__(
        self,
        link,
        keys_file,
        *,
        pin=PIN,
        sc=False,
        io=PairingDelegate.IoCapability.DISPLAY_OUTPUT_ONLY,
        mitm=True,
    ):
        self.controller = Controller('peripheral', link=link)
        self.device = Device(
            address=PERIPHERAL_ADDRESS,
            host=Host(self.controller, AsyncPipeSink(self.controller)),
        )
        self.device.pairing_config_factory = lambda connection: PairingConfig(
            sc=sc,
            mitm=mitm,
            bonding=True,
            delegate=StaticPinDelegate(pin, io),
            identity_address_type=PairingConfig.AddressType.RANDOM,
        )
        self.device.keystore = JsonKeyStore('peripheral', str(keys_file))
        legacy_peripheral_ltk_lookup(self.device)
        self.pairings = 0
        self.descriptor = Descriptor(
            SECURE_DESCRIPTOR,
            Descriptor.READ_REQUIRES_AUTHENTICATION
            | Descriptor.WRITE_REQUIRES_AUTHENTICATION,
            b'd0',
        )
        properties = Characteristic.Properties
        self.characteristic = Characteristic(
            CHR,
            properties.READ | properties.WRITE,
            Characteristic.READ_REQUIRES_AUTHENTICATION
            | Characteristic.WRITE_REQUIRES_AUTHENTICATION,
            b'secret',
            descriptors=[self.descriptor],
        )
        self.device.add_service(Service(SVC, [self.characteristic]))
        self.device.on(self.device.EVENT_CONNECTION, self._on_connection)

    def _on_connection(self, connection):
        connection.on(connection.EVENT_PAIRING, self._on_pairing)

    def _on_pairing(self, keys):
        del keys
        self.pairings += 1

    async def start(self, advertise=False):
        await self.device.power_on()
        if advertise:
            self.device.advertising_data = bytes(
                AdvertisingData(
                    [
                        (AdvertisingData.FLAGS, bytes([6])),
                        (AdvertisingData.COMPLETE_LOCAL_NAME, b'pinperiph'),
                    ]
                )
            )
            await self.device.start_advertising(auto_restart=True)
        return self


# -----------------------------------------------------------------------------
# SMP through Pairing on a plain Device
# -----------------------------------------------------------------------------
class SmpRig:
    '''A central Device with the proxy's Pairing, and the peripheral.'''

    def __init__(self, tmp_path, pin_on_file=PIN, **peripheral):
        self.link = LocalLink()
        self.controller = Controller(
            'central', link=self.link, public_address=CENTRAL_ADDRESS
        )
        self.central = Device(
            address=CENTRAL_ADDRESS,
            host=Host(self.controller, AsyncPipeSink(self.controller)),
        )
        self.peripheral = StaticPinPeripheral(
            self.link, tmp_path / 'peripheral-keys.json', **peripheral
        )
        self.book = tmp_path / 'passkeys'
        self.pin_file = tmp_path / 'device-pin'
        self.bond_file = tmp_path / 'state' / 'bonds.json'
        write_passkeys(self.book, self.pin_file, pin_on_file)
        self.pairing = E.Pairing(str(self.book), str(self.bond_file), timeout=10)
        self.pairing.attach(self.central, CENTRAL_ADDRESS)

    async def start(self):
        await self.central.power_on()
        await self.peripheral.start()
        return self

    async def connect(self):
        connected = asyncio.get_running_loop().create_future()
        self.peripheral.device.once(
            self.peripheral.device.EVENT_CONNECTION, connected.set_result
        )
        await self.peripheral.device.start_advertising(advertising_interval_min=1.0)
        connection = await self.central.connect(self.peripheral.device.random_address)
        await connected
        return connection

    @staticmethod
    async def disconnect(connection):
        await connection.disconnect()
        await asyncio.sleep(0.05)


def write_passkeys(book, pin_file, pin):
    if pin is None:
        book.write_text('# nothing\n')
    else:
        pin_file.write_text(f'{pin:06d}\n')
        os.chmod(pin_file, 0o600)
        book.write_text(f'{PERIPHERAL_ADDRESS} @{pin_file}\n')
    os.chmod(book, 0o600)


async def test_legacy_passkey_pairing_bonds_and_reconnects_encrypted(tmp_path, caplog):
    caplog.set_level(logging.DEBUG)
    rig = await SmpRig(tmp_path).start()
    for name in E.SECRET_LOGGERS:  # caplog lowered them; the proxy puts them back
        logging.getLogger(name).setLevel(logging.DEBUG)
    E.clamp_secret_loggers()
    connection = await rig.connect()
    assert not connection.is_encrypted
    await rig.pairing.pair(connection)
    assert connection.is_encrypted and not connection.sc  # legacy only peer
    keys = await rig.pairing.keys(connection)
    assert keys is not None and E.Pairing.authenticated(keys)
    assert keys.ltk_central is not None
    assert keys.ltk_central.ediv or keys.ltk_central.rand != bytes(8)
    assert stat.S_IMODE(os.stat(rig.bond_file).st_mode) == 0o600
    assert rig.peripheral.pairings == 1
    await rig.pairing.pair(connection)  # paired and encrypted already: nothing to do
    assert rig.peripheral.pairings == 1 and rig.pairing.counters['pairs'] == 1
    await rig.disconnect(connection)

    # Reconnect: encrypted with the stored legacy LTK (EDIV / Rand), no new pairing
    connection = await rig.connect()
    await rig.pairing.on_connected(connection)
    assert connection.is_encrypted and rig.peripheral.pairings == 1
    assert rig.pairing.counters['encrypts'] == 1

    assert await rig.pairing.unpair(PERIPHERAL_ADDRESS) is True
    assert await rig.pairing.keys(connection) is None
    assert await rig.pairing.unpair(PERIPHERAL_ADDRESS) is False
    assert PIN_TEXT not in caplog.text and str(PIN) not in caplog.text


async def test_concurrent_pair_requests_share_one_pairing(tmp_path):
    rig = await SmpRig(tmp_path).start()
    connection = await rig.connect()
    await asyncio.gather(*(rig.pairing.pair(connection) for _ in range(3)))
    assert connection.is_encrypted and rig.peripheral.pairings == 1
    assert rig.pairing.counters['pairs'] == 1
    assert not rig.pairing._inflight  # pylint: disable=protected-access


async def test_wrong_passkey_fails_and_stores_nothing(tmp_path):
    rig = await SmpRig(tmp_path, pin_on_file=111111).start()
    connection = await rig.connect()
    with pytest.raises(E.HostError) as error:
        await rig.pairing.pair(connection)
    assert error.value.code == A.E_AUTHENTICATION_FAILURE
    assert await rig.pairing.keys(connection) is None
    assert rig.pairing.counters['pair_failures'] == 1


async def test_no_passkey_on_file_refuses_passkey_entry(tmp_path, caplog):
    rig = await SmpRig(tmp_path, pin_on_file=None).start()
    connection = await rig.connect()
    with pytest.raises(E.HostError):
        await rig.pairing.pair(connection)
    assert await rig.pairing.keys(connection) is None
    assert 'none is on file' in caplog.text


async def test_just_works_refused_when_a_passkey_is_on_file(tmp_path):
    '''
    A peer with no IO (Just Works) at an address we hold a passkey for: an impostor or
    a reconfigured device. The unauthenticated bond is refused and deleted.
    '''
    rig = await SmpRig(
        tmp_path, io=PairingDelegate.IoCapability.NO_OUTPUT_NO_INPUT, mitm=False
    ).start()
    connection = await rig.connect()
    with pytest.raises(E.HostError) as error:
        await rig.pairing.pair(connection)
    assert error.value.code == A.E_AUTHENTICATION_FAILURE
    assert rig.pairing.counters['refused_unauthenticated'] == 1
    assert await rig.pairing.keys(connection) is None


async def test_just_works_allowed_without_a_passkey_on_file(tmp_path):
    rig = await SmpRig(
        tmp_path,
        pin_on_file=None,
        io=PairingDelegate.IoCapability.NO_OUTPUT_NO_INPUT,
        mitm=False,
        sc=True,
    ).start()
    connection = await rig.connect()
    await rig.pairing.pair(connection)
    keys = await rig.pairing.keys(connection)
    assert connection.is_encrypted and keys is not None
    assert not E.Pairing.authenticated(keys)


async def test_secure_connections_passkey_entry(tmp_path):
    rig = await SmpRig(tmp_path, sc=True).start()
    connection = await rig.connect()
    await rig.pairing.pair(connection)
    assert connection.is_encrypted and connection.sc
    assert E.Pairing.authenticated(await rig.pairing.keys(connection))


async def test_peer_lost_the_bond_pairs_again_with_the_passkey(tmp_path):
    rig = await SmpRig(tmp_path).start()
    connection = await rig.connect()
    await rig.pairing.pair(connection)
    await rig.disconnect(connection)
    await rig.peripheral.device.keystore.delete_all()  # the device forgot us
    connection = await rig.connect()
    await rig.pairing.on_connected(connection)
    assert rig.pairing.counters['encrypt_failures'] == 1
    assert connection.is_encrypted and rig.peripheral.pairings == 2
    assert rig.pairing.counters['pairs'] == 2


# -----------------------------------------------------------------------------
# Through the proxy: APIClient -> proxy -> host -> H4 -> virtual controller
# -----------------------------------------------------------------------------
class ProxyRig:
    def __init__(self, tmp_path):
        self.tmp_path = tmp_path
        self.link = LocalLink()
        self.book = tmp_path / 'passkeys'
        self.pin_file = tmp_path / 'device-pin'
        self.bond_file = tmp_path / 'state' / 'bonds.json'
        self.server = None
        self.peripheral = None
        self.host = None
        self.proxy = None
        self.client = None
        self.runner = None
        self.stop = None
        self.flags = 0
        self.states = []

    async def start(self, pin_on_file=PIN, pairing=True, **peripheral):
        write_passkeys(self.book, self.pin_file, pin_on_file)
        self.server = await VirtualH4Server(
            self.link, str(self.tmp_path / 'hci.sock')
        ).start()
        self.peripheral = await StaticPinPeripheral(
            self.link, self.tmp_path / 'peripheral-keys.json', **peripheral
        ).start(advertise=True)
        self.host = E.BluetoothHost(
            self.server.spec,
            address=HOST_ADDRESS,
            init_timeout=10,
            min_retry=0.1,
            max_retry=0.5,
            pairing=(
                E.Pairing(str(self.book), str(self.bond_file), timeout=10)
                if pairing
                else None
            ),
        )
        identity = E.DeviceIdentity(name='test-proxy', mac='02:00:00:00:00:01')
        self.proxy = E.ProxyServer(self.host, identity, connections=2, allow='any')
        self.stop = asyncio.Event()
        ready = asyncio.Event()
        self.runner = asyncio.ensure_future(
            E.run(
                self.proxy,
                bind='127.0.0.1',
                port=0,
                mdns=False,
                ready=lambda proxy: ready.set(),
                stop=self.stop,
            )
        )
        await asyncio.wait_for(ready.wait(), 5)
        await until(lambda: self.host.ready, 10, 'host up')
        self.client = APIClient('127.0.0.1', self.proxy.port(), None)
        await self.client.connect(login=True)
        info = await self.client.device_info()
        self.flags = info.bluetooth_proxy_feature_flags_compat(self.client.api_version)
        return self

    async def connect(self):
        self.states = []
        await self.client.bluetooth_device_connect(
            PERIPHERAL,
            lambda c, m, e: self.states.append((c, m, e)),
            timeout=10,
            feature_flags=self.flags,
            address_type=1,
        )
        assert self.states[-1][0] is True
        services = await self.client.bluetooth_gatt_get_services(PERIPHERAL)
        characteristic = next(
            c for s in services.services for c in s.characteristics if c.uuid == CHR
        )
        descriptor = next(
            d for d in characteristic.descriptors if d.uuid == SECURE_DESCRIPTOR
        )
        return characteristic.handle, descriptor.handle

    async def disconnect(self):
        await self.client.bluetooth_device_disconnect(PERIPHERAL)
        await until(lambda: not self.host.connections, 5, 'disconnected')

    def counters(self):
        assert self.host.pairing is not None
        return self.host.pairing.counters

    async def close(self):
        if self.client:
            await self.client.disconnect()
        if self.stop:
            self.stop.set()
        if self.runner:
            try:
                await self.runner
            except BaseException:  # pylint: disable=broad-except
                pass
        if self.server:
            await self.server.close()


@pytest.fixture
async def proxy_rig(tmp_path):
    the_rig = ProxyRig(tmp_path)
    yield the_rig
    await the_rig.close()


async def test_api_pairing_end_to_end(proxy_rig, caplog):
    '''
    The pairing feature; pair refused while not connected; a read that needs an
    authenticated link pairs and is retried; writes then go through; a reconnect is
    encrypted with the stored key; pair / unpair requests; no passkey or key in the
    log, with the root logger at DEBUG.
    '''
    caplog.set_level(logging.DEBUG)
    rig = await proxy_rig.start()
    assert rig.flags & BluetoothProxyFeature.PAIRING
    for name in E.SECRET_LOGGERS:  # caplog lowered them; the proxy puts them back
        logging.getLogger(name).setLevel(logging.DEBUG)
    E.clamp_secret_loggers()

    response = await rig.client.bluetooth_device_pair(PERIPHERAL, timeout=5)
    assert not response.paired and response.error == A.E_NOT_CONNECTED

    handle, _ = await rig.connect()
    assert await rig.client.bluetooth_gatt_read(PERIPHERAL, handle) == b'secret'
    assert rig.counters()['pairs'] == 1 and rig.peripheral.pairings == 1
    assert stat.S_IMODE(os.stat(rig.bond_file).st_mode) == 0o600
    keys = stored_key_values(rig.bond_file)  # checked against the log at the end
    await rig.client.bluetooth_gatt_write(PERIPHERAL, handle, b'hi', True)
    assert rig.peripheral.characteristic.value == b'hi'

    # Already paired and encrypted: pair succeeds without a new pairing
    response = await rig.client.bluetooth_device_pair(PERIPHERAL, timeout=5)
    assert response.paired and response.error == 0
    assert rig.peripheral.pairings == 1

    # Reconnect: encrypted on connect with the stored key, before any GATT
    await rig.disconnect()
    handle, _ = await rig.connect()
    assert rig.counters()['encrypts'] == 1
    connection = rig.host.connections[PERIPHERAL]
    assert connection.is_encrypted
    assert await rig.client.bluetooth_gatt_read(PERIPHERAL, handle) == b'hi'
    assert rig.peripheral.pairings == 1 and rig.counters()['pairs'] == 1

    # Unpair: our bond goes (connected or not); no bond is still success
    response = await rig.client.bluetooth_device_unpair(PERIPHERAL, timeout=5)
    assert response.success and response.error == 0
    assert rig.counters()['unpairs'] == 1
    response = await rig.client.bluetooth_device_unpair(PERIPHERAL, timeout=5)
    assert response.success
    assert rig.proxy.counters['pair_requests'] == 2
    assert rig.proxy.counters['unpair_requests'] == 2
    assert PIN_TEXT not in caplog.text and str(PIN) not in caplog.text
    assert keys and not any(key in host_side_log(caplog) for key in keys)


async def test_api_descriptor_write_pairs_and_retries(proxy_rig):
    rig = await proxy_rig.start()
    _, descriptor = await rig.connect()
    await rig.client.bluetooth_gatt_write_descriptor(PERIPHERAL, descriptor, b'd1')
    assert rig.peripheral.descriptor.value == b'd1'
    assert rig.counters()['pairs'] == 1
    assert await rig.client.bluetooth_gatt_read_descriptor(PERIPHERAL, descriptor) == (
        b'd1'
    )


async def test_api_pair_request_pairs(proxy_rig):
    rig = await proxy_rig.start()
    await rig.connect()
    response = await rig.client.bluetooth_device_pair(PERIPHERAL, timeout=15)
    assert response.paired and response.error == 0
    assert rig.peripheral.pairings == 1
    assert rig.host.connections[PERIPHERAL].is_encrypted


async def test_api_wrong_passkey_is_an_authentication_failure(proxy_rig):
    rig = await proxy_rig.start(pin_on_file=111111)
    handle, _ = await rig.connect()
    response = await rig.client.bluetooth_device_pair(PERIPHERAL, timeout=15)
    assert not response.paired and response.error == A.E_AUTHENTICATION_FAILURE
    with pytest.raises(BluetoothGATTAPIError):
        await rig.client.bluetooth_gatt_read(PERIPHERAL, handle)
    assert not rig.bond_file.exists() or not await rig.host.pairing.keys(
        rig.host.connections[PERIPHERAL]
    )


async def test_api_no_passkey_returns_the_att_error(proxy_rig):
    rig = await proxy_rig.start(pin_on_file=None)
    handle, _ = await rig.connect()
    with pytest.raises(BluetoothGATTAPIError) as error:
        await rig.client.bluetooth_gatt_read(PERIPHERAL, handle)
    assert error.value.error.error == 0x05  # insufficient authentication
    assert not rig.host.connections[PERIPHERAL].is_encrypted


async def test_api_without_pairing(proxy_rig):
    rig = await proxy_rig.start(pairing=False)
    assert not rig.flags & BluetoothProxyFeature.PAIRING
    handle, _ = await rig.connect()
    response = await rig.client.bluetooth_device_pair(PERIPHERAL, timeout=5)
    assert not response.paired and response.error == A.E_GATT_ERROR
    response = await rig.client.bluetooth_device_unpair(PERIPHERAL, timeout=5)
    assert not response.success and response.error == A.E_GATT_ERROR
    with pytest.raises(BluetoothGATTAPIError):  # the ATT error, no pairing attempt
        await rig.client.bluetooth_gatt_read(PERIPHERAL, handle)
    assert not rig.host.connections[PERIPHERAL].is_encrypted
