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
The ESPHome proxy app (apps/esphome_proxy.py), driven by aioesphomeapi's APIClient (the
client library Home Assistant uses), against Bumble virtual controllers served as H4
over a Unix socket or TCP, with a second virtual device as the peripheral. No radio.
"""

# -----------------------------------------------------------------------------
# Imports
# -----------------------------------------------------------------------------
import asyncio
import base64
import logging
import os
import stat
import time

import pytest

pytest.importorskip('aioesphomeapi')
pytest.importorskip('noise')

# pylint: disable=wrong-import-position
from aioesphomeapi import APIClient, BluetoothProxyFeature, BluetoothScannerMode
from aioesphomeapi.core import (
    BluetoothGATTAPIError,
    InvalidEncryptionKeyAPIError,
    RequiresEncryptionAPIError,
    TimeoutAPIError,
)

from bumble import device as bumble_device
from bumble import hci
from bumble.apps import esphome_api as A
from bumble.apps import esphome_proxy as E
from bumble.controller import Controller
from bumble.core import UUID, AdvertisingData
from bumble.device import Device
from bumble.gatt import Characteristic, Service
from bumble.host import Host
from bumble.link import LocalLink
from bumble.transport.common import PacketParser

# -----------------------------------------------------------------------------
SVC = '6e400001-b5a3-f393-e0a9-e50e24dcca9e'
CHR = '6e400002-b5a3-f393-e0a9-e50e24dcca9e'
CCCD = '00002902-0000-1000-8000-00805f9b34fb'
PERIPHERAL_ADDRESS = 'F1:22:33:44:55:66'
CONTROLLER_ADDRESS = '00:1B:DC:00:00:01'
HOST_ADDRESS = 'C0:00:00:00:00:01'
PERIPHERAL = A.mac_int(PERIPHERAL_ADDRESS)
ABSENT = A.mac_int('11:22:33:44:55:66')

LE_CREATE_CONNECTION = 0x200D
LE_CREATE_CONNECTION_CANCEL = 0x200E
LE_EXTENDED_CREATE_CONNECTION = 0x2043
CREATE_CONNECTION_CANCEL = 0x0408
RESET = 0x0C03


# -----------------------------------------------------------------------------
class StuckController(Controller):
    '''Fault injection: acknowledges LE Create Connection Cancel but keeps initiating.'''

    def on_hci_le_create_connection_cancel_command(self, command):
        del command
        return hci.HCI_StatusReturnParameters(hci.HCI_ErrorCode.SUCCESS)


class _Sink:
    def __init__(self, writer):
        self.writer = writer

    def on_packet(self, packet):
        if not self.writer.is_closing():
            self.writer.write(bytes(packet))


class VirtualH4Server:
    '''
    One virtual controller per connection, served as H4 on a Unix socket (`unix:`)
    or, with path "tcp", on 127.0.0.1 (`tcp-client:`). close() unplugs it.
    '''

    def __init__(self, link, path, stuck=False, extended_connect=False):
        self.link = link
        self.path = path
        self.stuck = stuck
        self.extended_connect = extended_connect
        self.server = None
        self.connections = []
        self.opcodes = []
        self.spec = ''

    async def start(self):
        if self.path == 'tcp':
            self.server = await asyncio.start_server(self._client, '127.0.0.1', 0)
            port = self.server.sockets[0].getsockname()[1]
            self.spec = f'tcp-client:127.0.0.1:{port}'
        else:
            if os.path.exists(self.path):
                os.unlink(self.path)
            self.server = await asyncio.start_unix_server(self._client, self.path)
            self.spec = 'unix:' + self.path
        return self

    async def _client(self, reader, writer):
        cls = StuckController if self.stuck else Controller
        controller = cls(
            'host-controller', link=self.link, public_address=CONTROLLER_ADDRESS
        )
        if self.extended_connect:
            controller.supported_commands = set(controller.supported_commands) | {
                hci.HCI_LE_EXTENDED_CREATE_CONNECTION_COMMAND
            }
        original = controller.on_hci_packet

        def on_hci_packet(packet):
            if isinstance(packet, hci.HCI_Command):
                self.opcodes.append(packet.op_code)
            original(packet)

        controller.on_hci_packet = on_hci_packet
        controller.host = _Sink(writer)
        parser = PacketParser(controller)
        self.connections.append((controller, writer))
        try:
            while data := await reader.read(4096):
                parser.feed_data(data)
        except (ConnectionError, asyncio.CancelledError):
            pass
        finally:
            try:
                self.link.remove_controller(controller)
            except Exception:  # pylint: disable=broad-except
                pass
            writer.close()

    async def close(self):
        if self.server:
            self.server.close()
        for controller, writer in self.connections:
            try:
                self.link.remove_controller(controller)
            except Exception:  # pylint: disable=broad-except
                pass
            writer.close()
        self.connections.clear()
        if self.path != 'tcp' and os.path.exists(self.path):
            os.unlink(self.path)


class VirtualPeripheral:
    '''A second device on the link: advertises, one read/write/notify characteristic.'''

    def __init__(self, link):
        self.controller = Controller('peripheral-controller', link=link)
        self.device = Device(name='periph', address=hci.Address(PERIPHERAL_ADDRESS))
        self.device.host = Host()
        self.device.host.controller = self.controller
        properties = Characteristic.Properties
        self.characteristic = Characteristic(
            CHR,
            properties.READ
            | properties.WRITE
            | properties.WRITE_WITHOUT_RESPONSE
            | properties.NOTIFY,
            Characteristic.READABLE | Characteristic.WRITEABLE,
            b'hello',
        )
        self.device.add_service(Service(SVC, [self.characteristic]))

    async def start(self):
        await self.device.power_on()
        self.device.advertising_data = bytes(
            AdvertisingData(
                [
                    (AdvertisingData.FLAGS, bytes([6])),
                    (AdvertisingData.COMPLETE_LOCAL_NAME, b'vperiph'),
                ]
            )
        )
        await self.device.start_advertising(auto_restart=True)
        return self


async def until(condition, seconds=5.0, what='condition'):
    start = time.monotonic()
    while time.monotonic() - start < seconds:
        if condition():
            return
        await asyncio.sleep(0.02)
    raise AssertionError('timed out waiting for ' + what)


class Rig:
    '''Virtual controller + optional peripheral + host (+ optional proxy and client).'''

    def __init__(self, tmp_path):
        self.tmp_path = tmp_path
        self.link = LocalLink()
        self.server = None
        self.peripheral = None
        self.host = None
        self.proxy = None
        self.client = None
        self.runner = None
        self.stop = None
        self.key_file = str(tmp_path / 'state' / 'noise.key')

    async def start(self, peripheral=True, path=None, **kwargs):
        self.server = await VirtualH4Server(
            self.link, path or str(self.tmp_path / 'hci.sock'), **kwargs
        ).start()
        if peripheral:
            self.peripheral = await VirtualPeripheral(self.link).start()
        self.host = E.BluetoothHost(
            self.server.spec,
            address=HOST_ADDRESS,
            init_timeout=10,
            min_retry=0.1,
            max_retry=0.5,
        )
        return self

    async def run_host(self):
        self.runner = asyncio.ensure_future(self.host.run())
        await until(
            lambda: self.host.ready and self.host.state == A.S_RUNNING, 10, 'host up'
        )

    async def run_proxy(self, noise=True, **kwargs):
        psk = A.load_or_create_key(self.key_file) if noise else None
        identity = E.DeviceIdentity(name='test-proxy', mac='02:00:00:00:00:01')
        self.proxy = E.ProxyServer(
            self.host, identity, psk=psk, connections=2, allow='any', **kwargs
        )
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
        return self.proxy

    def key(self):
        with open(self.key_file, encoding='utf-8') as file:
            return file.read().strip()

    async def connect_client(self, **kwargs):
        self.client = APIClient(
            '127.0.0.1',
            self.proxy.port(),
            None,
            noise_psk=self.key(),
            client_info='pytest',
            **kwargs,
        )
        await self.client.connect(login=True)
        return self.client

    async def close(self):
        if self.client:
            await self.client.disconnect()
        if self.stop:
            self.stop.set()
        elif self.host:
            self.host.stop()
            if self.runner:
                self.runner.cancel()
        if self.runner:
            try:
                await self.runner
            except BaseException:  # pylint: disable=broad-except
                pass
        if self.server:
            await self.server.close()


@pytest.fixture
async def rig(tmp_path):
    the_rig = Rig(tmp_path)
    yield the_rig
    await the_rig.close()


# -----------------------------------------------------------------------------
# Unit tests
# -----------------------------------------------------------------------------
def test_key_file_created_0600_and_reused(tmp_path):
    path = str(tmp_path / 'cfg' / 'noise.key')
    key = A.load_or_create_key(path)
    assert len(key) == 32 and stat.S_IMODE(os.stat(path).st_mode) == 0o600
    assert stat.S_IMODE(os.stat(os.path.dirname(path)).st_mode) == 0o700
    assert A.load_or_create_key(path) == key
    os.chmod(path, 0o644)
    assert A.load_or_create_key(path) == key
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600


def test_plain_codec_roundtrip_and_partial():
    codec = A.PlainCodec()
    frames = codec.encode(1, b'x' * 200) + codec.encode(7, b'')
    got = []
    for i in range(len(frames)):
        got += codec.feed(frames[i : i + 1])[1]
    assert got == [(1, b'x' * 200), (7, b'')]
    with pytest.raises(A.FrameError):
        A.PlainCodec().feed(b'\x01\x00\x00')


def test_uuid_helpers():
    from aioesphomeapi.model import _join_split_uuid

    assert _join_split_uuid(A.uuid_split(SVC)) == SVC
    assert A.mac_str(A.mac_int('02:ab:cd:00:00:01')) == '02:AB:CD:00:00:01'
    assert E._uuid_string(UUID('180a')) == '0000180a-0000-1000-8000-00805f9b34fb'
    assert E._uuid_string(UUID(SVC)) == SVC


def test_state_file_generated_once_and_kept(tmp_path):
    path = str(tmp_path / 's' / 'state.json')
    state = E.StateFile(path)
    mac, address = state.device_mac(), state.static_address()
    assert int(mac[:2], 16) & 0x03 == 0x02  # locally administered, unicast
    assert int(address[:2], 16) & 0xC0 == 0xC0  # static random
    again = E.StateFile(path)
    assert (again.device_mac(), again.static_address()) == (mac, address)


def test_source_filter(monkeypatch):
    own = E.SourceFilter('own')
    monkeypatch.setattr(own, 'own_addresses', lambda: {'192.0.2.10'})
    assert own.ok('127.0.0.1') and own.ok('::1') and own.ok('192.0.2.10')
    assert not own.ok('192.0.2.50') and not own.ok(None) and not own.ok('garbage')
    assert E.SourceFilter('any').ok('198.51.100.1')
    listed = E.SourceFilter('10.0.0.0/8, 192.0.2.5')
    assert listed.ok('10.1.2.3') and listed.ok('192.0.2.5') and listed.ok('127.0.0.1')
    assert not listed.ok('192.0.2.6')


async def test_mdns_record_without_the_network(rig):
    await rig.start(peripheral=False)
    proxy = E.ProxyServer(
        rig.host,
        E.DeviceIdentity(name='test-proxy', mac='02:00:00:00:00:01', mdns_board='x'),
        psk=b'k' * 32,
    )
    info = E.service_info(proxy, 6053, '192.0.2.7')
    properties = {k.decode(): v.decode() for k, v in info.properties.items() if v}
    assert info.name == 'test-proxy._esphomelib._tcp.local.' and info.port == 6053
    assert properties['mac'] == '020000000001' and properties['board'] == 'x'
    assert properties['api_encryption'] == A.NOISE_NAME.decode()


# -----------------------------------------------------------------------------
# The host alone
# -----------------------------------------------------------------------------
async def test_host_init_scan_and_advertisements(rig):
    await rig.start()
    advertisements, states = [], []
    rig.host.on_advertisements = advertisements.extend
    rig.host.on_state = lambda state, mode: states.append((state, mode))
    await rig.run_host()
    assert rig.host.scanning and rig.host.bd_addr == CONTROLLER_ADDRESS
    await until(
        lambda: any(a == PERIPHERAL for a, *_ in advertisements), 5, 'advertisements'
    )
    _, address_type, _, data = next(x for x in advertisements if x[0] == PERIPHERAL)
    assert address_type == 1 and b'vperiph' in data
    rig.host.set_mode(A.M_ACTIVE)
    await until(lambda: states[-1] == (A.S_RUNNING, A.M_ACTIVE), 5, 'active scan')
    rig.host.set_mode(A.M_PASSIVE)
    await until(lambda: states[-1] == (A.S_RUNNING, A.M_PASSIVE), 5, 'passive scan')


async def test_h4_over_tcp(rig):
    await rig.start(path='tcp')
    advertisements = []
    rig.host.on_advertisements = advertisements.extend
    await rig.run_host()
    await until(lambda: any(a == PERIPHERAL for a, *_ in advertisements), 5, 'adverts')


@pytest.mark.parametrize('extended', [False, True], ids=['legacy', 'extended'])
async def test_connect_timeout_and_cancel_leave_controller_usable(rig, extended):
    '''
    Nobody there: the timeout and a cancelled connect both end the initiation with LE
    Create Connection Cancel (never the BR/EDR one), scanning resumes, no HCI Reset.
    '''
    create = LE_EXTENDED_CREATE_CONNECTION if extended else LE_CREATE_CONNECTION
    await rig.start(peripheral=False, extended_connect=extended)
    await rig.run_host()
    opcodes = rig.server.opcodes
    after_init = len(opcodes)
    with pytest.raises(E.HostError) as error:
        await rig.host.connect(ABSENT, 0, timeout=0.5)
    assert error.value.code == A.E_CONNECTION_TIMEOUT
    assert create in opcodes and LE_CREATE_CONNECTION_CANCEL in opcodes
    await until(lambda: rig.host.scanning, 5, 'scan resumed after the timeout')

    start = len(opcodes)
    task = asyncio.ensure_future(rig.host.connect(ABSENT, 0, timeout=20))
    await until(lambda: create in opcodes[start:], 5, 'second create connection')
    await asyncio.sleep(0.1)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert LE_CREATE_CONNECTION_CANCEL in opcodes[start:]
    assert rig.server.connections[-1][0].pending_le_connection is None
    await until(lambda: rig.host.scanning, 5, 'scan resumed after the cancel')

    assert CREATE_CONNECTION_CANCEL not in opcodes
    assert RESET not in opcodes[after_init:]
    assert rig.host.cancels == 2 and rig.host.resets == 0


async def test_controller_ignoring_cancel_recovered_by_reset(rig, monkeypatch):
    '''
    A controller that acknowledges the cancel but keeps initiating: the connect times
    out (bounded), the next connect is refused (COMMAND_DISALLOWED), so the host resets
    the controller on the same transport and tries again.
    '''
    monkeypatch.setattr(bumble_device, 'DEVICE_DEFAULT_CONNECT_CANCEL_TIMEOUT', 0.3)
    await rig.start(peripheral=False, stuck=True)
    await rig.run_host()
    with pytest.raises(E.HostError) as error:
        await rig.host.connect(ABSENT, 0, timeout=0.3)
    assert error.value.code == A.E_CONNECTION_TIMEOUT
    assert rig.host.resets == 0
    after = len(rig.server.opcodes)
    with pytest.raises(E.HostError) as error:
        await rig.host.connect(ABSENT, 0, timeout=0.3)
    assert error.value.code == A.E_CONNECTION_TIMEOUT
    assert rig.host.resets == 1 and RESET in rig.server.opcodes[after:]
    assert rig.server.opcodes[after:].count(LE_CREATE_CONNECTION) == 2
    await until(lambda: rig.host.scanning, 5, 'scan resumed')
    assert rig.host.sessions == 1


async def test_initiation_left_by_someone_else_recovered_by_reset(rig):
    await rig.start(peripheral=False)
    await rig.run_host()
    device = rig.host.device
    await device.stop_scanning()
    rig.host.scanning = False
    status = await device.send_async_command(
        hci.HCI_LE_Create_Connection_Command(
            le_scan_interval=96,
            le_scan_window=96,
            initiator_filter_policy=0,
            peer_address_type=0,
            peer_address=hci.Address('11:22:33:44:55:77'),
            own_address_type=1,
            connection_interval_min=24,
            connection_interval_max=40,
            max_latency=0,
            supervision_timeout=400,
            min_ce_length=0,
            max_ce_length=0,
        )
    )
    assert status == hci.HCI_COMMAND_STATUS_PENDING
    after = len(rig.server.opcodes)
    with pytest.raises(E.HostError) as error:
        await rig.host.connect(ABSENT, 0, timeout=0.5)
    assert error.value.code == A.E_CONNECTION_TIMEOUT
    assert rig.host.resets == 1 and RESET in rig.server.opcodes[after:]
    await until(lambda: rig.host.scanning, 5, 'scan resumed after the reset')
    assert rig.host.sessions == 1


# -----------------------------------------------------------------------------
# The whole proxy through aioesphomeapi
# -----------------------------------------------------------------------------
async def test_api_identity_noise_and_refusals(rig):
    await rig.start(peripheral=False)
    proxy = await rig.run_proxy()
    client = await rig.connect_client()
    assert client.api_version.major == 1 and client.api_version.minor == A.API_MINOR
    info = await client.device_info()
    assert info.name == 'test-proxy' and info.mac_address == '02:00:00:00:00:01'
    await until(lambda: rig.host.ready, 10, 'host up')
    info = await client.device_info()
    assert info.bluetooth_mac_address == CONTROLLER_ADDRESS
    flags = info.bluetooth_proxy_feature_flags_compat(client.api_version)
    for name in (
        'PASSIVE_SCAN',
        'ACTIVE_CONNECTIONS',
        'REMOTE_CACHING',
        'RAW_ADVERTISEMENTS',
        'FEATURE_STATE_AND_MODE',
        'CACHE_CLEARING',
    ):
        assert flags & BluetoothProxyFeature[name], name
    assert not flags & BluetoothProxyFeature.PAIRING
    assert (await client.device_capabilities()).bluetooth_proxy.feature_flags == flags
    assert await client.list_entities_services() == ([], [])

    wrong = APIClient(
        '127.0.0.1',
        proxy.port(),
        None,
        noise_psk=base64.b64encode(b'\x00' * 32).decode(),
        client_info='pytest',
    )
    with pytest.raises(InvalidEncryptionKeyAPIError):
        await wrong.connect(login=True)
    await wrong.disconnect(force=True)
    plain = APIClient('127.0.0.1', proxy.port(), None, client_info='pytest')
    with pytest.raises(RequiresEncryptionAPIError):
        await plain.connect(login=True)
    await plain.disconnect(force=True)


async def test_plaintext_mode(rig):
    await rig.start(peripheral=False)
    proxy = await rig.run_proxy(noise=False)
    rig.client = APIClient('127.0.0.1', proxy.port(), None, client_info='pytest')
    await rig.client.connect(login=True)
    assert (await rig.client.device_info()).api_encryption_supported is False


@pytest.mark.parametrize('extended', [False, True], ids=['legacy', 'extended'])
async def test_gatt_end_to_end(rig, extended, caplog):
    '''
    APIClient -> proxy -> host -> H4 -> virtual controller -> link -> peripheral:
    advertisements, connect, discover, read, write (with and without response), CCCD
    write, notify, disconnect.
    '''
    caplog.set_level(logging.DEBUG)
    await rig.start(extended_connect=extended)
    proxy = await rig.run_proxy()
    client = await rig.connect_client()
    info = await client.device_info()
    flags = info.bluetooth_proxy_feature_flags_compat(client.api_version)
    advertisements, free, states = [], [], []
    client.subscribe_bluetooth_scanner_state(states.append)
    client.subscribe_bluetooth_le_raw_advertisements(
        lambda m: advertisements.extend(m.advertisements)
    )
    client.subscribe_bluetooth_connections_free(
        lambda f, limit, allocated: free.append((f, limit, list(allocated)))
    )
    await until(
        lambda: any(x.address == PERIPHERAL for x in advertisements), 10, 'adverts'
    )
    assert states[-1].state.name == 'RUNNING' and free[-1] == (2, 2, [])
    client.bluetooth_scanner_set_mode(BluetoothScannerMode.ACTIVE)
    await until(lambda: states[-1].mode.name == 'ACTIVE', 5, 'active mode')

    connection_states = []
    await client.bluetooth_device_connect(
        PERIPHERAL,
        lambda c, m, e: connection_states.append((c, m, e)),
        timeout=10,
        feature_flags=flags,
        address_type=1,
    )
    assert connection_states[-1][0] is True and connection_states[-1][2] == 0
    opcodes = rig.server.opcodes
    assert (LE_EXTENDED_CREATE_CONNECTION in opcodes) == extended
    assert (LE_CREATE_CONNECTION in opcodes) == (not extended)
    await until(lambda: free[-1] == (1, 2, [PERIPHERAL]), 5, 'slot taken')

    services = await client.bluetooth_gatt_get_services(PERIPHERAL)
    characteristics = {c.uuid: c for s in services.services for c in s.characteristics}
    assert SVC in [s.uuid for s in services.services] and CHR in characteristics
    characteristic = characteristics[CHR]
    cccd = [d.handle for d in characteristic.descriptors if d.uuid == CCCD]
    assert cccd
    handle = characteristic.handle
    assert await client.bluetooth_gatt_read(PERIPHERAL, handle) == b'hello'
    await client.bluetooth_gatt_write(PERIPHERAL, handle, b'Hi', True)
    assert await client.bluetooth_gatt_read(PERIPHERAL, handle) == b'Hi'
    await client.bluetooth_gatt_write(PERIPHERAL, handle, b'nr', False)
    await until(
        lambda: rig.peripheral.characteristic.value == b'nr', 5, 'write w/o response'
    )
    notified = []
    await client.bluetooth_gatt_start_notify(
        PERIPHERAL, handle, lambda h, d: notified.append(bytes(d))
    )
    await client.bluetooth_gatt_write_descriptor(PERIPHERAL, cccd[0], b'\x01\x00')
    assert await client.bluetooth_gatt_read_descriptor(PERIPHERAL, cccd[0]) == (
        b'\x01\x00'
    )
    await rig.peripheral.device.notify_subscribers(
        rig.peripheral.characteristic, b'tick'
    )
    await until(lambda: notified == [b'tick'], 5, 'notification')
    with pytest.raises(BluetoothGATTAPIError):
        await client.bluetooth_gatt_read(PERIPHERAL, 0x7F)
    await client.bluetooth_device_clear_cache(PERIPHERAL)
    await client.bluetooth_device_disconnect(PERIPHERAL)
    assert connection_states[-1][0] is False
    await until(
        lambda: free[-1] == (2, 2, []) and not rig.host.connections, 5, 'slot freed'
    )
    await until(lambda: rig.host.scanning, 5, 'scanning after the connection')

    # the key never reaches a log
    key = rig.key()
    assert key not in caplog.text and base64.b64decode(key).hex() not in caplog.text
    assert proxy.counters['notifications'] == 1


async def test_cancelled_connect_then_scan_and_connect_again(rig):
    '''
    Home Assistant gives up on a connect (its timeout, then a disconnect request) while
    nobody answers: the proxy's connect is cancelled; the controller must scan and
    connect again afterwards, with no HCI Reset.
    '''
    await rig.start(peripheral=False)
    proxy = await rig.run_proxy()
    client = await rig.connect_client(keepalive=1.0)
    states, free, advertisements = [], [], []
    client.subscribe_bluetooth_scanner_state(states.append)
    client.subscribe_bluetooth_connections_free(lambda f, l, a: free.append((f, l)))
    client.subscribe_bluetooth_le_raw_advertisements(
        lambda m: advertisements.extend(m.advertisements)
    )
    await until(
        lambda: states and states[-1].state.name == 'RUNNING' and free[-1] == (2, 2),
        10,
        'up',
    )
    after_init = len(rig.server.opcodes)
    with pytest.raises(TimeoutAPIError):
        await client.bluetooth_device_connect(
            PERIPHERAL,
            lambda c, m, e: None,
            timeout=1.0,
            disconnect_timeout=5.0,
            address_type=1,
            feature_flags=int(BluetoothProxyFeature.REMOTE_CACHING),
        )
    await until(lambda: free[-1] == (2, 2) and rig.host.scanning, 5, 'slot freed')
    assert rig.host.cancels == 1
    assert LE_CREATE_CONNECTION_CANCEL in rig.server.opcodes[after_init:]

    # our own timeout first: CONNECTION_TIMEOUT reaches the client
    proxy.connect_timeout = 0.5
    results = []
    await client.bluetooth_device_connect(
        PERIPHERAL,
        lambda c, m, e: results.append((c, m, e)),
        timeout=10.0,
        disconnect_timeout=5.0,
        address_type=1,
        feature_flags=int(BluetoothProxyFeature.REMOTE_CACHING),
    )
    assert results == [(False, 0, A.E_CONNECTION_TIMEOUT)]
    await until(lambda: free[-1] == (2, 2) and rig.host.scanning, 5, 'slot freed')

    # the peripheral shows up: it is heard and a connect succeeds
    rig.peripheral = await VirtualPeripheral(rig.link).start()
    await until(
        lambda: any(x.address == PERIPHERAL for x in advertisements), 10, 'adverts'
    )
    proxy.connect_timeout = 10.0
    results.clear()
    await client.bluetooth_device_connect(
        PERIPHERAL,
        lambda c, m, e: results.append((c, m, e)),
        timeout=10.0,
        address_type=1,
        feature_flags=int(BluetoothProxyFeature.REMOTE_CACHING),
    )
    assert results[-1][0] is True
    assert rig.host.cancels == 2 and rig.host.resets == 0
    assert RESET not in rig.server.opcodes[after_init:]
    assert CREATE_CONNECTION_CANCEL not in rig.server.opcodes


async def test_client_leaving_disconnects_its_connections(rig):
    await rig.start()
    proxy = await rig.run_proxy()
    client = await rig.connect_client()
    await until(lambda: rig.host.ready, 10, 'host up')
    await client.bluetooth_device_connect(
        PERIPHERAL,
        lambda *_: None,
        timeout=10,
        feature_flags=A.FEATURES,
        address_type=1,
    )
    assert PERIPHERAL in rig.host.connections
    await client.disconnect()
    rig.client = None
    await until(
        lambda: not rig.host.connections and not proxy.slots, 5, 'connection dropped'
    )


async def test_proxy_survives_controller_unplugged_and_back(rig):
    await rig.start()
    proxy = await rig.run_proxy()
    client = await rig.connect_client(keepalive=1.0)
    states, free, results = [], [], []
    client.subscribe_bluetooth_scanner_state(states.append)
    client.subscribe_bluetooth_connections_free(lambda f, l, a: free.append((f, l)))
    client.subscribe_bluetooth_le_raw_advertisements(lambda m: None)
    await until(
        lambda: states and states[-1].state.name == 'RUNNING' and free[-1] == (2, 2),
        10,
        'up',
    )
    await client.bluetooth_device_connect(
        PERIPHERAL,
        lambda c, m, e: results.append((c, m, e)),
        timeout=10,
        feature_flags=A.FEATURES,
        address_type=1,
    )
    assert results[-1][0] is True
    sessions = rig.host.sessions
    await rig.server.close()  # unplugged
    await until(
        lambda: states[-1].state.name == 'STOPPED'
        and free[-1] == (2, 2)
        and results[-1][0] is False,
        5,
        'outage reported',
    )
    assert results[-1][2] == A.E_LOCAL_HOST
    refused = []
    await client.bluetooth_device_connect(
        PERIPHERAL,
        lambda c, m, e: refused.append((c, m, e)),
        timeout=5,
        feature_flags=A.FEATURES,
        address_type=1,
    )
    assert refused == [(False, 0, A.E_NOT_CONNECTED)]
    await asyncio.sleep(2.5)  # keepalives with the controller away
    assert (await client.device_info()).name == 'test-proxy'
    rig.server = await VirtualH4Server(rig.link, str(rig.tmp_path / 'hci.sock')).start()
    await until(
        lambda: rig.host.sessions == sessions + 1
        and states[-1].state.name == 'RUNNING'
        and free[-1] == (2, 2),
        10,
        'reconnected',
    )
    assert proxy.counters['api_clients'] == 1  # the same API session throughout


async def test_transport_lost_during_a_connect(rig):
    '''
    The transport goes away while a connect is pending (Bumble aborts it on the
    flush): the slot is reported gone, and once the controller is back scanning
    resumes and a connect succeeds (the scan pause count must not go negative).
    '''
    await rig.start(peripheral=False)
    proxy = await rig.run_proxy()
    client = await rig.connect_client(keepalive=1.0)
    states, free, results, advertisements = [], [], [], []
    client.subscribe_bluetooth_scanner_state(states.append)
    client.subscribe_bluetooth_connections_free(lambda f, l, a: free.append((f, l)))
    client.subscribe_bluetooth_le_raw_advertisements(
        lambda m: advertisements.extend(m.advertisements)
    )
    await until(
        lambda: states and states[-1].state.name == 'RUNNING' and free[-1] == (2, 2),
        10,
        'up',
    )
    connecting = asyncio.ensure_future(
        client.bluetooth_device_connect(
            PERIPHERAL,
            lambda c, m, e: results.append((c, m, e)),
            timeout=10,
            feature_flags=A.FEATURES,
            address_type=1,
        )
    )
    await until(lambda: LE_CREATE_CONNECTION in rig.server.opcodes, 5, 'initiating')
    await rig.server.close()  # unplugged mid-initiation
    await connecting
    assert results == [(False, 0, A.E_LOCAL_HOST)]
    await until(
        lambda: states[-1].state.name == 'STOPPED' and free[-1] == (2, 2), 5, 'outage'
    )
    rig.server = await VirtualH4Server(rig.link, str(rig.tmp_path / 'hci.sock')).start()
    rig.peripheral = await VirtualPeripheral(rig.link).start()
    await until(lambda: states[-1].state.name == 'RUNNING', 10, 'reconnected')
    assert rig.host._scan_pause == 0 and rig.host.scanning
    await until(
        lambda: any(x.address == PERIPHERAL for x in advertisements), 10, 'adverts'
    )
    results.clear()
    await client.bluetooth_device_connect(
        PERIPHERAL,
        lambda c, m, e: results.append((c, m, e)),
        timeout=10,
        feature_flags=A.FEATURES,
        address_type=1,
    )
    assert results[-1][0] is True
    assert proxy.counters['api_clients'] == 1


class _Session:
    '''Stands in for an API session; records what the proxy sends it.'''

    peer = 'test'
    subscribed_free = False

    def __init__(self):
        self.sent = []

    def send(self, message):
        self.sent.append(message)

    def close(self):
        pass


async def test_disconnects_answered_once_with_the_hci_reason(rig):
    '''
    A client's disconnect request gets exactly one connected=False, carrying the HCI
    reason of the disconnection; a disconnect for an address never held is still
    answered; a disconnection by the peripheral reaches the owner with its reason.
    '''
    from aioesphomeapi import api_pb2 as pb

    await rig.start()
    proxy = await rig.run_proxy()
    await until(lambda: rig.host.ready, 10, 'host up')
    await until(lambda: rig.host.scanning, 10, 'scanning')
    session = _Session()
    proxy.sessions.add(session)

    def responses():
        return [
            (m.connected, m.error)
            for m in session.sent
            if isinstance(m, pb.BluetoothDeviceConnectionResponse)
        ]

    def request(address, request_type):
        proxy.device_request(
            session,
            pb.BluetoothDeviceRequest(
                address=address,
                request_type=request_type,
                address_type=1,
                has_address_type=True,
            ),
        )

    request(PERIPHERAL, A.R_CONNECT_V3_WITHOUT_CACHE)
    await until(lambda: (True, 0) in responses(), 10, 'connected')
    session.sent.clear()
    request(PERIPHERAL, A.R_DISCONNECT)
    await until(lambda: not proxy.slots and not rig.host.connections, 5, 'gone')
    await asyncio.sleep(0.2)
    assert responses() == [
        (False, hci.HCI_ErrorCode.REMOTE_USER_TERMINATED_CONNECTION_ERROR)
    ]

    session.sent.clear()
    request(ABSENT, A.R_DISCONNECT)
    await until(lambda: responses(), 5, 'answer for an unknown address')
    assert responses() == [(False, 0)]

    # the peripheral ends the connection
    session.sent.clear()
    request(PERIPHERAL, A.R_CONNECT_V3_WITHOUT_CACHE)
    await until(lambda: (True, 0) in responses(), 10, 'connected again')
    session.sent.clear()
    peripheral_connection = next(iter(rig.peripheral.device.connections.values()))
    await peripheral_connection.disconnect()
    await until(lambda: responses(), 5, 'remote disconnect reported')
    assert responses() == [
        (False, hci.HCI_ErrorCode.REMOTE_USER_TERMINATED_CONNECTION_ERROR)
    ]
    await until(lambda: not proxy.slots and proxy.free() == 2, 5, 'slot freed')
