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
ESPHome Bluetooth proxy: a bridge between Home Assistant and any HCI controller that
Bumble can open.

    Home Assistant (ESPHome integration, bleak-esphome)
        --TCP 6053, ESPHome native API, Noise--> bumble-esphome-proxy
        --HCI (any Bumble transport)--> controller

The proxy speaks the ESPHome native API the way an ESP32 running ESPHome's
`bluetooth_proxy` does, so Home Assistant adds it as an ESPHome device, which then
serves as a remote Bluetooth scanner with connection slots: passive (and on request
active) scanning forwarded as raw advertisements, and GATT connections (connect,
discovery with handles, read, write, notify, disconnect).

The transport is supervised: it is (re)opened with backoff, the HCI init re-run and
scanning restarted; while it is away the scanner reads STOPPED and held connections are
reported gone, but the API sessions stay up. A watchdog also ends the session (and
so resets the controller) when a transport that never closes by itself, such as
UDP, loses the controller: a command unanswered for 5 s, a Read BD_ADDR probe
(every 5 s, --probe-interval) unanswered for 2 s (--probe-timeout; the probes'
round-trip percentiles are logged hourly and reported in the admin status, to choose
it from data), every ACL credit in flight with no Number Of
Completed Packets for 5 s plus the longest supervision timeout, or a controller
that rebooted (a NOP Command Complete or a Hardware Error event after the init).

Pairing (unless --no-pairing): legacy or LE Secure Connections passkey entry as the
central, with each peer's passkey from a private file (lines "ADDRESS PASSKEY" or
"ADDRESS @FILE"), bonds in a 0600 JSON key store. Bonded peers are encrypted on
connect, a GATT request refused for insufficient authentication or encryption pairs
(or encrypts) and is retried once, and Home Assistant's pair / unpair requests work.
Passkeys and keys are never logged: Bumble's SMP and HCI loggers stay at INFO or above.

A local admin socket (AdminServer, --admin-socket, 0600, newline-delimited JSON)
lets a program on the same host send HCI commands through the proxy's command slot
(the proxy stays the controller's only host), read its status and follow its
sessions and connections, after BlueZ's management socket.

Needs the `esphome` extra: pip install "bumble[esphome]".
"""

# -----------------------------------------------------------------------------
# Imports
# -----------------------------------------------------------------------------
from __future__ import annotations

import asyncio
import dataclasses
import datetime
import ipaddress
import json
import logging
import math
import os
import signal
import socket
import stat
import struct
import subprocess
import time
from collections.abc import Callable
from typing import Any

import click

import bumble.logging
from bumble import core, hci
from bumble.device import Device
from bumble.keys import JsonKeyStore, PairingKeys
from bumble.pairing import PairingConfig, PairingDelegate
from bumble.transport import open_transport

try:
    from aioesphomeapi import api_pb2 as pb
    from aioesphomeapi.core import MESSAGE_TYPE_TO_PROTO
except ImportError:  # the `esphome` extra is not installed
    pb = None
    MESSAGE_TYPE_TO_PROTO = {}

# pylint: disable=wrong-import-position
from bumble.apps.esphome_api import (  # noqa: E402
    API_MAJOR,
    API_MINOR,
    E_AUTHENTICATION_FAILURE,
    E_COMMAND_DISALLOWED,
    E_CONNECTION_LIMIT,
    E_CONNECTION_TIMEOUT,
    E_FAILED_TO_ESTABLISH,
    E_GATT_ERROR,
    E_LOCAL_HOST,
    E_NOT_CONNECTED,
    E_PIN_OR_KEY_MISSING,
    ESPHOME_VERSION,
    F_PAIRING,
    FEATURES,
    M_ACTIVE,
    M_PASSIVE,
    NOISE_NAME,
    R_CLEAR_CACHE,
    R_CONNECT,
    R_CONNECT_V3_WITH_CACHE,
    R_CONNECT_V3_WITHOUT_CACHE,
    R_DISCONNECT,
    R_PAIR,
    R_UNPAIR,
    S_IDLE,
    S_RUNNING,
    S_STARTING,
    S_STOPPED,
    SUBSCRIBE_RAW,
    FrameError,
    NoiseCodec,
    PlainCodec,
    load_or_create_key,
    mac_int,
    mac_str,
    uuid_split,
)

# -----------------------------------------------------------------------------
# Logging
# -----------------------------------------------------------------------------
logger = logging.getLogger(__name__)

# -----------------------------------------------------------------------------
# Constants
# -----------------------------------------------------------------------------
DEFAULT_PORT = 6053
# Below Home Assistant's own 20 s: HA hears an honest CONNECTION_TIMEOUT rather than
# giving up and disconnecting.
DEFAULT_CONNECT_TIMEOUT = 15.0
ADVERTISEMENT_BATCH = 16  # per BluetoothLERawAdvertisementsResponse, as ESPHome
ADVERTISEMENT_FLUSH = 0.1  # seconds


def default_state_dir() -> str:
    base = os.environ.get('XDG_CONFIG_HOME') or os.path.expanduser('~/.config')
    return os.path.join(base, 'bumble-esphome-proxy')


# -----------------------------------------------------------------------------
# Identity
# -----------------------------------------------------------------------------
@dataclasses.dataclass
class DeviceIdentity:
    '''What the proxy tells Home Assistant about itself.'''

    name: str
    mac: str  # the device MAC Home Assistant keys its config entry on
    bt_mac: str | None = None  # scanner source address; None: the controller's
    friendly_name: str | None = None
    suggested_area: str = ''
    model: str = 'Bumble ESPHome proxy'
    manufacturer: str = 'Bumble'
    project_name: str = 'bumble.esphome_proxy'
    project_version: str = '1.0'
    esphome_version: str = ESPHOME_VERSION
    mdns_board: str = 'bumble'
    mdns_network: str = 'ethernet'


def _random_mac(mask: int, bits: int) -> str:
    value = bytearray(os.urandom(6))
    value[0] = (value[0] & mask) | bits
    return mac_str(int.from_bytes(bytes(value), 'big'))


class StateFile:
    '''
    Values generated once and kept (JSON): the device MAC (locally administered) and
    the static random address used to scan and connect, so that a restart keeps the
    same Home Assistant device.
    '''

    def __init__(self, path: str) -> None:
        self.path = os.path.expanduser(path)
        self.data: dict[str, str] = {}
        if os.path.exists(self.path):
            with open(self.path, encoding='utf-8') as file:
                self.data = json.load(file)

    def get(self, key: str, make: Callable[[], str]) -> str:
        if key not in self.data:
            self.data[key] = make()
            directory = os.path.dirname(self.path)
            if directory:
                os.makedirs(directory, mode=0o700, exist_ok=True)
            temporary = self.path + '.tmp'
            with open(temporary, 'w', encoding='utf-8') as file:
                json.dump(self.data, file, indent=1)
            os.replace(temporary, self.path)
        return self.data[key]

    def device_mac(self) -> str:
        return self.get('mac', lambda: _random_mac(0xFC, 0x02))

    def static_address(self) -> str:
        return self.get('address', lambda: _random_mac(0x3F, 0xC0))


# -----------------------------------------------------------------------------
# The Bluetooth side
# -----------------------------------------------------------------------------
@dataclasses.dataclass
class GattDescriptor:
    uuid: str
    handle: int


@dataclasses.dataclass
class GattCharacteristic:
    uuid: str
    handle: int  # the value handle
    properties: int
    descriptors: list[GattDescriptor] = dataclasses.field(default_factory=list)


@dataclasses.dataclass
class GattService:
    uuid: str
    handle: int  # the start handle
    characteristics: list[GattCharacteristic] = dataclasses.field(default_factory=list)


class HostError(Exception):
    '''An error for the API client, with the code it is reported with.'''

    def __init__(self, code: int, text: str = '') -> None:
        super().__init__(text or f'error 0x{code:x}')
        self.code = code


def _error_code(error: BaseException) -> int | None:
    code = getattr(error, 'error_code', None)
    try:
        return int(code) if code is not None else None
    except (TypeError, ValueError):
        return None


def _uuid_string(uuid: core.UUID) -> str:
    '''Any UUID as the lower-case 128-bit string the API clients expect.'''
    text = bytes(reversed(uuid.uuid_128_bytes)).hex()
    return f'{text[:8]}-{text[8:12]}-{text[12:16]}-{text[16:20]}-{text[20:]}'


# -----------------------------------------------------------------------------
# Pairing: per-peer passkeys and a private bond store
# -----------------------------------------------------------------------------
# Bumble logs the passkey, TK, STK and DH key (bumble.smp) and every HCI packet, the
# LTK of LE Enable Encryption included (bumble.host, bumble.hci), at DEBUG. With
# pairing enabled these loggers are never allowed below INFO, whatever the root level.
SECRET_LOGGERS = (
    'bumble.smp',
    'bumble.host',
    'bumble.hci',
    'bumble.transport',
    'bumble.keys',
    'bumble.device',
    'bumble.pairing',
    'bumble.l2cap',
    'bumble.gatt_client',
    'bumble.att',
)
# ATT: insufficient authentication / encryption / encryption key size
ATT_NEEDS_SECURITY = (0x05, 0x0F, 0x0C)
# Below aioesphomeapi's 30 s BLE request timeout
DEFAULT_PAIR_TIMEOUT = 25.0


def clamp_secret_loggers() -> None:
    for name in SECRET_LOGGERS:
        secret_logger = logging.getLogger(name)
        if secret_logger.getEffectiveLevel() < logging.INFO:
            secret_logger.setLevel(logging.INFO)


def private_file(path: str, what: str, fix: bool = True) -> bool:
    '''
    True when `path` is readable by its owner only. A looser mode is set to 0600
    (fix=True) or the file is refused (fix=False).
    '''
    mode = stat.S_IMODE(os.stat(path).st_mode)
    if not mode & 0o077:
        return True
    if fix:
        os.chmod(path, 0o600)
        logger.warning('%s: %s was readable by others; set to 0600', what, path)
        return True
    logger.error('%s: %s is readable by others (mode %03o): not used', what, path, mode)
    return False


class PasskeyBook:
    '''
    Passkeys for peers whose pairing needs one (typically a peripheral with a static
    PIN), from a file only its owner may read:

        # address            passkey, or @file whose first line is the passkey
        AA:BB:CC:DD:EE:FF    123456
        F1:22:33:44:55:66    @~/.config/some-device-pin

    The file is re-read on every lookup (edits apply without a restart) and set to 0600
    when looser; an @file that others can read is refused. Passkeys are never logged,
    only whether one was found. A peer with no entry gets no passkey, so a
    passkey-entry pairing with it fails (never a silent Just Works in its place).
    '''

    def __init__(self, path: str | None) -> None:
        self.path = os.path.expanduser(path) if path else None

    def _entries(self) -> dict[int, tuple[str, int]]:
        if not self.path or not os.path.exists(self.path):
            return {}
        private_file(self.path, 'passkeys')
        entries = {}
        with open(self.path, encoding='utf-8') as file:
            for number, line in enumerate(file, 1):
                fields = line.split('#', 1)[0].split()
                if not fields:
                    continue
                if len(fields) != 2:
                    logger.error(
                        'passkeys: %s line %d: expected "address passkey"',
                        self.path,
                        number,
                    )
                    continue
                digits = fields[0].replace(':', '').replace('-', '')
                try:
                    if len(digits) != 12:
                        raise ValueError(digits)
                    address = mac_int(digits)
                except ValueError:
                    logger.error('passkeys: %s line %d: bad address', self.path, number)
                    continue
                entries[address] = (fields[1], number)
        return entries

    def lookup(self, address: int | str) -> int | None:
        '''The passkey (0..999999) for `address` (int, or text as Bumble prints it).'''
        key = mac_int(address.split('/')[0]) if isinstance(address, str) else address
        entry = self._entries().get(key)
        if entry is None:
            return None
        value, number = entry
        if value.startswith('@'):
            path = os.path.expanduser(value[1:])
            try:
                if not private_file(path, 'passkeys', fix=False):
                    return None
                with open(path, encoding='utf-8') as file:
                    value = file.readline().strip()
            except OSError as error:
                logger.error(
                    'passkeys: %s line %d: cannot read the passkey file: %s',
                    self.path,
                    number,
                    error.strerror,
                )
                return None
        if not (value.isdigit() and len(value) <= 6):
            logger.error(
                'passkeys: %s line %d: the passkey is not 1-6 digits', self.path, number
            )
            return None
        return int(value)

    def has(self, address: int | str) -> bool:
        return self.lookup(address) is not None


class PrivateJsonKeyStore(JsonKeyStore):
    '''
    Bumble's JSON key store with the file kept 0600 and its directory 0700. The base
    class writes under the process umask, which usually leaves LTKs and IRKs readable
    by everyone. Same file format, so a store can move between the two.
    '''

    def __init__(self, namespace: str | None, filename: str) -> None:
        super().__init__(namespace, os.path.expanduser(filename))
        if self.filename.exists():
            private_file(str(self.filename), 'bonds')

    async def save(self, db: dict[str, dict[str, dict[str, Any]]]) -> None:
        self.directory_name.mkdir(mode=0o700, parents=True, exist_ok=True)
        temporary = self.filename.with_name(self.filename.name + '.tmp')
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass
        descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, 'w', encoding='utf-8') as file:
            json.dump(db, file, sort_keys=True, indent=4)
            file.flush()
            os.fsync(file.fileno())
        os.replace(temporary, self.filename)


class _CentralDelegate(PairingDelegate):
    '''Keyboard only: we type the peer's passkey, taken from the PasskeyBook.'''

    def __init__(self, connection, book: PasskeyBook) -> None:
        super().__init__(io_capability=PairingDelegate.IoCapability.KEYBOARD_INPUT_ONLY)
        self.connection = connection
        self.book = book

    async def get_number(self) -> int | None:
        address = str(self.connection.peer_address)
        passkey = self.book.lookup(address)
        if passkey is None:
            logger.error(
                'pair %s: the peer asks for a passkey and none is on file (%s): refused',
                address,
                self.book.path,
            )
            return None
        logger.info('pair %s: passkey from file', address)
        return passkey

    async def compare_numbers(self, number: int, digits: int) -> bool:
        del number, digits
        return False  # keyboard only: numeric comparison is not ours to confirm


class Pairing:
    '''
    Central-side SMP for the proxy's Device: keyboard-only IO capability (passkeys from
    a PasskeyBook), MITM requested, Secure Connections offered (legacy is used when the
    peer is legacy-only), bonding, keys in a PrivateJsonKeyStore. Our identity address
    is the static random address we connect from.

    Policy: a peer with a passkey on file must end authenticated: a Just Works result
    is refused and its keys deleted. A peer without one may pair Just Works when its IO
    capabilities allow nothing else; a passkey-entry pairing with it fails.
    '''

    def __init__(
        self,
        passkeys: PasskeyBook | str | None,
        bond_file: str,
        timeout: float = DEFAULT_PAIR_TIMEOUT,
    ) -> None:
        self.book = (
            passkeys if isinstance(passkeys, PasskeyBook) else PasskeyBook(passkeys)
        )
        self.bond_file = os.path.expanduser(bond_file)
        self.timeout = timeout
        self.device: Device | None = None
        self._inflight: dict[int, asyncio.Future] = {}
        self.counters = dict(
            pairs=0,
            pair_failures=0,
            encrypts=0,
            encrypt_failures=0,
            refused_unauthenticated=0,
            unpairs=0,
        )
        clamp_secret_loggers()

    def attach(self, device: Device, namespace: str) -> None:
        '''Set up a (new) Device: key store, pairing configuration.'''
        clamp_secret_loggers()
        book = self.book
        device.keystore = PrivateJsonKeyStore(namespace, self.bond_file)
        device.pairing_config_factory = lambda connection: PairingConfig(
            sc=True,
            mitm=True,
            bonding=True,
            delegate=_CentralDelegate(connection, book),
            identity_address_type=PairingConfig.AddressType.RANDOM,
        )
        self.device = device

    async def keys(self, connection) -> PairingKeys | None:
        if self.device is None or self.device.keystore is None:
            return None
        return await self.device.keystore.get(str(connection.peer_address))

    @staticmethod
    def authenticated(keys: PairingKeys | None) -> bool:
        if keys is None:
            return False
        key = keys.ltk or keys.ltk_central or keys.ltk_peripheral
        return bool(key and key.authenticated)

    async def pair(self, connection) -> None:
        '''
        Pair (or confirm an existing authenticated, encrypted bond); raises HostError.
        Callers arriving while a pairing on the same connection is in flight (an API
        pair request during an ATT-triggered pairing, say) share its outcome.
        '''
        key = id(connection)
        task = self._inflight.get(key)
        if task is None or task.done():
            task = self._inflight[key] = asyncio.ensure_future(self._pair(connection))

            def forget(done: asyncio.Future, key=key) -> None:
                if self._inflight.get(key) is done:
                    del self._inflight[key]

            task.add_done_callback(forget)
        await asyncio.shield(task)

    async def _pair(self, connection) -> None:
        address = str(connection.peer_address)
        want_mitm = self.book.has(address)
        if connection.is_encrypted:
            keys = await self.keys(connection)
            if keys is not None and (self.authenticated(keys) or not want_mitm):
                return
        try:
            await asyncio.wait_for(connection.pair(), self.timeout)
        except asyncio.TimeoutError:
            self.counters['pair_failures'] += 1
            raise HostError(E_CONNECTION_TIMEOUT, 'pairing timed out') from None
        except Exception as error:  # pylint: disable=broad-except
            self.counters['pair_failures'] += 1
            logger.warning('pair %s: failed: %s', address, error)
            raise HostError(
                E_AUTHENTICATION_FAILURE, f'pairing failed: {error}'
            ) from None
        keys = await self.keys(connection)
        if want_mitm and not self.authenticated(keys):
            self.counters['refused_unauthenticated'] += 1
            assert self.device is not None and self.device.keystore is not None
            await self.device.keystore.delete(address)
            logger.error(
                'pair %s: ended unauthenticated (Just Works) although a passkey is '
                'on file: keys deleted',
                address,
            )
            raise HostError(E_AUTHENTICATION_FAILURE, 'pairing not authenticated')
        self.counters['pairs'] += 1
        logger.info(
            'pair %s: paired (%s, %s, bonded %s)',
            address,
            'LE Secure Connections' if connection.sc else 'legacy',
            'authenticated' if self.authenticated(keys) else 'unauthenticated',
            keys is not None,
        )

    async def unpair(self, address: str) -> bool:
        '''Delete our bond with the peer; True when there was one.'''
        if self.device is None or self.device.keystore is None:
            return False
        keystore = self.device.keystore
        wanted = address.split('/')[0].upper()
        had = False
        for name, _ in await keystore.get_all():
            if name.split('/')[0].upper() == wanted:
                await keystore.delete(name)
                had = True
        if had:
            self.counters['unpairs'] += 1
            try:
                await self.device.refresh_resolving_list()
            except Exception as error:  # pylint: disable=broad-except
                logger.info('unpair: resolving list: %s', error)
        logger.info('unpair %s: %s', address, 'bond deleted' if had else 'no bond')
        return had

    async def on_connected(self, connection) -> None:
        '''
        A bonded peer: start encryption with the stored key. A peer that lost the bond
        (PIN or key missing) is paired again when a passkey is on file; any other
        failure is logged and the link stays up unencrypted.
        '''
        if await self.keys(connection) is None:
            return
        address = str(connection.peer_address)
        try:
            await asyncio.wait_for(connection.encrypt(), self.timeout)
            self.counters['encrypts'] += 1
            logger.info('encrypt %s: encrypted with the stored key', address)
        except Exception as error:  # pylint: disable=broad-except
            self.counters['encrypt_failures'] += 1
            logger.warning('encrypt %s: failed with the stored key: %s', address, error)
            if _error_code(error) == E_PIN_OR_KEY_MISSING and self.book.has(address):
                logger.warning(
                    'encrypt %s: the peer lost our bond; pairing again with the '
                    'passkey on file',
                    address,
                )
                await self.pair(connection)

    async def secure_for_att(self, connection) -> bool:
        '''
        After an ATT "insufficient authentication / encryption": encrypt with a bond,
        or pair when a passkey is on file. True when the request should be retried.
        '''
        address = str(connection.peer_address)
        if not connection.is_encrypted and await self.keys(connection) is not None:
            await self.on_connected(connection)
            if connection.is_encrypted:
                return True
        if self.book.has(address):
            await self.pair(connection)
            return True
        logger.info(
            '%s: the peer wants a secure link and no passkey or bond is on file',
            address,
        )
        return False

    def status(self) -> dict[str, Any]:
        return dict(
            self.counters, bond_file=self.bond_file, passkey_file=self.book.path
        )


# -----------------------------------------------------------------------------
# HCI supervision: the probe watchdog, the controller-side tap, the board's UDP
# address, the btsnoop log
# -----------------------------------------------------------------------------
# A transport with no end of its own (UDP: one H4 packet per datagram, nothing
# around it) can lose a Command Complete, a Number Of Completed Packets or the
# controller itself without the transport ever "closing". Bumble waits for a
# command's answer for ever (response_timeout None) and never re-credits a lost
# NOCP, so the proxy watches the HCI traffic itself and ends the session (the run
# loop then reopens the transport: HCI Reset and the whole init) when:
#   - a command stays unanswered longer than command_timeout (BlueZ: HCI_CMD_TIMEOUT
#     2 s frees the credit, HCI_NCMD_TIMEOUT 4 s with no credit injects a hardware
#     error, i.e. close and reopen; Zephyr: the command deadline purges the queue and
#     asserts). After a timeout no further command is sent on that session (a
#     controller with one command buffer, NimBLE, would be handed a second command);
#   - the periodic probe (Read BD_ADDR every probe_interval) is not answered within
#     probe_timeout: the controller or the board is gone;
#   - every ACL credit is in flight and no NOCP has come for longer than
#     acl_stall_timeout plus the longest supervision timeout of the live links
#     (BlueZ's __check_timeout: only with the credit count at 0, and only after more
#     than a supervision timeout, because a link to a vanished peer legitimately holds
#     its packets until the controller reports the disconnection);
#   - the controller rebooted: a Command Complete for opcode 0 (the NOP a controller
#     sends once at start, Vol 4 Part E 4.4; NimBLE ble_transport_ll_init) after the
#     init, or a Hardware Error event (BlueZ hci_error_reset: close and reopen).
H4_COMMAND, H4_ACL, H4_EVENT = 0x01, 0x02, 0x04
_EVT_DISCONNECTION_COMPLETE = 0x05
_EVT_COMMAND_COMPLETE = 0x0E
_EVT_COMMAND_STATUS = 0x0F
_EVT_HARDWARE_ERROR = 0x10
_EVT_NUMBER_OF_COMPLETED_PACKETS = 0x13
_OP_READ_BUFFER_SIZE = 0x1005
_OP_LE_READ_BUFFER_SIZE = 0x2002
_OP_LE_SET_HOST_CHANNEL_CLASSIFICATION = 0x2014

DEFAULT_PROBE_INTERVAL = 5.0
DEFAULT_PROBE_TIMEOUT = 2.0
DEFAULT_PROBE_REPORT_INTERVAL = 3600.0  # a probe latency log line per hour
DEFAULT_COMMAND_TIMEOUT = 5.0
DEFAULT_ACL_STALL_TIMEOUT = 5.0
DEFAULT_SNOOP_MAX_BYTES = 64 * 1024 * 1024
DEFAULT_ADMIN_TIMEOUT = 2.0  # an admin HCI command's answer
DEFAULT_ADMIN_RATE = 10.0  # admin HCI commands per second


class HciWatchdog:
    '''
    Pure state machine over the H4 packets of one session (no I/O, no clock of its
    own: `now` is passed in). host_to_controller / controller_to_host feed it; the
    latter returns a reason at once for a controller reboot; check(now) returns a
    reason for a stuck command or an ACL stall; None means healthy.
    '''

    def __init__(
        self,
        command_timeout: float = DEFAULT_COMMAND_TIMEOUT,
        acl_stall_timeout: float = DEFAULT_ACL_STALL_TIMEOUT,
    ) -> None:
        self.command_timeout = command_timeout
        self.acl_stall_timeout = acl_stall_timeout
        self.counters = dict(
            commands=0, answers=0, acl_out=0, nocp=0, unsolicited_nop=0, hw_errors=0
        )
        self.reset()

    def reset(self) -> None:
        '''A new session: nothing outstanding, not armed (the boot NOP may still come).'''
        self.armed = False
        self.command: tuple[int, float] | None = None  # (opcode, sent at)
        self.acl_credits: int | None = None  # learned from (LE) Read Buffer Size
        self._le_credits: int | None = None
        self._bredr_credits: int | None = None
        self.in_flight: dict[int, int] = {}
        self.exhausted_at: float | None = None
        self.last_nocp: float | None = None

    def arm(self) -> None:
        '''The init is done: from now on a NOP Command Complete means a reboot.'''
        self.armed = True

    @property
    def command_outstanding(self) -> bool:
        return self.command is not None

    @property
    def acl_in_flight(self) -> int:
        return sum(self.in_flight.values())

    def _credits_exhausted(self) -> bool:
        return self.acl_credits is not None and self.acl_in_flight >= self.acl_credits

    def host_to_controller(self, packet: bytes, now: float) -> None:
        if not packet:
            return
        kind = packet[0]
        if kind == H4_COMMAND and len(packet) >= 3:
            self.counters['commands'] += 1
            self.command = (int.from_bytes(packet[1:3], 'little'), now)
        elif kind == H4_ACL and len(packet) >= 3:
            self.counters['acl_out'] += 1
            handle = int.from_bytes(packet[1:3], 'little') & 0x0FFF
            self.in_flight[handle] = self.in_flight.get(handle, 0) + 1
            if self._credits_exhausted() and self.exhausted_at is None:
                self.exhausted_at = now

    def controller_to_host(self, packet: bytes, now: float) -> str | None:
        if len(packet) < 3 or packet[0] != H4_EVENT:
            return None
        code, params = packet[1], packet[3:]
        if code in (_EVT_COMMAND_COMPLETE, _EVT_COMMAND_STATUS):
            opcode_at = 1 if code == _EVT_COMMAND_COMPLETE else 2
            if len(params) < opcode_at + 2:
                return None
            opcode = int.from_bytes(params[opcode_at : opcode_at + 2], 'little')
            if opcode == 0:
                if code == _EVT_COMMAND_COMPLETE and self.armed:
                    self.counters['unsolicited_nop'] += 1
                    return 'controller rebooted (NOP Command Complete after the init)'
                return None
            self.counters['answers'] += 1
            self.command = None
            if code == _EVT_COMMAND_COMPLETE and len(params) >= 4 and params[3] == 0:
                self._learn_buffers(opcode, params[3:])
        elif code == _EVT_HARDWARE_ERROR:
            self.counters['hw_errors'] += 1
            return 'controller hardware error 0x%02x' % (params[0] if params else 0)
        elif code == _EVT_NUMBER_OF_COMPLETED_PACKETS and params:
            self.counters['nocp'] += 1
            self.last_nocp = now
            for k in range(params[0]):
                entry = params[1 + 4 * k : 5 + 4 * k]
                if len(entry) < 4:
                    break
                handle = int.from_bytes(entry[0:2], 'little') & 0x0FFF
                done = int.from_bytes(entry[2:4], 'little')
                if handle in self.in_flight:
                    self.in_flight[handle] = max(0, self.in_flight[handle] - done)
            if not self._credits_exhausted():
                self.exhausted_at = None
        elif code == _EVT_DISCONNECTION_COMPLETE and len(params) >= 3:
            if params[0] == 0:  # the controller flushed that link's packets
                self.in_flight.pop(int.from_bytes(params[1:3], 'little') & 0x0FFF, None)
                if not self._credits_exhausted():
                    self.exhausted_at = None
        return None

    def _learn_buffers(self, opcode: int, ret: bytes) -> None:
        # ret starts with the status byte
        if opcode == _OP_LE_READ_BUFFER_SIZE and len(ret) >= 4:
            self._le_credits = ret[3] or None
        elif opcode == _OP_READ_BUFFER_SIZE and len(ret) >= 6:
            self._bredr_credits = int.from_bytes(ret[4:6], 'little') or None
        # as Bumble: LE buffers when the controller has them, else the shared ones
        self.acl_credits = self._le_credits or self._bredr_credits

    def check(self, now: float, link_timeout: float = 0.0) -> str | None:
        if self.command is not None and now - self.command[1] > self.command_timeout:
            return 'command 0x%04x unanswered for %.1f s' % (
                self.command[0],
                now - self.command[1],
            )
        if self._credits_exhausted() and self.exhausted_at is not None:
            since = max(self.exhausted_at, self.last_nocp or self.exhausted_at)
            limit = self.acl_stall_timeout + link_timeout
            if now - since > limit:
                return 'ACL stalled: %d/%d credits in flight, no NOCP for %.1f s' % (
                    self.acl_in_flight,
                    self.acl_credits,
                    now - since,
                )
        return None


class ProbeLatency:
    '''
    Round-trip times of the watchdog probes, to choose probe_timeout from data: a
    controller behind a busy relay can answer a Read BD_ADDR late without being gone.
    Per report period (reset by report()): answered probes' times for percentiles and
    the unanswered count; since start: a histogram over BUCKETS (upper bounds in
    seconds, last bucket open), the worst time, the totals. No clock of its own:
    `now` is passed in.
    '''

    BUCKETS = (0.01, 0.05, 0.1, 0.25, 0.5, 1.0, 1.5, 2.0, 3.0, 5.0)
    MAX_SAMPLES = 4096  # per period: an hour at one probe a second

    def __init__(self, report_interval: float = DEFAULT_PROBE_REPORT_INTERVAL) -> None:
        self.report_interval = report_interval
        self.histogram = [0] * (len(self.BUCKETS) + 1)
        self.answered = 0
        self.unanswered = 0
        self.worst: float | None = None
        self.samples: list[float] = []
        self.period_unanswered = 0
        self.period_start: float | None = None

    def add(self, seconds: float, now: float) -> None:
        '''An answered probe that took `seconds`.'''
        self._start(now)
        self.answered += 1
        self.worst = seconds if self.worst is None else max(self.worst, seconds)
        index = 0
        while index < len(self.BUCKETS) and seconds > self.BUCKETS[index]:
            index += 1
        self.histogram[index] += 1
        if len(self.samples) < self.MAX_SAMPLES:
            self.samples.append(seconds)

    def miss(self, now: float) -> None:
        '''A probe that was not answered within the probe timeout.'''
        self._start(now)
        self.unanswered += 1
        self.period_unanswered += 1

    def _start(self, now: float) -> None:
        if self.period_start is None:
            self.period_start = now

    @staticmethod
    def percentile(ordered: list[float], fraction: float) -> float | None:
        '''Nearest-rank percentile of an ordered list (None when empty).'''
        if not ordered:
            return None
        rank = max(1, math.ceil(fraction * len(ordered) - 1e-9))
        return ordered[min(rank, len(ordered)) - 1]

    def period(self) -> dict[str, Any]:
        '''The current period: count, unanswered, p50/p90/p99/max in ms.'''
        ordered = sorted(self.samples)

        def ms(value: float | None) -> float | None:
            return None if value is None else round(value * 1000.0, 1)

        return dict(
            n=len(ordered),
            unanswered=self.period_unanswered,
            p50_ms=ms(self.percentile(ordered, 0.50)),
            p90_ms=ms(self.percentile(ordered, 0.90)),
            p99_ms=ms(self.percentile(ordered, 0.99)),
            max_ms=ms(ordered[-1] if ordered else None),
        )

    def status(self) -> dict[str, Any]:
        '''Totals since start and the current period (the admin / status view).'''
        return dict(
            answered=self.answered,
            unanswered=self.unanswered,
            worst_ms=None if self.worst is None else round(self.worst * 1000.0, 1),
            buckets_s=list(self.BUCKETS),
            histogram=list(self.histogram),
            period=self.period(),
        )

    def report(self, now: float, force: bool = False) -> str | None:
        '''
        A log line when the period is due (or forced) and not empty, and a new
        period; None otherwise.
        '''
        if self.period_start is None:
            return None
        if not force and (
            self.report_interval <= 0 or now - self.period_start < self.report_interval
        ):
            return None
        period = self.period()
        if period['n'] == 0 and period['unanswered'] == 0:
            self.period_start = now  # an empty period is not reported
            return None
        line = (
            'hci: probe latency over %.0f s: %d answered, %d unanswered, '
            'p50 %s p90 %s p99 %s max %s ms'
            % (
                now - self.period_start,
                period['n'],
                period['unanswered'],
                period['p50_ms'],
                period['p90_ms'],
                period['p99_ms'],
                period['max_ms'],
            )
        )
        self.samples = []
        self.period_unanswered = 0
        self.period_start = now
        return line


class _TappedTransport:
    '''
    Wraps a Bumble transport's source and sink so every H4 packet is seen by
    on_rx (controller to host) and on_tx (host to controller) before it goes on.
    '''

    class Source:
        def __init__(self, source, on_rx: Callable[[bytes], None]) -> None:
            self.source = source
            self.on_rx = on_rx
            self.sink = None
            self.terminated = source.terminated

        @property
        def metadata(self) -> dict[str, Any]:
            return getattr(self.source, 'metadata', {})

        def set_packet_sink(self, sink) -> None:
            self.sink = sink
            self.source.set_packet_sink(self)

        def on_packet(self, packet: bytes) -> None:
            try:
                self.on_rx(bytes(packet))
            except Exception:  # pylint: disable=broad-except
                logger.exception('hci tap')
            if self.sink:
                self.sink.on_packet(packet)

        def on_transport_lost(self) -> None:
            if hasattr(self.sink, 'on_transport_lost'):
                self.sink.on_transport_lost()

    class Sink:
        def __init__(self, sink, on_tx: Callable[[bytes], None]) -> None:
            self.sink = sink
            self.on_tx = on_tx

        def on_packet(self, packet: bytes) -> None:
            try:
                self.on_tx(bytes(packet))
            except Exception:  # pylint: disable=broad-except
                logger.exception('hci tap')
            self.sink.on_packet(packet)

    def __init__(self, transport, on_rx, on_tx) -> None:
        self.transport = transport
        self.source = self.Source(transport.source, on_rx)
        self.sink = self.Sink(transport.sink, on_tx)

    async def close(self) -> None:
        await self.transport.close()


class RotatingBtSnoop:
    '''
    One btsnoop file (RFC 1761 framing, Wireshark reads it) for the life of the
    proxy, across sessions: Bumble's BUMBLE_SNOOPER opens its file per transport,
    so a reconnect would truncate it. At max_bytes the file is renamed to
    PATH.1 (one old file kept) and a new one started. The path takes str.format
    fields now and pid, like BUMBLE_SNOOPER's.
    '''

    def __init__(self, path: str, max_bytes: int = DEFAULT_SNOOP_MAX_BYTES) -> None:
        self.path = path.format(now=datetime.datetime.now(), pid=os.getpid())
        self.max_bytes = max_bytes
        self.file = None
        self.snooper = None
        self.records = 0
        self._open()

    def _open(self) -> None:
        from bumble.snoop import BtSnooper  # pylint: disable=import-outside-toplevel

        self.file = open(self.path, 'wb')  # pylint: disable=consider-using-with
        self.snooper = BtSnooper(self.file)

    def snoop(self, packet: bytes, to_controller: bool) -> None:
        from bumble.snoop import Snooper  # pylint: disable=import-outside-toplevel

        assert self.snooper is not None and self.file is not None
        self.snooper.snoop(
            packet,
            Snooper.Direction.HOST_TO_CONTROLLER
            if to_controller
            else Snooper.Direction.CONTROLLER_TO_HOST,
        )
        self.file.flush()
        self.records += 1
        if self.max_bytes and self.file.tell() >= self.max_bytes:
            self.file.close()
            os.replace(self.path, self.path + '.1')
            self._open()

    def close(self) -> None:
        if self.file:
            self.file.close()
            self.file = None


def link_local_from_mac(mac: str) -> str:
    '''The IPv6 link-local address of a MAC (modified EUI-64, RFC 4291 2.5.1).'''
    b = bytes.fromhex(mac.replace(':', '').replace('-', ''))
    if len(b) != 6:
        raise ValueError('MAC: 6 bytes')
    eui = bytes([b[0] ^ 0x02]) + b[1:3] + b'\xff\xfe' + b[3:6]
    return str(ipaddress.IPv6Address(b'\xfe\x80' + bytes(6) + eui))


def netdev_with_mac(mac: str, sys_class_net: str = '/sys/class/net') -> str | None:
    '''The name of the network interface whose address is `mac`, or None.'''
    want = mac.lower().replace('-', ':')
    try:
        names = sorted(os.listdir(sys_class_net))
    except OSError:
        return None
    for name in names:
        try:
            with open(os.path.join(sys_class_net, name, 'address'), encoding='ascii') as f:
                if f.read().strip().lower() == want:
                    return name
        except OSError:
            continue
    return None


def udp_board_transport(
    host_mac: str,
    board_address: str,
    local_port: int,
    remote_port: int,
    sys_class_net: str = '/sys/class/net',
) -> str | None:
    '''
    Bumble's UDP transport spec for a board reached over a USB network interface:
    `udp::::LPORT,ADDR%IFACE:RPORT`, the interface found by the host side's MAC.
    Unbracketed on purpose: Bumble splits each half with rsplit(':', 1) and
    getaddrinfo refuses a bracketed host. A link-local board address needs the
    zone; None while the interface does not exist (board down, not enumerated).
    '''
    address = ipaddress.IPv6Address(board_address.split('%')[0])
    if address.is_link_local:
        iface = netdev_with_mac(host_mac, sys_class_net)
        if iface is None:
            return None
        remote = f'{address}%{iface}'
    else:
        remote = str(address)
    return f'udp::::{local_port},{remote}:{remote_port}'


class BluetoothHost:
    '''
    A Bumble Device on a supervised HCI transport: waits for a Unix socket path to
    appear, opens the transport, runs the HCI init, scans; when the transport ends,
    every connection is reported gone and the scanner stopped, and it retries with
    backoff (min_retry doubling up to max_retry, back to min_retry after a session that
    got through the init).

    With a Pairing, bonded peers are encrypted on connect, and a GATT request refused
    for insufficient authentication / encryption secures the link (stored key, or
    pairing with the passkey on file) and is retried once.

    Supervision (probe_interval > 0): an HciWatchdog sees every H4 packet; a probe
    (Read BD_ADDR) goes out every probe_interval seconds while no command is in
    flight; a stuck command, an unanswered probe, an ACL stall or a controller
    reboot ends the session, and the run loop reopens the transport (HCI Reset and
    init). `transport` may be a callable returning the spec, or None while the
    controller is not reachable (e.g. a USB network interface not up yet); it is
    called before every session. channel_map (5 bytes, LE Set Host Channel
    Classification) is sent after every HCI Reset. snoop_file writes a btsnoop log
    of the whole run (RotatingBtSnoop).

    Callbacks: on_advertisements([(address, address_type, rssi, data)]),
    on_state(state, mode), on_disconnection(address, reason), on_ready(bool),
    on_watchdog(reason).
    '''

    def __init__(
        self,
        transport: str | Callable[[], str | None],
        address: str,
        device_name: str = 'Bumble',
        configured_mode: int = M_PASSIVE,
        init_timeout: float = 30.0,
        min_retry: float = 0.5,
        max_retry: float = 10.0,
        mtu: int = 247,
        scan_interval: int = 60,
        scan_window: int = 60,
        pairing: Pairing | None = None,
        probe_interval: float = DEFAULT_PROBE_INTERVAL,
        probe_timeout: float = DEFAULT_PROBE_TIMEOUT,
        command_timeout: float = DEFAULT_COMMAND_TIMEOUT,
        acl_stall_timeout: float = DEFAULT_ACL_STALL_TIMEOUT,
        probe_report_interval: float = DEFAULT_PROBE_REPORT_INTERVAL,
        channel_map: bytes | None = None,
        snoop_file: str | None = None,
        snoop_max_bytes: int = DEFAULT_SNOOP_MAX_BYTES,
    ) -> None:
        if channel_map is not None and len(channel_map) != 5:
            raise ValueError('channel_map: 5 bytes')
        self.transport_source = transport
        self.transport = transport if isinstance(transport, str) else ''
        self.probe_interval = probe_interval
        self.probe_timeout = probe_timeout
        self.channel_map = channel_map
        self.watchdog = HciWatchdog(command_timeout, acl_stall_timeout)
        self.probe_latency = ProbeLatency(probe_report_interval)
        self.snoop = RotatingBtSnoop(snoop_file, snoop_max_bytes) if snoop_file else None
        self._session_end: asyncio.Future | None = None
        self.pairing = pairing
        self.address = address
        self.device_name = device_name
        self.init_timeout = init_timeout
        self.min_retry = min_retry
        self.max_retry = max_retry
        self.mtu = mtu
        self.scan_interval = scan_interval
        self.scan_window = scan_window
        self.configured_mode = self.mode = configured_mode
        self.state = S_IDLE
        self.ready = False
        self.bd_addr: str | None = None
        self.device: Device | None = None
        self.connections: dict[int, Any] = {}
        self.subscribers: dict[tuple[int, int], Callable[[bytes], None]] = {}
        self.connect_lock = asyncio.Lock()
        self.scanning = False
        self._scan_pause = 0
        self._stopping = False
        self._mode_task: asyncio.Task | None = None
        self.counters = dict(
            sessions=0,
            failures=0,
            resets=0,
            cancels=0,
            probes=0,
            probe_failures=0,
            watchdog_ends=0,
            chanmap_errors=0,
        )
        self.last_error: str | None = None
        self.last_watchdog: str | None = None
        self.on_advertisements: Callable[[list], None] = lambda advertisements: None
        self.on_state: Callable[[int, int], None] = lambda state, mode: None
        self.on_disconnection: Callable[[int, int], None] = lambda a, reason: None
        self.on_ready: Callable[[bool], None] = lambda ready: None
        self.on_watchdog: Callable[[str], None] = lambda reason: None
        # Admin events (AdminServer): each listener gets a dict per session up/down,
        # connection up/down and initiation start/end.
        self.listeners: list[Callable[[dict[str, Any]], None]] = []
        self.connecting = False
        self._end_reason: str | None = None

    # Kept as attributes for callers that read them directly
    sessions = property(lambda self: self.counters['sessions'])
    resets = property(lambda self: self.counters['resets'])
    cancels = property(lambda self: self.counters['cancels'])

    @property
    def can_pair(self) -> bool:
        return self.pairing is not None

    def _emit(self, event: dict[str, Any]) -> None:
        event.setdefault('t', round(time.time(), 3))
        for listener in list(self.listeners):
            try:
                listener(event)
            except Exception:  # pylint: disable=broad-except
                logger.exception('admin listener')

    @staticmethod
    def link_info(address: int, connection) -> dict[str, Any]:
        '''A live link as the admin socket reports it.'''
        peer = getattr(connection, 'peer_address', None)
        role = getattr(connection, 'role', None)
        return dict(
            handle=getattr(connection, 'handle', None),
            role=(
                'central'
                if role == hci.Role.CENTRAL
                else 'peripheral' if role == hci.Role.PERIPHERAL else None
            ),
            peer_type=int(peer.address_type) if peer is not None else None,
            peer=mac_str(address),
        )

    def links(self) -> list[dict[str, Any]]:
        return [self.link_info(a, c) for a, c in list(self.connections.items())]

    def _link_down(self, address: int, connection, reason: int) -> None:
        self._emit(dict(self.link_info(address, connection), event='conn_down', reason=reason))

    def status(self) -> dict[str, Any]:
        status = dict(
            transport=self.transport,
            ready=self.ready,
            state=self.state,
            mode=self.mode,
            scanning=self.scanning,
            bd_addr=self.bd_addr,
            connections=[mac_str(a) for a in self.connections],
            last_error=self.last_error,
            last_watchdog=self.last_watchdog,
            watchdog=dict(
                self.watchdog.counters,
                command_outstanding=self.watchdog.command_outstanding,
                acl_in_flight=self.watchdog.acl_in_flight,
                acl_credits=self.watchdog.acl_credits,
            ),
            probe_latency=self.probe_latency.status(),
            snoop=dict(path=self.snoop.path, records=self.snoop.records)
            if self.snoop
            else None,
            **self.counters,
        )
        if self.pairing is not None:
            status['pairing'] = self.pairing.status()
        return status

    def _set_state(self, state: int) -> None:
        self.state = state
        self.on_state(state, self.mode)

    def stop(self) -> None:
        self._stopping = True

    def _resolve(self) -> str | None:
        if isinstance(self.transport_source, str):
            return self.transport_source
        try:
            spec = self.transport_source()
        except Exception as error:  # pylint: disable=broad-except
            logger.warning('hci: transport lookup failed: %s', error)
            spec = None
        if spec:
            self.transport = spec
        return spec

    def _socket_path(self) -> str | None:
        scheme, _, rest = self.transport.partition(':')
        if scheme in ('unix', 'unix-client') and rest and not rest.startswith('@'):
            return rest.split(',')[0]
        return None

    async def run(self) -> None:
        delay = self.min_retry
        waiting_logged = False
        while not self._stopping:
            spec = self._resolve()
            path = self._socket_path() if spec else None
            if spec is None or (path and not os.path.exists(path)):
                if not waiting_logged:
                    logger.info('hci: waiting for %s', path or 'the controller')
                    waiting_logged = True
                await asyncio.sleep(min(delay, 1.0))
                continue
            waiting_logged = False
            initialized = False
            try:
                initialized = await self._session()
            except asyncio.CancelledError:
                raise
            except Exception as error:  # pylint: disable=broad-except
                self.counters['failures'] += 1
                self.last_error = f'{type(error).__name__}: {error}'
                self._end_reason = 'session failed: ' + self.last_error
                logger.warning('hci: session failed: %s', self.last_error)
            finally:
                self._lost()
            if self._stopping:
                break
            delay = self.min_retry if initialized else min(delay * 2, self.max_retry)
            logger.info('hci: reconnecting in %.1f s', delay)
            await asyncio.sleep(delay)

    def _tap_rx(self, packet: bytes) -> None:
        if self.snoop:
            self.snoop.snoop(packet, to_controller=False)
        reason = self.watchdog.controller_to_host(packet, time.monotonic())
        if reason:
            self._end_session(reason)

    def _tap_tx(self, packet: bytes) -> None:
        if self.snoop:
            self.snoop.snoop(packet, to_controller=True)
        self.watchdog.host_to_controller(packet, time.monotonic())

    def _end_session(self, reason: str) -> None:
        end = self._session_end
        if end is not None and not end.done():
            end.set_result(reason)

    def _link_timeout(self) -> float:
        '''The longest supervision timeout of the live links, in seconds.'''
        longest = 0.0
        for connection in list(self.connections.values()):
            parameters = getattr(connection, 'parameters', None)
            timeout = getattr(parameters, 'supervision_timeout', 0) or 0
            longest = max(longest, float(timeout) / 1000.0)
        return longest

    async def _probe(self, device: Device) -> str | None:
        '''One probe: None when the controller answered (any status).'''
        self.counters['probes'] += 1
        start = time.monotonic()
        try:
            # The outer bound also covers waiting for the command semaphore behind
            # a command that never completes (check() names that one).
            await asyncio.wait_for(
                device.host.send_command(
                    hci.HCI_Read_BD_ADDR_Command(),
                    response_timeout=self.probe_timeout,
                ),
                self.probe_timeout + self.watchdog.command_timeout,
            )
        except (TimeoutError, asyncio.TimeoutError):
            self.counters['probe_failures'] += 1
            self.probe_latency.miss(time.monotonic())
            return self.watchdog.check(time.monotonic()) or (
                'probe (Read BD_ADDR) unanswered for %.1f s' % self.probe_timeout
            )
        except hci.HCI_Error:
            pass  # answered: the controller is alive
        now = time.monotonic()
        self.probe_latency.add(now - start, now)
        line = self.probe_latency.report(now)
        if line:
            logger.info(line)
        return None

    async def _supervise(self, device: Device) -> str:
        '''Returns the reason the session must end (runs until then).'''
        while True:
            await asyncio.sleep(self.probe_interval)
            reason = self.watchdog.check(time.monotonic(), self._link_timeout())
            if reason:
                return reason
            if self.watchdog.command_outstanding:
                continue  # one in flight: check() ends the session if it never ends
            reason = await self._probe(device)
            if reason:
                return reason

    async def _set_channel_map(self, device: Device) -> None:
        if self.channel_map is None:
            return
        command = hci.HCI_SyncCommand(
            self.channel_map, op_code=_OP_LE_SET_HOST_CHANNEL_CLASSIFICATION
        )
        try:
            await device.host.send_command(
                command, check_result=True, response_timeout=self.init_timeout
            )
        except (hci.HCI_Error, core.BaseBumbleError) as error:
            self.counters['chanmap_errors'] += 1
            logger.warning('hci: host channel classification refused: %s', error)

    async def admin_command(
        self, opcode: int, params: bytes, timeout: float = DEFAULT_ADMIN_TIMEOUT
    ) -> dict[str, Any]:
        '''
        One HCI command for the admin socket, through Bumble's own command slot (it
        waits behind the proxy's command in flight: NimBLE takes one at a time). Returns
        {"kind": "complete", "return": hex} (the Command Complete's return parameters,
        status byte first) or {"kind": "status", "status": n} (a Command Status).
        Raises AdminRefused while the session is down. Unanswered within `timeout`
        after it went out: the session ends as for an unanswered probe (the controller
        may still hold its one command buffer, and Bumble has already freed the slot),
        and AdminRefused says so.
        '''
        device = self.device
        if not self.ready or device is None:
            raise AdminRefused(
                'HCI session down (%s)'
                % (self.last_watchdog or self.last_error or 'controller not up yet')
            )
        command = hci.HCI_Command(bytes(params), op_code=opcode)
        try:
            response = await asyncio.wait_for(
                device.host.send_command(command, response_timeout=timeout),
                timeout + self.watchdog.command_timeout,
            )
        except (TimeoutError, asyncio.TimeoutError):
            reason = 'admin command 0x%04x unanswered for %.1f s' % (opcode, timeout)
            if self.device is device:
                self._end_session(reason)
            raise AdminRefused(reason + '; session restarted') from None
        except asyncio.CancelledError:
            raise
        except Exception as error:  # pylint: disable=broad-except
            raise AdminRefused(
                'command failed (%s: %s)' % (type(error).__name__, error)
            ) from None
        raw = bytes(response.parameters)
        if isinstance(response, hci.HCI_Command_Status_Event):
            return dict(kind='status', status=raw[0])
        return {'kind': 'complete', 'return': raw[3:].hex()}

    async def _session(self) -> bool:
        self._set_state(S_STARTING)
        self.watchdog.reset()
        self._session_end = asyncio.get_running_loop().create_future()
        transport = await open_transport(self.transport)
        transport = _TappedTransport(transport, self._tap_rx, self._tap_tx)
        supervisor: asyncio.Future | None = None
        try:
            device = Device.with_hci(
                self.device_name,
                hci.Address(self.address),
                transport.source,
                transport.sink,
            )
            device.on(device.EVENT_ADVERTISEMENT, self._on_advertisement)
            if self.pairing is not None:
                self.pairing.attach(device, self.address)
            terminated = transport.source.terminated

            async def init() -> None:
                await device.power_on()
                await self._set_channel_map(device)

            power_on = asyncio.ensure_future(init())
            done, _ = await asyncio.wait(
                {power_on, terminated},
                timeout=self.init_timeout,
                return_when=asyncio.FIRST_COMPLETED,
            )
            if power_on not in done:
                power_on.cancel()
                raise ConnectionError(
                    'transport closed during the HCI init (another host on it?)'
                    if terminated in done
                    else 'HCI init timed out'
                )
            power_on.result()
            public = device.public_address
            self.bd_addr = (
                public.to_string(with_type_qualifier=False)
                if public != hci.Address.ANY
                else None
            )
            self.device = device
            self.counters['sessions'] += 1
            self.ready = True
            logger.info(
                'hci: controller up (session %d, address %s)',
                self.sessions,
                self.bd_addr or 'none',
            )
            self.watchdog.arm()
            self.on_ready(True)
            self._emit(dict(event='session_up', session=self.sessions, bd_addr=self.bd_addr))
            await self._start_scan()
            self._set_state(S_RUNNING)
            waits = {terminated, self._session_end}
            if self.probe_interval > 0:
                supervisor = asyncio.ensure_future(self._supervise(device))
                waits.add(supervisor)
            done, _ = await asyncio.wait(waits, return_when=asyncio.FIRST_COMPLETED)
            reason = None
            if self._session_end in done:
                reason = self._session_end.result()
            elif supervisor is not None and supervisor in done:
                reason = supervisor.result()
            if reason:
                self._end_reason = 'watchdog: ' + reason
                self.counters['watchdog_ends'] += 1
                self.last_watchdog = reason
                logger.warning('hci: watchdog: %s; new session (HCI Reset)', reason)
                # As a lost transport: a command still waiting fails (no further
                # command goes out on this session) and Bumble flushes its links.
                device.host.on_transport_lost()
                try:
                    self.on_watchdog(reason)
                except Exception:  # pylint: disable=broad-except
                    logger.exception('on_watchdog')
                return True
            try:
                terminated.result()
            except Exception as error:  # pylint: disable=broad-except
                logger.info('hci: transport ended: %s', error)
            logger.warning('hci: transport %s lost', self.transport)
            self._end_reason = 'transport lost'
            return True
        finally:
            self._session_end = None
            if supervisor is not None and not supervisor.done():
                supervisor.cancel()
                try:
                    await supervisor
                except BaseException:  # pylint: disable=broad-except
                    pass
            try:
                await transport.close()
            except Exception:  # pylint: disable=broad-except
                pass

    def _lost(self) -> None:
        was_ready = self.ready
        self.ready = False
        self.device = None
        self.scanning = False
        self._scan_pause = 0
        connections, self.connections = self.connections, {}
        self.subscribers.clear()
        self.connecting = False
        for address, connection in connections.items():
            self.on_disconnection(address, E_LOCAL_HOST)
            self._link_down(address, connection, E_LOCAL_HOST)
        if was_ready:
            self.on_ready(False)
            self._emit(dict(event='session_down', reason=self._end_reason or 'stopped'))
        self._end_reason = None
        self._set_state(S_STOPPED)

    def _on_advertisement(self, advertisement) -> None:
        address = advertisement.address
        try:
            self.on_advertisements(
                [
                    (
                        int.from_bytes(bytes(address.address_bytes), 'little'),
                        int(address.address_type) & 3,
                        int(advertisement.rssi),
                        bytes(advertisement.data_bytes),
                    )
                ]
            )
        except Exception:  # pylint: disable=broad-except
            logger.exception('advertisement')

    # Scanning
    async def _start_scan(self) -> None:
        device = self.device
        if device is None or self._scan_pause:
            return
        if self.scanning:
            await device.stop_scanning()
            self.scanning = False
        for attempt in (1, 2, 3):
            try:
                await device.start_scanning(
                    active=self.mode == M_ACTIVE,
                    filter_duplicates=False,
                    scan_interval=self.scan_interval,
                    scan_window=self.scan_window,
                )
                break
            except (core.BaseBumbleError, hci.HCI_Error) as error:
                # COMMAND_DISALLOWED from LE Set Scan Parameters: the controller still
                # has scanning enabled (a mode change racing a fresh session's scan
                # start); disable it and try once more. Refused again: the controller
                # is stuck in another state (an initiation it did not end): reset it.
                if attempt == 3:
                    raise
                if attempt == 2:
                    if _error_code(error) != E_COMMAND_DISALLOWED:
                        raise
                    await self._reset_controller('scan start refused twice')
                    continue
                try:
                    await device.stop_scanning()
                except (core.BaseBumbleError, hci.HCI_Error):
                    pass
        self.scanning = True

    def set_mode(self, mode: int) -> None:
        self.mode = mode
        if not self.ready:
            self.on_state(self.state, self.mode)
            return

        async def apply() -> None:
            try:
                await self._start_scan()
                self._set_state(S_RUNNING)
            except Exception as error:  # pylint: disable=broad-except
                logger.warning('scan mode change failed: %s', error)

        self._mode_task = asyncio.ensure_future(apply())

    async def _reset_controller(self, why: str) -> None:
        '''
        Recovery for a controller that is wedged in a state the host did not put it in
        (for example still initiating after it was told to cancel): HCI Reset and
        Bumble's init again, on the same transport. Every link is forgotten by the
        controller, so they are reported gone first.
        '''
        device = self.device
        if device is None:
            raise HostError(E_NOT_CONNECTED, 'controller down')
        self.counters['resets'] += 1
        logger.warning('hci: resetting the controller (%s)', why)
        connections, self.connections = self.connections, {}
        self.subscribers.clear()
        for address, connection in connections.items():
            self.on_disconnection(address, E_LOCAL_HOST)
            self._link_down(address, connection, E_LOCAL_HOST)
        self.scanning = False
        await device.power_on()  # HCI Reset + init
        await self._set_channel_map(device)
        # Device.power_on does not reset the host-side state of a live device.
        device.scanning = False
        device.host.connections.clear()

    # Connections
    async def connect(self, address: int, address_type: int, timeout: float) -> int:
        '''Connect, exchange the MTU; returns the ATT MTU.'''
        if not self.ready or self.device is None:
            raise HostError(E_NOT_CONNECTED, 'controller down')
        device = self.device
        # Identity address types (2, 3) as the plain ones: no resolving list in use.
        peer = hci.Address(
            mac_str(address),
            (
                hci.Address.RANDOM_DEVICE_ADDRESS
                if address_type & 1
                else hci.Address.PUBLIC_DEVICE_ADDRESS
            ),
        )
        # One initiation at a time; scanning is paused meanwhile (as ESPHome does).
        async with self.connect_lock:
            self._scan_pause += 1
            try:
                if self.scanning:
                    try:
                        await device.stop_scanning()
                    except (core.BaseBumbleError, hci.HCI_Error) as error:
                        logger.info('scan stop before connect: %s', error)
                    self.scanning = False
                self.connecting = True
                self._emit(dict(event='connecting', on=True, peer=mac_str(address)))
                try:
                    connection = await self._initiate(device, peer, timeout)
                except HostError as error:
                    if error.code != E_COMMAND_DISALLOWED or self.device is not device:
                        raise
                    # The controller refuses to initiate: an earlier initiation it
                    # did not end. Reset it and try once more.
                    await self._reset_controller(
                        'LE Create Connection refused (COMMAND_DISALLOWED)'
                    )
                    connection = await self._initiate(device, peer, timeout)
            finally:
                if self.connecting:
                    self.connecting = False
                    self._emit(dict(event='connecting', on=False, peer=mac_str(address)))
                if self.device is device:
                    # (a transport loss meanwhile reset the count with the session)
                    self._scan_pause -= 1
                if self.ready and not self._scan_pause:
                    try:
                        await self._start_scan()
                    except Exception as error:  # pylint: disable=broad-except
                        logger.warning('scan restart failed: %s', error)
        self.connections[address] = connection
        self._emit(dict(self.link_info(address, connection), event='conn_up'))
        connection.on(
            connection.EVENT_DISCONNECTION,
            lambda reason, a=address, c=connection: self._on_connection_gone(
                a, c, reason
            ),
        )
        try:
            await asyncio.wait_for(connection.gatt_client.request_mtu(self.mtu), 10)
        except Exception as error:  # pylint: disable=broad-except
            logger.info('%s: MTU exchange failed: %s', mac_str(address), error)
        if self.pairing is not None:
            # a bonded peer: encrypt with the stored key before the client's GATT
            try:
                await self.pairing.on_connected(connection)
            except HostError as error:
                logger.warning('%s: %s', mac_str(address), error)
        return int(connection.att_mtu)

    async def _initiate(self, device: Device, peer: hci.Address, timeout: float):
        '''
        One LE connection attempt. Bumble ends the initiation itself on timeout and
        when this task is cancelled (LE Create Connection Cancel, then the LE
        Connection Complete that ends it).
        '''
        try:
            return await device.connect(
                peer, transport=core.PhysicalTransport.LE, timeout=timeout
            )
        except asyncio.CancelledError:
            task = asyncio.current_task()
            if task is not None and task.cancelling():
                self.counters['cancels'] += 1  # the caller gave up
                raise
            # Bumble aborts a pending connect this way when the transport is lost.
            raise HostError(E_LOCAL_HOST, 'transport lost during the connect') from None
        except core.TimeoutError as error:
            self.counters['cancels'] += 1
            raise HostError(E_CONNECTION_TIMEOUT, 'connect timed out') from error
        except (core.BaseBumbleError, hci.HCI_Error) as error:
            raise HostError(
                _error_code(error) or E_FAILED_TO_ESTABLISH, str(error)
            ) from None

    def _on_connection_gone(self, address: int, connection, reason: int) -> None:
        if self.connections.get(address) is connection:
            del self.connections[address]
            for key in [k for k in self.subscribers if k[0] == address]:
                del self.subscribers[key]
            # Bumble's flush (transport lost) reports reason 0, which is not an HCI
            # disconnect reason: report "terminated by local host".
            self.on_disconnection(address, int(reason) or E_LOCAL_HOST)
            self._link_down(address, connection, int(reason) or E_LOCAL_HOST)

    def _connection(self, address: int):
        connection = self.connections.get(address)
        if connection is None:
            raise HostError(E_NOT_CONNECTED, 'not connected')
        return connection

    async def disconnect(self, address: int) -> None:
        connection = self.connections.get(address)
        if connection is None:
            return
        try:
            await asyncio.wait_for(connection.disconnect(), 10)
        except Exception as error:  # pylint: disable=broad-except
            logger.info('%s: disconnect: %s', mac_str(address), error)
            self._on_connection_gone(address, connection, E_LOCAL_HOST)

    # GATT
    async def services(self, address: int) -> list[GattService]:
        client = self._connection(address).gatt_client
        services = []
        for service in await client.discover_services():
            gatt_service = GattService(_uuid_string(service.uuid), service.handle)
            for characteristic in await service.discover_characteristics():
                gatt_characteristic = GattCharacteristic(
                    _uuid_string(characteristic.uuid),
                    characteristic.handle,
                    int(characteristic.properties),
                )
                for descriptor in await characteristic.discover_descriptors():
                    gatt_characteristic.descriptors.append(
                        GattDescriptor(_uuid_string(descriptor.type), descriptor.handle)
                    )
                gatt_service.characteristics.append(gatt_characteristic)
            services.append(gatt_service)
        return services

    async def _secured(self, address: int, operation: Callable[[], Any]) -> Any:
        '''
        Run a GATT operation; on insufficient authentication / encryption, secure the
        link (stored key, or pairing with the passkey on file) and retry once, as an
        ESP32 proxy does.
        '''
        try:
            return await operation()
        except HostError:
            raise
        except Exception as error:  # pylint: disable=broad-except
            failure = HostError(_error_code(error) or E_GATT_ERROR, str(error))
            if self.pairing is None or failure.code not in ATT_NEEDS_SECURITY:
                raise failure from None
        if not await self.pairing.secure_for_att(self._connection(address)):
            raise failure
        try:
            return await operation()
        except HostError:
            raise
        except Exception as error:  # pylint: disable=broad-except
            raise HostError(_error_code(error) or E_GATT_ERROR, str(error)) from None

    async def read(self, address: int, handle: int) -> bytes:
        client = self._connection(address).gatt_client
        return bytes(await self._secured(address, lambda: client.read_value(handle)))

    async def write(self, address: int, handle: int, data: bytes, response: bool):
        client = self._connection(address).gatt_client
        await self._secured(
            address,
            lambda: client.write_value(handle, bytes(data), with_response=response),
        )

    async def pair(self, address: int) -> None:
        if self.pairing is None:
            raise HostError(E_GATT_ERROR, 'pairing not enabled')
        await self.pairing.pair(self._connection(address))

    async def unpair(self, address: int) -> bool:
        '''Delete our bond with the peer, connected or not; True when there was one.'''
        if self.pairing is None:
            raise HostError(E_GATT_ERROR, 'pairing not enabled')
        if self.device is None:
            raise HostError(E_NOT_CONNECTED, 'controller down')
        return await self.pairing.unpair(mac_str(address))

    def notify(
        self,
        address: int,
        handle: int,
        enable: bool,
        callback: Callable[[bytes], None],
    ) -> None:
        '''
        Forward notifications and indications of a value handle. The API client writes
        the CCCD itself (REMOTE_CACHING), so this only adds a subscriber by handle.
        '''
        client = self._connection(address).gatt_client
        key = (address, handle)
        old = self.subscribers.pop(key, None)
        if old:
            client.notification_subscribers.get(handle, set()).discard(old)
            client.indication_subscribers.get(handle, set()).discard(old)
        if enable:

            def subscriber(value: bytes) -> None:
                callback(bytes(value))

            client.notification_subscribers.setdefault(handle, set()).add(subscriber)
            client.indication_subscribers.setdefault(handle, set()).add(subscriber)
            self.subscribers[key] = subscriber


# -----------------------------------------------------------------------------
# The admin socket
# -----------------------------------------------------------------------------
class AdminRefused(Exception):
    '''An admin request refused, with the reason for the client.'''


def default_admin_socket() -> str:
    run_dir = os.environ.get('XDG_RUNTIME_DIR') or f'/run/user/{os.getuid()}'
    return os.path.join(run_dir, 'bumble-esphome-proxy', 'admin.sock')


def short_address(address: str | None) -> str:
    '''The last two octets, for logs.'''
    return '..:' + address[-5:] if address else '-'


class AdminServer:
    '''
    A local admin endpoint beside the API, for a daemon that needs the controller
    while the proxy is its only HCI host (NimBLE grants one command at a time, so a
    second host on the transport would break it). The model is BlueZ's management
    socket: one owner of the controller, other programs ask it.

    Unix stream socket, 0600, same uid only. Newline-delimited JSON, one object per
    line; requests carry an "id" that the reply echoes:
      {"op": "hci_cmd", "opcode": 65521, "params": "<hex>"}
          -> {"ok": true, "kind": "complete", "return": "<hex>"} (status byte first)
             or {"ok": true, "kind": "status", "status": n}
      {"op": "status"} -> {"ok": true, "status": {...}}
      {"op": "events"} -> {"ok": true, "status": {...}}, then on this connection
          {"event": "session_up" | "session_down" | "conn_up" | "conn_down" |
           "connecting", ...} lines until it closes
    Failures: {"ok": false, "error": "<reason>"}: session down, unanswered in
    `timeout` (the session then restarts), rate limit (`rate` commands/s), an
    opcode outside the allowed set (vendor OGF 0x3F, informational and status
    parameters OGF 0x04 / 0x05, LE Set Host Channel Classification), bad JSON.
    '''

    ALLOWED_OGF = (0x04, 0x05, 0x3F)
    ALLOWED_OPCODES = (_OP_LE_SET_HOST_CHANNEL_CLASSIFICATION,)
    MAX_LINE = 64 * 1024
    MAX_BUFFER = 1 << 20

    def __init__(
        self,
        host: BluetoothHost,
        path: str,
        rate: float = DEFAULT_ADMIN_RATE,
        timeout: float = DEFAULT_ADMIN_TIMEOUT,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.host = host
        self.path = path
        self.rate = rate
        self.timeout = timeout
        self.clock = clock
        self.tokens = rate
        self.t_tokens = clock()
        self.server: asyncio.AbstractServer | None = None
        self.clients: set[asyncio.StreamWriter] = set()
        self.subscribers: set[asyncio.StreamWriter] = set()
        self.tasks: set[asyncio.Task] = set()
        self.counters = dict(
            clients=0,
            refused_peers=0,
            requests=0,
            hci_cmds=0,
            hci_ok=0,
            refused=0,
            timeouts=0,
            rate_limited=0,
            bad_requests=0,
            events_sent=0,
            slow_clients=0,
        )

    async def start(self) -> None:
        directory = os.path.dirname(self.path)
        if directory:
            os.makedirs(directory, mode=0o700, exist_ok=True)
        if os.path.lexists(self.path):
            if not stat.S_ISSOCK(os.lstat(self.path).st_mode):
                raise RuntimeError(f'admin: {self.path} exists and is not a socket')
            probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                probe.connect(self.path)
            except OSError:
                os.unlink(self.path)  # stale: nobody listens
            else:
                raise RuntimeError(f'admin: {self.path} is in use by another process')
            finally:
                probe.close()
        mask = os.umask(0o177)
        try:
            self.server = await asyncio.start_unix_server(
                self._client, self.path, limit=self.MAX_LINE
            )
        finally:
            os.umask(mask)
        os.chmod(self.path, 0o600)
        self.host.listeners.append(self._on_event)
        logger.info('admin: listening on %s', self.path)

    async def close(self) -> None:
        if self._on_event in self.host.listeners:
            self.host.listeners.remove(self._on_event)
        if self.server is not None:
            self.server.close()
        for writer in list(self.clients):
            writer.close()
        for task in list(self.tasks):
            task.cancel()
        if self.server is not None:
            try:
                await asyncio.wait_for(self.server.wait_closed(), 1.0)
            except (TimeoutError, asyncio.TimeoutError):
                pass
            self.server = None
        try:
            if stat.S_ISSOCK(os.lstat(self.path).st_mode):
                os.unlink(self.path)
        except OSError:
            pass

    def status(self) -> dict[str, Any]:
        host = self.host
        return dict(
            session_up=bool(host.ready),
            session=host.sessions,
            state=host.state,
            bd_addr=host.bd_addr,
            transport=host.transport,
            watchdog=dict(
                host.watchdog.counters,
                command_outstanding=host.watchdog.command_outstanding,
                acl_in_flight=host.watchdog.acl_in_flight,
                acl_credits=host.watchdog.acl_credits,
                probe_interval=host.probe_interval,
                probe_timeout=host.probe_timeout,
                last=host.last_watchdog,
            ),
            probe_latency=host.probe_latency.status(),
            connections=host.links(),
            connecting=bool(host.connecting),
            last_error=host.last_error,
            counters=dict(host.counters),
            admin=dict(self.counters, subscribers=len(self.subscribers)),
        )

    # The connection
    async def _client(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        sock = writer.get_extra_info('socket')
        try:
            creds = sock.getsockopt(
                socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize('3i')
            )
            pid, uid, _ = struct.unpack('3i', creds)
        except (OSError, AttributeError):
            pid, uid = None, os.getuid()
        if uid != os.getuid():
            self.counters['refused_peers'] += 1
            logger.warning('admin: refused a client with uid %d', uid)
            writer.close()
            return
        self.counters['clients'] += 1
        self.clients.add(writer)
        logger.debug('admin: client pid %s', pid)
        try:
            while True:
                try:
                    line = await reader.readline()
                except (ValueError, asyncio.LimitOverrunError):
                    self._send(writer, dict(ok=False, error='line too long'))
                    break
                if not line:
                    break
                if not line.strip():
                    continue
                self._request(writer, line)
        except (ConnectionError, OSError):
            pass
        finally:
            self.clients.discard(writer)
            self.subscribers.discard(writer)
            writer.close()
            logger.debug('admin: client pid %s gone', pid)

    def _send(self, writer: asyncio.StreamWriter, message: dict[str, Any]) -> None:
        if writer.is_closing():
            return
        transport = writer.transport
        if transport.get_write_buffer_size() > self.MAX_BUFFER:
            self.counters['slow_clients'] += 1
            logger.warning('admin: client not reading; dropped')
            writer.close()
            return
        writer.write((json.dumps(message, separators=(',', ':')) + '\n').encode())

    def _request(self, writer: asyncio.StreamWriter, line: bytes) -> None:
        self.counters['requests'] += 1
        try:
            request = json.loads(line)
            if not isinstance(request, dict):
                raise ValueError('not an object')
        except ValueError as error:
            self.counters['bad_requests'] += 1
            self._send(writer, dict(ok=False, error=f'bad request: {error}'))
            return
        rid = request.get('id')
        op = request.get('op')

        def reply(**fields: Any) -> None:
            self._send(writer, dict(fields, id=rid))

        if op == 'status':
            reply(ok=True, status=self.status())
        elif op == 'events':
            self.subscribers.add(writer)
            reply(ok=True, status=self.status())
        elif op == 'hci_cmd':
            task = asyncio.ensure_future(self._hci_cmd(request, reply))
            self.tasks.add(task)
            task.add_done_callback(self.tasks.discard)
        else:
            self.counters['bad_requests'] += 1
            reply(ok=False, error=f'unknown op {op!r} (hci_cmd, status, events)')

    def _take_token(self) -> bool:
        now = self.clock()
        self.tokens = min(self.rate, self.tokens + (now - self.t_tokens) * self.rate)
        self.t_tokens = now
        if self.tokens < 1.0:
            return False
        self.tokens -= 1.0
        return True

    def allowed(self, opcode: int) -> bool:
        return opcode >> 10 in self.ALLOWED_OGF or opcode in self.ALLOWED_OPCODES

    async def _hci_cmd(self, request: dict[str, Any], reply) -> None:
        self.counters['hci_cmds'] += 1
        try:
            opcode = request.get('opcode')
            if isinstance(opcode, str):
                opcode = int(opcode, 0)
            if not isinstance(opcode, int) or not 0 <= opcode <= 0xFFFF:
                raise ValueError('opcode: an integer 0..0xFFFF')
            params = bytes.fromhex(request.get('params') or '')
            if len(params) > 255:
                raise ValueError('params: at most 255 bytes')
        except (TypeError, ValueError) as error:
            self.counters['bad_requests'] += 1
            reply(ok=False, error=f'bad hci_cmd: {error}')
            return
        if not self.allowed(opcode):
            self.counters['refused'] += 1
            reply(
                ok=False,
                error='opcode 0x%04x not allowed on the admin socket (vendor OGF 0x3F, '
                'OGF 0x04 / 0x05 and 0x2014 only: the proxy owns the controller state)'
                % opcode,
            )
            return
        if not self._take_token():
            self.counters['rate_limited'] += 1
            reply(ok=False, error='rate limit (%g commands/s)' % self.rate)
            return
        logger.debug('admin: hci_cmd 0x%04x (%d bytes)', opcode, len(params))
        try:
            result = await self.host.admin_command(opcode, params, self.timeout)
        except Exception as error:  # pylint: disable=broad-except
            # AdminRefused carries the reason; anything else is still a reply
            self.counters['refused'] += 1
            if 'unanswered' in str(error):
                self.counters['timeouts'] += 1
            logger.debug('admin: hci_cmd 0x%04x refused: %s', opcode, error)
            reply(ok=False, opcode=opcode, error=str(error))
            return
        self.counters['hci_ok'] += 1
        logger.debug('admin: hci_cmd 0x%04x -> %s', opcode, result['kind'])
        reply(ok=True, opcode=opcode, **result)

    def _on_event(self, event: dict[str, Any]) -> None:
        logger.debug(
            'admin: event %s%s',
            event.get('event'),
            (' peer ' + short_address(event.get('peer'))) if event.get('peer') else '',
        )
        for writer in list(self.subscribers):
            self.counters['events_sent'] += 1
            self._send(writer, event)


# -----------------------------------------------------------------------------
# The API side
# -----------------------------------------------------------------------------
@dataclasses.dataclass
class Slot:
    owner: ApiSession
    connected: bool = False
    mtu: int = 23
    task: asyncio.Task | None = None


class SourceFilter:
    '''
    Who may open the API, checked before the Noise handshake. `any`: no check. `own`:
    loopback and this host's own addresses (Home Assistant in a rootless container on
    the same machine arrives that way); re-read from `ip -4 -o addr` at most once a
    minute. Otherwise a comma-separated list of addresses or CIDR prefixes (loopback
    always passes). Not a firewall.
    '''

    def __init__(self, spec: str = 'any') -> None:
        self.spec = spec
        self._own: set[str] = set()
        self._own_at = 0.0
        self.networks = (
            []
            if spec in ('own', 'any')
            else [
                ipaddress.ip_network(item.strip(), strict=False)
                for item in spec.split(',')
                if item.strip()
            ]
        )

    def own_addresses(self) -> set[str]:
        if time.monotonic() - self._own_at > 60.0:
            found = set()
            try:
                output = subprocess.run(
                    ['ip', '-4', '-o', 'addr', 'show'],
                    capture_output=True,
                    text=True,
                    timeout=2,
                    check=False,
                ).stdout
                for line in output.splitlines():
                    fields = line.split()
                    if len(fields) > 3 and fields[2] == 'inet':
                        found.add(fields[3].split('/')[0])
            except (OSError, subprocess.SubprocessError):
                pass
            if found:
                self._own = found
            self._own_at = time.monotonic()
        return self._own

    def ok(self, address: str | None) -> bool:
        if self.spec == 'any':
            return True
        if address is None:
            return False
        try:
            ip = ipaddress.ip_address(address.split('%')[0])
        except ValueError:
            return False
        if ip.is_loopback:
            return True
        if self.spec == 'own':
            return str(ip) in self.own_addresses()
        return any(ip in network for network in self.networks)


class ProxyServer:
    '''
    The ESPHome API server and its glue to the BluetoothHost. Any number of API clients;
    advertisements go to every raw subscriber, a BLE connection belongs to the client
    that opened it.
    '''

    def __init__(
        self,
        host: BluetoothHost,
        identity: DeviceIdentity,
        psk: bytes | None = None,
        connections: int = 3,
        allow: str = 'any',
        connect_timeout: float = DEFAULT_CONNECT_TIMEOUT,
    ) -> None:
        if pb is None:
            raise RuntimeError(
                'the ESPHome proxy needs the esphome extra: pip install "bumble[esphome]"'
            )
        self.host = host
        self.identity = identity
        self.psk = psk
        self.limit = connections
        self.connect_timeout = connect_timeout
        self.allow = SourceFilter(allow)
        self.sessions: set[ApiSession] = set()
        self.slots: dict[int, Slot] = {}
        self.advertisement_queue: list = []
        self._flush_task: asyncio.Task | None = None
        self.on_ready_hooks: list[Callable[[bool], None]] = []
        self.admin: AdminServer | None = None  # run() sets it
        self.counters = dict(
            advertisements=0,
            advertisement_batches=0,
            api_clients=0,
            api_refused=0,
            ble_connects=0,
            ble_connect_failures=0,
            ble_disconnects=0,
            gatt_operations=0,
            gatt_errors=0,
            notifications=0,
            pair_requests=0,
            unpair_requests=0,
        )
        host.on_advertisements = self._on_advertisements
        host.on_state = self._on_state
        host.on_disconnection = self._on_disconnection
        host.on_ready = self._on_ready
        self.server: asyncio.Server | None = None

    @property
    def bt_mac(self) -> str:
        return (
            self.identity.bt_mac
            or (self.host.bd_addr and self.host.bd_addr.upper())
            or self.host.address
        )

    # Server
    async def start(self, bind: str = '0.0.0.0', port: int = DEFAULT_PORT):
        loop = asyncio.get_running_loop()
        self.server = await loop.create_server(lambda: ApiSession(self), bind, port)
        self._flush_task = asyncio.ensure_future(self._flusher())
        return self.server

    def port(self) -> int:
        assert self.server is not None
        return self.server.sockets[0].getsockname()[1]

    async def close(self) -> None:
        if self._flush_task:
            self._flush_task.cancel()
        for session in list(self.sessions):
            session.close()
        if self.server:
            self.server.close()
            try:
                await asyncio.wait_for(self.server.wait_closed(), 2)
            except asyncio.TimeoutError:
                pass

    def status(self) -> dict[str, Any]:
        return dict(
            clients=len(self.sessions),
            free=self.free(),
            limit=self.limit,
            slots={mac_str(a): s.connected for a, s in self.slots.items()},
            counters=dict(self.counters),
            host=self.host.status(),
        )

    # Device identity
    def features(self) -> int:
        return FEATURES | (F_PAIRING if self.host.can_pair else 0)

    def device_info(self):
        identity = self.identity
        return pb.DeviceInfoResponse(
            uses_password=False,
            name=identity.name,
            friendly_name=identity.friendly_name or identity.name,
            mac_address=identity.mac,
            esphome_version=identity.esphome_version,
            compilation_time=time.strftime('%b %d %Y, %H:%M:%S'),
            model=identity.model,
            manufacturer=identity.manufacturer,
            project_name=identity.project_name,
            project_version=identity.project_version,
            legacy_bluetooth_proxy_version=5,
            bluetooth_proxy_feature_flags=self.features(),
            bluetooth_mac_address=self.bt_mac,
            api_encryption_supported=self.psk is not None,
            suggested_area=identity.suggested_area,
        )

    # Connection slots
    def free(self) -> int:
        # Always the true count, controller up or down: bleak-esphome takes
        # used = limit - free and checks it against `allocated`; a free count of 0
        # with nothing allocated reads as inconsistent and stops its reconnects.
        # Connects while the controller is down are refused in device_request.
        return max(0, self.limit - len(self.slots))

    def free_message(self):
        return pb.BluetoothConnectionsFreeResponse(
            free=self.free(), limit=self.limit, allocated=list(self.slots)
        )

    def broadcast_free(self) -> None:
        message = self.free_message()
        for session in self.sessions:
            if session.subscribed_free:
                session.send(message)

    def scanner_message(self):
        return pb.BluetoothScannerStateResponse(
            state=self.host.state,
            mode=self.host.mode,
            configured_mode=self.host.configured_mode,
        )

    # Host events
    def _on_advertisements(self, advertisements: list) -> None:
        self.advertisement_queue.extend(advertisements)
        self.counters['advertisements'] += len(advertisements)
        if len(self.advertisement_queue) >= ADVERTISEMENT_BATCH:
            self._send_advertisements()

    def _send_advertisements(self) -> None:
        queue, self.advertisement_queue = self.advertisement_queue, []
        subscribers = [s for s in self.sessions if s.subscribed_raw]
        if not subscribers or not queue:
            return
        for i in range(0, len(queue), ADVERTISEMENT_BATCH):
            message = pb.BluetoothLERawAdvertisementsResponse(
                advertisements=[
                    pb.BluetoothLERawAdvertisement(
                        address=address, address_type=address_type, rssi=rssi, data=data
                    )
                    for address, address_type, rssi, data in queue[
                        i : i + ADVERTISEMENT_BATCH
                    ]
                ]
            )
            self.counters['advertisement_batches'] += 1
            for session in subscribers:
                session.send(message)

    async def _flusher(self) -> None:
        while True:
            await asyncio.sleep(ADVERTISEMENT_FLUSH)
            if self.advertisement_queue:
                self._send_advertisements()

    def _on_state(self, state: int, mode: int) -> None:
        del state, mode
        message = self.scanner_message()
        for session in self.sessions:
            if session.hello:
                session.send(message)

    def _on_ready(self, ready: bool) -> None:
        logger.info('controller %s', 'ready' if ready else 'gone')
        if not ready:  # every slot ends with the controller, connecting ones too
            for address in list(self.slots):
                self._on_disconnection(address, E_LOCAL_HOST)
        for hook in self.on_ready_hooks:
            hook(ready)
        self.broadcast_free()

    def _on_disconnection(self, address: int, reason: int) -> None:
        slot = self.slots.pop(address, None)
        if slot is None:
            return
        if slot.task and not slot.task.done():
            slot.task.cancel()
        self.counters['ble_disconnects'] += 1
        logger.info('%s: disconnected (reason 0x%02x)', mac_str(address), reason)
        slot.owner.send(
            pb.BluetoothDeviceConnectionResponse(
                address=address, connected=False, mtu=0, error=reason
            )
        )
        self.broadcast_free()

    # Requests
    def device_request(self, session: ApiSession, message) -> None:
        address = message.address
        request = message.request_type
        if request in (R_CONNECT_V3_WITH_CACHE, R_CONNECT_V3_WITHOUT_CACHE, R_CONNECT):
            slot = self.slots.get(address)
            if slot is not None:
                if slot.connected:
                    session.send(
                        pb.BluetoothDeviceConnectionResponse(
                            address=address, connected=True, mtu=slot.mtu
                        )
                    )
                return
            if not self.host.ready or self.free() <= 0:
                session.send(
                    pb.BluetoothDeviceConnectionResponse(
                        address=address,
                        connected=False,
                        error=(
                            E_CONNECTION_LIMIT if self.host.ready else E_NOT_CONNECTED
                        ),
                    )
                )
                return
            slot = self.slots[address] = Slot(session)
            address_type = message.address_type if message.has_address_type else 0
            slot.task = asyncio.ensure_future(
                self._connect(session, address, address_type, slot)
            )
            self.broadcast_free()
        elif request == R_DISCONNECT:
            asyncio.ensure_future(self._disconnect(session, address))
        elif request == R_PAIR:
            self.counters['pair_requests'] += 1
            if not self.host.can_pair:
                session.send(
                    pb.BluetoothDevicePairingResponse(
                        address=address, paired=False, error=E_GATT_ERROR
                    )
                )
            elif not self._connected(address):
                session.send(
                    pb.BluetoothDevicePairingResponse(
                        address=address, paired=False, error=E_NOT_CONNECTED
                    )
                )
            else:
                session._task(self._pair(session, address))
        elif request == R_UNPAIR:
            self.counters['unpair_requests'] += 1
            if not self.host.can_pair:
                session.send(
                    pb.BluetoothDeviceUnpairingResponse(
                        address=address, success=False, error=E_GATT_ERROR
                    )
                )
            else:
                session._task(self._unpair(session, address))
        elif request == R_CLEAR_CACHE:  # nothing is cached here
            session.send(
                pb.BluetoothDeviceClearCacheResponse(
                    address=address, success=True, error=0
                )
            )

    async def _pair(self, session: ApiSession, address: int) -> None:
        logger.info('%s: pair requested by %s', mac_str(address), session.peer)
        try:
            await self.host.pair(address)
        except HostError as error:
            logger.info('%s: pairing failed: %s', mac_str(address), error)
            session.send(
                pb.BluetoothDevicePairingResponse(
                    address=address, paired=False, error=error.code
                )
            )
            return
        session.send(
            pb.BluetoothDevicePairingResponse(address=address, paired=True, error=0)
        )

    async def _unpair(self, session: ApiSession, address: int) -> None:
        '''
        Our bond is deleted whether or not the peer is connected (as ESPHome does);
        having no bond is still success.
        '''
        try:
            await self.host.unpair(address)
        except HostError as error:
            session.send(
                pb.BluetoothDeviceUnpairingResponse(
                    address=address, success=False, error=error.code
                )
            )
            return
        session.send(
            pb.BluetoothDeviceUnpairingResponse(address=address, success=True, error=0)
        )

    async def _connect(
        self, session: ApiSession, address: int, address_type: int, slot: Slot
    ) -> None:
        self.counters['ble_connects'] += 1
        logger.info(
            '%s: connecting (type %d) for %s',
            mac_str(address),
            address_type,
            session.peer,
        )
        try:
            mtu = await self.host.connect(
                address, address_type, timeout=self.connect_timeout
            )
        except HostError as error:
            self.counters['ble_connect_failures'] += 1
            logger.info('%s: connect failed: %s', mac_str(address), error)
            if self.slots.get(address) is slot:
                del self.slots[address]
                session.send(
                    pb.BluetoothDeviceConnectionResponse(
                        address=address, connected=False, error=error.code
                    )
                )
                self.broadcast_free()
            return
        if self.slots.get(address) is not slot:
            # given up meanwhile (disconnect request, client gone)
            await self.host.disconnect(address)
            return
        slot.connected = True
        slot.mtu = mtu
        logger.info('%s: connected, mtu %d', mac_str(address), mtu)
        session.send(
            pb.BluetoothDeviceConnectionResponse(
                address=address, connected=True, mtu=mtu, error=0
            )
        )

    async def _disconnect(self, session: ApiSession, address: int) -> None:
        slot = self.slots.get(address)
        had_slot = slot is not None
        if slot is not None and slot.task and not slot.task.done():
            slot.task.cancel()  # a pending connect: Bumble ends the initiation
            try:
                await slot.task
            except BaseException:  # pylint: disable=broad-except
                pass
        await self.host.disconnect(address)
        slot = self.slots.pop(address, None)
        if had_slot and slot is None:
            return  # the disconnection event already answered, with the HCI reason
        owner = slot.owner if slot else session
        if owner in self.sessions or owner is session:
            owner.send(
                pb.BluetoothDeviceConnectionResponse(
                    address=address, connected=False, mtu=0, error=0
                )
            )
        if slot:
            self.broadcast_free()

    def drop_session(self, session: ApiSession) -> None:
        self.sessions.discard(session)
        mine = [a for a, s in self.slots.items() if s.owner is session]
        for address in mine:
            slot = self.slots.pop(address)
            if slot.task and not slot.task.done():
                slot.task.cancel()
            asyncio.ensure_future(self.host.disconnect(address))
        if mine:
            self.broadcast_free()

    def _connected(self, address: int) -> bool:
        slot = self.slots.get(address)
        return slot is not None and slot.connected

    async def gatt(self, session: ApiSession, message) -> None:
        '''One GATT request: its response, or a BluetoothGATTErrorResponse.'''
        address = message.address
        handle = getattr(message, 'handle', 0)
        self.counters['gatt_operations'] += 1
        try:
            if not self._connected(address):
                raise HostError(E_NOT_CONNECTED, 'not connected')
            if isinstance(message, pb.BluetoothGATTGetServicesRequest):
                for service in await self.host.services(address):
                    session.send(
                        pb.BluetoothGATTGetServicesResponse(
                            address=address,
                            services=[_service_message(service)],
                        )
                    )
                session.send(pb.BluetoothGATTGetServicesDoneResponse(address=address))
            elif isinstance(
                message,
                (pb.BluetoothGATTReadRequest, pb.BluetoothGATTReadDescriptorRequest),
            ):
                data = await self.host.read(address, handle)
                session.send(
                    pb.BluetoothGATTReadResponse(
                        address=address, handle=handle, data=data
                    )
                )
            elif isinstance(message, pb.BluetoothGATTWriteRequest):
                await self.host.write(address, handle, message.data, message.response)
                if message.response:
                    session.send(
                        pb.BluetoothGATTWriteResponse(address=address, handle=handle)
                    )
            elif isinstance(message, pb.BluetoothGATTWriteDescriptorRequest):
                await self.host.write(address, handle, message.data, True)
                session.send(
                    pb.BluetoothGATTWriteResponse(address=address, handle=handle)
                )
            elif isinstance(message, pb.BluetoothGATTNotifyRequest):

                def forward(data: bytes, address=address, handle=handle) -> None:
                    self.counters['notifications'] += 1
                    session.send(
                        pb.BluetoothGATTNotifyDataResponse(
                            address=address, handle=handle, data=data
                        )
                    )

                self.host.notify(address, handle, message.enable, forward)
                if message.enable:
                    session.send(
                        pb.BluetoothGATTNotifyResponse(address=address, handle=handle)
                    )
        except asyncio.CancelledError:
            raise
        except HostError as error:
            self.counters['gatt_errors'] += 1
            if error.code == E_NOT_CONNECTED and address not in self.slots:
                session.send(
                    pb.BluetoothDeviceConnectionResponse(
                        address=address, connected=False, error=E_NOT_CONNECTED
                    )
                )
            else:
                session.send(
                    pb.BluetoothGATTErrorResponse(
                        address=address, handle=handle, error=error.code
                    )
                )
        except Exception as error:  # pylint: disable=broad-except
            self.counters['gatt_errors'] += 1
            logger.warning(
                '%s: GATT %s failed: %r',
                mac_str(address),
                type(message).__name__,
                error,
            )
            session.send(
                pb.BluetoothGATTErrorResponse(
                    address=address, handle=handle, error=E_GATT_ERROR
                )
            )


def _service_message(service: GattService):
    return pb.BluetoothGATTService(
        uuid=uuid_split(service.uuid),
        handle=service.handle,
        characteristics=[
            pb.BluetoothGATTCharacteristic(
                uuid=uuid_split(characteristic.uuid),
                handle=characteristic.handle,
                properties=characteristic.properties,
                descriptors=[
                    pb.BluetoothGATTDescriptor(
                        uuid=uuid_split(descriptor.uuid), handle=descriptor.handle
                    )
                    for descriptor in characteristic.descriptors
                ],
            )
            for characteristic in service.characteristics
        ],
    )


class ApiSession(asyncio.Protocol):
    '''One API client connection.'''

    def __init__(self, proxy: ProxyServer) -> None:
        self.proxy = proxy
        self.codec: PlainCodec | NoiseCodec = (
            NoiseCodec(proxy.psk, proxy.identity.name, proxy.identity.mac)
            if proxy.psk
            else PlainCodec()
        )
        self.transport: asyncio.Transport | None = None
        self.peer = '?'
        self.hello = False
        self.subscribed_raw = False
        self.subscribed_free = False
        self.tasks: set[asyncio.Task] = set()

    def connection_made(self, transport) -> None:
        self.transport = transport
        peername = transport.get_extra_info('peername')
        self.peer = '%s:%s' % peername[:2] if peername else '?'
        if not self.proxy.allow.ok(peername[0] if peername else None):
            self.proxy.counters['api_refused'] += 1
            logger.warning(
                'api: client %s refused (not in --allow %s)',
                self.peer,
                self.proxy.allow.spec,
            )
            transport.close()
            return
        sock = transport.get_extra_info('socket')
        if sock is not None:
            try:
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            except OSError:
                pass
        self.proxy.sessions.add(self)
        self.proxy.counters['api_clients'] += 1
        logger.info(
            'api: client %s connected (%s)',
            self.peer,
            'noise' if self.codec.encrypted else 'plaintext',
        )

    def connection_lost(self, exc) -> None:
        logger.info('api: client %s gone', self.peer)
        for task in self.tasks:
            task.cancel()
        self.proxy.drop_session(self)

    def close(self) -> None:
        if self.transport:
            self.transport.close()

    def send(self, message) -> None:
        if self.transport is None or self.transport.is_closing():
            return
        try:
            self.transport.write(
                self.codec.encode(_TYPE_OF[type(message)], message.SerializeToString())
            )
        except FrameError:
            pass

    def data_received(self, data: bytes) -> None:
        assert self.transport is not None
        try:
            out, messages, close = self.codec.feed(data)
        except FrameError as error:
            logger.info('api: client %s: %s; closing', self.peer, error)
            self.transport.close()
            return
        if out:
            self.transport.write(out)
        if close:
            logger.info(
                'api: client %s failed the handshake (wrong key or plaintext)',
                self.peer,
            )
            self.transport.close()
            return
        for message_type, payload in messages:
            cls = MESSAGE_TYPE_TO_PROTO.get(message_type)
            if cls is None:
                logger.debug('api: unknown message type %d', message_type)
                continue
            message = cls()
            message.ParseFromString(payload)
            try:
                self.handle(message)
            except Exception:  # pylint: disable=broad-except
                logger.exception('api: handling %s', cls.__name__)

    def _task(self, coroutine) -> None:
        task = asyncio.ensure_future(coroutine)
        self.tasks.add(task)
        task.add_done_callback(self.tasks.discard)

    def handle(self, message) -> None:
        proxy = self.proxy
        if isinstance(message, pb.HelloRequest):
            logger.info(
                'api: hello from %r (api %d.%d)',
                message.client_info[:64],
                message.api_version_major,
                message.api_version_minor,
            )
            self.hello = True
            self.send(
                pb.HelloResponse(
                    api_version_major=API_MAJOR,
                    api_version_minor=API_MINOR,
                    server_info=f'{proxy.identity.project_name} (Bumble)',
                    name=proxy.identity.name,
                )
            )
        elif isinstance(message, pb.AuthenticationRequest):
            self.send(pb.AuthenticationResponse(invalid_password=False))
        elif isinstance(message, pb.PingRequest):
            self.send(pb.PingResponse())
        elif isinstance(message, pb.DisconnectRequest):
            self.send(pb.DisconnectResponse())
            self.close()
        elif isinstance(message, pb.DeviceInfoRequest):
            self.send(proxy.device_info())
        elif isinstance(message, pb.DeviceCapabilitiesRequest):
            self.send(
                pb.DeviceCapabilitiesResponse(
                    bluetooth_proxy=pb.BluetoothProxyCapabilities(
                        feature_flags=proxy.features(), mac_address=proxy.bt_mac
                    )
                )
            )
        elif isinstance(message, pb.ListEntitiesRequest):
            self.send(pb.ListEntitiesDoneResponse())
        elif isinstance(message, pb.SubscribeBluetoothLEAdvertisementsRequest):
            if not message.flags & SUBSCRIBE_RAW:
                logger.warning(
                    'api: %s asked for parsed advertisements; only raw ones are sent',
                    self.peer,
                )
            self.subscribed_raw = True
            self.send(proxy.scanner_message())
        elif isinstance(message, pb.UnsubscribeBluetoothLEAdvertisementsRequest):
            self.subscribed_raw = False
        elif isinstance(message, pb.SubscribeBluetoothConnectionsFreeRequest):
            self.subscribed_free = True
            self.send(proxy.free_message())
        elif isinstance(message, pb.BluetoothScannerSetModeRequest):
            logger.info(
                'api: scanner mode -> %s',
                'active' if message.mode == M_ACTIVE else 'passive',
            )
            proxy.host.set_mode(message.mode)
        elif isinstance(message, pb.BluetoothDeviceRequest):
            proxy.device_request(self, message)
        elif isinstance(message, _GATT_REQUESTS):
            self._task(proxy.gatt(self, message))
        elif isinstance(message, pb.BluetoothSetConnectionParamsRequest):
            self.send(
                pb.BluetoothSetConnectionParamsResponse(
                    address=message.address, error=E_GATT_ERROR
                )
            )
        else:
            logger.debug('api: ignoring %s', type(message).__name__)


_TYPE_OF = {cls: t for t, cls in MESSAGE_TYPE_TO_PROTO.items()}
_GATT_REQUESTS: tuple = (
    (
        pb.BluetoothGATTGetServicesRequest,
        pb.BluetoothGATTReadRequest,
        pb.BluetoothGATTReadDescriptorRequest,
        pb.BluetoothGATTWriteRequest,
        pb.BluetoothGATTWriteDescriptorRequest,
        pb.BluetoothGATTNotifyRequest,
    )
    if pb is not None
    else ()
)


# -----------------------------------------------------------------------------
# mDNS
# -----------------------------------------------------------------------------
def lan_ip() -> str | None:
    '''The address of the interface with the default route (nothing is sent).'''
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(('192.0.2.1', 9))
        return sock.getsockname()[0]
    except OSError:
        return None
    finally:
        sock.close()


def service_info(proxy: ProxyServer, port: int, ip: str):
    '''The _esphomelib._tcp record, with the TXT keys ESPHome devices publish.'''
    from zeroconf.asyncio import (
        AsyncServiceInfo,
    )  # pylint: disable=import-outside-toplevel

    identity = proxy.identity
    properties = {
        'friendly_name': identity.friendly_name or identity.name,
        'version': identity.esphome_version,
        'mac': identity.mac.replace(':', '').lower(),
        'platform': 'host',
        'board': identity.mdns_board,
        'network': identity.mdns_network,
        'project_name': identity.project_name,
        'project_version': identity.project_version,
    }
    if proxy.psk:
        properties['api_encryption'] = NOISE_NAME.decode()
    return AsyncServiceInfo(
        '_esphomelib._tcp.local.',
        f'{identity.name}._esphomelib._tcp.local.',
        addresses=[socket.inet_aton(ip)],
        port=port,
        properties=properties,
        server=f'{identity.name}.local.',
    )


class Announcement:
    def __init__(self, zeroconf, info) -> None:
        self.zeroconf = zeroconf
        self.info = info

    async def close(self) -> None:
        try:
            await self.zeroconf.async_unregister_service(self.info)
        finally:
            await self.zeroconf.async_close()


async def announce(
    proxy: ProxyServer, port: int, ip: str | None = None
) -> Announcement | None:
    # pylint: disable=import-outside-toplevel
    from zeroconf import IPVersion
    from zeroconf.asyncio import AsyncZeroconf

    ip = ip or lan_ip()
    if not ip:
        logger.warning('mdns: no LAN address; not announcing')
        return None
    info = service_info(proxy, port, ip)
    zeroconf = AsyncZeroconf(ip_version=IPVersion.V4Only, interfaces=[ip])
    await zeroconf.async_register_service(info)
    logger.info(
        'mdns: %s._esphomelib._tcp.local at %s:%d', proxy.identity.name, ip, port
    )
    return Announcement(zeroconf, info)


# -----------------------------------------------------------------------------
# Running it
# -----------------------------------------------------------------------------
async def run(
    proxy: ProxyServer,
    bind: str = '0.0.0.0',
    port: int = DEFAULT_PORT,
    mdns: bool = True,
    mdns_ip: str | None = None,
    ready: Callable[[ProxyServer], None] | None = None,
    stop: asyncio.Event | None = None,
    admin_socket: str | None = None,
) -> None:
    '''
    Serve the API and run the host until `stop` is set (default: SIGTERM or SIGINT).
    `ready(proxy)` is called once the API listens. admin_socket: path of the
    AdminServer's Unix socket (None: none).
    '''
    await proxy.start(bind, port)
    admin = None
    if admin_socket:
        admin = AdminServer(proxy.host, admin_socket)
        try:
            await admin.start()
        except (OSError, RuntimeError) as error:
            logger.warning('admin: not serving: %s', error)
            admin = None
    proxy.admin = admin
    logger.info(
        'api: listening on %s:%d as %s (%s)',
        bind,
        proxy.port(),
        proxy.identity.name,
        'noise' if proxy.psk else 'plaintext',
    )
    announcement = None
    if mdns:
        try:
            announcement = await announce(proxy, proxy.port(), mdns_ip)
        except Exception as error:  # pylint: disable=broad-except
            logger.warning('mdns: %s', error)
    runner = asyncio.ensure_future(proxy.host.run())
    if ready:
        ready(proxy)
    try:
        if stop is None:
            stop = asyncio.Event()
            loop = asyncio.get_running_loop()
            for signal_number in (signal.SIGTERM, signal.SIGINT):
                loop.add_signal_handler(signal_number, stop.set)
        await stop.wait()
    finally:
        proxy.host.stop()
        runner.cancel()
        try:
            await runner
        except BaseException:  # pylint: disable=broad-except
            pass
        if announcement:
            await announcement.close()
        if admin is not None:
            await admin.close()
        await proxy.close()


# -----------------------------------------------------------------------------
# Main
# -----------------------------------------------------------------------------
@click.command(
    epilog='''
\b
TRANSPORT is any Bumble transport spec, for example:
  usb:0                          first USB Bluetooth dongle
  serial:/dev/ttyACM0,1000000    an H4 UART controller
  tcp-client:127.0.0.1:9000      H4 over TCP
  unix:/run/user/1000/hci.sock   H4 over a Unix socket (waited for if absent)
  hci-socket:0                   Linux HCI user channel
  udp::::5002,fe80::1%usb0:5002  H4 over UDP, one packet per datagram (IPv6 hosts
                                 unbracketed; a link-local one with its zone)
  udp-netdev                     H4 over UDP to --board-address on the interface
                                 whose MAC is --netdev-mac (looked up before every
                                 session; waited for while absent)
'''
)
@click.argument('transport')
@click.option('--bind', default='0.0.0.0', show_default=True, help='API address')
@click.option('--port', type=int, default=DEFAULT_PORT, show_default=True)
@click.option(
    '--allow',
    default='any',
    show_default=True,
    help='Who may connect: any, own (loopback and this host\'s addresses), '
    'or a comma-separated list of addresses/CIDRs',
)
@click.option(
    '--name',
    default=lambda: 'bumble-' + socket.gethostname().split('.')[0].lower(),
    help='ESPHome device name (unique among your ESPHome devices)',
)
@click.option('--friendly-name', help='Name shown in Home Assistant')
@click.option(
    '--state-dir',
    default=default_state_dir,
    help='Where the generated key, MAC and address are kept',
)
@click.option('--noise-key-file', help='Base64 PSK (0600, created if absent)')
@click.option('--no-noise', is_flag=True, help='Plaintext API (not for a shared LAN)')
@click.option('--mac', help='Device MAC Home Assistant keys its entry on')
@click.option('--bt-mac', help='Scanner source address (default: the controller\'s)')
@click.option('--address', help='Static random address used to scan and connect')
@click.option('--connections', type=int, default=3, show_default=True)
@click.option('--active', is_flag=True, help='Configured scan mode active')
@click.option('--scan-interval', type=int, default=60, show_default=True, help='ms')
@click.option('--scan-window', type=int, default=60, show_default=True, help='ms')
@click.option('--area', default='', help='Suggested area for Home Assistant')
@click.option('--esphome-version', default=ESPHOME_VERSION, show_default=True)
@click.option('--no-mdns', is_flag=True, help='Do not announce over mDNS')
@click.option('--mdns-ip', help='Announce on this address (default: default route)')
@click.option(
    '--passkey-file',
    help='Per-peer passkeys, 0600: lines "ADDRESS PASSKEY" or "ADDRESS @FILE" '
    '(default: STATE_DIR/passkeys)',
)
@click.option(
    '--bond-file', help='Bond store, kept 0600 (default: STATE_DIR/bonds.json)'
)
@click.option('--no-pairing', is_flag=True, help='Refuse pairing; no PAIRING feature')
@click.option('--netdev-mac', help='udp-netdev: MAC of this host\'s interface to the board')
@click.option('--board-address', help='udp-netdev: the board\'s IPv6 address')
@click.option('--udp-local-port', type=int, default=5002, show_default=True)
@click.option('--udp-remote-port', type=int, default=5002, show_default=True)
@click.option(
    '--probe-interval',
    type=float,
    default=DEFAULT_PROBE_INTERVAL,
    show_default=True,
    help='Seconds between watchdog probes (Read BD_ADDR); 0 turns supervision off',
)
@click.option(
    '--probe-timeout',
    type=float,
    default=DEFAULT_PROBE_TIMEOUT,
    show_default=True,
    help='Seconds a watchdog probe may go unanswered before the session is reset',
)
@click.option(
    '--probe-report-interval',
    type=float,
    default=DEFAULT_PROBE_REPORT_INTERVAL,
    show_default=True,
    help='Seconds between probe latency log lines (percentiles); 0 turns them off',
)
@click.option(
    '--channel-map',
    help='10 hex digits: LE Set Host Channel Classification sent after every Reset',
)
@click.option(
    '--admin-socket',
    default=default_admin_socket,
    show_default='$XDG_RUNTIME_DIR/bumble-esphome-proxy/admin.sock',
    help='Local admin socket (0600: HCI commands through the proxy, status, '
    'connection events; see AdminServer); "none" turns it off',
)
@click.option(
    '--snoop-file',
    help='btsnoop log of all HCI traffic (str.format fields now, pid; '
    'rotated to FILE.1 at 64 MiB)',
)
def main(
    transport,
    bind,
    port,
    allow,
    name,
    friendly_name,
    state_dir,
    noise_key_file,
    no_noise,
    mac,
    bt_mac,
    address,
    connections,
    active,
    scan_interval,
    scan_window,
    area,
    esphome_version,
    no_mdns,
    mdns_ip,
    passkey_file,
    bond_file,
    no_pairing,
    netdev_mac,
    board_address,
    udp_local_port,
    udp_remote_port,
    probe_interval,
    probe_timeout,
    probe_report_interval,
    channel_map,
    admin_socket,
    snoop_file,
):
    '''ESPHome Bluetooth proxy for Home Assistant on the controller at TRANSPORT.'''
    if pb is None:
        raise click.UsageError('needs the esphome extra: pip install "bumble[esphome]"')
    if probe_timeout <= 0:
        raise click.UsageError('--probe-timeout must be above 0')
    bumble.logging.setup_basic_logging('INFO')
    state = StateFile(os.path.join(state_dir, 'state.json'))
    psk = None
    if not no_noise:
        psk = load_or_create_key(noise_key_file or os.path.join(state_dir, 'noise.key'))
    else:
        logger.warning('api: plaintext: anyone who can reach the port can use it')
    pairing = None
    if not no_pairing:
        pairing = Pairing(
            passkey_file or os.path.join(state_dir, 'passkeys'),
            bond_file or os.path.join(state_dir, 'bonds.json'),
        )
    if transport == 'udp-netdev':
        if not (netdev_mac and board_address):
            raise click.UsageError('udp-netdev needs --netdev-mac and --board-address')

        def transport() -> str | None:  # pylint: disable=function-redefined
            return udp_board_transport(
                netdev_mac, board_address, udp_local_port, udp_remote_port
            )

    host = BluetoothHost(
        transport,
        probe_interval=probe_interval,
        probe_timeout=probe_timeout,
        probe_report_interval=probe_report_interval,
        channel_map=bytes.fromhex(channel_map) if channel_map else None,
        snoop_file=snoop_file,
        address=address or state.static_address(),
        device_name=name,
        configured_mode=M_ACTIVE if active else M_PASSIVE,
        scan_interval=scan_interval,
        scan_window=scan_window,
        pairing=pairing,
    )
    identity = DeviceIdentity(
        name=name,
        mac=mac or state.device_mac(),
        bt_mac=bt_mac,
        friendly_name=friendly_name,
        suggested_area=area,
        esphome_version=esphome_version,
    )
    proxy = ProxyServer(host, identity, psk=psk, connections=connections, allow=allow)
    del psk
    asyncio.run(
        run(
            proxy,
            bind=bind,
            port=port,
            mdns=not no_mdns,
            mdns_ip=mdns_ip,
            admin_socket=None if admin_socket in ('', 'none') else admin_socket,
        )
    )


# -----------------------------------------------------------------------------
if __name__ == '__main__':
    main()  # pylint: disable=no-value-for-parameter
