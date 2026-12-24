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
The ESPHome native API, server side, as far as a Bluetooth proxy needs it: plaintext
and Noise framing, the Noise pre-shared key file, and the protocol constants.

The message classes are aioesphomeapi's (`aioesphomeapi.api_pb2`); nothing from ESPHome
is vendored here. Used by `esphome_proxy.py`.
"""

# -----------------------------------------------------------------------------
# Imports
# -----------------------------------------------------------------------------
from __future__ import annotations

import base64
import binascii
import logging
import os

# -----------------------------------------------------------------------------
# Logging
# -----------------------------------------------------------------------------
logger = logging.getLogger(__name__)

# -----------------------------------------------------------------------------
# Constants
# -----------------------------------------------------------------------------
# The API version claimed. Below 1.15 aioesphomeapi derives the device capabilities
# from DeviceInfoResponse (bluetooth_proxy_feature_flags, bluetooth_mac_address),
# which is the path bleak-esphome uses anyway; DeviceCapabilitiesRequest is answered
# too.
API_MAJOR, API_MINOR = 1, 14
# What DeviceInfo claims: Home Assistant raises a repair for "outdated" proxies.
ESPHOME_VERSION = '2026.12.0'
NOISE_NAME = b'Noise_NNpsk0_25519_ChaChaPoly_SHA256'
NOISE_PROLOGUE = b'NoiseAPIInit\x00\x00'
MAX_FRAME = 65535

# BluetoothProxyFeature (aioesphomeapi.model)
F_PASSIVE_SCAN = 1
F_ACTIVE_CONNECTIONS = 2
F_REMOTE_CACHING = 4
F_PAIRING = 8
F_CACHE_CLEARING = 16
F_RAW_ADVERTISEMENTS = 32
F_STATE_AND_MODE = 64
F_CONNECTION_PARAMS = 128
# No CONNECTION_PARAMS. PAIRING is added by the proxy when pairing is enabled.
FEATURES = (
    F_PASSIVE_SCAN
    | F_ACTIVE_CONNECTIONS
    | F_REMOTE_CACHING
    | F_CACHE_CLEARING
    | F_RAW_ADVERTISEMENTS
    | F_STATE_AND_MODE
)
SUBSCRIBE_RAW = 1  # BluetoothProxySubscriptionFlag.RAW_ADVERTISEMENTS

# BluetoothScannerState, BluetoothScannerMode
S_IDLE, S_STARTING, S_RUNNING, S_FAILED, S_STOPPING, S_STOPPED = range(6)
M_PASSIVE, M_ACTIVE = 0, 1

# BluetoothDeviceRequestType
(
    R_CONNECT,
    R_DISCONNECT,
    R_PAIR,
    R_UNPAIR,
    R_CONNECT_V3_WITH_CACHE,
    R_CONNECT_V3_WITHOUT_CACHE,
    R_CLEAR_CACHE,
) = range(7)

# Error codes: HCI reasons for connections, ATT / ESP GATT codes for GATT
E_UNKNOWN_CONNECTION = 0x02
E_AUTHENTICATION_FAILURE = 0x05
E_PIN_OR_KEY_MISSING = 0x06
E_CONNECTION_TIMEOUT = 0x08
E_CONNECTION_LIMIT = 0x09
E_COMMAND_DISALLOWED = 0x0C
E_LOCAL_HOST = 0x16
E_FAILED_TO_ESTABLISH = 0x3E
E_GATT_ERROR = 0x85
E_NOT_CONNECTED = 0x0101


# -----------------------------------------------------------------------------
# Helpers
# -----------------------------------------------------------------------------
def mac_int(text: str) -> int:
    return int(text.replace(':', '').replace('-', ''), 16)


def mac_str(value: int) -> str:
    return ':'.join(f'{(value >> (8 * i)) & 0xFF:02X}' for i in range(5, -1, -1))


def uuid_split(text: str) -> list[int]:
    '''A UUID string as the API's [high 64 bits, low 64 bits].'''
    value = int(text.replace('-', ''), 16)
    return [value >> 64, value & ((1 << 64) - 1)]


def load_or_create_key(path: str) -> bytes:
    '''
    The 32-byte Noise PSK, base64 in `path` (mode 0600). A new random key is written
    when the file does not exist. The key is never logged.
    '''
    path = os.path.expanduser(path)
    if not os.path.exists(path):
        directory = os.path.dirname(path)
        if directory:
            os.makedirs(directory, mode=0o700, exist_ok=True)
        key = base64.b64encode(os.urandom(32)).decode()
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, 'w') as file:
            file.write(key + '\n')
        logger.info('noise: generated a new key in %s (mode 0600)', path)
    if os.stat(path).st_mode & 0o077:
        os.chmod(path, 0o600)
        logger.warning('noise: %s was readable by others; set to 0600', path)
    with open(path, encoding='utf-8') as file:
        text = file.read().strip()
    try:
        raw = binascii.a2b_base64(text)
    except (binascii.Error, ValueError):
        raw = b''
    if len(raw) != 32:
        raise ValueError(f'noise: {path} does not hold a base64 32-byte key')
    return raw


# -----------------------------------------------------------------------------
# Framing
# -----------------------------------------------------------------------------
class FrameError(Exception):
    pass


def _varint(value: int) -> bytes:
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


class PlainCodec:
    '''Plaintext frames: 0x00, varint length, varint message type, payload.'''

    encrypted = False

    def __init__(self) -> None:
        self.buffer = bytearray()

    def feed(self, data: bytes) -> tuple[bytes, list[tuple[int, bytes]], bool]:
        '''Returns (bytes to send back, [(type, payload)], close?).'''
        self.buffer += data
        messages = []
        while self.buffer:
            if self.buffer[0] != 0:
                raise FrameError(
                    f'not a plaintext frame (0x{self.buffer[0]:02x}): '
                    'an encrypted client?'
                )
            values, i = [], 1
            for _ in range(2):
                value = shift = 0
                while True:
                    if i >= len(self.buffer):
                        return b'', messages, False
                    byte = self.buffer[i]
                    i += 1
                    value |= (byte & 0x7F) << shift
                    shift += 7
                    if not byte & 0x80:
                        break
                    if shift > 28:
                        raise FrameError('varint too long')
                values.append(value)
            length, message_type = values
            if length > MAX_FRAME:
                raise FrameError('frame too long')
            if len(self.buffer) < i + length:
                return b'', messages, False
            messages.append((message_type, bytes(self.buffer[i : i + length])))
            del self.buffer[: i + length]
        return b'', messages, False

    def encode(self, message_type: int, payload: bytes) -> bytes:
        return b'\x00' + _varint(len(payload)) + _varint(message_type) + payload


class NoiseCodec:
    '''
    ESPHome's Noise_NNpsk0_25519_ChaChaPoly_SHA256 frames, responder (device) side.

    Frames are 0x01, a 16-bit length, a body. The client opens with an empty frame
    (its hello) and a frame 0x00 + handshake message 1. The device answers a frame 0x01
    (protocol chosen) + name NUL + mac NUL, then 0x00 + handshake message 2; a failure
    is 0x01 + text ("Handshake MAC failure" for a wrong key). After that every frame is
    the encryption of: type (16-bit BE), length (16-bit BE), payload.
    '''

    encrypted = True
    HELLO, HANDSHAKE, READY, CLOSED = range(4)

    def __init__(self, psk: bytes, name: str, mac: str) -> None:
        from noise.connection import NoiseConnection  # optional dependency

        self.noise = NoiseConnection.from_name(NOISE_NAME)
        self.noise.set_as_responder()
        self.noise.set_psks(psk)
        self.noise.set_prologue(NOISE_PROLOGUE)
        self.noise.start_handshake()
        self.name = name.encode()
        self.mac = mac.replace(':', '').lower().encode()
        self.state = self.HELLO
        self.buffer = bytearray()

    @staticmethod
    def frame(body: bytes) -> bytes:
        return bytes((1, len(body) >> 8, len(body) & 0xFF)) + body

    def feed(self, data: bytes) -> tuple[bytes, list[tuple[int, bytes]], bool]:
        self.buffer += data
        out = bytearray()
        messages = []
        while len(self.buffer) >= 3 and self.state != self.CLOSED:
            if self.buffer[0] != 1:
                if self.buffer[0] == 0 and self.state == self.HELLO:
                    # A plaintext client: a 0x01 marker makes aioesphomeapi report
                    # "requires encryption".
                    self.state = self.CLOSED
                    return self.frame(b'\x01'), messages, True
                raise FrameError(f'bad marker byte 0x{self.buffer[0]:02x}')
            length = (self.buffer[1] << 8) | self.buffer[2]
            if len(self.buffer) < 3 + length:
                break
            body = bytes(self.buffer[3 : 3 + length])
            del self.buffer[: 3 + length]
            if self.state == self.HELLO:
                out += self.frame(b'\x01' + self.name + b'\x00' + self.mac + b'\x00')
                self.state = self.HANDSHAKE
            elif self.state == self.HANDSHAKE:
                if not body or body[0] != 0:
                    self.state = self.CLOSED
                    return bytes(out) + self.frame(b'\x01Handshake failure'), [], True
                try:
                    self.noise.read_message(body[1:])
                    reply = self.noise.write_message()
                except Exception:  # pylint: disable=broad-except
                    # InvalidTag for a wrong key
                    self.state = self.CLOSED
                    return (
                        bytes(out) + self.frame(b'\x01Handshake MAC failure'),
                        [],
                        True,
                    )
                out += self.frame(b'\x00' + bytes(reply))
                self.state = self.READY
            else:
                try:
                    plaintext = self.noise.decrypt(body)
                except Exception as error:  # pylint: disable=broad-except
                    raise FrameError(
                        f'decrypt failed: {type(error).__name__}'
                    ) from None
                if len(plaintext) < 4:
                    raise FrameError('short message')
                message_type = (plaintext[0] << 8) | plaintext[1]
                length = (plaintext[2] << 8) | plaintext[3]
                messages.append((message_type, bytes(plaintext[4 : 4 + length])))
        return bytes(out), messages, False

    def encode(self, message_type: int, payload: bytes) -> bytes:
        if self.state != self.READY:
            raise FrameError('not ready')
        header = bytes(
            (
                message_type >> 8,
                message_type & 0xFF,
                len(payload) >> 8,
                len(payload) & 0xFF,
            )
        )
        return self.frame(bytes(self.noise.encrypt(header + payload)))
