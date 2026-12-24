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
The ESPHome proxy's admin socket (apps/esphome_proxy.py AdminServer): the whole
BluetoothHost over UDP against the fake board of esphome_proxy_watchdog_test (a Bumble
virtual controller behind a UDP socket on ::1) with vendor commands answered by the
test, a virtual peripheral on the same link for connection events, and a client on
the Unix socket speaking newline-delimited JSON.
"""

# -----------------------------------------------------------------------------
# Imports
# -----------------------------------------------------------------------------
import asyncio
import itertools
import json
import logging
import os
import socket
import stat
import struct
import tempfile
import time

import pytest

pytest.importorskip('aioesphomeapi')

# pylint: disable=wrong-import-position
from bumble import hci
from bumble.apps import esphome_api as A
from bumble.apps import esphome_proxy as E
from bumble.link import LocalLink

from .esphome_proxy_test import PERIPHERAL, PERIPHERAL_ADDRESS, VirtualPeripheral
from .esphome_proxy_watchdog_test import HOST_ADDRESS, FakeUdpBoard, cc, cs, until

RESET = 0x0C03
OP_TXPWR = 0xFFF1
OP_PHYSTAT = 0xFFF2
OP_SLOW = 0xFFF4
OP_SILENT = 0xFFF9  # never answered


# -----------------------------------------------------------------------------
class VendorBoard(FakeUdpBoard):
    '''The fake board, answering vendor commands as the test says.'''

    def __init__(self, link):
        super().__init__(link)
        self.vendor = {}  # opcode -> callable(params) -> packet | None (no answer)
        self.received = []  # (opcode, params, monotonic time)
        self.answered = []  # (opcode, monotonic time)
        inner = self.controller.on_hci_packet

        def on_hci_packet(packet):
            if isinstance(packet, hci.HCI_Command):
                params = bytes(packet.parameters)
                self.received.append((packet.op_code, params, time.monotonic()))
                if packet.op_code in self.vendor:
                    self.opcodes.append(packet.op_code)
                    answer = self.vendor[packet.op_code](params)
                    if answer is not None:
                        self.on_packet(answer)
                        self.answered.append((packet.op_code, time.monotonic()))
                    return
            inner(packet)

        self.controller.on_hci_packet = on_hci_packet


class AdminClient:
    '''An admin-socket client, minimal: requests with ids, events kept apart.'''

    def __init__(self, reader, writer):
        self.reader, self.writer = reader, writer
        self.ids = itertools.count(1)
        self.events = []
        self.replies = {}

    @classmethod
    async def open(cls, path):
        reader, writer = await asyncio.open_unix_connection(path)
        return cls(reader, writer)

    async def _read_one(self):
        line = await self.reader.readline()
        if not line:
            raise ConnectionError('admin socket closed')
        message = json.loads(line)
        if 'event' in message and 'id' not in message:
            self.events.append(message)
        else:
            self.replies[message.get('id')] = message

    async def send_raw(self, line: bytes):
        self.writer.write(line)
        await self.writer.drain()

    def send(self, op, **fields):
        rid = next(self.ids)
        self.writer.write((json.dumps(dict(fields, id=rid, op=op)) + '\n').encode())
        return rid

    async def reply(self, rid, seconds=5.0):
        async def wait():
            while rid not in self.replies:
                await self._read_one()
            return self.replies.pop(rid)

        return await asyncio.wait_for(wait(), seconds)

    async def ask(self, op, seconds=5.0, **fields):
        return await self.reply(self.send(op, **fields), seconds)

    async def event(self, name, seconds=5.0):
        async def wait():
            while True:
                for i, event in enumerate(self.events):
                    if event['event'] == name:
                        return self.events.pop(i)
                await self._read_one()

        return await asyncio.wait_for(wait(), seconds)

    def close(self):
        self.writer.close()


class AdminRig:
    def __init__(self, tmp_path):
        # Unix socket paths are limited to 107 bytes; pytest's tmp_path can be longer
        self.dir = tempfile.mkdtemp(prefix='adm')
        self.path = os.path.join(self.dir, 'bumble-esphome-proxy', 'admin.sock')
        self.link = LocalLink()
        self.board = None
        self.host = None
        self.admin = None
        self.runner = None
        self.peripheral = None
        self.clients = []

    async def start(self, peripheral=False, admin_kwargs=None, **kwargs):
        self.board = await VendorBoard(self.link).start()
        if peripheral:
            self.peripheral = await VirtualPeripheral(self.link).start()
        kwargs.setdefault('probe_interval', 0.2)
        kwargs.setdefault('probe_timeout', 0.3)
        kwargs.setdefault('command_timeout', 0.6)
        self.host = E.BluetoothHost(
            f'udp:::1:0,::1:{self.board.port}',
            address=HOST_ADDRESS,
            init_timeout=3,
            min_retry=0.1,
            max_retry=0.5,
            **kwargs,
        )
        self.admin = E.AdminServer(self.host, self.path, **(admin_kwargs or {}))
        await self.admin.start()
        self.runner = asyncio.ensure_future(self.host.run())
        await until(lambda: self.host.ready and self.host.state == A.S_RUNNING, 5, 'host up')
        return self

    async def client(self):
        c = await AdminClient.open(self.path)
        self.clients.append(c)
        return c

    async def close(self):
        for c in self.clients:
            c.close()
        if self.admin:
            await self.admin.close()
        if self.host:
            self.host.stop()
        if self.runner:
            self.runner.cancel()
            try:
                await self.runner
            except BaseException:  # pylint: disable=broad-except
                pass
        if self.board:
            self.board.close()
        for root, dirs, files in os.walk(self.dir, topdown=False):
            for name in files:
                os.unlink(os.path.join(root, name))
            for name in dirs:
                os.rmdir(os.path.join(root, name))
        os.rmdir(self.dir)


@pytest.fixture
async def adm(tmp_path):
    the_rig = AdminRig(tmp_path)
    yield the_rig
    await the_rig.close()


# -----------------------------------------------------------------------------
async def test_socket_is_private_and_status(adm):
    await adm.start()
    assert stat.S_IMODE(os.stat(adm.path).st_mode) == 0o600
    assert stat.S_IMODE(os.stat(os.path.dirname(adm.path)).st_mode) == 0o700
    c = await adm.client()
    r = await c.ask('status')
    assert r['ok'] is True
    s = r['status']
    assert s['session_up'] is True and s['session'] == 1
    assert s['connections'] == [] and s['connecting'] is False
    assert s['watchdog']['probe_interval'] == 0.2
    assert s['watchdog']['probe_timeout'] == adm.host.probe_timeout
    assert 'p99_ms' in s['probe_latency']['period']
    assert 'command_outstanding' in s['watchdog'] and 'probes' in s['counters']
    assert s['admin']['clients'] == 1


async def test_hci_cmd_complete_and_command_status(adm):
    await adm.start()
    adm.board.vendor[OP_TXPWR] = lambda p: cc(OP_TXPWR, b'\x00' + bytes(reversed(p)))
    adm.board.vendor[OP_PHYSTAT] = lambda p: cs(OP_PHYSTAT, 0x01)  # unknown command
    c = await adm.client()
    r = await c.ask('hci_cmd', opcode=OP_TXPWR, params='010203')
    assert r == dict(r, ok=True, kind='complete', opcode=OP_TXPWR, **{'return': '00030201'})
    assert (OP_TXPWR, b'\x01\x02\x03') in [(o, p) for o, p, _ in adm.board.received]
    r = await c.ask('hci_cmd', opcode='0xfff2', params='')
    assert r['ok'] is True and r['kind'] == 'status' and r['status'] == 1
    assert adm.admin.counters['hci_ok'] == 2


async def test_hci_cmd_waits_for_the_command_in_flight(adm):
    await adm.start(probe_interval=0)
    loop = asyncio.get_running_loop()

    def slow(params):
        del params
        loop.call_later(0.3, lambda: (adm.board.on_packet(cc(OP_SLOW)),
                                      adm.board.answered.append((OP_SLOW, time.monotonic()))))
        return None

    adm.board.vendor[OP_SLOW] = slow
    adm.board.vendor[OP_TXPWR] = lambda p: cc(OP_TXPWR, b'\x00')
    c = await adm.client()
    first = c.send('hci_cmd', opcode=OP_SLOW, params='')
    second = c.send('hci_cmd', opcode=OP_TXPWR, params='')
    assert (await c.reply(first))['ok'] and (await c.reply(second))['ok']
    t_slow_answer = next(t for o, t in adm.board.answered if o == OP_SLOW)
    t_txpwr_sent = next(t for o, _, t in adm.board.received if o == OP_TXPWR)
    assert t_txpwr_sent >= t_slow_answer  # one command at a time on the controller


async def test_unanswered_command_times_out_and_restarts_the_session(adm):
    await adm.start(probe_interval=30, admin_kwargs=dict(timeout=0.3))
    adm.board.vendor[OP_SILENT] = lambda p: None
    c = await adm.client()
    assert (await c.ask('events'))['status']['session_up']
    t0 = time.monotonic()
    r = await c.ask('hci_cmd', opcode=OP_SILENT, params='')
    assert time.monotonic() - t0 < 1.5
    assert r['ok'] is False and 'unanswered' in r['error'] and 'restarted' in r['error']
    down = await c.event('session_down')
    assert 'admin command 0xfff9 unanswered' in down['reason']
    up = await c.event('session_up', 6)
    assert up['session'] == 2
    ops = adm.board.opcodes
    assert ops[ops.index(OP_SILENT) + 1] == RESET  # nothing else went out on that session
    assert adm.admin.counters['timeouts'] == 1


async def test_refused_while_the_session_is_down(adm):
    await adm.start()
    c = await adm.client()
    await c.ask('events')
    adm.board.silent = True
    await c.event('session_down', 3)
    r = await c.ask('hci_cmd', opcode=OP_TXPWR, params='')
    assert r['ok'] is False and r['error'].startswith('HCI session down')
    assert (await c.ask('status'))['status']['session_up'] is False
    adm.board.silent = False
    await c.event('session_up', 6)


async def test_rate_limit(adm):
    now = [1000.0]
    await adm.start(admin_kwargs=dict(clock=lambda: now[0]))
    adm.board.vendor[OP_TXPWR] = lambda p: cc(OP_TXPWR, b'\x00')
    c = await adm.client()
    rids = [c.send('hci_cmd', opcode=OP_TXPWR, params='') for _ in range(12)]
    replies = [await c.reply(r) for r in rids]
    assert sum(r['ok'] for r in replies) == 10
    assert [r['error'] for r in replies if not r['ok']] == ['rate limit (10 commands/s)'] * 2
    now[0] += 0.1  # one token back
    assert (await c.ask('hci_cmd', opcode=OP_TXPWR, params=''))['ok']
    assert not (await c.ask('hci_cmd', opcode=OP_TXPWR, params=''))['ok']
    assert adm.admin.counters['rate_limited'] == 3


async def test_bad_requests_and_disallowed_opcodes(adm):
    await adm.start()
    c = await adm.client()
    r = await c.ask('hci_cmd', opcode=RESET, params='')
    assert r['ok'] is False and 'not allowed' in r['error']
    r = await c.ask('hci_cmd', opcode=0x200D, params='00' * 25)  # LE Create Connection
    assert r['ok'] is False and 'not allowed' in r['error']
    r = await c.ask('hci_cmd', opcode=OP_TXPWR, params='zz')
    assert r['ok'] is False and r['error'].startswith('bad hci_cmd')
    r = await c.ask('frobnicate')
    assert r['ok'] is False and 'unknown op' in r['error']
    await c.send_raw(b'{not json\n')
    await c._read_one()  # pylint: disable=protected-access
    assert c.replies.pop(None)['error'].startswith('bad request')
    assert RESET not in adm.board.opcodes[adm.board.opcodes.index(RESET) + 1 :]
    assert adm.admin.allowed(0x2014) and adm.admin.allowed(0x1009) and adm.admin.allowed(0x1405)


async def test_events_follow_connections(adm, caplog):
    caplog.set_level(logging.DEBUG, logger='bumble.apps.esphome_proxy')
    await adm.start(peripheral=True, probe_interval=0)
    c = await adm.client()
    first = await c.ask('events')
    assert first['status']['connections'] == []
    mtu = await adm.host.connect(PERIPHERAL, 1, timeout=5)
    assert mtu > 23
    on = await c.event('connecting')
    assert on['on'] is True and on['peer'] == PERIPHERAL_ADDRESS
    up = await c.event('conn_up')
    assert up['role'] == 'central' and up['peer'] == PERIPHERAL_ADDRESS
    assert up['peer_type'] == hci.Address.RANDOM_DEVICE_ADDRESS
    assert isinstance(up['handle'], int)
    off = await c.event('connecting')
    assert off['on'] is False
    status = (await c.ask('status'))['status']
    assert status['connections'] == [
        dict(handle=up['handle'], role='central', peer_type=1, peer=PERIPHERAL_ADDRESS)
    ]
    await adm.host.disconnect(PERIPHERAL)
    down = await c.event('conn_down')
    assert down['handle'] == up['handle'] and down['peer'] == PERIPHERAL_ADDRESS
    assert (await c.ask('status'))['status']['connections'] == []
    # a second subscriber gets the session going down with the link it held
    await adm.host.connect(PERIPHERAL, 1, timeout=5)
    await c.event('conn_up')
    adm.board.inject(cc(0))  # controller reboot: the watchdog ends the session
    down = await c.event('conn_down', 3)
    assert down['reason'] == A.E_LOCAL_HOST
    assert 'rebooted' in (await c.event('session_down', 3))['reason']
    # logs: admin lines carry the last two octets only
    admin_lines = [r.getMessage() for r in caplog.records if r.getMessage().startswith('admin:')]
    assert any('peer ..:55:66' in line for line in admin_lines)
    assert not any(PERIPHERAL_ADDRESS in line for line in admin_lines)


async def test_stale_socket_replaced_live_one_refused(adm):
    os.makedirs(os.path.dirname(adm.path), mode=0o700)
    stale = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    stale.bind(adm.path)
    stale.close()  # a socket file nobody listens on
    await adm.start()
    c = await adm.client()
    assert (await c.ask('status'))['ok']
    second = E.AdminServer(adm.host, adm.path)
    with pytest.raises(RuntimeError, match='in use'):
        await second.start()
    other = os.path.join(adm.dir, 'plain-file')
    open(other, 'w', encoding='utf-8').close()
    with pytest.raises(RuntimeError, match='not a socket'):
        await E.AdminServer(adm.host, other).start()


async def test_run_serves_and_removes_the_socket(adm):
    adm.board = await VendorBoard(adm.link).start()
    host = E.BluetoothHost(f'udp:::1:0,::1:{adm.board.port}', address=HOST_ADDRESS,
                           init_timeout=3, min_retry=0.1, probe_interval=0)
    identity = E.DeviceIdentity(name='test-proxy', mac='02:00:00:00:00:01')
    proxy = E.ProxyServer(host, identity, psk=None, connections=2, allow='any')
    stop = asyncio.Event()
    ready = asyncio.Event()
    runner = asyncio.ensure_future(E.run(proxy, bind='127.0.0.1', port=0, mdns=False,
                                         ready=lambda p: ready.set(), stop=stop,
                                         admin_socket=adm.path))
    try:
        await asyncio.wait_for(ready.wait(), 5)
        assert proxy.admin is not None and os.path.exists(adm.path)
        await until(lambda: host.ready, 5, 'host up')
        c = await AdminClient.open(adm.path)
        assert (await c.ask('status'))['status']['session_up']
        c.close()
    finally:
        stop.set()
        await runner
    assert not os.path.exists(adm.path)
