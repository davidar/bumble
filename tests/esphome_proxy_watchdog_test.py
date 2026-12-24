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
The ESPHome proxy's HCI supervision (apps/esphome_proxy.py): the HciWatchdog state
machine on hand-made H4 packets with a fake clock, the board-address helpers on a fake
/sys/class/net, the btsnoop rotation, and the whole BluetoothHost over Bumble's UDP
transport against a fake board (a Bumble virtual controller behind a UDP socket on
::1, one H4 packet per datagram, answering the last sender) with fault injection:
a silent board, a lost Command Complete, an unsolicited NOP (controller reboot).
"""

# -----------------------------------------------------------------------------
# Imports
# -----------------------------------------------------------------------------
import asyncio
import os
import struct
import time

import pytest

pytest.importorskip('aioesphomeapi')

# pylint: disable=wrong-import-position
from bumble import hci
from bumble.apps import esphome_api as A
from bumble.apps import esphome_proxy as E
from bumble.controller import Controller
from bumble.link import LocalLink
from bumble.transport.common import PacketParser

HOST_ADDRESS = 'C0:00:00:00:00:01'
CONTROLLER_ADDRESS = '00:1B:DC:00:00:01'
RESET = 0x0C03
READ_BD_ADDR = 0x1009
LE_SET_SCAN_ENABLE = 0x200C
LE_SET_EXTENDED_SCAN_ENABLE = 0x2042
LE_READ_BUFFER_SIZE = 0x2002
LE_SET_HOST_CHANNEL_CLASSIFICATION = 0x2014


# -----------------------------------------------------------------------------
# H4 packet builders
# -----------------------------------------------------------------------------
def cmd(opcode, params=b''):
    return struct.pack('<BHB', 1, opcode, len(params)) + params


def cc(opcode, ret=b'\x00'):
    body = bytes([1]) + struct.pack('<H', opcode) + ret
    return bytes([4, 0x0E, len(body)]) + body


def cs(opcode, status=0):
    body = bytes([status, 1]) + struct.pack('<H', opcode)
    return bytes([4, 0x0F, len(body)]) + body


def acl(handle, data=b'\x00' * 8):
    return struct.pack('<BHH', 2, handle, len(data)) + data


def nocp(*pairs):
    body = bytes([len(pairs)]) + b''.join(struct.pack('<HH', h, n) for h, n in pairs)
    return bytes([4, 0x13, len(body)]) + body


def disconnection_complete(handle, status=0, reason=0x13):
    body = bytes([status]) + struct.pack('<H', handle) + bytes([reason])
    return bytes([4, 0x05, len(body)]) + body


def le_buffers(wd, credits=8, now=0.0):
    wd.host_to_controller(cmd(LE_READ_BUFFER_SIZE), now)
    wd.controller_to_host(cc(LE_READ_BUFFER_SIZE, b'\x00' + struct.pack('<HB', 251, credits)), now)


# -----------------------------------------------------------------------------
# The state machine
# -----------------------------------------------------------------------------
def test_command_answered_or_stuck():
    wd = E.HciWatchdog(command_timeout=5.0)
    wd.host_to_controller(cmd(READ_BD_ADDR), 100.0)
    assert wd.command_outstanding
    assert wd.check(104.9) is None
    wd.controller_to_host(cc(READ_BD_ADDR, b'\x00' + bytes(6)), 101.0)
    assert not wd.command_outstanding and wd.check(200.0) is None
    wd.host_to_controller(cmd(0x200D, bytes(25)), 300.0)  # LE Create Connection
    wd.controller_to_host(cs(0x200D), 300.01)  # Command Status ends it too
    assert wd.check(400.0) is None
    wd.host_to_controller(cmd(LE_SET_SCAN_ENABLE, b'\x01\x00'), 500.0)
    reason = wd.check(505.5)
    assert reason and '0x200c' in reason and 'unanswered' in reason


def test_nop_is_a_reboot_only_after_the_init():
    wd = E.HciWatchdog()
    assert wd.controller_to_host(cc(0), 0.0) is None  # boot NOP during the init
    wd.host_to_controller(cmd(RESET), 0.0)
    wd.controller_to_host(cc(RESET), 0.0)
    wd.arm()
    reason = wd.controller_to_host(cc(0), 1.0)
    assert reason and 'rebooted' in reason
    assert wd.counters['unsolicited_nop'] == 1
    wd.reset()  # a new session: not armed again until its init is done
    assert wd.controller_to_host(cc(0), 2.0) is None


def test_nop_does_not_end_an_outstanding_command():
    wd = E.HciWatchdog()
    wd.host_to_controller(cmd(READ_BD_ADDR), 0.0)
    wd.controller_to_host(cc(0), 0.1)  # (not armed) a NOP is not the answer
    assert wd.command_outstanding


def test_hardware_error_event():
    wd = E.HciWatchdog()
    reason = wd.controller_to_host(bytes([4, 0x10, 1, 0x2A]), 0.0)
    assert reason == 'controller hardware error 0x2a'


def test_acl_stall_needs_every_credit_in_flight():
    wd = E.HciWatchdog(acl_stall_timeout=5.0)
    le_buffers(wd, credits=8)
    assert wd.acl_credits == 8
    for _ in range(7):
        wd.host_to_controller(acl(0x0001), 10.0)
    assert wd.check(100.0) is None  # 7 of 8: Bumble still sends, nothing stalls
    wd.host_to_controller(acl(0x0001), 10.0)  # the 8th: every credit in flight
    assert wd.check(14.9) is None
    reason = wd.check(15.1)
    assert reason and 'ACL stalled' in reason and '8/8' in reason


def test_acl_nocp_and_disconnection_clear_the_stall():
    wd = E.HciWatchdog(acl_stall_timeout=5.0)
    le_buffers(wd, credits=2)
    wd.host_to_controller(acl(0x0001), 0.0)
    wd.host_to_controller(acl(0x0002), 0.0)
    wd.controller_to_host(nocp((0x0001, 1)), 4.0)
    assert wd.acl_in_flight == 1 and wd.check(50.0) is None
    wd.host_to_controller(acl(0x0001), 50.0)  # exhausted again at 50
    wd.controller_to_host(nocp((0x0002, 0)), 53.0)  # a NOCP (nothing freed) restarts the clock
    assert wd.check(57.0) is None
    assert wd.check(58.5) is not None
    wd.controller_to_host(disconnection_complete(0x0002), 58.6)  # the controller flushed it
    assert wd.acl_in_flight == 1 and wd.check(100.0) is None


def test_acl_stall_waits_for_the_supervision_timeout():
    wd = E.HciWatchdog(acl_stall_timeout=5.0)
    le_buffers(wd, credits=1)
    wd.host_to_controller(acl(0x0001), 0.0)
    assert wd.check(6.0, link_timeout=4.0) is None  # 5 + 4 s not over yet
    assert wd.check(9.5, link_timeout=4.0) is not None


def test_shared_buffers_when_the_controller_has_no_le_ones():
    wd = E.HciWatchdog()
    wd.host_to_controller(cmd(0x1005), 0.0)  # Read Buffer Size: 2 ACL buffers
    wd.controller_to_host(cc(0x1005, b'\x00' + struct.pack('<HBHH', 1021, 0, 2, 0)), 0.0)
    wd.host_to_controller(cmd(LE_READ_BUFFER_SIZE), 0.0)
    wd.controller_to_host(cc(LE_READ_BUFFER_SIZE, b'\x00' + struct.pack('<HB', 0, 0)), 0.0)
    assert wd.acl_credits == 2


# -----------------------------------------------------------------------------
# Board address, btsnoop
# -----------------------------------------------------------------------------
def test_link_local_from_mac():
    assert E.link_local_from_mac('02:00:00:00:00:10') == 'fe80::ff:fe00:10'
    assert E.link_local_from_mac('00:11:22:33:44:55') == 'fe80::211:22ff:fe33:4455'


def test_udp_board_transport(tmp_path):
    net = tmp_path / 'net'
    for name, mac in (('lo', '00:00:00:00:00:00'), ('enx020000000011', '02:00:00:00:00:11')):
        (net / name).mkdir(parents=True)
        (net / name / 'address').write_text(mac + '\n')
    spec = E.udp_board_transport(
        '02:00:00:00:00:11', 'fe80::ff:fe00:10', 5002, 5002, str(net)
    )
    assert spec == 'udp::::5002,fe80::ff:fe00:10%enx020000000011:5002'
    assert E.udp_board_transport('02:00:00:00:00:99', 'fe80::1', 5002, 5002, str(net)) is None
    # a global (ULA) address needs no zone and no interface
    assert (
        E.udp_board_transport('02:00:00:00:00:99', 'fd00::1', 5003, 5002, str(net))
        == 'udp::::5003,fd00::1:5002'
    )


def test_btsnoop_rotation(tmp_path):
    path = str(tmp_path / 'hci-{pid}.btsnoop')
    snoop = E.RotatingBtSnoop(path, max_bytes=200)
    assert snoop.path == str(tmp_path / f'hci-{os.getpid()}.btsnoop')
    for _ in range(10):
        snoop.snoop(cmd(READ_BD_ADDR), to_controller=True)
        snoop.snoop(cc(READ_BD_ADDR, b'\x00' + bytes(6)), to_controller=False)
    snoop.close()
    for name in (snoop.path, snoop.path + '.1'):
        with open(name, 'rb') as f:
            assert f.read(8) == b'btsnoop\0'
    assert os.path.getsize(snoop.path + '.1') >= 200
    assert snoop.records == 20


# -----------------------------------------------------------------------------
# Probe latency statistics
# -----------------------------------------------------------------------------
def test_probe_latency_percentiles_histogram_and_report():
    p = E.ProbeLatency(report_interval=60)
    assert p.report(0.0) is None  # nothing seen yet
    for i in range(100):  # 1 .. 100 ms
        p.add((i + 1) / 1000.0, 10.0)
    p.add(1.2, 11.0)  # one slow answer, between 1 s and 1.5 s
    p.miss(12.0)
    period = p.period()
    assert period['n'] == 101 and period['unanswered'] == 1
    assert period['p50_ms'] == 51.0 and period['p90_ms'] == 91.0
    assert period['p99_ms'] == 100.0 and period['max_ms'] == 1200.0
    status = p.status()
    assert status['answered'] == 101 and status['unanswered'] == 1
    assert status['worst_ms'] == 1200.0
    buckets = dict(zip(status['buckets_s'] + [None], status['histogram']))
    assert buckets[0.01] == 10 and buckets[0.05] == 40 and buckets[0.1] == 50
    assert buckets[1.5] == 1 and sum(status['histogram']) == 101
    assert p.report(69.0) is None  # the period started at 10 s
    line = p.report(70.0)
    assert '101 answered, 1 unanswered' in line and 'max 1200.0 ms' in line
    # a new period; the totals stay
    assert p.period() == dict(
        n=0, unanswered=0, p50_ms=None, p90_ms=None, p99_ms=None, max_ms=None
    )
    assert p.status()['answered'] == 101
    assert p.report(200.0) is None  # an empty period is not reported...
    p.add(0.002, 201.0)
    assert p.report(202.0, force=True).startswith('hci: probe latency over 2 s: 1 ')


def test_probe_latency_report_off():
    p = E.ProbeLatency(report_interval=0)
    p.add(0.01, 0.0)
    assert p.report(1e9) is None
    assert p.report(1e9, force=True) is not None


def test_probe_options_reach_the_host(monkeypatch, tmp_path):
    click_testing = pytest.importorskip('click.testing')
    seen = {}

    class Stop(Exception):
        pass

    def host(*args, **kwargs):
        seen.update(kwargs)
        raise Stop()

    monkeypatch.setattr(E, 'BluetoothHost', host)
    runner = click_testing.CliRunner()
    base = ['usb:0', '--state-dir', str(tmp_path), '--no-noise', '--no-pairing']
    runner.invoke(E.main, base)
    assert seen['probe_timeout'] == E.DEFAULT_PROBE_TIMEOUT == 2.0
    assert seen['probe_interval'] == E.DEFAULT_PROBE_INTERVAL
    runner.invoke(
        E.main,
        base
        + ['--probe-timeout', '4.5', '--probe-interval', '10']
        + ['--probe-report-interval', '600'],
    )
    assert seen['probe_timeout'] == 4.5 and seen['probe_interval'] == 10.0
    assert seen['probe_report_interval'] == 600.0
    result = runner.invoke(E.main, base + ['--probe-timeout', '0'])
    assert result.exit_code != 0 and 'probe-timeout' in result.output


# -----------------------------------------------------------------------------
# The host over UDP against a fake board
# -----------------------------------------------------------------------------
class FakeUdpBoard(asyncio.DatagramProtocol):
    '''
    A board that carries HCI over UDP: one whole H4 packet per datagram
    both ways, controller packets go to the last sender, dropped before anyone sent.
    Faults: silent (nothing answered), drop the answer to the next command with a
    given opcode, inject any packet.
    '''

    def __init__(self, link):
        self.controller = Controller('board', link=link, public_address=CONTROLLER_ADDRESS)
        self.controller.host = self
        self.parser = PacketParser(self.controller)
        self.transport = None
        self.peer = None
        self.silent = False
        self.drop_answer_to = set()
        self.opcodes = []
        original = self.controller.on_hci_packet

        def on_hci_packet(packet):
            if isinstance(packet, hci.HCI_Command):
                self.opcodes.append(packet.op_code)
                if packet.op_code == LE_SET_HOST_CHANNEL_CLASSIFICATION:
                    # Bumble's virtual controller has no class for it and never
                    # answers an unregistered command; NimBLE answers it.
                    self.channel_maps.append(bytes(packet.parameters))
                    self.on_packet(bytes(cc(packet.op_code)))
                    return
            original(packet)

        self.channel_maps = []
        self.controller.on_hci_packet = on_hci_packet

    async def start(self):
        loop = asyncio.get_running_loop()
        self.transport, _ = await loop.create_datagram_endpoint(
            lambda: self, local_addr=('::1', 0)
        )
        return self

    @property
    def port(self):
        return self.transport.get_extra_info('sockname')[1]

    def datagram_received(self, data, addr):
        if self.silent:
            return
        self.peer = addr
        self.parser.feed_data(data)

    def on_packet(self, packet):  # the controller's output
        packet = bytes(packet)
        if self.silent or self.peer is None:
            return
        if packet[0] == 4 and packet[1] in (0x0E, 0x0F):
            at = 4 if packet[1] == 0x0E else 5
            opcode = int.from_bytes(packet[at : at + 2], 'little')
            if opcode in self.drop_answer_to:
                self.drop_answer_to.discard(opcode)
                return
        self.transport.sendto(packet, self.peer)

    def inject(self, packet):
        self.transport.sendto(packet, self.peer)

    def close(self):
        self.transport.close()


async def until(condition, seconds=5.0, what='condition'):
    start = time.monotonic()
    while time.monotonic() - start < seconds:
        if condition():
            return
        await asyncio.sleep(0.02)
    raise AssertionError('timed out waiting for ' + what)


class UdpRig:
    def __init__(self, tmp_path):
        self.tmp_path = tmp_path
        self.board = None
        self.host = None
        self.runner = None
        self.reasons = []

    async def start(self, **kwargs):
        self.board = await FakeUdpBoard(LocalLink()).start()
        kwargs.setdefault('probe_interval', 0.2)
        kwargs.setdefault('probe_timeout', 0.3)
        kwargs.setdefault('command_timeout', 0.6)
        kwargs.setdefault('init_timeout', 3)
        self.host = E.BluetoothHost(
            f'udp:::1:0,::1:{self.board.port}',  # unbracketed, as the board's spec
            address=HOST_ADDRESS,
            min_retry=0.1,
            max_retry=0.5,
            **kwargs,
        )
        self.host.on_watchdog = self.reasons.append
        self.runner = asyncio.ensure_future(self.host.run())
        await until(lambda: self.host.ready and self.host.state == A.S_RUNNING, 5, 'host up')
        return self

    async def close(self):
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
        if self.host and self.host.snoop:
            self.host.snoop.close()


@pytest.fixture
async def udp(tmp_path):
    the_rig = UdpRig(tmp_path)
    yield the_rig
    await the_rig.close()


async def test_udp_session_probes_and_stays_up(udp):
    await udp.start()
    await until(lambda: udp.host.counters['probes'] >= 3, 5, 'three probes')
    assert udp.host.counters['watchdog_ends'] == 0
    assert udp.host.sessions == 1
    assert udp.board.opcodes.count(READ_BD_ADDR) >= 3
    assert udp.host.watchdog.acl_credits  # learned from the init's buffer size read
    latency = udp.host.status()['probe_latency']
    assert latency['answered'] >= 3 and latency['unanswered'] == 0
    assert 0 < latency['worst_ms'] < 300  # the probe timeout is 0.3 s


async def test_silent_board_ends_the_session_then_it_comes_back(udp):
    # Short timeouts, and every step waits for its state with a deadline: the
    # watchdog callback runs before the session is torn down, and a new session
    # reports ready before its scan is running, so no state is read at one instant.
    # A session attempted while the board is silent gives up after init_timeout.
    await udp.start(
        probe_interval=0.1, probe_timeout=0.2, command_timeout=0.4, init_timeout=0.5
    )
    udp.board.silent = True
    await until(lambda: udp.host.counters['watchdog_ends'] == 1, 5, 'watchdog')
    assert 'probe' in udp.reasons[0]
    assert udp.host.probe_latency.unanswered >= 1
    await until(
        lambda: not udp.host.ready and udp.host.state != A.S_RUNNING, 5, 'session down'
    )
    assert udp.host.sessions == 1
    resets = udp.board.opcodes.count(RESET)
    udp.board.silent = False
    await until(
        lambda: udp.host.sessions == 2
        and udp.host.ready
        and udp.host.state == A.S_RUNNING,
        10,
        'second session running',
    )
    assert udp.board.opcodes.count(RESET) > resets  # the new session began with Reset


async def test_lost_command_complete_ends_the_session(udp):
    await udp.start(probe_interval=0.25)
    # the scan restart's enable (legacy or extended, whichever Bumble picks)
    enables = {LE_SET_SCAN_ENABLE, LE_SET_EXTENDED_SCAN_ENABLE}
    udp.board.drop_answer_to.update(enables)
    before = len(udp.board.opcodes)
    udp.host.set_mode(A.M_ACTIVE)
    await until(lambda: udp.reasons, 4, 'watchdog')
    assert 'unanswered' in udp.reasons[0]
    await until(lambda: udp.host.ready and udp.host.sessions == 2, 6, 'second session')
    # no command followed the lost one on that session: the next is the new Reset
    ops = udp.board.opcodes
    new_reset = ops.index(RESET, before)
    assert ops[new_reset - 1] in enables
    assert ops[before:new_reset].count(ops[new_reset - 1]) == 1


async def test_unsolicited_nop_means_controller_rebooted(udp):
    await udp.start(probe_interval=30)  # the probe stays out of it
    udp.board.inject(cc(0))
    await until(lambda: udp.reasons, 2, 'watchdog')
    assert 'rebooted' in udp.reasons[0]
    await until(lambda: udp.host.ready and udp.host.sessions == 2, 6, 'second session')


async def test_channel_map_after_every_reset_and_snoop(udp, tmp_path):
    snoop = str(tmp_path / 'hci.btsnoop')
    await udp.start(channel_map=bytes.fromhex('fcffff0700'), snoop_file=snoop)
    ops = udp.board.opcodes
    assert LE_SET_HOST_CHANNEL_CLASSIFICATION in ops
    assert ops.index(LE_SET_HOST_CHANNEL_CLASSIFICATION) > ops.index(RESET)
    udp.board.inject(cc(0))  # reboot: a new session sends it again
    await until(lambda: udp.host.sessions == 2 and udp.host.ready, 6, 'second session')
    assert ops.count(LE_SET_HOST_CHANNEL_CLASSIFICATION) == 2
    assert udp.board.channel_maps == [bytes.fromhex('fcffff0700')] * 2
    assert udp.host.counters['chanmap_errors'] == 0
    assert udp.host.status()['snoop']['records'] > 20
    with open(snoop, 'rb') as f:
        assert f.read(8) == b'btsnoop\0'


async def test_transport_callable_waits_for_the_interface(tmp_path):
    board = await FakeUdpBoard(LocalLink()).start()
    present = []

    def spec():
        return f'udp:::1:0,::1:{board.port}' if present else None

    host = E.BluetoothHost(spec, address=HOST_ADDRESS, init_timeout=3, min_retry=0.1)
    runner = asyncio.ensure_future(host.run())
    try:
        await asyncio.sleep(0.4)
        assert host.sessions == 0 and not board.opcodes
        present.append(True)
        await until(lambda: host.ready, 5, 'host up')
        assert host.status()['transport'].startswith('udp:::1:0,')
    finally:
        host.stop()
        runner.cancel()
        try:
            await runner
        except BaseException:  # pylint: disable=broad-except
            pass
        board.close()
