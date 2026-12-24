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

"""Ending an LE initiation: Device.connect cancelled, timed out or cancelled with
Device.cancel_connection, and the virtual Controller's LE Create Connection Cancel
and Reset (Core spec Vol 4, Part E, 7.8.13 and 7.3.2)."""

# -----------------------------------------------------------------------------
# Imports
# -----------------------------------------------------------------------------
import asyncio

import pytest

from bumble import core, device, hci
from bumble.testing.test_utils import TwoDevices, async_barrier

LE_CREATE_CONNECTION = hci.HCI_LE_CREATE_CONNECTION_COMMAND
LE_EXTENDED_CREATE_CONNECTION = hci.HCI_LE_EXTENDED_CREATE_CONNECTION_COMMAND
LE_CREATE_CONNECTION_CANCEL = hci.HCI_LE_CREATE_CONNECTION_CANCEL_COMMAND
CREATE_CONNECTION_CANCEL = hci.HCI_CREATE_CONNECTION_CANCEL_COMMAND
RESET = hci.HCI_RESET_COMMAND


# -----------------------------------------------------------------------------
class Recorder:
    """Records the opcodes of the commands a controller receives."""

    def __init__(self, controller):
        self.opcodes = []
        original = controller.on_hci_packet

        def on_hci_packet(packet):
            if isinstance(packet, hci.HCI_Command):
                self.opcodes.append(packet.op_code)
            original(packet)

        controller.on_hci_packet = on_hci_packet

    async def wait_for(self, opcode, timeout=5.0):
        async def poll():
            while opcode not in self.opcodes:
                await asyncio.sleep(0.01)

        await asyncio.wait_for(poll(), timeout)


async def make_devices(extended=False):
    devices = TwoDevices()
    if extended:
        devices.controllers[0].supported_commands = set(
            devices.controllers[0].supported_commands
        ) | {LE_EXTENDED_CREATE_CONNECTION}
    recorder = Recorder(devices.controllers[0])
    for dev in devices:
        await dev.power_on()
    recorder.opcodes.clear()
    return devices, recorder


def create_opcode(extended):
    return LE_EXTENDED_CREATE_CONNECTION if extended else LE_CREATE_CONNECTION


async def assert_can_connect_again(devices):
    """The controller is no longer initiating: a new connect to an advertiser works."""
    await devices[1].start_advertising(advertising_interval_min=1.0)
    connection = await devices[0].connect(devices[1].random_address, timeout=5.0)
    await connection.disconnect()


# -----------------------------------------------------------------------------
@pytest.mark.asyncio
@pytest.mark.parametrize('extended', [False, True])
async def test_cancelled_connect_sends_le_create_connection_cancel(extended):
    devices, recorder = await make_devices(extended)
    task = asyncio.create_task(devices[0].connect(devices[1].random_address))
    await recorder.wait_for(create_opcode(extended))
    await async_barrier()
    assert devices[0].is_le_connecting
    assert devices.controllers[0].pending_le_connection is not None

    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task

    assert LE_CREATE_CONNECTION_CANCEL in recorder.opcodes
    assert CREATE_CONNECTION_CANCEL not in recorder.opcodes
    assert devices.controllers[0].pending_le_connection is None
    assert not devices[0].is_le_connecting
    await assert_can_connect_again(devices)
    assert RESET not in recorder.opcodes


# -----------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_connect_cancelled_twice_still_ends_the_initiation():
    devices, recorder = await make_devices()
    task = asyncio.create_task(devices[0].connect(devices[1].random_address))
    await recorder.wait_for(LE_CREATE_CONNECTION)
    await async_barrier()
    task.cancel()
    await asyncio.sleep(0)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    await async_barrier()
    assert LE_CREATE_CONNECTION_CANCEL in recorder.opcodes
    assert devices.controllers[0].pending_le_connection is None
    await assert_can_connect_again(devices)


# -----------------------------------------------------------------------------
@pytest.mark.asyncio
@pytest.mark.parametrize('extended', [False, True])
async def test_connect_timeout(extended):
    devices, recorder = await make_devices(extended)
    with pytest.raises(core.TimeoutError):
        await devices[0].connect(devices[1].random_address, timeout=0.2)
    assert recorder.opcodes.count(LE_CREATE_CONNECTION_CANCEL) == 1
    assert CREATE_CONNECTION_CANCEL not in recorder.opcodes
    assert devices.controllers[0].pending_le_connection is None
    assert not devices[0].is_le_connecting
    await assert_can_connect_again(devices)


# -----------------------------------------------------------------------------
@pytest.mark.asyncio
@pytest.mark.parametrize('with_peer', ['none', 'address', 'string'])
async def test_cancel_connection_le(with_peer):
    devices, recorder = await make_devices()
    peer = devices[1].random_address
    task = asyncio.create_task(devices[0].connect(peer))
    await recorder.wait_for(LE_CREATE_CONNECTION)
    await async_barrier()

    argument = {'none': None, 'address': peer, 'string': str(peer)}[with_peer]
    await devices[0].cancel_connection(argument)
    # cancel_connection returns once the controller has ended the initiation
    assert devices.controllers[0].pending_le_connection is None

    with pytest.raises(core.ConnectionError) as error:
        await task
    assert (
        error.value.error_code == hci.HCI_ErrorCode.UNKNOWN_CONNECTION_IDENTIFIER_ERROR
    )
    assert LE_CREATE_CONNECTION_CANCEL in recorder.opcodes
    assert CREATE_CONNECTION_CANCEL not in recorder.opcodes
    await assert_can_connect_again(devices)


# -----------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_cancel_connection_other_peer_is_br_edr():
    """A peer that is not the one of the pending LE initiation: BR/EDR, as before."""
    devices, recorder = await make_devices()
    try:
        await devices[0].cancel_connection(hci.Address('11:22:33:44:55:66'))
    except hci.HCI_Error:
        pass  # nothing to cancel in the controller
    assert CREATE_CONNECTION_CANCEL in recorder.opcodes
    assert LE_CREATE_CONNECTION_CANCEL not in recorder.opcodes

    # and with no LE initiation pending, no peer: nothing is sent
    recorder.opcodes.clear()
    await devices[0].cancel_connection()
    assert recorder.opcodes == []


# -----------------------------------------------------------------------------
def complete_on_cancel(devices):
    """The central's controller only connects when it receives the cancel: the
    connection wins the race (LE Connection Complete, success) and the cancel is
    refused with COMMAND_DISALLOWED, as a real controller does in that case."""
    controller = devices.controllers[0]
    controller.on_advertising_pdu = lambda pdu: None

    def on_cancel(_command):
        controller.create_le_connection(controller.pending_le_connection.peer_address)
        return hci.HCI_StatusReturnParameters(
            hci.HCI_ErrorCode.COMMAND_DISALLOWED_ERROR
        )

    controller.on_hci_le_create_connection_cancel_command = on_cancel


@pytest.mark.asyncio
async def test_connection_wins_race_with_timeout():
    devices, recorder = await make_devices()
    complete_on_cancel(devices)
    await devices[1].start_advertising(advertising_interval_min=1.0)
    connection = await devices[0].connect(devices[1].random_address, timeout=0.2)
    assert isinstance(connection, device.Connection)
    assert LE_CREATE_CONNECTION_CANCEL in recorder.opcodes
    await connection.disconnect()


@pytest.mark.asyncio
async def test_connection_wins_race_with_cancelled_connect():
    devices, recorder = await make_devices()
    complete_on_cancel(devices)
    await devices[1].start_advertising(advertising_interval_min=1.0)
    task = asyncio.create_task(devices[0].connect(devices[1].random_address))
    await recorder.wait_for(LE_CREATE_CONNECTION)
    await async_barrier()
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    # nobody wanted the connection that won: it was disconnected
    assert hci.HCI_DISCONNECT_COMMAND in recorder.opcodes
    await async_barrier()
    assert not devices[0].connections


# -----------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_controller_ignoring_cancel(monkeypatch):
    """A controller that acknowledges the cancel but keeps initiating: the timeout
    is bounded and reported, not a hang."""
    monkeypatch.setattr(device, 'DEVICE_DEFAULT_CONNECT_CANCEL_TIMEOUT', 0.2)
    devices, recorder = await make_devices()
    devices.controllers[0].on_hci_le_create_connection_cancel_command = (
        lambda _command: hci.HCI_StatusReturnParameters(hci.HCI_ErrorCode.SUCCESS)
    )
    with pytest.raises(core.TimeoutError):
        await asyncio.wait_for(
            devices[0].connect(devices[1].random_address, timeout=0.2), 5.0
        )
    # the controller is still initiating, and says so; a Reset clears it
    with pytest.raises(hci.HCI_Error) as error:
        await devices[0].connect(devices[1].random_address, timeout=0.2)
    assert error.value.error_code == hci.HCI_ErrorCode.COMMAND_DISALLOWED_ERROR
    await devices[0].power_on()
    await assert_can_connect_again(devices)


# -----------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_virtual_controller_cancel_and_reset():
    devices, _ = await make_devices()
    dev = devices[0]

    # nothing pending: COMMAND_DISALLOWED
    response = await dev.send_sync_command_raw(
        hci.HCI_LE_Create_Connection_Cancel_Command()
    )
    assert (
        response.return_parameters.status == hci.HCI_ErrorCode.COMMAND_DISALLOWED_ERROR
    )

    def create():
        return hci.HCI_LE_Create_Connection_Command(
            le_scan_interval=96,
            le_scan_window=96,
            initiator_filter_policy=0,
            peer_address_type=hci.Address.PUBLIC_DEVICE_ADDRESS,
            peer_address=hci.Address('11:22:33:44:55:66'),
            own_address_type=hci.OwnAddressType.PUBLIC,
            connection_interval_min=24,
            connection_interval_max=40,
            max_latency=0,
            supervision_timeout=400,
            min_ce_length=0,
            max_ce_length=0,
        )

    # pending, then cancelled: Command Complete first, then LE Connection Complete
    # with UNKNOWN_CONNECTION_IDENTIFIER
    failures = []
    dev.host.on(
        'connection_failure',
        lambda transport, address, status: failures.append((transport, status)),
    )
    assert await dev.send_async_command(create()) == hci.HCI_COMMAND_STATUS_PENDING
    await dev.send_sync_command(hci.HCI_LE_Create_Connection_Cancel_Command())
    await async_barrier()
    assert failures == [
        (
            core.PhysicalTransport.LE,
            hci.HCI_ErrorCode.UNKNOWN_CONNECTION_IDENTIFIER_ERROR,
        )
    ]
    assert devices.controllers[0].pending_le_connection is None

    # pending, then Reset: the initiation is gone, a new one is accepted
    assert await dev.send_async_command(create()) == hci.HCI_COMMAND_STATUS_PENDING
    assert (
        await dev.send_async_command(create(), check_status=False)
        == hci.HCI_ErrorCode.COMMAND_DISALLOWED_ERROR
    )
    await dev.send_sync_command(hci.HCI_Reset_Command())
    assert devices.controllers[0].pending_le_connection is None
    assert await dev.send_async_command(create()) == hci.HCI_COMMAND_STATUS_PENDING
