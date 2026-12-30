# USB Bluetooth HCI transport

See [Linux reference captures](bluetooth_linux.md) for the Dell and GPD pairing results, eBPF and Wireshark instructions, and the Barrot failure modes.

The [xHCI server](../corgos/user/servers/src/bin/xhcid.rs) records the active configuration during normal USB enumeration. The radio stays idle until an authorized user requests a probe, initialization or attachment. Only `bluetoothd` uses the [private USB endpoint](../corgos/abi/src/bt_usb.rs). A missing or ambiguous match leaves the hardware alone.

## Selecting a controller

On the desktop, choose **Connected Devices → Bluetooth** or run `desktop --bluetooth`. Switch tabs with Tab, Left or Right. Use the arrow keys or wheel to scroll. The device number is the USB slot on that bus. The desktop reads the same inventory as `lsbth` and never starts a scan or grants input access.

Run `lsbth` for a passive USB inventory with bus, slot, speed, description and physical port.

For more detail, sign in at the active, unlocked console with your regular account. Run `lsbth -v` and `btctl` directly in the foreground without `sudo` or redirection. See [concurrent lab checks](#concurrent-lab-checks) for the test-only SSH exception. [Desktop input](bluetooth_pairing.md#desktop-input) always requires a separate local grant for an authenticated peer.

`lsbth -v` shows compatible controller IDs, known HCI parameters, firmware results and timing counters. A detached slot can retain a previous probe result. Only explicit `btctl` operations read new parameters from the radio. Remove controller addresses before sharing the output.

Run `btctl controllers` to list compatible built-in radios and external USB dongles. The command reads a snapshot of up to 96 compatible interfaces and reports truncation. Each line includes a decimal ID, hexadecimal VID:PID, bus, slot and dotted port path. An attached controller is marked. The separate `btctl devices` command shows nearby LE devices after a scan.

For a unique match, use `btctl attach VID PID`. If two controllers have the same VID and PID, use `btctl attach VID PID ID` with the current decimal ID from the listing. An ID selects only that enumerated device and must match both hexadecimal values. A replacement in the same slot gets a new ID. Run the listing again after unplugging, rebooting or restarting the USB service.

Attachment initializes the selected controller, including a standard HCI Reset. Check `btctl status` for Ready before starting a scan. Stop scans with `btctl cancel` and disconnect active links with `btctl disconnect` before `btctl detach`. Detach releases the lease and preserves the device ID while plugged in. A lost controller never triggers automatic selection of another one.

Matching uses interface descriptors and endpoints, independent of vendor. The listing confirms the USB transport only. A device may still need firmware or lack Low Energy central support.

## Compatible interfaces

The [interface matcher](../corgos/usb/src/bt_hci.rs) supports the [legacy USB HCI transport](https://www.bluetooth.com/wp-content/uploads/Files/Specification/HTML/Core_v7.0/out/en/host-controller-interface/usbtransport-layer-hci-usb--specification.html) at full or high speed. It requires alternate setting zero, class `e0/01/01`, a valid control endpoint, interrupt IN for events and a bulk pair for ACL. Commands target the device on a single-function controller and the Bluetooth interface on a composite. The driver leaves other alternate settings alone. It excludes devices already serving as hubs, disks, network adapters or cameras. SCO audio and bulk serialization remain disabled. Regular HCI traffic cannot submit vendor opcodes.

## Probing and initializing firmware

Choose a current enumeration ID from `btctl controllers`. For example, if the Intel controller is ID 42 in that listing, use these commands.

```sh
btctl -a 1 probe 8087 0a2b 42
btctl -a 1 status
```

A probe sends vendor identification reads or the standard Read Local Version command. It releases the USB lease without resetting or programming the radio. Wait for `Detached` with `Probe complete`. For a supported revision run `btctl -a 1 initialize 8087 0a2b 42`, then check status until `Ready`. Initialization repeats the identification checks under one continuous USB lease. It can load volatile firmware before bringing up HCI. The ordinary `attach` path skips the firmware driver.

| Controller | Identification and programming |
| --- | --- |
| Intel `8087:0a2b` | Legacy 11/5 or 12/16 hardware. Check boot parameters before secure download, boot completion and DDC. Verify the running state and address. |
| Qualcomm `0489:e0a2` | Rome ROM 0200, 0300 or 0302. Require standard NVM and verify the version and status after each component. |
| TP-Link `2357:0604` | Confirm the Realtek RTL8761BU project, ROM and key before patching. Verify the running version. |
| Other compatible radios | Use standard HCI only. A device requiring a different firmware protocol may fail to start. |

The [boot driver](../corgos/user/servers/src/bin/xhcid/bt_boot.rs) takes its images from the x86-64 build. No IPC request can supply vendor commands or firmware bytes. Device-level firmware requests are restricted to dedicated Bluetooth devices. The service reports transfer steps, current wait and maximum wait in milliseconds. Each write has a one-second deadline. A missing event ends the operation after four seconds. The entire sequence is limited to 90 seconds and 3,000 steps. After failure, inspect the report and list controllers again. A timed-out transfer can require unplugging or power cycling the radio.

## Ownership and recovery

The [driver](../corgos/user/servers/src/bin/xhcid/bluetooth.rs) permits three simultaneous Bluetooth leases per xHCI host, with at most one lease per USB slot. `bluetoothd` maintains three independent sessions. Choose a slot with `btctl -a 2 attach VID PID ID`. Use the same slot on every subsequent command. Slots 1 through 3 are available, with slot 1 as the default. The USB enumeration ID identifies a physical controller. The slot identifies its service session. `btctl -a 2 stats` reports retries, command latency and the longest scheduling delay. A generation identifies each lease across all buses, even if two buses use the same slot number. Every service pass collects completions for all active leases and waits until the earliest deadline.

Each lease uses three transfer rings and one private DMA page. The host passes one regular shared page per transfer. The driver copies one complete outbound command or ACL packet, or returns one inbound fragment with its kind and byte count. USB carries no H4 prefix. Reassembly and HCI command credits belong to the host.

Each pipe permits one outstanding transfer. An unread fragment holds its buffer. On a fresh tie, read the event first so a connection can be installed before its first ACL packet. An ACL buffer deferred by that decision wins the next read even if another event arrives. An empty read returns `EAGAIN`. A busy output or a close racing command completion returns `EBUSY` and can be retried. The driver services at most one Bluetooth request per pass alongside storage, input and networking.

Unplug, a one-second write timeout or 30 seconds without a host request invalidate the affected attachment generation. An expired generation cannot consume data after reattachment. The driver stops running endpoints, resets halted endpoints and normally drops the three contexts. A new lease then clears the device toggles before sending HCI traffic. Teardown shares one 100 ms command budget. If the controller cannot confirm release, the quarantined slot counts against the limit and its buffers stay reserved until the slot is disabled. Other leases remain independent.

The dedicated [Barrot 33fa:0010](bluetooth_linux.md#repeated-version-reads) loses replies after an endpoint clear. On a clean close with no pending writes, the driver keeps the three stopped transfer rings until slot disable. It moves each hardware dequeue pointer to the empty producer position, verifies the endpoint state, address and cycle bit, then discards queued completions and clears and releases the private DMA page. Reattachment checks the same three contexts again before submitting new transfers. Composite devices, failed probes and halted endpoints take the normal drop path. A finished probe no longer requests another event while waiting to report its result.

## Specification and model coverage

These checks use selected clauses of the [Bluetooth SIG Core Specification 7.0](https://www.bluetooth.com/specifications/specs/core-specification-7-0/) PDF, Volume 4. They cover the implemented subset. Full qualification and the mandatory updates listed by the SIG are separate work.

| Part and sections | Contract | Evidence |
| --- | --- | --- |
| B §2.1.1, §§2.2–2.4 | One HCI packet can span several transactions in one USB transfer. | [Pipes](../corgos/user/servers/src/bin/xhcid/bt_io.rs) posts a 1,028-byte ACL receive including the header. [Transport tests](../corgos/usb/tests/host_xhcid/bluetooth.rs) cover full/high speed, simultaneous input, exact packet multiples, short and empty transfers, impossible residuals and a second event arriving before deferred data is read. |
| E §§4.1.1, 4.3, 7.7.5, 7.7.19 | Charge an ACL credit on acceptance. Retire outstanding packets when the handle disconnects. | [Daemon tests](../corgos/bluetooth/src/control/tests.rs) reject credits and ATT replies for unsent packets, preserve send deadlines across retries and exercise handle reuse. [Host tests](../corgos/bluetooth/src/tests.rs) retry each fragment. [Link teardown](../corgos/bluetooth/src/peripheral/tests.rs) hides the old peer even while a command reply is pending. |
| E §§4.4, 7.7.14–15 | Respect command flow control and unsolicited opcode-zero updates. | The host serializes commands, holds an unsent command on USB backpressure and waits for a matching reply or the original timeout. See `command_zero_credits_spurious_events_and_timeout`. |
| E §§7.7.65.1, 7.7.65.10, 7.8.1, 7.8.12–13 | Successful Create Connection Cancel acknowledgment precedes a final connection event. | [HCI initialization](../corgos/bluetooth/src/hci.rs) selects one connection event per attachment. The default uses LE Connection Complete and the affected Barrot uses Enhanced Connection Complete v1. [Connection model](../formal/src/models/bluetooth_connection.rs) replays central commands through the real host, including raced success, deadlines, lost replies and reuse after reattachment. Peripheral cancellation is covered by separate host tests. |
| E §3.1.1 Table 3.2, §§7.7.65.13, 7.8.53–56, 7.8.64–66 | Keep advertising, scanning and connection initiation in one HCI command family until reset. | [Host tests](../corgos/bluetooth/src/hci/extended_tests.rs) check setup, cancellation and the enhanced event. [Advertising tests](../corgos/bluetooth/src/peripheral/extended.rs) cover the selected power return, a single legacy set and restart. |

For the [tested Barrot revision](bluetooth_linux.md#advertising-command-comparison) (manufacturer `08e7`, revision `0202`, subversion `0002`) with extended advertising support and a public local address, CorgOS selects extended commands on LE 1M only. The host requests one legacy advertising set, disables it on timeout, and reuses it after disconnect. Scans use the host timer and accept [complete legacy reports](../corgos/bluetooth/src/hci/extended_reports.rs). Coded PHY, fragmented advertising data and identity resolution remain outside this path.

A Disconnect command has two deadlines. Command Status must arrive within the normal two seconds. On success, the host waits for Disconnection Complete for the supervision timeout plus a two-second delivery margin. The host takes the supervision timeout from the connection event, in 10 ms units from 100 ms to 32 s. It accepts successful Connection Update Complete events for the current handle. Once the disconnect wait begins, later updates cannot extend it. See Core Vol 4 Part E §§4.4, 7.1.6, 7.7.5 and 7.7.65.3, Vol 6 Part B §§4.5.2 and 5.1.6, the [deadline tests](../corgos/bluetooth/src/tests.rs) and [hardware observations](bluetooth_linux.md#delayed-disconnection-complete).

The [USB lifetime model](../formal/src/models/bluetooth_usb.rs) exercises the driver's pipe, completion and stopped-ring checks with two radios and two lease generations. It checks that a retired buffer stays reserved until hardware confirms release, a queued completion cannot satisfy the next lease and the other radio can finish when a sibling is quarantined. It models command results and endpoint context readbacks. Physical USB toggles and controller caching require hardware tests. Negative controls include skipping a stop, accepting an old cycle bit, releasing DMA early and skipping completion cleanup. Each must yield a counterexample.

The [progress checker](../formal/src/model_checker.rs) requires every reachable state in the finite model to have a path to a valid terminal state. Recovery assumes a responding controller on the progressing path and, for the host model, a successful fresh attachment. A passing run gives no wall-clock bound. On physical devices check how full-size multiples terminate, watch for data arriving a poll before the connection event and measure recovery under Wi-Fi and USB load.

## Offline validation

```sh
cargo test --release --frozen -p corgos_abi bt_usb
cargo test --release --frozen -p corgos_usb --test host_usb_tests bluetooth_transport
cargo test --release --frozen -p corgos_usb bt_firmware
python3 tools/test_wifi_firmware.py
```

The [simulation](../corgos/usb/tests/host_xhcid/bluetooth.rs) runs the driver dispatcher and xHCI rings with synthetic Intel, Qualcomm and generic dongle descriptors, simulated completions and a test clock. It checks mixed and duplicate devices, incompatible interfaces, stale IDs, short and delayed transfers, busy pipes, ring wrap, timeout, failure to release DMA, sibling endpoints and 100 unplug and reattach cycles. The [teardown tests](../corgos/usb/tests/host_xhcid/bluetooth_stop.rs) inject incorrect slots, states, pointers, cycle bits and late completions. The [probe tests](../corgos/usb/tests/host_xhcid/bluetooth_boot.rs) repeat 260 Barrot probes across a ring wrap.

The [three-controller tests](../corgos/usb/tests/host_xhcid/bluetooth_multiple.rs) model the X1 with one bus and the Dell with two. They check simultaneous transfers, unplug and timeout isolation, stale generations and resource limits. See the [hardware trial](#first-six-radio-trial) for observed revisions and open issues. The [vendored firmware](../vendor/Readme.md#usb-bluetooth-firmware) is available offline for that work.

## Concurrent lab checks

The [matrix runner](../tools/test_bluetooth_matrix.py) schedules each of the 15 pairs once across five rounds. Each round uses three simultaneous links. Use isolated machines and idle radio slots. Check the USB IDs and physical routes in the runner against the local inventory.

**SSH control is for dedicated lab builds only.** To run the hardware matrix, build each test image with `--test-ssh-media` using [run.py](../run.py) or [build_live_media.py](../tools/build_live_media.py). This allows an authenticated root SSH session to control Bluetooth and play audio. An ordinary SSH login followed by `sudo` does not qualify. The option never authorizes remote activation of desktop input, the camera or the microphone. The same SSH session can revoke an input grant with `input off`. Leave `--test-ssh-media` off for normal builds.

Provide one executable wrapper per laptop. Each wrapper takes one command string and runs it over a verified SSH connection as root. Disable command logging in the wrappers. Start with `--probe-only`. Use `--authorize-test-pairing` only for the intended lab peers. The runner checks both peer addresses and compares the two six-digit values before confirming.

```sh
python3 tools/test_bt_matrix_offline.py
python3 tools/test_bluetooth_matrix.py --hosts ./dell ./x1 --probe-only
python3 tools/test_bluetooth_matrix.py --hosts ./dell ./x1 --authorize-test-pairing --reads 5
```

Use `--dell-only ./dell` or `--x1-only ./x1` instead of `--hosts` for the three pairs on one machine. An independent shell checks each machine's uptime and daemons throughout. Investigate heartbeat delays above two seconds, service or scheduling delays above 250 ms, and command waits over one second. These are lab thresholds. Remote timings include SSH and network overhead. A slow radio, a restarted daemon or incomplete cleanup can fail a run even when the data checks pass.

## First six-radio trial

Both machines ran revision `a6642b0` on 29 December 2026. The XPS 9370 used an installed root, and the ThinkPad X1 used the USB live image in RAM. All six devices responded to the first revision probe. **No authenticated pair completed the full test.** These results precede the fixes for USB endpoint reuse, Intel result reporting and duplicate radio addresses.

| Hardware | Observed result |
| --- | --- |
| XPS Qualcomm `0489:e0a2` | Rome ROM 0302, chip 07, patch 03e8. Reached HCI Ready. Initializing again sometimes timed out. |
| X1 Intel `8087:0a2b` | Bootloader variant 12, revision 16. Selected `ibt-12-16.sfi`. The host rejected the final vendor result at step 2365. The original log lacks the result fields. |
| Both Barrot `33fa:0010` | Revision 0202, manufacturer 08e7, subversion 0002. Both reached HCI Ready. Discovery timed out after receiving fragments. The daemon detached both with radio state unconfirmed. Connection attempts to both advertisers timed out. |
| Both TP-Link `2357:0604` | ROM 1, project 14. Both loaded RTL8761BU and reported revision dfc6 and subversion d922. Both returned the same public address. The test refused ambiguous pairing. |

All four removable adapters alternated successful probes with four-second first-event timeouts. Wi-Fi echo probes reached the other laptop in both scan rounds. No service restart or memory accounting discrepancy appeared. Some SSH heartbeats exceeded two seconds. Even local process creation slowed during that interval. The available data cannot attribute all that delay to a controller.

The [Dell passthrough retest](bluetooth_linux.md#retest-with-stopped-rings) covers repeated attachment and one pair of real USB dongles. Native testing still needs repeated attachment, discovery in both roles, the Intel result and operational version, and all 15 pairs. Require correct address types, comparison on both endpoints, encrypted reads, reconnect, clean detach and recovery after failure. Cold-power tests and physical HID qualification remain open.
