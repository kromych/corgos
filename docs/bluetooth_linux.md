# Bluetooth bring-up with a Linux reference

On 29 December 2026 the Dell XPS 9370 and GPD MicroPC paired over Bluetooth LE in both directions under Fedora 45 with BlueZ 5.88. **Three of four cross-laptop attempts completed.** These results establish a Linux comparison for the [CorgOS hardware trial](bluetooth_usb.md#first-six-radio-trial). The [USB passthrough trial](#corgos-on-the-dell) covers one pair of physical dongles.

| Attempt | Central | Peripheral | Outcome |
| --- | --- | --- | --- |
| 1 | Dell UB500 | GPD Intel | Both confirmed, encrypted, bonded and resolved services |
| 2 | GPD Intel | Dell UB500 | Same result with roles reversed |
| 3 | Dell UB500 | GPD Intel | Both confirmed, then the GPD disconnected with reason `0x3d` and the Dell with `0x08` before encryption completed |
| 4 | Dell UB500 | GPD Intel | Both confirmed, encrypted, bonded and resolved services |

The [Bluetooth controller error table](https://www.bluetooth.com/wp-content/uploads/Files/Specification/HTML/Core-54/out/en/architecture%2C-mixing%2C-and-conventions/controller-error-codes.html) identifies `0x3d` as a message integrity check failure and `0x08` as a connection timeout. The recordings do not establish the cause. Each trial removed its test bond. These were fresh pairings, so reconnecting with a retained bond remains a separate check.

## Sony WH-1000XM4 on the Dell

The integrated Qualcomm adapter on the XPS 13 9370 paired with the WH-1000XM4 under Fedora. BlueZ and PipeWire handled the radio and profile switches throughout. The tests used the same paired headset for playback and capture, with fallback to other devices disabled.

| Source | Result |
| --- | --- |
| Fedora player | The listener heard 12 seconds of **Corgi Meadow** over A2DP at 48 kHz stereo. |
| CorgOS Bark in a KVM guest | Bark decoded **Midnight Microkernel**. The virtual HDA output sent 720,000 stereo frames to Fedora in 15 seconds. The listener heard some choppiness despite zero guest mixer underruns. |
| Fedora hands-free mode | Both streams ran together using mSBC at 16 kHz mono. The listener reported clear playback. The microphone level rose during a 10-second check with no clipped samples. Only level statistics were retained. Capture stopped and the A2DP stereo route returned. |

The microphone check measured levels, not speech intelligibility at the far end of a call. PipeWire exposed a resampled 48 kHz source. The Bluetooth voice link still ran at 16 kHz.

To isolate the stereo issue, play a synthetic 997 Hz tone into QEMU's file backend without a physical output device. Check signal continuity in 10 ms windows, then measure when the host receives each block. In two 15-second runs the interior windows showed no missing signal or phase jump above 0.1 radians. Delivery to the bridge varied by up to 31 ms between reads. A simulated 120 ms buffer absorbed the timing variation after filtering. Repeat on the headset before attributing the choppiness to the bridge.

For future trials, resolve both nodes from the paired device and controller path each time the profile changes. The Sony source used a colon-separated address and the sink used underscores. Reject monitors, ambiguous matches and fallback devices. Open the mic only after consent, limit the capture time, discard raw samples and restore the previous profile on every exit.

## Optional SSH access in test images

Standard builds allow playback from a local login and reserve Bluetooth control and volume changes for the foreground job at the unlocked console. The following creates an opt-in lab build for an isolated machine. The SSH client still has to authenticate as root.

```sh
python3 run.py -a x86_64 --build-only --test-ssh-media
python3 tools/test_ssh_login.py -a x86_64 --test-ssh-media
python3 tools/build_live_media.py -a x86_64 --skip-build --test-ssh-media
```

The lab flag permits SSH root to play audio, change volume and operate Bluetooth controllers. It grants no microphone, camera, display or wireless input authorization. Enabling a keyboard or mouse still requires the local text console. The process server announces `CORGOS_TEST_SSH_MEDIA_ENABLED` on boot. Keep these images out of distribution. Rebuild without the flag and rerun the SSH test before packaging normal images. Reusing a server built with the wrong setting fails the image check.

## Map the radios on every boot

| Host and kernel | Linux index during the trial | USB path | Controller | Observation |
| --- | --- | --- | --- | --- |
| [Dell](xps_9370_bringup.md), `7.3.10-300.fc45.x86_64` | hci0 | 1-7 | Qualcomm `0489:e0a2` | Already soft-blocked with a saved pairing. Left alone. |
| Dell | hci1 | 3-1.1 | Barrot `33fa:0010`, revision 88.91 | 16-byte interrupt IN packets. See the two failure modes below. |
| Dell | hci2 | 3-1.2 | TP-Link UB500 `2357:0604` | RTL8761BU, ROM 1, firmware `dfc6d922` |
| [GPD](gpd_micropc_bringup.md), `7.3.7-300.fc45.x86_64` | hci0 | 1-1 | Barrot `33fa:0010`, revision 88.91 | Two one-byte continuation warnings during initialization |
| GPD | hci1 | 1-4 | Intel `8087:0a2a` | Legacy patch `ibt-hw-37.8.10-fw-22.50.19.14.f.bseq`, patch `0x43` active |
| GPD | hci2 | 1-6 | TP-Link UB500 `2357:0604` | RTL8761BU, ROM 1, firmware `dfc6d922` |

Under BlueZ the two USB dongles on the Dell also paired with one another. The GPD Intel and its own UB500 paired locally. On that first GPD run the four-second disconnect request timed out. The disconnect event arrived later and the final state was clean. Allow time for completion and check both ends. A USB re-enumeration can reuse an HCI index while changing the USB device number.

```sh
uname -r
rpm -q bluez
lsusb
lsusb -t
rfkill list bluetooth
for radio in /sys/class/bluetooth/hci[0-9]*; do
    readlink -f "$radio"
done
sudo journalctl -b -k -o short-monotonic --no-pager |
    grep -E 'Bluetooth: hci|btusb|USB disconnect|new full-speed USB device'
```

Check the path, VID, PID, revision, power, connected devices and existing bonds first. Use an idle lab adapter on each machine. Record its starting state. Keep controller addresses local. Preserve previously paired devices and any radio blocks.

## Collect a driver trace and a Wireshark trace

Run [trace_linux_bluetooth.py](../tools/trace_linux_bluetooth.py) on Linux. The driver mode used Fedora's Python BCC bindings, matching kernel development files, `bpftool`, kernel and module [BTF](https://docs.kernel.org/bpf/btf.html) and traceable functions in tracefs. HCI mode needs Python with `HCI_CHANNEL_MONITOR`. The modes run independently. The GPD had no Python BCC bindings, so we traced the Dell driver and took HCI observations on both machines.

From the source root, replace the index with the radio selected above. Start the collectors before discovery. Wait for both ready messages. Use another terminal for pairing.

```sh
umask 077
out=$(mktemp -d)
index=2
sudo -v
sudo python3 -Bu tools/trace_linux_bluetooth.py driver "$index" --seconds 60 >"$out/driver.log" &
driver=$!
sudo python3 -Bu tools/trace_linux_bluetooth.py hci "$index" --seconds 60 >"$out/hci.btsnoop" &
monitor=$!
wait "$driver"
wait "$monitor"
sort -n "$out/driver.log" >"$out/ordered.log"
tshark -n -r "$out/hci.btsnoop" -T fields -e frame.time_relative \
    -e bthci_cmd.opcode -e bthci_evt.code -e bthci_evt.opcode \
    -e bthci_evt.status -e bthci_evt.le_meta_subevent -e btsmp.opcode \
    -e bthci_evt.encryption_enable -e bthci_evt.reason
```

The eBPF columns give monotonic nanoseconds, adapter index, callback and value. The value is the byte count at `btusb_recv_intr`, `btusb_recv_bulk` and `hci_recv_frame`, a decimal opcode at `hci_cmd_sync_alloc`, or zero for a timing marker. Allocation can precede transmission. Sort across CPUs, check for lost samples and use `journalctl -o short-monotonic` on that same machine to match events. Restart after any USB removal. Align two hosts by the ordered protocol events since their clocks have different origins.

The HCI file contains **reconstructed metadata**. The exporter discards advertising reports, management messages, unrelated data channels and fragmented ACL data. It retains command IDs, selected scan fields, status, connection role, address type, encryption state, disconnect reason and complete SMP message types. It replaces addresses, handles and pairing values with zeros. Ignore decoded zero placeholders. Never replay these records or interpret them as real credentials. Avoid saving unrestricted HCI dumps. Verify the exporter offline with `python3 -B tools/test_trace_linux_bluetooth.py`.

Open the btsnoop file in Wireshark or use TShark as above. Version 4.6.11 decoded the successful repeat into 37 records. A useful [HCI event filter](https://www.wireshark.org/docs/dfref/b/bthci_evt.html) is `bthci_evt.code == 0x3e || bthci_evt.code == 0x08 || bthci_evt.code == 0x05`. HCI timestamps reflect user-space receipt and include scheduling delays. Use eBPF for kernel timing. The monitor cannot measure over-the-air retransmissions.

## Run the comparison

1. Give each endpoint an independent BlueZ `DisplayYesNo` agent. On one machine use two D-Bus connections, giving the initiator its own agent and the incoming request the default agent. A shared agent delivered only one prompt in the first Dell attempt. eBPF recorded two `mgmt_user_confirm_request` calls 47 ms apart. That attempt timed out without approval.
2. Check the peripheral's `Adapter1.Pairable` property and enable it for the trial if needed. Register a temporary LE peripheral advertisement with a fresh test service UUID. On the central set the discovery transport to `le` and filter for that UUID. Match the expected controller identity, address type and advertised service before calling `Device1.Pair`. Reject unexpected requests. Compare both six-digit displays for the same attempt before confirming either end.
3. Verify both `Encryption Change` events with success and encryption enabled. Check `Connected`, `Paired`, `Bonded` and `ServicesResolved` on both BlueZ devices. An accepted command or a matching number alone is insufficient.
4. Stop discovery, unregister the advertisement, disconnect, wait for both events, remove only the test bond on both sides and release both agents. Verify the original power, discoverability, pairability and saved devices. Watch the kernel log for several seconds after disconnect. Reverse the roles for the next run.

In attempt 4 Wireshark recorded Extended Create Connection at 3.811 s, Enhanced Connection Complete at 5.049 s, LE Start Encryption accepted at 5.704 s, Encryption Change at 5.927 s and Disconnection Complete at 9.617 s. Relative to the Dell driver's connection callback, the kernel requested confirmation at +519 ms and reported encryption at +878 ms. Attempt 3 also accepted LE Start Encryption, then disconnected without Encryption Change.

## Two independent Barrot observations

### An extra byte at the USB boundary

The GPD Intel broadcast a non-connectable 128-bit test service UUID, producing 18 bytes of advertising data. On the idle Dell Barrot we temporarily switched from BlueZ to Linux's HCI user channel. We repeated the [CorgOS initialization and legacy scan sequence](../corgos/bluetooth/src/hci.rs) with active scanning, a 30 ms window every 60 ms, duplicate filtering and four seconds per scan. We stopped scanning, read the controller version and returned it to BlueZ. All scan stops and version reads completed. Some scan windows returned no matching report.

| Observation | USB interrupt bytes | HCI event bytes | Additional check |
| --- | ---: | ---: | --- |
| Known legacy advertising report, subevent `0x02` | 33 | 32 | Zero trailer on both matched reports in the final run |
| Read Local Extended Features completion, opcode `0x1004` | 17 | 16 | Zero trailer on both replies during BlueZ reinitialization |

The Dell recorded these two callbacks for the first controlled report, 46 microseconds apart.

```text
985201548988 1 btusb_recv_intr 33
985201594781 1 hci_recv_frame 32
```

Linux also logged `Unexpected continuation: 1 bytes`. In a separate measurement a temporary probe checked only whether the one byte after the declared 16- or 32-byte event was zero. The reusable collector reads lengths and timing only at these receive probes.

[Linux btusb_recv_intr](https://github.com/gregkh/linux/blob/v7.3.10/drivers/bluetooth/btusb_main.c#L1296-L1361) discards a single trailing byte after a complete event. The [CorgOS stream parser](../corgos/bluetooth/src/lib.rs) normally preserves a partial header across transfers. A padding byte retained as the first byte of the next header can stall or misframe the next event. The [controller-specific handling](../corgos/bluetooth/src/control.rs) removes a single zero only after a complete, aligned report or feature reply from `33fa:0010`. See the [fragment, concatenation and scan-stop tests](../corgos/bluetooth/src/control/tests.rs). Retest on CorgOS with the beacon and then check the next command, scan stop and a fresh scan.

### Extended scan timeout after disconnect

Twice the Dell Barrot stopped responding to `0x2041` with PHY mask `0x05` (LE 1M and LE Coded). The second time followed successful pairing. Linux submitted the command at 600.216 s, logged timeout at 602.250 s, saw a USB disconnect at 603.232 s and enumerated the same port at 603.841 s. In a separate four-second test, `0x2041` with only LE 1M selected returned successfully and produced five extended report events. The [upstream Barrot workaround](https://github.com/torvalds/linux/commit/e11fc52c7a728fabf130adcb8f87d002b5273477) excludes LE Coded on this device. The original CorgOS trial used legacy `0x200b` and `0x200c`, so this Linux timeout cannot by itself explain the earlier CorgOS stall.

## Repeated version reads

On 29 December the Dell rebooted into Fedora with all three radios unblocked. The integrated adapter retained its existing pairing. Only the two idle external adapters were used for these tests.

In a CorgOS guest at `a17783f` the first Barrot probe received a 14-byte Read Local Version Information reply. The second probe timed out after four seconds. USB transfer headers showed the original reads had been cancelled more than a second before the new command. All three endpoint clears and the three-byte control transfer completed. The new interrupt read remained pending until cancellation.

To separate guest behavior from the physical adapter, claim interface 0 on an idle lab dongle in Linux with libusb. Use a single claim for all trials. Send opcode `0x1001` with no parameters, read endpoint `0x81` with a 950 ms timeout and match the completion, status and controller version. Repeat six times per condition, allowing 20 ms after setup. Release the interface and check that BlueZ regained ownership and its original settings.

| Before each command | Barrot 33fa:0010 | UB500 2357:0604 |
| --- | ---: | ---: |
| Leave the endpoint alone | 6/6 | 6/6 |
| Clear interrupt IN halt | 3/6 | 6/6 |
| Set halt, then clear it | 3/6 | Untested |
| Select interface 0 alternate 0, then clear halt | 3/6 | Untested |

The Barrot missed alternate replies after a clear. This isolates a trigger for the repeated-probe timeout. A mismatch between host and device data toggles would explain the pattern. The trace contained no wire packet identifiers, so the exact mechanism remains unconfirmed. The [USB driver](bluetooth_usb.md) preserves the stopped rings on a clean release of this dedicated device.

## CorgOS on the Dell

Fedora hosted a temporary x86-64-v3 CorgOS guest under KVM with an emulated xHCI controller and the two real USB dongles. The UB500 already had firmware `dfc6d922`. The test used `attach` on warm controllers. Cold firmware loading and native xHCI behavior need separate tests.

At `a17783f` the Barrot discovered a controlled GPD beacon in one scan and missed it in a later window. With the two Dell dongles, discovery also varied. Using the known guest addresses and types directly, the Barrot as central and UB500 as peripheral completed Numeric Comparison and authenticated on both ends. Each side read handle 3 three times, then repeated the reads after disconnect, reconnect and encryption with the retained bond. All 12 reads returned `CorgOS`. The longest command acknowledgment took 15 ms. In a separate boot with roles reversed the UB500 returned to Ready with `ConnectCancelled`. Both controllers responded to further commands. The guest discarded its test bonds and Fedora reclaimed both devices.

### Retest with stopped rings

The same setup with the [endpoint fix](../corgos/user/servers/src/bin/xhcid/bluetooth.rs) passed six consecutive Barrot probes. In a second boot, 260 consecutive probes crossed the guest transfer-ring wrap. Each run then attached, stopped a timed scan, cancelled another, finished a third, detached, probed and repeated the attach and scan sequence. Both runs passed, including the two extra probes. Maximum probe wait was 6 ms and maximum command acknowledgment was 16 ms. Both daemons retained their original restart counts and memory accounting balanced. Fedora regained both adapters with their original flags.

With the Barrot initiating, the two dongles repeated the 12 authenticated reads including reconnect. With the UB500 initiating, a direct connection timed out both on a fresh boot and after the successful round. In both cases `btctl result` showed `Timeout` and the last event was `ConnectCancelled` after ten seconds. The Barrot still reported Advertising. The UB500 saw seven devices in a separate six-second scan and missed the Barrot. With the UB500 returned to BlueZ, a name-filtered LE scan also missed the guest Barrot. The controller already acknowledged each advertising command. An independent receiver was needed to tell whether the advertisement reached the air.

### Advertising command comparison

Both Dell radios reported Advertising in the same CorgOS guest. A name-filtered BlueZ scan on the GPD Intel saw the UB500 at −67 dBm and missed the Barrot during the 15-second window. When Fedora advertised a non-connectable local name on the same Barrot, the GPD received it at −65 dBm.

We then claimed the idle Barrot through libusb on Fedora and repeated the CorgOS initialization sequence. Each six-second trial began with HCI Reset, used a distinct suffix on the local name to distinguish cached reports, and ended with advertising disabled. The GPD scanned continuously within each group. Each command completed successfully.

| HCI setup on Dell Barrot | GPD Intel observation |
| --- | --- |
| Six legacy trials varying public or static random address, explicit empty scan response, and connectability | 0/6 names |
| Legacy public connectable control | Missed |
| Extended commands, public connectable | Seen at −65 dBm |
| Extended commands, static random connectable | Seen at −71 dBm |
| Extended commands, static random non-connectable | Seen at −71 dBm |
| Extended commands, public connectable with empty scan response | Seen at −65 dBm |
| Repeated legacy public connectable control | Missed |

The connectable cases all requested legacy `ADV_IND` with a 100–150 ms interval on all three advertising channels. Extended HCI commands can still produce this legacy packet. Compare [Linux advertising setup](https://github.com/gregkh/linux/blob/v7.3.10/net/bluetooth/hci_sync.c#L1485-L1625) and the [CorgOS implementation](../corgos/bluetooth/src/peripheral.rs). The observations identify a working setup for this revision. They do not establish what the firmware did internally.

### Delayed Disconnection Complete

The extended commands allowed the two Dell dongles to discover each other, pair in both directions and resume encryption after reconnect. A separate timeout then appeared after the last encrypted read. When the Barrot was central, the UB500 received a remote disconnect (`0x13`) within 100 ms. The local command had been acknowledged, but CorgOS reset the Barrot two seconds later while still waiting for Disconnection Complete. With the UB500 initiating, eight consecutive pairings, eight reconnects and 96 reads completed without this reset.

A diagnostic guest retained the two-second command watchdog and allowed five seconds after a successful Disconnect status. Twelve alternating pairings, twelve reconnects and 144 encrypted reads completed. In two of the 24 disconnects the local controller reported connection timeout (`0x08`) after 3,968 and 4,013 ms, measured through the console. The other side had already reported `0x13`. The maximum command acknowledgment was 17 ms and neither daemon restarted.

These measurements explain the premature host reset. The delay is consistent with the four-second supervision timeout. The experiment did not capture link-layer acknowledgments, so the cause of the controller delay is still open. The [driver deadline](bluetooth_usb.md#specification-and-model-coverage) now follows the actual connection parameters.

### Verification with the negotiated timeout

The Dell built and ran the updated host on Fedora in x86-64-v3 and AArch64 software-controller guests. The physical tests used the x86-64 guest and the same two external dongles.

| Run | New pairings | Encrypted reconnects | Verified reads | Disconnects |
| --- | ---: | ---: | ---: | ---: |
| Alternate central every round, use both known addresses | 12 | 12 | 144 | 24 |
| Discover before connecting, one round per direction | 2 | 2 | 24 | 4 |

Both radios returned to Ready after each disconnect. The stress run included one 4,008 ms termination with local reason `0x08`. The longest command acknowledgment in that run was 16 ms. Memory accounting balanced, neither daemon restarted and both controllers returned to Fedora idle and unpaired. The measurements cover one physical pair on one laptop. See the [remaining release checks](bluetooth_plan.md#release-criteria-for-030).

## Follow the kernel path

The links use upstream Linux 7.3.10 as a reference for the Fedora build.

- [Scan setup](https://github.com/gregkh/linux/blob/v7.3.10/net/bluetooth/hci_sync.c#L3431-L3565) and [connection initiation](https://github.com/gregkh/linux/blob/v7.3.10/net/bluetooth/hci_sync.c#L7322-L7485). The initiator stopped active discovery, passively scanned for the peer, stopped scanning again and initiated. The GPD Intel used `0x200d`, the Dell UB500 used `0x2043`. Both received enhanced completion `0x3e/0x0a`. Compare the enabled event masks before changing CorgOS.
- [Enhanced completion](https://github.com/gregkh/linux/blob/v7.3.10/net/bluetooth/hci_event.c#L6122), [confirmation](https://github.com/gregkh/linux/blob/v7.3.10/net/bluetooth/mgmt.c#L10577), [encryption](https://github.com/gregkh/linux/blob/v7.3.10/net/bluetooth/hci_event.c#L3729) and [disconnect](https://github.com/gregkh/linux/blob/v7.3.10/net/bluetooth/hci_event.c#L3519) are distinct milestones.
- [Intel legacy patching](https://github.com/gregkh/linux/blob/v7.3.10/drivers/bluetooth/btintel.c#L1690-L1809) covers the GPD. The [X1](x1_carbon_gen6_bringup.md) has `8087:0a2b` and requires a separate cold-start trace. [btintel_recv_event](https://github.com/gregkh/linux/blob/v7.3.10/drivers/bluetooth/btintel.c#L4063-L4125) can consume vendor download and boot events before they reach HCI monitoring. Check the timing and result status at the Intel callbacks if the monitor shows a gap. The X1 did not boot Linux in this trial.
