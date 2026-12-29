# Bluetooth bring-up with a Linux reference

On 29 December 2026 the Dell XPS 9370 and GPD MicroPC paired over Bluetooth LE in both directions under Fedora 45 with BlueZ 5.88. **Three of four cross-laptop attempts completed.** These results establish a Linux comparison for the [CorgOS hardware trial](bluetooth_usb.md#first-six-radio-trial). CorgOS still needs a physical retest.

| Attempt | Central | Peripheral | Outcome |
| --- | --- | --- | --- |
| 1 | Dell UB500 | GPD Intel | Both confirmed, encrypted, bonded and resolved services |
| 2 | GPD Intel | Dell UB500 | Same result with roles reversed |
| 3 | Dell UB500 | GPD Intel | Both confirmed, then the GPD disconnected with reason `0x3d` and the Dell with `0x08` before encryption completed |
| 4 | Dell UB500 | GPD Intel | Both confirmed, encrypted, bonded and resolved services |

The [Bluetooth controller error table](https://www.bluetooth.com/wp-content/uploads/Files/Specification/HTML/Core-54/out/en/architecture%2C-mixing%2C-and-conventions/controller-error-codes.html) identifies `0x3d` as a message integrity check failure and `0x08` as a connection timeout. The recordings do not establish the cause. Each trial removed its test bond. These were fresh pairings, so reconnecting with a retained bond remains a separate check.

## Map the radios on every boot

| Host and kernel | Linux index during the trial | USB path | Controller | Observation |
| --- | --- | --- | --- | --- |
| [Dell](xps_9370_bringup.md), `7.3.10-300.fc45.x86_64` | hci0 | 1-7 | Qualcomm `0489:e0a2` | Already soft-blocked with a saved pairing. Left alone. |
| Dell | hci1 | 3-1.1 | Barrot `33fa:0010`, revision 88.91 | 16-byte interrupt IN packets. See the two failure modes below. |
| Dell | hci2 | 3-1.2 | TP-Link UB500 `2357:0604` | RTL8761BU, ROM 1, firmware `dfc6d922` |
| [GPD](gpd_micropc_bringup.md), `7.3.7-300.fc45.x86_64` | hci0 | 1-1 | Barrot `33fa:0010`, revision 88.91 | Two one-byte continuation warnings during initialization |
| GPD | hci1 | 1-4 | Intel `8087:0a2a` | Legacy patch `ibt-hw-37.8.10-fw-22.50.19.14.f.bseq`, patch `0x43` active |
| GPD | hci2 | 1-6 | TP-Link UB500 `2357:0604` | RTL8761BU, ROM 1, firmware `dfc6d922` |

The two USB dongles on the Dell also paired with one another. The GPD Intel and its own UB500 paired locally. On that first GPD run the four-second disconnect request timed out. The disconnect event arrived later and the final state was clean. Allow time for completion and check both ends. A USB re-enumeration can reuse an HCI index while changing the USB device number.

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

Twice the Dell Barrot stopped responding to `0x2041` with PHY mask `0x05` (LE 1M and LE Coded). The second time followed successful pairing. Linux submitted the command at 600.216 s, logged timeout at 602.250 s, saw a USB disconnect at 603.232 s and enumerated the same port at 603.841 s. In a separate four-second test, `0x2041` with only LE 1M selected returned successfully and produced five extended report events. The [upstream Barrot workaround](https://github.com/torvalds/linux/commit/e11fc52c7a728fabf130adcb8f87d002b5273477) excludes LE Coded on this device. CorgOS currently issues legacy `0x200b` and `0x200c`, so this Linux timeout cannot by itself explain the earlier CorgOS stall.

## Follow the kernel path

The links use upstream Linux 7.3.10 as a reference for the Fedora build.

- [Scan setup](https://github.com/gregkh/linux/blob/v7.3.10/net/bluetooth/hci_sync.c#L3431-L3565) and [connection initiation](https://github.com/gregkh/linux/blob/v7.3.10/net/bluetooth/hci_sync.c#L7322-L7485). The initiator stopped active discovery, passively scanned for the peer, stopped scanning again and initiated. The GPD Intel used `0x200d`, the Dell UB500 used `0x2043`. Both received enhanced completion `0x3e/0x0a`. Compare the enabled event masks before changing CorgOS.
- [Enhanced completion](https://github.com/gregkh/linux/blob/v7.3.10/net/bluetooth/hci_event.c#L6122), [confirmation](https://github.com/gregkh/linux/blob/v7.3.10/net/bluetooth/mgmt.c#L10577), [encryption](https://github.com/gregkh/linux/blob/v7.3.10/net/bluetooth/hci_event.c#L3729) and [disconnect](https://github.com/gregkh/linux/blob/v7.3.10/net/bluetooth/hci_event.c#L3519) are distinct milestones.
- [Intel legacy patching](https://github.com/gregkh/linux/blob/v7.3.10/drivers/bluetooth/btintel.c#L1690-L1809) covers the GPD. The [X1](x1_carbon_gen6_bringup.md) has `8087:0a2b` and requires a separate cold-start trace. [btintel_recv_event](https://github.com/gregkh/linux/blob/v7.3.10/drivers/bluetooth/btintel.c#L4063-L4125) can consume vendor download and boot events before they reach HCI monitoring. Check the timing and result status at the Intel callbacks if the monitor shows a gap. The X1 did not boot Linux in this trial.
