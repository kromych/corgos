# USB Bluetooth HCI transport

The [xHCI server](../corgos/user/servers/src/bin/xhcid.rs) records the active configuration during normal USB enumeration. Bluetooth stays idle until host root requests attachment through the [private endpoint](../corgos/abi/src/bt_usb.rs). A missing or ambiguous match leaves the hardware alone.

## Selecting a controller

Run `sudo btctl controllers` to list compatible built-in radios and external USB dongles. The command reads a snapshot of up to 96 compatible interfaces and reports truncation. Each line includes a decimal ID, hexadecimal VID:PID, bus, slot and dotted port path. An attached controller is marked. The separate `btctl devices` command shows nearby LE devices after a scan.

For a unique match, use `sudo btctl attach VID PID`. If two controllers have the same VID and PID, use `sudo btctl attach VID PID ID` with the current decimal ID from the listing. An ID selects only that enumerated device and must match both hexadecimal values. A replacement in the same slot gets a new ID. Run the listing again after unplugging, rebooting or restarting the USB service.

Attachment initializes the selected controller, including a standard HCI Reset. Check `sudo btctl status` for Ready before starting a scan. Stop scans with `sudo btctl cancel` and disconnect active links with `sudo btctl disconnect` before `sudo btctl detach`. Detach releases the lease and preserves the device ID while plugged in. A lost controller never triggers automatic selection of another one.

Matching uses interface descriptors and endpoints, independent of vendor. The listing confirms the USB transport only. A device may still need firmware or lack Low Energy central support.

## Compatible interfaces

The [interface matcher](../corgos/usb/src/bt_hci.rs) supports the [legacy USB HCI transport](https://www.bluetooth.com/wp-content/uploads/Files/Specification/HTML/Core_v7.0/out/en/host-controller-interface/usbtransport-layer-hci-usb--specification.html) at full or high speed. It requires alternate setting zero, class `e0/01/01`, a valid control endpoint, interrupt IN for events and a bulk pair for ACL. Commands target the device on a single-function controller and the Bluetooth interface on a composite. The driver leaves other alternate settings alone. It excludes devices already serving as hubs, disks, network adapters or cameras. It does not enable SCO audio, bulk serialization or vendor firmware commands.

## Ownership and recovery

The [driver](../corgos/user/servers/src/bin/xhcid/bluetooth.rs) permits three simultaneous Bluetooth leases per xHCI host, with at most one lease per USB slot. `bluetoothd` maintains three independent sessions. Choose a slot with `sudo btctl -a 2 attach VID PID ID`. Use the same slot on every subsequent command. Slots 1 through 3 are available, with slot 1 as the default. The USB enumeration ID identifies a physical controller. The slot identifies its service session. `sudo btctl -a 2 stats` reports retries, command latency and the longest scheduling delay. A generation identifies each lease across all buses, even if two buses use the same slot number. Every service pass collects completions for all active leases and waits until the earliest deadline.

Each lease uses three transfer rings and one private DMA page. The host passes one regular shared page per transfer. The driver copies one complete outbound command or ACL packet, or returns one inbound fragment with its kind and byte count. USB carries no H4 prefix. Reassembly and HCI command credits belong to the host.

Each pipe permits one outstanding transfer. An unread fragment holds its buffer. When both inputs are ready, reads alternate between them. An empty read returns `EAGAIN`. A busy output or a close racing command completion returns `EBUSY` and can be retried. The driver services at most one Bluetooth request per pass alongside storage, input and networking.

Unplug, a one-second write timeout or 30 seconds without a host request invalidate the affected attachment generation. An expired generation cannot consume data after reattachment. The driver reuses DMA only after a matching successful endpoint drop or slot disable. If the controller cannot confirm release, the quarantined slot counts against the limit and its buffers stay reserved until the slot is disabled. Other leases remain independent.

## Offline validation

```sh
cargo test --release --frozen -p corgos_abi bt_usb
cargo test --release --frozen -p corgos_usb --test host_usb_tests bluetooth_transport
cargo test --release --frozen -p corgos_usb bt_firmware
python3 tools/test_wifi_firmware.py
```

The [simulation](../corgos/usb/tests/host_xhcid/bluetooth.rs) runs the driver dispatcher and xHCI rings with synthetic Intel, Qualcomm and generic dongle descriptors, simulated completions and a test clock. It checks mixed and duplicate devices, incompatible interfaces, stale IDs, short and delayed transfers, busy pipes, ring wrap, timeout, failure to release DMA, sibling endpoints and 100 unplug and reattach cycles.

The [three-controller tests](../corgos/usb/tests/host_xhcid/bluetooth_multiple.rs) model the X1 with one bus and the Dell with two. They check simultaneous transfers, unplug and timeout isolation, stale generations and resource limits. Hardware descriptors, controller revisions and radio operation still need confirmation. The [vendored firmware](../vendor/Readme.md#usb-bluetooth-firmware) is available offline for that work.
