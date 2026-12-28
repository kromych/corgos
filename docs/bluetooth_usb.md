# USB Bluetooth HCI transport

The [xHCI server](../corgos/user/servers/src/bin/xhcid.rs) records the active configuration during normal USB enumeration. Bluetooth stays idle until the host service explicitly requests a vendor and product ID on its [private endpoint](../corgos/abi/src/bt_usb.rs). Only one matching controller can be attached. A missing or ambiguous match leaves the hardware alone.

The [interface matcher](../corgos/usb/src/bt_hci.rs) supports the [legacy USB HCI transport](https://www.bluetooth.com/wp-content/uploads/Files/Specification/HTML/Core_v7.0/out/en/host-controller-interface/usbtransport-layer-hci-usb--specification.html) at full or high speed. It requires alternate setting zero, class `e0/01/01`, a valid control endpoint, interrupt IN for events and a bulk pair for ACL. Commands target the device on a single-function controller and the Bluetooth interface on a composite. The driver leaves other alternate settings alone. It excludes devices already serving as hubs, disks, network adapters or cameras. It does not enable SCO audio, bulk serialization or vendor firmware commands.

## Ownership and recovery

The [driver](../corgos/user/servers/src/bin/xhcid/bluetooth.rs) owns three transfer rings and one private DMA page. The host passes one regular shared page per transfer. The driver copies one complete outbound command or ACL packet, or returns one inbound fragment with its kind and byte count. USB carries no H4 prefix. Reassembly and HCI command credits belong to the host.

Each pipe permits one outstanding transfer. An unread fragment holds its buffer. When both inputs are ready, reads alternate between them. An empty read returns `EAGAIN`. A busy output or a close racing command completion returns `EBUSY` and can be retried. The driver services at most one Bluetooth request per pass alongside storage, input and networking.

Unplug, a one-second write timeout or 30 seconds without a host request invalidate the attachment generation. An expired generation cannot consume data after reattachment. The driver reuses DMA only after a matching successful endpoint drop or slot disable. If the controller cannot confirm release, the buffers stay reserved until the slot is disabled.

## Offline validation

```sh
cargo test --release --frozen -p corgos_abi bt_usb
cargo test --release --frozen -p corgos_usb --test host_usb_tests bluetooth_transport
cargo test --release --frozen -p corgos_usb bt_firmware
python3 tools/test_wifi_firmware.py
```

The [simulation](../corgos/usb/tests/host_xhcid/bluetooth.rs) runs the driver dispatcher and xHCI rings with synthetic Intel and Qualcomm descriptor layouts, simulated completions and a test clock. It checks short and delayed transfers, busy pipes, ring wrap, timeout, failure to release DMA, sibling endpoints and 100 unplug and reattach cycles. The fixtures use the observed USB IDs. Hardware descriptors, controller revisions and radio operation still need confirmation. The [vendored firmware](../vendor/Readme.md#usb-bluetooth-firmware) is available offline for that work.
