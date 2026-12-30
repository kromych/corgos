# Bluetooth and nearby file sharing on CorgOS

## Software validation for 0.3.0

The Low Energy central and peripheral roles run in `bluetoothd`. The host has a private [USB transport](bluetooth_usb.md) and starts detached. No controller is claimed and no scan starts at boot.

Sign in with your regular account at the active, unlocked CorgOS console. Run `btctl` and `lsbth -v` in the foreground without `sudo`. Keep all three standard streams connected to the console. Background jobs, redirected commands, tmux and SSH cannot control Bluetooth on a standard build. Plain `lsbth` reads the USB inventory, and `btctl selftest` runs locally without contacting the daemon.

Run both software checks and inspect the initial status.

```sh
btctl selftest
btctl daemon-selftest
btctl status
btctl controllers
```

The last command lists compatible USB HCI controllers, including built-in USB radios and standard dongles. It reads the active USB configuration already recorded by the driver. It does not send an HCI command, reset a controller or start a scan. An empty list is normal in the software-only guests. See [USB controller selection](bluetooth_usb.md#selecting-a-controller) for the device IDs and attachment rules.

The second test goes through the production control endpoint. On a development host, run the tests on both QEMU architectures and check USB rings separately. The guest test covers foreground access, redirected and background requests, and cleanup after a failed input grant. See the [remote hardware matrix](bluetooth_pairing.md#concurrent-lab-checks) for the test-only `--test-ssh-media` build option.

```sh
cargo test --release --frozen -p corgos_bluetooth
cargo test --release --frozen -p corgos_formal bluetooth -- --nocapture
python3 tools/test_bluetooth.py --daemon
cargo test --release --frozen -p corgos_usb --test host_usb_tests bluetooth_transport
python3 tools/test_wifi_firmware.py
```

The software controller exercises HCI setup, advertising, cancellation, 100 reconnects, ACL flow control, L2CAP reassembly and ATT/GATT discovery, reads and notifications. USB tests simulate device removal and ring ownership. An active controller fault triggers a bounded reset when the command channel is usable. If that reset cannot be confirmed, status reports the uncertainty. A daemon crash can leave the physical radio state unknown even after the USB lease expires.

The [firmware files](../vendor/Readme.md#usb-bluetooth-firmware) are packaged for offline use. The [pairing test](bluetooth_pairing.md) supports Numeric Comparison and one in-memory bond per radio. The [desktop input path](bluetooth_pairing.md#desktop-input) requires local consent for the current login. Simulated reports exercise the software path. Hardware trials qualify each controller revision and input device separately. Bonds expire on detach.

## Release criteria for 0.3.0

The Bluetooth requirements cover the LE host, firmware, USB transport, desktop input and [Bluetooth audio](bluetooth_calls.md#validation-gates). Keep the release open until the following tests pass on the candidate build.

- Run the [specification checks and bounded models](bluetooth_usb.md#specification-and-model-coverage) and both guest architectures. Record the commit, controller revision and observed failure for every retest. Use the [Linux comparison](bluetooth_linux.md) to distinguish reproducible controller behavior from host errors.
- Repeat the [six-radio trial](bluetooth_usb.md#first-six-radio-trial) on the Dell and X1. Identify the three controllers on each machine before mapping the 15 pairs. Exercise both roles, cold and warm initialization, scan, stop, compare, encrypted read, reconnect and detach. Require a confirmed operational version from the X1 Intel controller. Retest the Barrot trailing byte and the separate extended scan failure independently. Use an x86-64-v2 build on the GPD for additional coverage.
- With an adapter busy or unplugged, check progress on the other radios, storage and wired input. Compare fixed Wi-Fi workloads with Bluetooth idle, scanning and connected on 2.4 and 5 GHz. Record packet loss, throughput, worst and p95 command times, maximum daemon turn, retries, timeouts and outstanding leases. Investigate every unexplained stall and verify return to baseline after repeated detach.
- Qualify the [keyboard and mouse](bluetooth_pairing.md#desktop-input) individually. Record transport, association method, report map and release behavior on lock, unplug and logout. Today's path accepts one locally approved HID over GATT peer using Numeric Comparison. Report a device requiring Passkey Entry, Just Works or Classic HID as unsupported until its path is implemented and tested. Keep the wired console available for consent.

## Roadmap

[0.3.0](https://github.com/kromych/corgos/milestone/2) includes internal disk installation, Intel 8265 Wi-Fi on both boot slots and [PawPost](https://github.com/kromych/corgos/pull/89) for desktop and terminal mail alongside [Bark stereo playback and Howl microphone recording](bluetooth_calls.md) over Bluetooth. Mail already has a separate implementation on the main branch. Its acceptance test sends, receives, saves and replies with binary attachments in both interfaces. Keep provider greeting checks separate from authenticated account tests.

Qualify Snout video calls after headset playback and recording work independently. Keep native AirDrop as a separate feasibility decision. Two CorgOS machines can transfer files over a shared LAN without Bluetooth.

## What the machines already have

| Machine | Observed Bluetooth USB ID | Separate Wi-Fi function | First check |
| --- | --- | --- | --- |
| [ThinkPad X1 Carbon Gen 6](x1_carbon_gen6_bringup.md) | `8087:0a2b` | Intel 8265 | Compare controller identity and readiness on a cold start and a warm reboot. Keep the live USB and a wired keyboard working. |
| [Dell XPS 13 9370](xps_9370_bringup.md) | `0489:e0a2`, port 7 in the recorded topology | Qualcomm QCA6174 | Record controller revision and firmware requirements independently of the Wi-Fi card. Test 2.4 and 5 GHz Wi-Fi while Bluetooth is active. |
| [GPD MicroPC](gpd_micropc_bringup.md) | `8087:0a2a` | Intel 7265 | Use the x86-64-v2 build. Check the legacy Intel firmware path independently of the X1. |

The [USB descriptor parser](../corgos/usb/src/descriptors.rs) recognizes the Bluetooth class. The [xHCI driver](../corgos/usb/src/xhci_hcd.rs) already handles control, interrupt, bulk and video isochronous input. The [Bluetooth firmware](../vendor/Readme.md#usb-bluetooth-firmware) ships separately from the Wi-Fi files. The current host supports standard Low Energy initialization and GATT, with software-only tests for HID reports. Firmware loading, pairing and physical input still need device-by-device qualification. Enumeration alone cannot tell us if a controller needs a firmware download. Start with a standard USB adapter that works from cold boot without a vendor loader if both built-in parts need patches.

## Delivery sequence

Estimates are incremental engineer-weeks for one engineer familiar with CorgOS. Steps 1–4 retain the original planning estimates. For current hardware results, see the [CorgOS trial](bluetooth_usb.md#first-six-radio-trial) and [Linux comparison](bluetooth_linux.md). The audio estimates start after the base host is qualified.

| Step | Effort | Deliverable and exit test |
| --- | ---: | --- |
| 1. Inventory and host library trial | 1–2 | Record interfaces, alternate settings, endpoints and HCI version on both laptops. Replay standard controller events on both CPU architectures. Evaluate [TrouBLE](https://github.com/embassy-rs/trouble) and its HCI interfaces for an offline, bounded build, pairing support, license and integration with the CorgOS event loop. Decide to adopt or re-estimate before building a stack. |
| 2. USB transport and discovery | 2–4 | Reset and read controller capabilities. Observe a known LE peripheral during a user-initiated, time-limited scan. Stop the scan, unplug and reconnect without blocking storage, networking or the existing keyboard. |
| 3. Connections and pairing | 4–6 | Support one LE central connection, L2CAP, ATT/GATT discovery, notifications, safe pairing and explicit bond removal. Test a known battery service, cancellation, wrong code, timeouts, reconnect and forget. |
| 4. Mouse, keyboard and desktop | 3–5 | Support [HID over GATT](https://www.bluetooth.com/specifications/specs/hid-over-gatt-profile/) report maps, notifications, modifiers and key release. Authorize input at the physical text console, then type and move the pointer on the desktop. Disconnect while holding a modifier and confirm no stuck key or button. |
| 5. Classic host | 3–5 | Establish BR/EDR links, dynamic L2CAP and SDP. Share this work between the two profiles. |
| 6. Bark | 3–5 | Stream mixed stereo audio over A2DP with SBC. Verify pause, mute, clock drift and removal. |
| 7. Howl and shared audio routing | 8–14 | Establish HFP audio outside a call. Record private WAV and MP3 notes with explicit console approval. Qualify switching and teardown on a named headset. |
| 8. Follow-ups | Re-estimate after 0.3.0 | Verify a two-way Snout call with camera and headset. Allow 2–4 additional weeks for wideband mSBC. |

Steps 5–7 sum to the [audio estimate](bluetooth_calls.md#work-sequence-and-estimates). Budget **1–4 additional weeks per controller family** if a documented, redistributable firmware loader is required. Pause that hardware target if the required material is unavailable. Defer LE Audio, multipoint, file transfer profiles and pre-login wireless input until after the first supported devices.

## Ownership and failure handling

- Keep endpoint configuration and DMA in [xhcid](../corgos/user/servers/src/bin/xhcid.rs). For the [legacy USB HCI transport](https://www.bluetooth.com/wp-content/uploads/Files/Specification/HTML/Core_v7.0/out/en/host-controller-interface/usbtransport-layer-hci-usb--specification.html), use control for commands, interrupt IN for events, bulk IN/OUT for ACL data, and separate isochronous endpoints for synchronous voice. The camera input path alone cannot send headset audio. Match by interface and alternate setting. Never bind an unrelated function of a composite device.
- Give a proposed `bluetoothd` access to that transport only. Keep host state machines in a testable library. Bound queues, respect controller credits, reject stale completions after removal and cancel outstanding work on restart. Return explicit busy, timeout and disconnected results. A slow client must not stall USB service. Start with one adapter and one connection.
- Offer scan, pair, connected devices, disconnect and forget through a small client and desktop settings. The CLI covers these operations. Desktop controls remain future work. Keep advertising and discovery off by default. Show local confirmation with the device name and pairing method. Require authenticated pairing for keyboards. Wireless input must not approve its own pairing or a physical microphone challenge. Use session-only bonds on live media and protect persistent bonds separately from logs and diagnostics.
- Reuse [HID decoding](../corgos/usb/src/hid.rs) where report formats agree. Feed approved devices into the input service with source attribution and a disconnect event. Feed one mixed PCM stream from [audiod](../corgos/user/servers/src/bin/audiod.rs) to a bounded audio worker. Preserve the foreground playback and microphone rules. Switch between stereo and headset-call modes explicitly. Never send private audio to the speakers after an unexpected disconnect.
- Test truncated and fragmented events, zero credits, delayed completion, radio disable, sleep or restart where available, and 100 unplug/reconnect cycles with synthetic transcripts. On each laptop measure input latency, lost reports, audio underruns, idle CPU and Wi-Fi throughput before and during a 30-minute run. Record the cold-boot result, firmware identity and unsupported profiles for each device. Keep a wired recovery path.

## Can it support AirDrop?

**Possibly, with a separate Wi-Fi and interoperability effort.** [Apple’s AirDrop architecture](https://support.apple.com/guide/security/airdrop-security-sec2261183f4/web) uses BLE for discovery, Apple peer-to-peer Wi-Fi for the local data path and TLS for the transfer. Contacts Only also relies on Apple identity services. [Google has demonstrated cross-platform transfers](https://blog.google/products-and-platforms/platforms/android/quick-share-airdrop/). [Apple’s networking guidance](https://developer.apple.com/documentation/technotes/tn3151-choosing-the-right-networking-api) says its peer-to-peer Wi-Fi wire protocol is undocumented for third-party use. [Wi-Fi Aware](https://developer.apple.com/documentation/wifiaware/connecting-paired-devices) can support paired apps, but does not by itself provide compatibility with the AirDrop share sheet.

Spend **1–2 weeks on feasibility** independently of the Bluetooth roadmap.

1. Identify a documented or reusable implementation with compatible distribution terms for each required layer. Check whether the Wi-Fi hardware, firmware and drivers can maintain the necessary peer link and timing while preserving the current association. The current [network build](../corgos/net/Cargo.toml) enables IPv4, and [mDNS](../corgos/net/src/mdns.rs) handles local address records. Determine requirements for link-local IPv6, interface scoping and DNS service discovery before estimating the port.
2. Define the compatibility matrix with a current iPhone and Mac, sending and receiving a disposable file. Record OS versions, user prompts, cancellation, discovery expiry and [AirDrop code requirements](https://support.apple.com/en-us/119857). Respect the receiver's visibility setting and every confirmation. Treat Contacts Only as unsupported until a supported identity integration exists.
3. Proceed to a native prototype only with a usable peer-link implementation and a supported path through the transfer and consent flows. Require a transfer in each direction using stock Apple UI, no companion app, no access point and matching file hashes before claiming compatibility. If the radio or protocol is unavailable, document the blocker and stop that track. The investigation estimate does not cover a native port.

**Independent fallback, 2–4 weeks.** For two CorgOS machines, begin with an explicit LAN address and the existing pinned TLS approach in [Snout](snout.md#direct-voice-calls), with separate service identity and protocol. Show sender, filename and size, ask for acceptance, enforce a size limit, transfer in bounded chunks to a private temporary file and verify before publishing without overwrite. Test rejection, cancellation, disk full and connection loss. Add service discovery later. A compatible mobile companion would be a separate project. Label this feature LAN sharing.
