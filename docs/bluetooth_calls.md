# Bluetooth audio for Bark, Howl and Snout

**Release target 0.3.0.** Qualify the [0.3.0 host and USB transport](bluetooth_plan.md#release-criteria-for-030) first. The audio goals are stereo playback in Bark and private voice notes in Howl. These are planned features. The current physical audio path is HDA.

The [WH-1000XM4 trial](bluetooth_linux.md#sony-wh-1000xm4-on-the-dell) used Fedora for the Bluetooth link. In software, the [SDP client](../corgos/bluetooth/src/sdp.rs) resolves Audio Sink and Hands-Free services. A [two-channel test](../corgos/bluetooth/src/classic/tests/stream.rs) negotiates AVDTP, sends an encoded SBC frame over a separate media channel and closes both channels. To check the encoder against an independent decoder, install FFmpeg and run the following from the repository root.

```sh
cargo test --frozen -p corgos_bluetooth --lib
cargo test --frozen -p corgos_bluetooth --test sbc_interop -- --ignored --nocapture
```

The decoder check uses synthetic input at 44.1 and 48 kHz in mono, stereo and joint stereo. Measure delay, gain and correlation per channel. These tests leave the physical radio and microphone closed. Native Classic link setup, routing, voice transport and physical headset qualification remain open.

## Which profile comes first?

1. **Bark playback.** Build the shared Classic host (BR/EDR) and an [A2DP Source with SBC](https://www.bluetooth.com/wp-content/uploads/Files/Specification/HTML/a2dp_v1-4-1_1752513648/A2DP_v1.4.1/out/en/index-en.html) (§§4.2.1, 4.3). Discover the Audio Sink with SDP. Negotiate capabilities, codec parameters and media MTU over AVDTP. Pace timestamped packets over L2CAP, bound queue age and handle suspend, resume, close and abort. The mixer supplies one stereo stream for the selected headphones, including audio from other applications. Playback alone must leave capture closed.
2. **Howl recording.** Implement the [Hands-Free Profile 1.10](https://www.bluetooth.com/specifications/specs/hands-free-profile-1-10/) Audio Gateway role. The headset takes the Hands-Free role. Section 4.11, page 43, permits a synchronous audio connection outside a phone call. Test that capability on each headset. Keep the call indicators truthful. Use this path for microphone input and send silence in the reverse direction for a voice note. There is no extra microphone profile to pair.
3. **Snout calls follow both.** Reuse the voice path for simultaneous speech and playback. Keep the existing Matrix signaling and Opus codec. Validate a camera and headset together before claiming support for video calls. Direct LAN voice can help isolate duplex issues. The direct LAN video test is separate.

Start voice with 8 kHz mono CVSD and a controller delivering signed 16-bit PCM. Resample for the existing 48 kHz WAV and MP3 encoders and show the actual voice bandwidth. Later qualify 16 kHz mono mSBC per controller and headset. Defer LE Audio, multipoint, multi-headset mixing and mobile telephony.

## What the lab can test

On 29 December we read the Fedora USB descriptors and `btmgmt info` on the [Dell and GPD](bluetooth_linux.md). All six controllers reported BR/EDR. Interface 1 exposed paired isochronous endpoints `0x83` IN and `0x03` OUT at interval 1. Alternate settings 0–5 advertised maximum packet sizes of 0, 9, 17, 25, 33 and 49 bytes in each direction. None offered alternate 6. No microphone or voice link was opened.

| Hardware | Linux reported wideband speech support | First use |
| --- | --- | --- |
| TP-Link UB500 `2357:0604`, one on each laptop | Both | Start with one on the 9370. Repeat on the GPD with an x86-64-v2 build. |
| Dell Qualcomm `0489:e0a2` | Yes | Independent controller after the USB baseline. Preserve existing pairings and check the current radio block state before use. |
| GPD Intel `8087:0a2a` | No | Narrowband candidate after the separate legacy firmware path works. |
| Barrot `33fa:0010`, one on each laptop | Neither | Exercise contention and recovery after the scan and framing retests. |
| X1 Intel `8087:0a2b` | Unmeasured in Linux | Complete firmware qualification and inspect the voice interface first. |

Recheck the live USB IDs, interface association, endpoint capacities, reported synchronous MTU, controller data path and negotiated link. The Linux flags are leads for testing. The UB500's static random LE address does not change its Classic identity. Keep controllers with duplicate public addresses out of a shared Classic pairing test.

**Hardware needed.** Use a dual-profile Classic headset supporting A2DP/SBC and HFP with a microphone for the first switching trial. Prefer a model that also supports wideband speech. For broader support, repeat with a second vendor and a narrowband peer. Two laptops can run simulated peer tests without a headset.

Record the [pairing method](https://www.bluetooth.com/wp-content/uploads/Files/Specification/HTML/Core-61/out/en/architecture%2C-change-history%2C-and-conventions/architecture.html). Many headsets have no display, so a Numeric Comparison fixture alone cannot establish compatibility. If the device only offers Just Works, label the pairing unauthenticated and require an explicit local decision before accepting that audio device. Never silently downgrade the pairing method or grant input or microphone access as a side effect.

## Work sequence and estimates

These are incremental engineer-weeks for one developer familiar with CorgOS. They assume a stable controller, existing offline builds, one available headset and reusable codec code. The first two implementation tracks can run in parallel. Re-estimate after measuring one working Linux headset and the first simultaneous USB camera and audio run.

| Work | Weeks | Exit test |
| --- | ---: | --- |
| Linux reference and fixtures | 1–2 | Record a headset model, negotiated codec, voice setting, packet cadence, USB alternate and teardown. Produce a deterministic headset simulator. |
| Classic host | 3–5 | Bring up BR/EDR connection and authenticated device selection, pairing, dynamic L2CAP channels, SDP and RFCOMM. Reject wrong peers and recover from link loss. Keep LE tests green. |
| Stereo playback | 3–5 | Verify mixed output, media pacing, suspension and bounded recovery with an independent A2DP sink. |
| USB voice transport | 2–4 | Sustain scheduled synchronous transfers in both directions with a camera active. Preserve controller events, ACL data and sibling devices during mode changes. |
| HFP control | 2–3 | Negotiate a service connection and a narrowband audio link outside a call. Reject peer-initiated capture without local consent. |
| Audio routing and Howl | 2–3 | Record and replay WAV and MP3 notes, switch profiles, revoke input and test stale completions. |
| Hardware validation | 1–2 | Complete playback, recording, switching, load and fault tests on a named headset and controller. |

Allow **14–24 engineer-weeks** through the first qualified playback and recording paths, counting Classic once. This replaces the earlier call-first estimate. Re-estimate Snout after route latency and camera contention are measured. Allow 2–4 additional weeks for mSBC. These estimates exclude new controller firmware, headset procurement and formal profile qualification.

## Interfaces and failure handling

### Control and voice transport

- Extend [bluetoothd](../corgos/user/servers/src/bin/bluetoothd.rs) with a Classic session per selected controller. Track the ACL and synchronous connection handles separately. Discover the peer's Hands-Free service and publish the Audio Gateway service. Keep the RFCOMM service connection independent of SCO/eSCO voice. Use bounded parsers, transaction deadlines and a single active call.
- Implement feature exchange, indicator discovery and reporting (`BRSF`, `CIND`, `CMER`), conditional codec negotiation (`BAC`, `BCS`), call state, answer, release and gain. Only advertise supported features. Headset buttons may signal a request to Snout. They cannot confirm a remote identity, accept a microphone prompt or enable a camera. Document the tested subset before making any broader HFP claim.
- Extend the [USB interface matcher](../corgos/usb/src/bt_hci.rs) and [xHCI driver](../corgos/usb/src/xhci_hcd.rs) with a matched pair of voice endpoints belonging to the selected Bluetooth function. Preserve the current command, interrupt and bulk interface. Add isochronous OUT and independent rings for both directions. Reuse [camera teardown](../corgos/user/servers/src/bin/xhcid/capture.rs) rules for confirming DMA has stopped before reclaiming buffers.
- Follow [USB HCI transport](https://www.bluetooth.com/wp-content/uploads/Files/Specification/HTML/Core_v7.0/out/en/host-controller-interface/usbtransport-layer-hci-usb--specification.html) and compare [Linux alternate selection](https://github.com/gregkh/linux/blob/v7.3.10/drivers/bluetooth/btusb_main.c#L2473-L2526). For one 16-bit narrowband stream, 3 ms at 8 kHz is 24 samples or 48 bytes. With a three-byte HCI header, three 17-byte transfers fit that example. Verify the actual schedule. Linux starts with alternate 2 for this case. Its transparent wideband path prefers 6 and conditionally uses 3 or 1. Never hard-code one alternate for every device.
- Queue several USB intervals ahead in `xhcid`. The [current event and ACL pipes](../corgos/user/servers/src/bin/xhcid/bt_io.rs) and millisecond-scale daemon polling need a separate scheduled voice path. Batch completions over a private, generation-bound channel. Keep reserved capacity for events, disconnect and revocation. Stop, cancel, verify endpoint removal and return the voice interface to alternate zero on teardown. Quarantine unconfirmed DMA until safe.

### Switching between stereo playback and recording

| Action | Required behavior |
| --- | --- |
| Select headphones | Open A2DP for the selected peer. Leave the HFP voice link closed. |
| Request a headset voice note | Explain that stereo playback will pause. Keep playing until consent. Denial or cancellation must leave playback unchanged and create no file. |
| Approve at the console | Suspend stereo, discard stale queued playback, open voice for the selected headset under the new grant and start the capture clock when input is ready. On setup failure, revoke the grant and report the failure. |
| Stop or expire | Stop capture before encoding. Discard incomplete takes on loss or revocation. Release the voice link. Resume stereo only if that exact selection is still valid and the user had been playing. |
| Remove or replace either endpoint | Invalidate route and grant generations, drop pending data and require a fresh selection. Never fall back to a built-in microphone or speakers. |

### Route ownership and subsequent calls

1. Add a private capability between the Bluetooth and audio services in [init](../corgos/user/servers/src/bin/init.rs). Let [audiod](../corgos/user/servers/src/bin/audiod.rs) own device selection, mixing, conversions and route generations. Keep the existing stereo 48 kHz signed 16-bit playback and 960-sample mono capture blocks every 20 ms. Applications never submit raw controller commands.
2. Offer a named headset on the active local console. Before consent, prepare only the control connection. A duplex voice link can activate a headset microphone. Keep it closed until fresh authorization. For listen-only or muted use, allow a separately selected output-only route. If none is selected, show that audio is paused. Never switch to the laptop speakers or internal microphone automatically.
3. Bind the [microphone grant](../corgos/abi/src/microphone.rs) to the owner, console, radio, peer and route generation. Preserve the four-digit local prompt, 10 s challenge, 1 s idle expiry and 60 s hard limit. The [broker](../corgos/user/servers/src/microphone.rs) has a 60 ms driver call budget. Admit a pending start promptly and finish link setup asynchronously within a bounded deadline. During setup reads can return `EAGAIN`. Do not consume the grant twice, let status polling renew it or deliver pre-grant audio.
4. Drain each output frame once. Include Bluetooth staging in the queue depth used by [Snout's video timing](../corgos/user/apps/src/bin/snout/speaker.rs). Preserve capture timestamps and gaps. [Outgoing voice](../corgos/user/apps/src/bin/snout/outgoing.rs) discards stale blocks over 100 ms old. Start with one leased call stream and define how a competing privileged mixer write revokes it. Test that Bark and DOOM cannot enter the microphone path.
5. Downmix with headroom, low-pass before decimation and preserve fractional converter state across transfers. Bound the queues and correct slow clock drift. For mSBC reassemble H2 framing across transfers, track sequence gaps and conceal missing audio. Eight 7.5 ms frames span three 20 ms Opus blocks. Stream continuously without waiting for a 60 ms batch. Evaluate [libsbc](https://github.com/google/libsbc/blob/main/include/sbc.h) as a host reference before considering an offline port.
6. On mute, expiry, lock, console switch, hang-up, peer change, unplug or service death, revoke capture immediately, discard buffered samples, release the voice link and invalidate stale completions. Reconnection requires a fresh selection and grant. Preserve the current camera rule. Requesting microphone consent stops camera sharing, so enable voice first, then press **C** and **Y** to share video.

## Validation gates

For **0.3.0**, exercise these paths in both guest architectures, then repeat on the first supported controller and headset.

- Mix two Bark streams with distinguishable synthetic tones and verify both on the sink. Exercise a second console, pause, volume, mute and underrun. Confirm that neither a headset request nor a playback client can start capture.
- Use Howl directly, through `record` and through `snout --record`. Check WAV and MP3 length, file permissions, cancellation, existing files, microphone indication, sample gaps and final close. Reject input from the wrong peer or an expired generation. No playback samples may enter a voice note.
- Cycle stereo → voice note → stereo 100 times with a synthetic peer. Inject denied permission, delayed start, unplug, sleep, daemon exit and an obsolete completion at every transition. Verify buffer, capability and lease counts return to baseline. Run a 30-minute playback soak, measuring queue age, stalls and Wi-Fi loss. Keep every physical recording under its individual grant.

For **Snout after 0.3.0**, add the following checks.

| Stage | Required evidence |
| --- | --- |
| Host and formal models | Extend [call](../formal/src/models/matrix_call.rs) and [capture](../formal/src/models/matrix_capture.rs) models with link, route and lease generations. Exercise revocation during setup, late completions, stale handles, reordered control events, resource exhaustion and no fallback. Replay deterministic voiced and silent blocks, deliberate loss, drift and USB cancellation. |
| Independent peer | Evaluate [Bumble's Hands-Free example](https://github.com/google/bumble/blob/main/examples/run_hfp_handsfree.py) against the gateway. Verify supported command ordering, codec rejection, cancellation, link renegotiation and cleanup. Add the chosen fixtures to the offline suite. |
| Guest tests | Extend [audio](../tools/test_audio.py), [microphone](../tools/test_mic.py) and [voice](../tools/test_voice.py) tests with a synthetic headset on x86-64 and AArch64. Run the [Element guest fixture](../tools/test_element_guest.py) with `--secure --chart --mic --rotate`. Prove overlapping non-silent audio in both directions, correct mute, continuing video and resource return. Repeat 100 start/stop and disconnect cycles. |
| Physical video call | Use one paired headset and a second verified endpoint. Start muted, authorize the microphone, then share a real UVC camera. Confirm intelligible speech both ways during motion. Test local mute, expiry, hang-up, radio removal, headset power loss, reconnection and camera contention. Repeat on 2.4 and 5 GHz Wi-Fi. |
| Load and reclamation | Collect per-direction queue age, drift, late USB intervals, audio gaps, A/V skew, rendered fps, idle and peak CPU, memory, Wi-Fi throughput and lease counts. Compare with the same wired call. Run a 30-minute synthetic soak. Retain explicit renewals for physical capture. Require bounded latency, no persistent resource growth, no daemon restart and no output or input leakage after revocation. |

For the first comparison, hold the video resolution, frame rate, Wi-Fi band and remote endpoint fixed. Use a synthetic flash and audio pulse to measure A/V skew. Report median, p95 and worst values for wired and Bluetooth runs. Set the hardware latency budget from the paired baselines before enabling the route by default. Count every discarded block over 100 ms old, record the reason for every link loss and require zero stale samples after a grant ends. Return all temporary buffers and capabilities to baseline after each test.

Use the [Linux trace guide](bluetooth_linux.md) for driver timing and link events. Extend its metadata allowlist for synchronous setup, codec selection, alternate switches and per-direction sizes before tracing audio. The current exporter drops voice packets. Keep microphone content, pairing values, addresses and account data out of the saved fixtures. Record controller, firmware, headset, codec, build and observed limits with every hardware result.
