# Snout tests and benchmarks

For camera and call instructions, see the [Snout guide](snout.md).

## Testing video

Run these on a Unix host for the camera state machine, TLS transport and simulated consoles.

```sh
cargo test --frozen -p corgos_usb --test host_usb_tests --test uvc
cargo test --frozen -p corgos_gfx -p corgos_net --test snout
cargo test --release --frozen -p corgos_gfx --test snout measure_duplex_fps -- --ignored --nocapture
```

The last command measures 90 frames in each direction at 320×240 and 640×480, including setup. It runs the call loop, TLS, JPEG normalization, decoding and ANSI rendering on a local socket pair with synthetic grayscale frames. USB, the network interface and physical console output are simulated. Use the on-screen counter to check a real LAN call. After hanging up, check that both camera lights go out and another call works.

### Test LiveKit video on the host

This optional test runs two Python peers against a local [LiveKit server](https://github.com/livekit/livekit/blob/v1.14.1/config-sample.yaml). It checks the media service in isolation. It does not exercise Snout, CorgOS, Matrix authentication or an Element call. No LiveKit libraries ship with CorgOS.

Use Python 3.11 or newer in a dedicated virtual environment with `livekit==1.4.0` and `livekit-api==2.1.0`, the `livekit-server` 1.14.1 binary and `lsof`. Run from the repository root and adjust the absolute paths to your installation.

```sh
rtc="$PWD/target/rtc-local"
"$rtc/.venv/bin/python" -IBu tools/test_livekit.py --server "$rtc/bin/livekit-server"
```

The test checks the server’s TCP and UDP sockets on `127.0.0.1` before joining and during the call. ICE lite and a local STUN address keep discovery local. The peers use one-minute [grants](https://docs.livekit.io/frontends/reference/tokens-grants/) for a fresh room. The publisher sends synthetic 320×240 VP8 frames. A subscribe-only viewer decodes red, green and blue in order using a [one-frame queue](https://docs.livekit.io/reference/python/livekit/rtc/video_stream.html). The publisher must observe the viewer leave. The call has a 25-second deadline. The test needs no account or camera and records nothing.

### Test native Matrix video and voice

The [Element fixture](../tools/element_call/README.md) runs an unmodified browser and disposable servers on loopback. The browser uses generated frames and virtual audio. The guest receives the room state and grant, negotiates its own connections and renders on the console as `corgi`. No system trust settings or real account are needed.

```sh
python3 tools/test_matrix.py -a x86_64
python3 tools/test_matrix_device.py -a x86_64
python3 tools/test_audio.py -a x86_64
python3 tools/test_mic.py -a x86_64
python3 tools/test_framecheck.py -a x86_64
target/rtc-local/.venv/bin/python -IBu tools/test_livekit_guest.py --server target/rtc-local/bin/livekit-server --chart --audio --cycles 2
target/rtc-local/.venv/bin/python -IBu tools/test_livekit_guest.py --server target/rtc-local/bin/livekit-server --audio-only
target/rtc-local/.venv/bin/python -IBu tools/test_livekit_guest.py --server target/rtc-local/bin/livekit-server --mute-video
target/element-fixture/.venv/bin/python -IBu tools/test_element_guest.py --login
target/element-fixture/.venv/bin/python -IBu tools/test_element_guest.py --secure --chart --mic --rotate
target/element-fixture/.venv/bin/python -IBu tools/test_element_controls.py --secure
```

Use `-a aarch64` for ARM64. The frame test needs Node and the pinned Element assets. It compares encoded frames with the stock worker in both directions. Review the call summary for decoded and displayed pictures, losses, audio frames, driver drains, discontinuities, sent pictures, voice blocks and rejected packets. A driver drain can coincide with intentional silence.

### Test the guest TCP stack

Build release images first. The following example uses two disposable x86-64 guests, each with its own private key and an Ethernet link only to the other guest. Use `-a aarch64` for both commands to test ARM64.

```sh
python3 run.py -a x86_64 -r --build-only
python3 tools/test_voice.py -a x86_64
python3 tools/test_voice.py -a x86_64 --listen-only
python3 tools/test_snout.py -a x86_64 --frames 30
```

Each guest exchanges 30 pairs of alternating grayscale images per resolution. The benchmark checks every JPEG against the expected frame, decodes it and renders changes to a 120×48 console in memory. The measured rate includes frame pacing, normalization, encrypted transfer, validation and rendering. Setup, USB capture and display I/O are excluded. Emulated CPU speed affects the results.

### Measure two machines on a LAN

`python3 tools/test_snout.py -a x86_64 --build-only` builds the separate `snoutbench` Cargo example for x86-64-v3 and prints its path. It stays off installation media. Copy the executable to each test machine. It can run over SSH because it has no camera or terminal interface. It uses a separate key format and TLS application protocol that real calls reject.

Run `/tmp/snoutbench --identity /tmp/test.key` on each host with a fresh temporary file name. Exchange the printed SHA-256 fingerprints over a trusted channel. Start the answerer first, then the caller within 30 seconds. Substitute the other machine's fingerprint in each command and the answerer's LAN address on the caller.

```sh
/tmp/snoutbench --answer 4433 /tmp/test.key CALLER_PIN 320 150
/tmp/snoutbench --call 192.168.1.2:4433 /tmp/test.key ANSWER_PIN 320 150
```

Choose the same width (`320` or `640`) and frame count (`1` through `900`) on both machines. A test ends after 60 seconds of media exchange even if fewer frames arrived. A timeout fails the run. Remove the temporary keys and benchmark executables afterward.

The X1 Carbon Gen 6 (`54e9631`) answered calls from the XPS 13 9370 (`75554be`) on the same LAN. The XPS used 5 GHz Wi-Fi throughout. Each run exchanged 240 pairs at each resolution. Both ends verified every frame.

| X1 connection | 320×240 (13,716 bytes/frame) | 640×480 (53,316 bytes/frame) |
|---|---:|---:|
| RTL8153 Ethernet, median of three runs | 29.5 fps | 11.7 fps |
| Intel 8265 Wi-Fi, channel 153, one run | 21.3 fps | 11.1 fps |

With the X1 on Ethernet the individual 320×240 runs ranged from 29.3 to 29.6 fps. The 640×480 rates were 11.7, 11.7 and 25.8 fps. Prefer 320×240 for smoother motion. These are synthetic results over the physical links. A live call also waits for the camera and console, and MJPEG frame sizes vary with the scene.

On v0.2.5 the X1 called the 9370 over the same Ethernet and Wi-Fi path. Both endpoints measured 24.1 fps for 301 pairs at 320×240. They measured 23.7 and 23.8 fps for 151 pairs at 640×480. Both received the expected JPEG bytes at each resolution and rendered to memory. Neither camera was active.

## Camera implementation and checks

`xhcid` negotiates a mode on demand and owns the transfer buffers. Restarting an isochronous stream can take up to one second of the three-second capture budget. While the camera switches modes, the USB service continues handling input, storage and networking. It rejects incomplete frames and stops the stream after a still or a timeout. The driver restores the idle alternate setting and verifies that the controller disabled the video endpoint before reusing its buffers. If it cannot confirm that DMA stopped, it keeps the buffers reserved until the slot is disabled or the controller resets.

The [ThinkPad X1 Carbon Gen 6](x1_carbon_gen6_bringup.md) enumerated a SunplusIT `5986:2115` camera and the [XPS 13 9370](xps_9370_bringup.md) a Realtek `0bda:58f4` camera. Both use 480 Mbit/s USB. Confirm the MJPEG modes with `snout --list` before testing capture. A physical privacy cover can stay closed for this check. Check that the indicator turns off and a second capture works while using USB Ethernet. A USB ID alone cannot confirm a working mode.

Both advertise packed YUY2 at 5 fps. The 3400A sends 160×120 pixels in packets of up to 512 bytes. The 3701A sends 320×240 in packets of up to 1023 bytes. After the two-byte header, a 1021-byte payload can split a pixel pair across packets. Reassemble the whole frame before converting to RGB. Snout uses limited-range BT.601 and requires an even width and exactly two bytes per pixel, up to 256 KiB per frame. The host tests model the USB data and do not need the boards attached.

## Simulated video call

See the [two-way video screenshot](snout.md#two-way-video).

The two consoles show the same call from opposite ends. For this capture, the simulated cameras in the [host test](../corgos/gfx/tests/snout/video.rs) sent day and night scenes made from the CorgOS mascot in place of the usual grayscale patterns. Each side received 90 frames over TLS 1.3. The counters show the latest measured rate on the host. USB cameras and network conditions affect the rate on hardware.
