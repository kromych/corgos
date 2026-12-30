# Snout

Run `snout` or `snout --list` to see the video modes advertised by USB cameras. Listing works over SSH and leaves the camera idle.

```sh
snout --list
cat /proc/cameras
```

Each camera has a USB bus and slot, followed by the vendor and product IDs. Match the interface number on a mode to its endpoints. Alternate settings on the same interface can offer different bandwidths. A bus and slot identify the current attachment only. Run the command again after reconnecting a camera.

The report comes from configuration descriptors read by `xhcid` during enumeration. A complete empty list is a successful result. An unavailable report, invalid data or omitted entries produce a nonzero exit status. An advertised size and rate still need a successful stream negotiation and a frame test.

## Voice notes

Run Howl directly or through Snout in the foreground on the active local console. Both use the same recorder. The camera stays off.

```sh
howl --seconds 10 note.wav
snout --record --seconds 15 note.mp3
```

The `record` alias accepts the same options as `howl`. The microphone requires an HDA analog input route. Enter the four digits shown by the system and press Enter. Press **Q** at the prompt to cancel. Each grant covers one recording of 1 to 59 seconds, with 10 seconds as the default. Brief overruns are reported and filled with silence. Switching consoles or losing input discards the take. Capture ends before encoding and saving.

Choose a new name in your home directory. Both formats use mono 48 kHz audio and mode `0600`. WAV preserves every 16-bit sample. The voice MP3 encoder retains frequencies up to about 12 kHz, uses 192 kbit/s and adds a short filter delay and final padding. Play an MP3 with Bark. No call audio is saved.

## Desktop camera

Open **Start > Snout Camera** or run `desktop --snout` on the local console. The camera starts off. With one MJPEG camera connected, select **Preview** or press **P**. A red **ON** indicator shows the time remaining. The preview stays local.

- Press **S** to save the displayed JPEG in your home directory and stop the camera. Snout creates a new `snout-<milliseconds>.jpg` with mode `0600`. Open it in File Explorer.
- Press **Esc** to stop without saving. Press **Esc** again to close the window.
- Switching windows or opening Start stops the preview. It also stops after 60 seconds or if no frame arrives for five seconds. Returning to Snout leaves the camera off.

Select **LAN** or press **L** for an **unencrypted** video call on the same subnet. Only use it on a trusted network. Others could watch or change the video. On each machine enter the other device's IPv4 address and the agreed port, for example `192.168.1.42:4433`. Choose **Answer** on one and **Call** on the other. Snout switches to the console for confirmation. Both users must press **Y**. Press **Q** to hang up and return to the desktop. For authenticated TLS calls, use the console options below.

For a YUY2 camera or a choice of several cameras, use `snout --camera BUS:SLOT --preview` on the console.

## Matrix room calls

Use a dedicated Matrix device on the active local console. An ordinary account such as `corgi` can make a call. Set the clock, check the homeserver certificate and join the room using your Matrix account first. Supply the homeserver's HTTPS host and optional port without a scheme. Quote the full room ID. Snout leaves the camera and microphone closed when you join.

### Join an encrypted Element call

On a homeserver that allows password sign-in, start in your home directory. The first command prompts for your password and creates a new private directory. Keep the whole directory together. Its contents let someone act as your device.

```sh
matrix chat.example.org device matrix login @alice:example.org
matrix chat.example.org device matrix init
matrix chat.example.org device matrix show
matrix chat.example.org device matrix verify @bob:example.org BOBSDEVICE
snout --matrix-join-secure chat.example.org --token matrix/session matrix '!room:example.org'
```

Replace `BOBSDEVICE` with the device ID of the browser joining the call. Compare **both** displayed public fingerprints with the peer over an independent trusted channel before confirming. Verification pins one device locally. A new browser session may have a new ID. Use `device matrix forget @bob:example.org BOBSDEVICE` to withdraw trust. Use `device matrix renew` to replenish one-time keys and `device matrix logout` to sign out of this dedicated login and remove the local identity.

You can also provision a dedicated device access token separately. Supply `--token FILE` before `device`, then use the same file and directory for the call. Keep the file private, owned by you, with one link and mode `0400` or `0600`. Protected calls consume that device's to-device queue and discard unrelated traffic. Sharing an existing Element session can cause it to miss messages.

For an existing call, have the peer start Element in the encrypted room and publish a camera or microphone track. Check the account, device, peer, room and service on the console. After confirmation, Matrix exchanges media keys with the pinned peer over Olm. Snout checks protected frames before decoding them. **End-to-end encrypted** describes the media. The room can see membership, and the service can observe traffic timing. Changing the peer device, membership or room encryption policy ends the call. Rejoin explicitly after a disconnect.

| Key | Action |
| --- | --- |
| **T** | Send a generated moving test chart, or pause it. The camera stays off. |
| **C**, then **Y** | Share the default MJPEG camera for up to 60 seconds. **C** stops sharing. **N** declines. |
| **M** | Request the microphone. Enter the four digits from the local console prompt and press Enter. **M** mutes and releases it. Playback continues while you speak. |
| **Q** | Hang up locally and request removal from the room call. Check for an unconfirmed leave if connectivity failed. |

Capture requires verified media keys, foreground ownership and publication permission. Each 60-second capture window needs fresh consent. Microphone input requires a supported HDA microphone route. Requesting the microphone stops an active camera before the challenge. Press **C**, then **Y** to share the camera again. Use a headset for full-duplex voice. Snout has no acoustic echo cancellation. Keep the camera covered until you want to share.

### Ring or answer in an encrypted room

For a two-person room, pin exactly one of the other person's devices. With the same directory and session as above, use one of the following commands on the local console.

```sh
snout --matrix-start-secure chat.example.org --token matrix/session matrix '!room:example.org'
snout --matrix-wait-secure chat.example.org --token matrix/session matrix '!room:example.org'
```

The first command asks before ringing the other member. The second waits in the foreground for a call. Press **A** to answer, **D** to decline or **Q** to cancel. Snout checks the encrypted notification against the pinned device and the current call. Declining does not request a media grant or open any capture device. A call already in progress can be joined with `--matrix-join-secure`.

### Join, wait or ring in an unencrypted room

The media server can access these calls. The network connection uses TLS and DTLS-SRTP. Physical capture stays off. When the service permits publishing, **T** sends a test chart. **Q** hangs up.

```sh
snout --matrix-join chat.example.org --token matrix.token '!room:example.org'
snout --matrix-wait chat.example.org --token matrix.token '!room:example.org'
snout --matrix-start chat.example.org --token matrix.token '!room:example.org'
```

Use `--matrix-join` for an existing call. Use `--matrix-wait` to wait in the foreground. Press **A** to answer, **D** to decline or **Q** to cancel. Use `--matrix-start` to ring the other member of an idle two-person room on the same server. The other participant needs to publish a supported track.

### Use the desktop

From **Start > Snout Camera**, press **M**. Enter the homeserver and room ID. Press **F5** or select **Next** to cycle between **Join**, **Wait** and **Ring**. The default uses the verified device in `~/matrix`. **Mode [F6]** selects an unencrypted room with `~/matrix.token`. Check the status above the fields and press Enter from the room field. Snout stops preview, releases the display and asks for confirmation on the console. Hang up to return to the desktop.

### Supported deployments

The verified path targets the [tested Element Web release](../tools/element_call/README.md) with one remote participant using Element room-state membership. Snout needs a LiveKit service reachable over secure WebSockets and UDP on the same IPv4 address. It supports VP8 video and Opus audio. If the peer mutes the camera, Snout clears the picture and continues playing audio. A replacement track or stream identifier requires a fresh join.

TURN-only networks, multiple media servers, encrypted sticky memberships, cross-signing and automatic reconnect are outside this profile. Matrix text commands still show encrypted events as placeholders. The [implementation notes](snout_matrix_plan.md) describe the checks and remaining work.

### Inspect a room without joining

Check an unencrypted room you already belong to. Both commands run the same read-only Matrix client. Use the HTTPS homeserver host and a private access token file you own with mode `0400` or `0600`. Quote the full room ID.

```sh
snout --matrix-calls chat.example.org --token /home/alice/matrix.token '!room:example.org'
matrix chat.example.org --token /home/alice/matrix.token calls '!room:example.org'
```

The snapshot shows whether the room call slot is open. Each user ID is followed by the number of current call memberships seen for that user. A LiveKit publisher is a membership advertising a LiveKit transport. An open slot can be empty. The homeserver’s own transport listing is independent of what other participants publish.

These snapshot commands do not join, notify, open devices or contact an advertised media service. The access token stays on the configured homeserver connection.

### How discovery works

The client checks API versions and queries [MatrixRTC transports](https://spec.matrix.org/v1.20/client-server-api/#get_matrixclientv1rtctransports) before requesting one filtered [sync](https://spec.matrix.org/v1.20/client-server-api/#get_matrixclientv3sync) with `use_state_after=true` and `set_presence=offline`. It requires the room creation event and current member state. It does not advance a device sync cursor. Servers can split sticky events across responses, so a snapshot can miss participants. Each response is limited to 512 KiB. A snapshot accepts up to 1,024 state events and 512 timeline and sticky events combined.

For the [room call application](https://github.com/matrix-org/matrix-spec-proposals/pull/4196), the slot is `m.call#room`. The client combines timeline and sticky membership events, resolves replacements and leaves, and checks the slot and room membership. It subtracts the elapsed request time from the server’s remaining sticky lifetime. See the [MatrixRTC membership rules](https://spec.matrix.org/v1.20/client-server-api/#real-time-communication-matrixrtc). The client recognizes the [MSC4143](https://github.com/matrix-org/matrix-spec-proposals/blob/main/proposals/4143-matrix-rtc.md) and [MSC4354](https://github.com/matrix-org/matrix-spec-proposals/pull/4354) aliases and checks for [LiveKit](https://github.com/matrix-org/matrix-spec-proposals/pull/4195) WebSocket URLs.

Use `matrix --file snapshot.json calls '!room:example.org'` or `snout --matrix-calls --file snapshot.json '!room:example.org'` to examine a recorded sync offline. Remaining lifetimes refer to the recording. Protect the file as private data. To exercise both commands with a disposable local HTTPS fixture, run `python3 tools/test_matrix.py -a x86_64`.

## Take a picture

Log in at the active local console and run Snout in the foreground. An ordinary user can take a picture in their home directory.

```sh
snout --capture photo.jpg
view photo.jpg
```

If several cameras are attached, select one using the bus and slot from the list. For example, use `snout --camera 1:7 --capture second.jpg` for bus 1, slot 7. The file extension selects the input format. Use `.jpg` or `.jpeg` for MJPEG and `.png` for YUY2. Snout announces the request, checks the image against the negotiated frame size and creates a new file with mode `0600`. It refuses to overwrite an existing path.

On the standard USB image, photos saved in your home directory stay on the drive after reboot. On the Live ISO and RAM USB builds, copy photos elsewhere before rebooting. Files in `/tmp` are always temporary.

Capture requires direct access to the active console for standard input, output and error. SSH, tmux, background jobs, redirected streams and jails cannot request frames, even as root. Switching consoles invalidates a pending request. Listing, capture and preview work offline. Only `--receive`, `--answer`, `--voice-answer` and `--lan-answer` open a network listener.

## Preview before saving

Run `snout --preview` at the active local console. Press **S** to save the displayed frame at its original resolution and exit. Press **Q**, **Esc** or **Ctrl+C** to quit without saving. Without a file name, Snout tries MJPEG first, then YUY2 if MJPEG is unsupported. It creates a new `snout-<milliseconds>.jpg` or `.png` in the current directory only when you press **S**. The number counts milliseconds since boot.

To choose the format and destination in advance, give a new file name.

```sh
snout --preview portrait.jpg
snout --camera 1:7 --preview board.png
```

The console uses two color samples per character cell. Snout waits at least half a second after each refresh and requests each frame separately. The camera light can blink between requests. The preview stops requesting frames after 60 seconds. A key pressed during capture takes effect when the request finishes, which can take up to six seconds if the camera stalls. A failed capture ends the preview without writing a file.

## Camera support

JPEG capture supports high-speed USB (480 Mbit/s) [USB Video Class](https://www.usb.org/document-library/video-class-v15-document-set) cameras with MJPEG over bulk or isochronous input. It prefers a mode near 640×480, with a limit of 1280×720 and 256 KiB per compressed frame. A listed mode may still exceed the available bandwidth or frame buffer. For a baseline MJPEG frame that omits the standard Huffman tables, Snout adds them before decoding and saving a standalone JPEG. It leaves tables supplied by the camera intact.

`xhcid` negotiates a mode on demand and owns the transfer buffers. Restarting an isochronous stream can take up to one second of the three-second capture budget. While the camera switches modes, the USB service continues handling input, storage and networking. It rejects incomplete frames and stops the stream after a still or a timeout. The driver restores the idle alternate setting and verifies that the controller disabled the video endpoint before reusing its buffers. If it cannot confirm that DMA stopped, it keeps the buffers reserved until the slot is disabled or the controller resets.

If the first capture works and a later one fails, check `dmesg` as root for `[xhcid] Camera` messages. The driver logs the first successful alternate setting change taking at least 100 ms per attachment. Failure reports include the stage, interface, alternate setting, transfer size and cleanup result. An `Activate` timeout with `expired=false` indicates that the mode switch timed out before the overall capture deadline.

The [ThinkPad X1 Carbon Gen 6](x1_carbon_gen6_bringup.md) enumerated a SunplusIT `5986:2115` camera and the [XPS 13 9370](xps_9370_bringup.md) a Realtek `0bda:58f4` camera. Both use 480 Mbit/s USB. Confirm the MJPEG modes with `snout --list` before testing capture. A physical privacy cover can stay closed for this check. Check that the indicator turns off and a second capture works while using USB Ethernet. A USB ID alone cannot confirm a working mode.

### USB video development boards

The [SLSTK3400A](https://github.com/kromych/slstk3400a-blink-rs/blob/134f7cb3f13da2637a11736950552b8cc4c550f8/support/efm32hg322_usb/src/video.rs) and [SLSTK3701A](https://github.com/kromych/slstk3701a-blink-rs/blob/0a204e1cd39ee0eb943456272b6fa18a0d5120af/support/efm32gg11b-usb/src/video.rs) USB video demos provide two full-speed UVC 1.0 sources without a camera sensor. Connect a board running its USB video demo, check the bus and slot, and request a PNG.

```sh
snout --list
snout --capture board.png
view board.png
```

Both advertise packed YUY2 at 5 fps. The 3400A sends 160×120 pixels in packets of up to 512 bytes. The 3701A sends 320×240 in packets of up to 1023 bytes. After the two-byte header, a 1021-byte payload can split a pixel pair across packets. Reassemble the whole frame before converting to RGB. Snout uses limited-range BT.601 and requires an even width and exactly two bytes per pixel, up to 256 KiB per frame. The host tests model the USB data and do not need the boards attached.

## Video calls on a LAN

Use two CorgOS machines on a trusted private IPv4 network. For two-way video, check `snout --preview test.jpg` on each machine and quit with **Q**. Both cameras must support MJPEG. For one-way snapshots only the sender needs a camera. The video modes leave the microphone closed. Choose a separate voice call to talk without a camera.

At each active local console, run this once in your home directory.

```sh
snout --identity snout.key
```

This creates a private P-256 key file with mode `0600`. Repeating the command displays the same public fingerprint. Keep the file private. Compare the entire 64-digit SHA-256 fingerprint of each device with its owner over a trusted channel. If a key changes, verify it again. Each call takes the other device's fingerprint on the command line.

### Direct voice calls

After verifying the fingerprints above, start the listener first. Substitute the other person's fingerprint on each side.

```sh
snout --voice-answer 4433 snout.key CALLER_PIN
```

On the caller, use the address of the answering machine.

```sh
snout --voice-call 192.168.1.2:4433 snout.key ANSWER_PIN
```

Press **Y** on each console to confirm. Both microphones start muted. Press **M**, enter the four digits shown on your console and press Enter to speak. **M** again releases your input. Both people can talk at the same time. A peer without a supported microphone can keep listening. Use headphones to prevent echo. **Q** hangs up. The call lasts at most 60 seconds.

This mode exchanges 20 ms Opus packets over a mutually authenticated TLS connection on a low-latency LAN. It uses the same identity files as video with a distinct protocol. Neither camera opens. The call summary counts sent and received blocks and the number of exchanges with audio in both directions. It also shows how many decoded frames were submitted to the speaker.

### Two-way video

![Snout showing the remote video on each console, with frame rate and hang-up controls](screenshots/snout.png)

The two consoles above show the same call from opposite ends. For this capture, the simulated cameras in the [host test](../corgos/gfx/tests/snout/video.rs) sent day and night scenes made from the CorgOS mascot in place of the usual grayscale patterns. Each side received 90 frames over TLS 1.3. The counters show the latest measured rate on the host. USB cameras and network conditions affect the rate on hardware.

On the answering console, replace `CALLER_PIN` with the caller's fingerprint. Choose an available TCP port from 1024 through 65535.

```sh
snout --answer 4433 snout.key CALLER_PIN
```

On the calling console, substitute the answering machine's private IPv4 address and fingerprint.

```sh
snout --call 192.168.1.2:4433 snout.key ANSWER_PIN
```

Prepare both commands. If several cameras are attached, put `--camera BUS:SLOT` before `--call` or `--answer`. Check the peer fingerprints and press **Y** on the answering console first, then on the caller. Each prompt expires after 30 seconds. The answering console listens on all interfaces for up to 30 seconds and closes its listener after accepting one connection. Both peers verify the pinned keys using TLS 1.3 and confirm two-way mode before starting either camera. A one-way command cannot enable two-way capture.

The console shows **CAM ON** and the displayed frames per second. Both cameras stream continuously for up to 60 seconds. Press **Q**, **Esc** or **Ctrl+C** to hang up. An outstanding TCP connect can take up to 15 seconds before the key takes effect. Switching away from the active console cancels the camera session. A peer that hangs up can appear as a disconnect.

Snout targets 30 fps, preferring a mode near 320×240 for fast console rendering. Actual rates depend on both cameras, the LAN and the consoles. The USB driver keeps only the latest complete frame while assembling the next. The caller sends first in each exchange so the two peers cannot both stall writing full frames. Each standalone JPEG including any restored Huffman tables must fit in 256 KiB. A slow peer limits both directions. The first exchange has a three-second budget and later exchanges have one second. The driver independently stops capturing after 1.5 seconds without an authorized poll, with an absolute 65-second limit even if polls continue.

### Unencrypted calls on one subnet

Use this mode only on a network you trust. **UNENCRYPTED** stays on screen during the call. Other people on the network could see or change the video or impersonate a peer. Use the fingerprint commands above for privacy and authentication. A failed TLS connection never switches modes.

For example, on the machine at `192.168.1.2/24`, accept a call from `192.168.1.3`.

```sh
snout --lan-answer 192.168.1.3:4433
```

On `192.168.1.3/24`, call the first machine.

```sh
snout --lan-call 192.168.1.2:4433
```

Each command names the **other** machine. Confirm with **Y** on the answering console first. Both sides check the peer address against the connected interface and must agree on the IPv4 prefix length. For instance, `192.168.1.2/25` and `192.168.1.200/25` are on separate subnets. The call stops if the interface address or prefix changes. Press **Q** to end it early. The same one-minute limit and foreground console requirements apply.

## One-way video on a LAN

On the viewer, replace `SENDER_PIN` with the camera machine's fingerprint. Choose an available TCP port from 1024 through 65535.

```sh
snout --receive 4433 snout.key SENDER_PIN
```

On the sender, replace `192.168.1.2` with the viewer's private IPv4 address and `VIEWER_PIN` with the viewer's fingerprint. Add `--camera BUS:SLOT` before `--send` if needed.

```sh
snout --send 192.168.1.2:4433 snout.key VIEWER_PIN
```

Prepare both commands before confirming. Check the displayed peer fingerprint and press **Y** on the viewer first, then on the sender. Both prompts expire after 30 seconds. The viewer listens on all interfaces for up to 30 seconds and closes its listener after accepting one connection. Both machines verify the pinned public keys using [TLS 1.3](https://www.rfc-editor.org/rfc/rfc8446.html) and [raw public keys](https://www.rfc-editor.org/rfc/rfc7250.html). A failed handshake ends the call. The sender starts the camera only after a verified viewer requests a frame.

Press **Q**, **Esc** or **Ctrl+C** to hang up. An outstanding TCP connect can take up to 15 seconds and a camera request up to six seconds before the key takes effect. Snout checks the foreground console again before sending a captured frame. The other console may report a disconnected peer.

Calls last up to 60 seconds. Each side waits at least 500 ms between frames. Expect a series of snapshots and a blinking camera light. The viewer requests one frame at a time. Each frame carries a sequence number, elapsed milliseconds, dimensions and JPEG length. A standalone JPEG including any restored Huffman tables must fit in 256 KiB. The TLS handshake has a ten-second budget and each frame exchange has an eight-second budget.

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

## Further work

The [Bluetooth audio plan](bluetooth_calls.md) starts with Bark playback and Howl recording in 0.3.0. A verified Snout Matrix call with simultaneous headset playback, microphone input and camera follows those tests. Current physical microphone capture requires HDA.

Direct LAN calls have separate video and full-duplex voice modes over TCP. Use verified Matrix calls for simultaneous voice and video.

The Matrix path uses direct UDP connectivity checks. [TURN](https://www.rfc-editor.org/rfc/rfc8656.html) would extend support to networks that block the direct path.
