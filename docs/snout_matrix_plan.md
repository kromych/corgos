# Matrix and Element calls in Snout

Implementation notes for [issue #29](https://github.com/kromych/corgos/issues/29).
See [Matrix room calls](snout.md#matrix-room-calls) for enrollment, commands,
desktop controls and supported deployments. Direct Snout calls still work
offline without an account.

An ordinary user can join, ring, answer and decline on the active console.
The desktop hands the call to that console and resumes when Snout exits.
One-to-one protected calls require a dedicated Matrix device and a manually
verified peer. The camera and microphone start off. Unencrypted rooms support
listening, viewing and sending a generated chart. They never enable capture.

## Implementation and evidence

| Step | Implementation | How to check it |
| --- | --- | --- |
| A. Room state | The [room reducer](../corgos/user/apps/src/bin/matrix/room.rs) tracks replacements, expiry, redactions, state after the timeline and the current participants. The snapshot commands still work offline. | [Host fixtures](../corgos/net/tests/social) and [guest discovery](../tools/test_matrix.py) check replay, incomplete state and the read-only request sequence. |
| B. Networking | [UDP sockets](../corgos/user/libposix/src/udp.rs) expose the selected NIC, address and allocated port. The Matrix and LiveKit clients bound DNS, connect, TLS and socket waits. | [Two-NIC guests](../tools/test_udp.py) check identical subnets, truncation, cancellation, silent connect timeout, address changes and descriptor reuse. |
| C. Membership | [Matrix](../corgos/user/apps/src/bin/matrix/join.rs) owns the device and grant requests. Each foreground call has a fresh generation. | The fixture checks identity, room, authorization, membership renewal and both departures. |
| D. Video | [Snout](../corgos/user/apps/src/bin/snout/rtc.rs) negotiates media, decodes VP8 and presents the latest picture locally. | The [Element guest test](../tools/test_element_guest.py) reads ten advancing frame IDs from actual terminal cells. |
| E. Sound | A [bounded Opus queue](../corgos/rtc/src/playout.rs) feeds revocable 48 kHz PCM playback. Sender reports and queued audio guide video timing. Snout can also play an audio-only call. | [LiveKit guest](../tools/test_livekit_guest.py) with `--audio` or `--audio-only`, plus [driver tests](../tools/test_audio.py). |
| F. Protection | [Device state](../corgos/matrix_device/src) records pinned keys, Olm sessions, bounded inbound Megolm sessions and a sync cursor. The [protected profile](../corgos/user/apps/src/bin/matrix/secure.rs) binds frame keys to a single participant. | [Device tests](../tools/test_matrix_device.py) exercise trust, ownership, replay, policy change and revocation. A stock browser verifies the return chart after a key change. |
| G. Camera | A generated moving chart exercises publishing, pause and resume. **C** then **Y** authorizes an MJPEG camera for up to a minute in a verified call. | The browser decodes the chart. The guest checks rejection of a camera request. Live camera acceptance still needs a person at each laptop. |
| H. Voice | The [microphone service](../corgos/user/servers/src/microphone.rs) requires a fresh local challenge. Snout plays incoming audio while sending Opus and releases input on mute. | [Microphone tests](../tools/test_mic.py) cover cancellation, expiry, exit and console switch. Chromium receives encrypted audio from emulated HDA. |
| I. Controls | [Ringing](../corgos/user/apps/src/bin/matrix/ringing.rs) uses authenticated notifications and declines for encrypted two-person rooms. [Ordinary controls](../corgos/user/apps/src/bin/matrix/control.rs) handle unencrypted rooms. | [Browser controls](../tools/test_element_controls.py) exercise both callers, both declines, membership and authorization. Guest fixtures include missed calls and another device answering. |

## Interoperability boundary

The [fixture manifest](../tools/element_call/manifest.json) pins Element Web
1.12.38, embedded Element Call 0.30.2, matrix-js-sdk 45.4.0, Chromium,
Synapse, lk-jwt-service and LiveKit. The fixture runs stock services on
loopback with temporary accounts, a private CA, generated frames and
synthetic audio. The guest performs its own signaling, media encryption
and decoding. Neither a host gateway nor an installed browser is needed
on CorgOS. See the [fixture guide](../tools/element_call/README.md) for
setup and the sanitized result format.

The tested Element profile uses `org.matrix.msc3401.call.member` room
state with a stable homeserver grant and hashed participant identifiers.
Snout refreshes its 60-second membership every 20 seconds and checks its
own generation before clearing the state. Media keys and ringing are
protected in an encrypted room. Membership remains visible to room members.
The signed device identities are pinned locally by comparing both
fingerprints over an independent channel. Revoking a device clears its
associated sessions. A private checkpoint protects the stored state against
partial updates. Anyone who obtains the entire directory can act as the
device. Sign out before discarding a persistent installation.

The Matrix 1.20 `m.call#room` slot and sticky membership path supports
unencrypted rooms. It uses a 30-second delayed leave and restarts that
timer every ten seconds. [Discovery and service selection](../corgos/user/apps/src/bin/matrix/service.rs)
keep membership format separate from authorization. Where a homeserver
requires the compatibility route, Matrix sends a short-lived OpenID
credential only to the selected authorization service. The homeserver
token stays with Matrix. A room-supplied URL alone cannot authorize a
destination. An authentication failure ends the attempt.

The [media client](../corgos/rtc/src) speaks LiveKit protocol 13 over
verified WSS with automatic subscriptions disabled. It uses an ICE-lite
server on the signaling peer's IPv4 address, UDP, DTLS fingerprint checks,
SRTP and SRTCP. The protected mode also requires authenticated media frames.
The outgoing media key rotates every minute. [Vendored libraries](../vendor/Readme.md)
include vodozemac for Olm and Megolm, Mbed TLS, libSRTP, libvpx and Opus.
The shipping build is offline.

## Lifetime and failure handling

- The [control process](../corgos/user/apps/src/bin/matrix/worker.rs) sends
  the scoped grant, expected identities and media keys through a private
  pipe. It never passes a bearer token on the command line. The media
  process checks the generation, foreground console, participant and
  absolute expiry. Control updates can extend a lease by at most 15 seconds.
- Responses are limited to 512 KiB, with at most 1,024 state and 512 combined
  timeline and sticky events. A missing key, ambiguous membership, unexpected
  device or changed policy cannot authorize capture. A failed leave is reported.
  A disconnect needs a fresh join and new local consent.
- In a protected call the foreground confirmation for the microphone
  releases a running camera. Confirm sharing again to use both. **M** still
  mutes the microphone during a camera prompt. The camera and microphone
  have independent driver limits. Raw device access remains restricted.
- The [playback](../formal/src/models/matrix_call.rs) and
  [capture](../formal/src/models/matrix_capture.rs) models check bounded
  interleavings of authorization, deadlines, cancellation and revocation.
  They cover those state transitions only. Codec and network behavior is
  tested separately.

## Reproduce the checks

The [Snout testing guide](snout_testing.md#test-native-matrix-video-and-voice) lists the
guest setup and optional media fixtures. The repository gate runs offline.
The following additional checks use disposable guests and local services.

```sh
cargo test --locked --offline -p corgos_net --test social --test snout
cargo test --locked --offline -p corgos_matrix_device -p corgos_rtc
python3 tools/test_udp.py -a x86_64
target/element-fixture/.venv/bin/python -IBu tools/test_element_controls.py -a x86_64
target/element-fixture/.venv/bin/python -IBu tools/test_element_controls.py -a x86_64 --secure
target/element-fixture/.venv/bin/python -IBu tools/test_element_guest.py -a x86_64 --secure --chart --mic --rotate
target/rtc-local/.venv/bin/python -IBu tools/test_livekit_guest.py --server target/rtc-local/bin/livekit-server --audio --chart --cycles 20
```

Use `-a aarch64` for ARM64. With a native ARM64 host the browser and
LiveKit guest tests accept `--accel`. On x86-64 use `--x86-v2` with
`test_livekit_guest.py` to build and run without AVX. Use `--warmup` with repeated LiveKit
calls to exercise page-table allocation with 512 launches of `ps` first.
Each cycle checks that Matrix and Snout exited, the SFU saw the departure,
the guest released its membership and process and descriptor counts
returned to baseline. The report distinguishes local screen clearing
from the later return to the shell.

## Measurements

In 20 consecutive calls as `corgi`, the test publisher sent synthetic
320×240 VP8 video and Opus. The x86-64 guest also returned a moving chart
and paused and resumed it on every call. The ARM64 run used HVF and
`--warmup`. These are separate runs with different workloads.

| Guest | Median first picture | 95th percentile | Longest local clear | Longest return to shell |
| --- | ---: | ---: | ---: | ---: |
| x86-64 | 655 ms | 690 ms | 13 ms | 364 ms |
| ARM64 | 252 ms | 539 ms | 27 ms | 266 ms |

After each call the guest reported three visible processes, ten open
descriptors, twelve address spaces and sixteen threads. Free memory
decreased by 324 KiB on x86-64 and 32 KiB on warmed ARM64 from the first
call to the last. In a separate ARM64 boot, repeated `ps` and `free`
commands alone increased the page table count from 266 to 361, where it
leveled off. The kernel allocates page tables on first use of randomized
[stack slots](../corgos/abi/src/layout.rs). The measurements cover short
runs. They cannot exclude slower leaks.

The median number of audio underruns was zero. The highest count on a
single call was eight on x86-64 and four on ARM64. Under heavy host load
some earlier runs ended on a UDP transfer error. A request rejected before
transfer can now be dropped. Uncertain IPC completion still retires the
transfer page and ends the call.

## Remaining validation and extensions

The XPS 13 9370 and ThinkPad X1 Carbon Gen 6 passed standalone synthetic
frame checks as `corgi` on v0.2.6. These runs used a temporary executable
without replacing the OS or opening capture devices. For a live trial,
verify the [Dell’s installed root and Fedora recovery path](bare_metal_update.md).
The [X1 RAM USB](x1_carbon_gen6_bringup.md#live-boot-and-recovery) boots a
52 MiB root from a compressed image. Confirm the available recovery
media before relying on an alternate boot slot.

On each machine verify two local calls, camera light and release,
microphone input with a headset, audio drift, USB Ethernet and Wi-Fi.
Record first-picture latency, displayed rate, loss, audio drains,
processor use, memory and local stop time. Test a console switch, a
removed camera and a lost network link. Keep identities, tokens, media
and keys out of reports. Initial targets on an unloaded LAN are a picture
within five seconds, 15 displayed frames per second at 320×240 and a
local stop within 500 ms.

Further profiles need separate interoperability tests. These include
cross-signing and SAS, encrypted sticky membership, reconnect with fresh
authorization, TURN, multiple media servers and group calls. General
encrypted chat and acoustic echo cancellation are outside the
current implementation.

Protocol references include [Element Call modes](https://github.com/element-hq/element-call/blob/v0.30.2/docs/matrix_rtc_modes.md),
[MatrixRTC](https://spec.matrix.org/v1.20/client-server-api/#real-time-communication-matrixrtc),
[LiveKit signaling](https://docs.livekit.io/reference/internals/client-protocol/),
[room calls](https://github.com/matrix-org/matrix-spec-proposals/blob/main/proposals/4196-matrixrtc-m-call.md)
and [grant handling](https://github.com/element-hq/lk-jwt-service/blob/main/docs/how-it-works.md).
