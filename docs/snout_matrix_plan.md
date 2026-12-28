# Matrix and Element calls in Snout

Design for [issue #29](https://github.com/kromych/corgos/issues/29), reviewed against CorgOS v0.2.6 (`a7b2ea8`). The commands in [Snout's guide](snout.md#matrix-room-calls) still provide discovery only.

**First user-visible milestone.** As `corgi`, join an existing room call from the local console, see a moving picture from an unmodified Element Web participant and press **Q** to leave. Element must show the CorgOS member join and disappear. Keep the camera covered, the microphone off and both capture devices unopened. The CorgOS process must receive, decode and display the track itself.

Start these three tasks in parallel. Keep direct Snout calls usable offline with no Matrix account.

| Work that can start now | First result to review | Next decision |
| --- | --- | --- |
| Element fixture | A stock browser and an independent host peer exchange membership and video. | Which event, grant, encryption and codec combinations must Snout support first? |
| Native receiver | A disposable guest receives a LiveKit stream with a fixture grant and displays numbered frames. | Which library can ship and what OS support does it need? |
| Matrix client | Recorded room updates produce a typed roster on host and guest. | Can the client match each track to a current member and stop rendering on leave? |

## What the current tests establish

| Evidence | Consequence for the design |
| --- | --- |
| [Snout](../corgos/user/apps/src/bin/snout.rs) executes `/bin/matrix`. [Discovery](../corgos/user/apps/src/bin/matrix/rtc.rs) renders a single filtered sync as text and rejects legacy-only calls and encrypted rooms. | Extract typed state before adding writes. Preserve the snapshot commands, including offline files, without advancing a sync cursor or contacting a media server. |
| [The host test](../tools/test_livekit.py) uses two Python peers, local grants and a loopback LiveKit server. A viewer decodes three synthetic VP8 colors and leaves. | Keep this as a fast service check. Matrix authorization, Element compatibility and native media each need separate evidence. |
| [Direct video](../corgos/user/apps/src/bin/snout/video.rs) exchanges one JPEG in each direction in lockstep. | Reuse foreground checks, camera leases, JPEG normalization and display scaling. Give Matrix independent receive, publish and control paths. Preserve the pinned TLS and explicitly unencrypted subnet protocols unchanged. |
| [The system libraries](../tools/build_sysroot.py) provide Rust `core` and `alloc`. [User programs](../build/user.lds) are static PIEs. | Test an offline link and execution on CorgOS before choosing a library. A desktop Rust build can depend on threads, native libraries and sockets unavailable here. |

At review time all 23 [host parser and Snout tests](../corgos/net/tests), the [guest discovery checks](../tools/test_matrix.py) on x86-64 and ARM64, and the Python loopback passed. A real Element-to-CorgOS call remains untested.

## 1. Establish the reference call

Pin [Element Web v1.12.38](https://github.com/element-hq/element-web/blob/v1.12.38/apps/web/package.json) with its embedded Element Call 0.30.2 and matrix-js-sdk 45.4.0. Record browser build, widget version as served, container digests, server configuration, negotiated codec and the effective RTC mode with every result. Start with one Synapse, one LiveKit selective forwarding unit (SFU), the authorization service, a private test CA and two disposable accounts. Pin the first working set in a fixture manifest. For the homeserver token route, follow the [service deployment requirements](https://github.com/element-hq/lk-jwt-service/blob/main/docs/deployment.md), including the older-client endpoints while testing Element compatibility.

[Element Call's modes](https://github.com/element-hq/element-call/blob/v0.30.2/docs/matrix_rtc_modes.md) explain the main compatibility risk. Its default uses room state. The existing Snout probe looks for sticky events. A server advertising a newer API says little about the peer's chosen format.

| Profile | Membership | Authorization and identity |
| --- | --- | --- |
| **Element compatibility, first** | Track `org.matrix.msc3401.call.member` state per device, including replacements, expiry and empty leave content. Do not require a slot event. | Confirm the selected service and its `/sfu/get` OpenID exchange. Match the returned participant to the expected user and device. |
| **Element matrix_2_0** | Record the sticky events and aliases from a separate run with this mode selected. | Capture the service's token route and hashed identity inputs. Require a matching fixture before enabling this profile. |
| **Matrix 1.20 with MSC4195 and MSC4196** | Resolve the open `m.call#room` slot and sticky `m.rtc.member` events. | Request `POST /_matrix/client/v1/rtc/livekit/get_token` through the homeserver for the room, slot, local member ID and selected SFU URL and server. Check the specified participant mapping. |

Treat membership format, authorization route and identity mapping as separate choices. Bind a supported combination to one call generation. Reject ambiguous combinations and unsupported encryption before sending membership. Never change profiles on an authentication error. For the first test all participants use the same SFU. Later, subscribe on the SFU each remote publisher advertises, pooling connections and grants per validated destination. Report additional unsupported SFUs explicitly.

Use [Element's interoperability suite](https://github.com/element-hq/matrix-rust-rtc/tree/8f3206ced4aa6a48ece201d2cfdd922fb0427b17/interop) as a reference. Exercise the stock default first. Keep any unencrypted development room separate. Reuse the browser scenario with a host peer, a guest and finally a laptop.

**Pass condition.** An independent host peer and Element can see each other join and leave. The peer decodes a changing, numbered video pattern from Element and matches it to the expected membership. Save sanitized event shapes, relative timing, identity test vectors and expected outcomes. Use synthetic identities and media. Keep server secrets, session URLs, raw traffic, private keys and recordings out of artifacts.

## 2. Prove a native media path in parallel

Pin the [LiveKit signaling schema and protocol version](https://docs.livekit.io/reference/internals/client-protocol/) used by the fixture. Start with one subscriber, automatic subscriptions off and one selected video track. Use a verified WebSocket upgrade over TLS, bounded Protobuf frames, offer and answer exchange, trickled ICE candidates, heartbeat, token updates, track changes and disconnect handling. Test the SFU's actual TLS configuration against [CorgOS TLS](../corgos/net/src/tls.rs). Drive connectivity checks, media and packet feedback on independent timers.

Compare two narrowly scoped prototypes against the same video pattern.

- **Host reference.** Use the official [LiveKit SDK](https://github.com/livekit/rust-sdks) or the existing Python SDK with a disposable grant. Keep upstream tooling outside the shipped workspace. Element's [Rust RTC workspace](https://github.com/element-hq/matrix-rust-rtc/blob/8f3206ced4aa6a48ece201d2cfdd922fb0427b17/Cargo.toml) declares AGPL or commercial terms and its native stack pulls in libwebrtc. Review terms and native dependencies before any redistribution.
- **CorgOS receiver.** Evaluate [str0m](https://github.com/algesten/str0m) and [WebRTC.rs RTC](https://github.com/webrtc-rs/rtc) for application-driven packet and timer handling. Check their actual use of `std`, randomness, clocks, native code and crypto providers. Attempt the smallest viable port with established ICE, DTLS-SRTP, RTP/RTCP and codec implementations. Verify DTLS fingerprints against authenticated signaling. Include a real decoder and color conversion in the size and CPU measurements. Try VP8 first and record what Element negotiates.

**Decision after the prototype.** Require a working guest decode using the same synthetic publisher, with no Matrix dependency, before integrating the two paths. Record build reproducibility, dependency licenses, per-target bytes, peak memory, CPU time, first frame and dropped frames. Test x86-64-v3 first, then x86-64-v2 and ARM64. If neither candidate fits, report the specific missing runtime or codec support and cost it separately. A host gateway would terminate media outside CorgOS and change the trust model. It requires a separate decision and cannot pass native acceptance.

**Space budget.** The published x86-64-v3 USB root had 1,928 KiB free in 44 MiB. The installed X1 A/B EFI volume had about 1,100 KiB free in 48 MiB. Measure both the installed files including symbols and the compressed RAM payload. [The builder](../tools/build_live_media.py) can enlarge a new image. For hardware trials stage a verified optional executable in RAM or use larger separate test media. Keep the existing recovery slot intact.

## 3. Implement the call in reviewable changes

Develop room state and networking independently. Combine them once the guest can join and the receiver can decode a track. If the reference room requires end-to-end encryption, move encrypted receive ahead of the first video milestone. Require verified encryption and local consent for sharing real camera and microphone data.

| Change | Deliverable | Evidence required |
| --- | --- | --- |
| A. Shared room state | Extract a host-testable `no_std` reducer from [matrix/rtc.rs](../corgos/user/apps/src/bin/matrix/rtc.rs). Keep formatting in the clients. Add the observed Element profile and preserve the existing snapshot output. | Compare the final roster across equivalent snapshots, split batches and duplicate events for each supported profile. Discovery still issues only the existing three GETs for the supported fixture. |
| B. Network primitives | Add deadline-aware UDP send and receive, local address and assigned port reporting, NIC-specific UDP bind and cancellation. Cover TLS reads, writes, DNS and connect with absolute deadlines. | On two NICs, bind port zero and verify the advertised endpoint by receiving packets. Test truncation, queue saturation, unplug, stalled handshake and prompt cancellation. |
| C. Membership and grants | Add a dedicated Matrix device session, explicit join, refresh, leave, scoped grant acquisition and per-track identity checks. Keep the device camera and mic closed. | The reference peer sees the guest join and leave. Kill the guest and verify membership expires. A grant failure after join cleans up the membership. |
| D. Receive video | Join from Snout, subscribe to one verified participant, decode and present the latest frame on the console. Add a desktop action that hands off to Snout and returns on exit. | Pass the first milestone on both guest architectures, then on the 9370 and X1. Verify zero capture requests and successful repeat calls. |
| E. Receive audio | Decode Opus, buffer by timestamp, resample to the existing 48 kHz stereo output and drive video timing from audio. Add a revocable per-user playback stream. | As `corgi`, hear synthetic speech or test tones with bounded delay. Check underruns, drift, stop and device reuse. Keep the raw audio endpoint restricted. |
| F. Encrypted rooms | Integrate a maintained Matrix crypto implementation with a private device store, verification, encrypted membership and transport frame protection. | An encrypted Element call works across join, participant departure, rekey and reconnect. Missing keys or a device mismatch stop affected media. |
| G. Publish video | Test a synthetic source and adaptive subscriptions first. Then add MJPEG decode, pixel conversion, video encoding and explicit camera consent. | Element renders a moving picture from each laptop. Verify pause, keyframe recovery, camera light, immediate revocation and a second call. |
| H. Voice | Add an input path to [audiod](../corgos/user/servers/src/bin/audiod.rs), a separate microphone lease, Opus encoding and mute. Start with headsets. | Verify mute stops transmission and releases input. Measure echo before enabling speakers. |
| I. Call controls | Open an authorized call slot or start the corresponding compatibility session. Add [ringing](https://github.com/matrix-org/matrix-spec-proposals/pull/4075), answer, decline and missed-call handling. | Test both directions against Element. Decline opens no devices. Verify simultaneous answer on a second device, cancellation while ringing and late notifications. |

Defer group layouts, screen sharing, reactions, recording and older non-MatrixRTC VoIP signaling. Leave #29 open through verified two-way calls and incoming-call controls.

### First patches

1. Add an opt-in `tools/test_element_call.py` runner and a pinned service manifest. Generate local credentials at runtime, scope the CA to the fixture and destroy test accounts and volumes on exit. Retain only redacted fixtures under `corgos/net/tests/fixtures/social/`. Keep the default test suite offline.
2. Move the pure event parser and roster into a shared `corgos_net::matrix` module. Feed it events and monotonic time, return typed room, participant, expiry and transport changes. Keep file access, HTTP and display text in the applications. Compare the old and new listings with [the existing fixtures](../corgos/net/tests/social/rtc.rs).
3. Add a separate `tools/test_livekit_guest.py` runner. Preserve the [loopback-only check](../tools/test_livekit.py). Use a private guest network for the SFU and send a short-lived test grant over a private channel. Compare decoded frame IDs at the renderer against the host publisher. Measure dropped and duplicate frames separately.
4. Add the UDP endpoint query and cancellable operations across the [ABI](../corgos/abi/src/posix.rs), `libposix`, `posixd` and `netd`. Keep existing blocking calls compatible. Use a disposable guest to verify port allocation, readiness, cancellation and descriptor reuse before connecting the receiver.

## 4. Session ownership and failure handling

The proposed console command is `snout --matrix-join HOST --token FILE ROOM_ID`. It should show the account, room, participants, service and encryption status before asking to join. The desktop can reuse its [foreground handoff](../corgos/user/apps/src/bin/desktop/snout.rs). A single ordinary-user session owns the call. Starting an OS-wide service or running Snout as root is unnecessary.

Give each join attempt a generation number. Tag every asynchronous result with it. The Matrix client owns account credentials, membership and destination policy. Use a dedicated device token file in the lab. Before public rollout add account enrollment, renewal, sign-out and device removal. Treat RAM boots as ephemeral devices and provide a way to revoke lost sessions. Pass the media worker only the approved destination, scoped grant, expected identities and required media keys. The foreground UI owns consent. Report the stage that failed, such as discovery, device verification, authorization, ICE, media keys or decode, so a blank screen is diagnosable.

1. **Inspect.** Use the [private file reader](../corgos/user/apps/src/bin/social/request.rs) and `/account/whoami` to bind the account and device. Do not borrow an Element device's token or advance another client's sync. Require the local user to be joined to the room. Opening an empty slot, joining a room and joining its call are separate actions.
2. **Confirm and join.** After local consent, recheck room state. Maintain one sync owner per device. Apply timeline, sticky replacements, redactions, final room state and to-device updates before committing `next_batch`. Preserve the 512 KiB response limit and 1,024 state and 512 combined timeline and sticky event limits. Bound the accumulated roster as well. If state is incomplete or the stream has a gap, pause media and resync before trusting it. Block a second owner.
3. **Maintain membership.** For [MatrixRTC](https://spec.matrix.org/v1.20/client-server-api/#real-time-communication-matrixrtc), generate a fresh member ID from secure randomness on each join and use it as the sticky key. Schedule delayed leave, renew before expiry using monotonic time and reconcile a lost reply with sync. Reuse the transaction ID for a retry of the same send. For room state, update only this device's entry and guard against a stale leave erasing a later join. Test service-managed and client-managed expiry separately. Require a working disconnect cleanup path in the fixture.
4. **Authorize and subscribe.** Keep the Matrix bearer on the configured HTTPS homeserver. For compatibility, send only the short-lived OpenID credential to a validated authorization service. Send its grant only to the intended WSS endpoint. Reject redirects and unapproved room-supplied endpoints. Bind each track to the expected room, session, member, transport and participant identity. Quarantine unmapped tracks and show a warning. A grant permitting publication never implies local consent.
5. **Stop locally first.** On hangup, console switch, logout, loss of eligibility or device revocation, invalidate the generation, revoke capture, stop playback and clear the frame. Close media, send a bounded leave and release sockets, workers and grants even if the server is unreachable. Report an unconfirmed leave. Ignore replies from older generations. A reconnect must revalidate the room and peer and keep capture off until another explicit grant.

Display **Camera off** and **Mic muted** independently of connection state. For a room with only transport protection, display **Media server can access this call**. Reserve **End-to-end encrypted** for verified protected tracks. Keep the existing **UNENCRYPTED** warning specific to the explicit LAN option. Never fall back to that mode.

For encrypted calls, persist device state privately and commit received keys with the sync cursor. Test verified device enrollment and cross-signing. In the Matrix 1.20 profile require encrypted membership and bind encrypted to-device `m.rtc.encryption_key` events to the authenticated device and member. Test the compatibility profile separately against the pinned peer. Apply the selected profile's media encryption and key rotation rules on membership changes. Reject plaintext and stale frames, pause for missing keys and leave if the room changes to an unsupported encryption policy. Test membership, transport and media key changes independently.

## 5. Runtime and test budgets

- **I/O.** [libposix](../corgos/user/libposix/src/lib.rs) holds shared scratch across blocking IPC. A second thread can stall behind a poll. Use a single nonblocking socket owner with bounded waits and a separate cancellable control worker with independent scratch. [posixd](../corgos/user/servers/src/bin/posixd.rs) currently defers datagram requests on `EAGAIN`. [netd](../corgos/user/servers/src/bin/netd.rs) pins named interfaces only for TCP. [The stack](../corgos/net/src/stack.rs) has 16 datagrams and 8 KiB per external UDP queue. Propagate first-send and bind failures, signal truncation and measure drops before changing buffers. Keep the poll set within 32 descriptors.
- **Media.** Keep one latest decoded video frame, bound encoded reassembly by size and time and request a keyframe after loss. Discard stale output without breaking inter-frame decoding. Pace audio independently. Prove queue bounds under a slow renderer. Preserve the 60-second sharing limit and the [driver lease](../corgos/abi/src/posix.rs) of 1.5 seconds idle and 65 seconds maximum. Longer sharing needs explicit renewal and independent expiry in the driver. Keep [raw audio access](../corgos/user/servers/src/posix_auth.rs) root-only.
- **Fault tests.** In isolated fixtures exercise reordered or malformed events, lost replies, closed slots, kicked users, expired grants, reconnect, TURN-only networking, NIC loss, server restarts, audio underruns and camera removal. Extend [the formal models](../formal/src/models/mod.rs) with bounded join, leave and device revocation interleavings. Assert at most one active generation, no capture without a live foreground grant and no stale completion restoring access.
- **Measurements.** Proposed first targets on an unloaded test LAN are a visible frame within five seconds of consent, at least 15 displayed fps at 320×240 over 30 seconds from a 30 fps source, and local stop within 500 ms even during an unresponsive network request. Record p50 and p95 times, negotiated and displayed rates, jitter, packet loss, CPU, memory and bytes per direction. Keep performance targets separate from observed results.
- **Acceptance.** Repeat 20 join and leave cycles as `corgi` in disposable guests. Compare descriptors, threads, media buffers, leftover memberships and memory after warm-up. Then test the [9370](xps_9370_bringup.md) and [X1](x1_carbon_gen6_bringup.md) one at a time, including Ethernet and Wi-Fi on the X1. Collect `free -v`, `perf stacks`, `/proc/daemons` and `dmesg` from a separate root session. Exclude sensitive data from logs, traces, crash dumps and test artifacts. Keep direct Snout and Matrix text regressions green.

## First review checkpoint

Review the three parallel experiments after one engineering week. Deliver a reproducible call trace with synthetic identifiers, a guest build and size report or the first concrete port blocker, and replay tests. Estimate the remaining work from those results. A native WebRTC port, a verified Matrix device store and hardware microphone capture are each substantial independent work items.

The current offline and guest checks can be repeated from the project root. The [LiveKit host check](snout.md#test-livekit-video-on-the-host) has separate prerequisites.

```sh
cargo test --locked --offline -p corgos_net --test social --test snout
python3 tools/test_matrix.py -a x86_64
python3 tools/test_matrix.py -a aarch64
```

Protocol references include the [room call application](https://github.com/matrix-org/matrix-spec-proposals/blob/main/proposals/4196-matrixrtc-m-call.md), [LiveKit transport and participant mapping](https://github.com/matrix-org/matrix-spec-proposals/blob/main/proposals/4195-matrixrtc-livekit.md) and [authorization and delegated leave flows](https://github.com/element-hq/lk-jwt-service/blob/main/docs/how-it-works.md).
