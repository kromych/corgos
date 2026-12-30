# Element Call on loopback

These opt-in tests run **unmodified Element Web** with its embedded call widget,
Synapse, lk-jwt-service, LiveKit and Chromium. All are native host processes.
The [manifest](manifest.json) pins the releases, browser build, Element assets
and Python packages. No container images are involved.

- `tools/test_element_call.py` joins with an independent Matrix REST client and
  the LiveKit Python SDK. It subscribes only to the expected camera, verifies
  the signed participant and room, and decodes ten advancing frame numbers.
- `tools/test_element_guest.py` runs `snout --matrix-join` as `corgi` in QEMU.
  It checks consent, the signed grant, ten advancing numbers reconstructed
  from terminal cells, membership renewal, Q and both departures. The guest
  performs its own WSS, ICE, DTLS, SRTP and VP8 processing.
- `--secure` runs `snout --matrix-join-secure` with a dedicated device in an
  encrypted room. It checks enrollment, refusal of an unverified device,
  both fingerprints, consent, authenticated key exchange and GCM video.
- `--login` starts a protected call with no token on the guest disk. The
  guest signs in with a disposable password, uses the new device for the
  call and signs out. A separate fixture device checks the server removed it.
- `tools/test_element_controls.py` exercises answering, declining and
  starting calls, including a remote rejection in Element. Use
  `--case answer`, `--case decline`, `--case start` or `--case reject`
  to select one case. Add `--secure` to verify Megolm notifications and
  declines in a private encrypted room. The guest pins the browser device
  before either user rings.

## Prepare the host

Use a fresh directory. The tested host was Apple silicon with Rust, Go, uv,
lsof and the CorgOS QEMU build environment. Place a trusted
[LiveKit server 1.14.1](https://github.com/livekit/livekit/releases/tag/v1.14.1)
at `target/rtc-local/bin/livekit-server` as for the [SFU test](../../docs/snout_testing.md#test-livekit-video-on-the-host).
Run these commands at the repository root. Cargo builds from a temporary
working directory to avoid inheriting the OS workspace's offline registry.

```sh
set -eu
d="$PWD/target/element-fixture"
uv venv --python 3.12 "$d/.venv"
py="$d/.venv/bin/python"
python3 -c 'import json; print(*("%s==%s" % p for p in json.load(open("tools/element_call/manifest.json"))["python_packages"].items()), sep="\n")' > "$d/requirements.txt"
(cd /tmp && uv pip install --python "$py" -r "$d/requirements.txt")
PLAYWRIGHT_BROWSERS_PATH="$d/browsers" "$py" -Im playwright install --only-shell chromium
curl -fLsS https://github.com/element-hq/element-web/releases/download/v1.12.38/element-v1.12.38.tar.gz -o "$d/element.tar.gz"
curl -fLsS https://codeload.github.com/element-hq/lk-jwt-service/tar.gz/refs/tags/v0.11.0 -o "$d/lk-src.tgz"
(cd "$d" && shasum -a 256 -c <<'SUM'
ecd24924da6c39a4d2bd73ec8855f710306435bb578705976fb8e8c8071e133c  element.tar.gz
322525ef5804fb4f94672f122029ca000741e469dabc8385d21db3f4c37582f5  lk-src.tgz
SUM
)
tar -xzf "$d/element.tar.gz" -C "$d"
tar -xzf "$d/lk-src.tgz" -C "$d"
src="$d/lk-jwt-service-0.11.0"
if [ "$(uname)" = Darwin ]; then
    "$py" -IB tools/element_call/ca_darwin.py "$src"
fi
(cd /tmp && CARGO_PROFILE_DEV_DEBUG=0 cargo build -j4 --locked --manifest-path "$src/Cargo.toml" --target-dir "$d/build" --bin lk-jwt-service)
```

The service [documents private roots on Linux](https://github.com/element-hq/lk-jwt-service/blob/v0.11.0/docs/configuration.md).
On macOS the test-only [CA adapter](ca_darwin.py) scopes its outgoing
reqwest client to the temporary CA. It keeps certificate verification enabled.
The fixture never installs a CA, edits host routes or connects a physical
camera. The browser trusts one ephemeral leaf public key. The guest trusts
the fixture CA on its temporary disk.

## Run

```sh
py="$PWD/target/element-fixture/.venv/bin/python"
"$py" -IBu tools/test_element_call.py
"$py" -IBu tools/test_element_guest.py
"$py" -IBu tools/test_element_guest.py -a aarch64 --accel
"$py" -IBu tools/test_element_guest.py -a aarch64 --accel --login
"$py" -IBu tools/test_element_guest.py -a aarch64 --accel --secure --chart --mic --rotate
"$py" -IBu tools/test_element_controls.py -a aarch64 --accel
"$py" -IBu tools/test_element_controls.py -a aarch64 --accel --secure
```

Use `--accel` only for a matching host CPU. Use `--skip-build` only after
building the same revision and target in release mode. A passing run writes
`host.json`, `x86_64.json` or `aarch64.json` under `target/element-fixture`.
Secure guest runs use `x86_64-secure.json` and `aarch64-secure.json`.
With `--login` the names end in `-secure-login.json`.
Control runs write one report per case, for example
`aarch64-controls-decline-secure.json`.
These contain the versions, service digests, configuration hash, relative
timings, normalized event and identity vectors, media observations and
authorization routes. Failure reports show the last completed step and
source locations. Avoid recording browser traces or raw requests.

## What the tests cover

[The stack](stack.py) creates two non-admin users, a private non-federating
version 12 room, an ephemeral SQLite database and a local appservice.
The browser uses a synthetic grayscale camera and a silent microphone.
The default room has **no end-to-end encryption**. TLS and DTLS-SRTP protect
the transport. The media server can read the video. With `--chart`, the guest
also sends red, green and blue frames and the browser checks their pixels.

The observed default combines `org.matrix.msc3401.call.member` room state,
a stable homeserver `/rtc/livekit/get_token` request and hashed participant
IDs. The widget also delegates delayed leave. The test checks the mixed-case
request slot `m.call#ROOM` and lower-case room hash input `m.call#room`.
These tests do not cover legacy OpenID or sticky membership.

### Encrypted media

With `--secure` the room has a Megolm policy. Call membership is still visible
to room members. The guest checks both device fingerprints against the public
keys the test observes in Chromium's outgoing upload, before Synapse receives
them. This models an independent manual comparison. It does not exercise
interactive SAS verification, cross-signing or encrypted chat.

The guest authenticates the peer's Olm event before passing media keys to
Snout. The test checks the encryption indicator and LiveKit track metadata.
`--rotate` enables the secure return chart and waits for a second encrypted
delivery to Element at about 60 seconds. It then checks a fresh RGB sequence
in the browser after the activation delay.

`--mic` enables secure mode and connects a QEMU HDA microphone to the
`none` backend, which supplies silence. The guest cancels a camera prompt,
denies microphone consent and confirms a new challenge on the console.
The test checks the microphone indicator, guest voice blocks, a GCM audio
track and Element's inbound audio packet and sample counters using Chromium
WebRTC statistics. It then opens the camera confirmation prompt, mutes
input with M and checks `/proc/audio` after Q.
This checks the media path and permissions. It does not measure audio
quality or test a physical microphone or camera.

### Isolation

LiveKit binds one loopback UDP port with ICE lite and no TURN or public STUN.
For QEMU, the [guest WSS endpoint](guest_proxy.py) translates only the SFU
candidate address from `127.0.0.1` to slirp's host alias `10.0.2.2`. A
[local CONNECT tunnel](nat.py) lets the host browser and authorization service
use that same advertised WSS URL with the original candidates. Media goes
directly between QEMU and the SFU. The fixture removes the keys, browser
profile, guest disk, synthetic input files and service state on normal exit.
