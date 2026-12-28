"""Compare guest enrollment to public fingerprints posted by stock Element."""

import re

from livekit.protocol.models import Encryption

from .stack import check

INIT = b"Create and publish keys for this dedicated device? [y/N] "
VERIFY = b"Did both fingerprints match exactly? [y/N] "


def command(lab, peer):
    if peer.guest_token == "observer/session":
        return f"matrix {lab.name} device observer"
    return f"matrix {lab.name} --token {peer.guest_token} device observer"


async def login(console, lab, peer, prompt):
    console.send(f"matrix {lab.name} device observer login {peer.user}\n".encode())
    await console.expect(b"Password (hidden, Esc cancels): ")
    password = peer.login_password.encode()
    peer.login_password = None
    console.send(password + b"\n")
    output = await console.expect(prompt)
    check(password not in output, "console echoed a credential")
    match = re.search(rb"Signed in as (\S+) on device ([a-zA-Z0-9]+)\r?\n", output)
    check(match and match[1].decode() == peer.user, "unexpected account")
    device = match[2].decode()
    check(device != peer.device, "login reused the fixture device")
    peer.select_device(device)
    lab.mark("Guest signed in with a fresh device and private session")


async def logout(console, lab, peer, prompt):
    console.send(f"matrix {lab.name} device observer logout\n".encode())
    await console.expect(b"Sign out and remove this session and its local identity? [y/N] ")
    console.send(b"y")
    check(b"Signed out of dedicated Matrix session" in await console.expect(prompt), "logout failed")
    devices = await peer.matrix("GET", "/devices")
    check(all(d["device_id"] != peer.device for d in devices["devices"]), "device still registered")
    lab.mark("Synapse confirmed logout of the guest device")


def watch(page, lab, peer):
    # Observe the disposable browser's own public keys before they reach
    # Synapse. The comparison must be independent of the /keys/query response.
    def upload(request):
        if request.method == "POST" and request.url == lab.origin + "/_matrix/client/v3/keys/upload":
            keys = request.post_data_json.get("device_keys")
            if keys and keys["user_id"] == peer.element:
                peer.browser_device = keys

    page.on("request", upload)


def fingerprints(output, doc):
    device = doc["device_id"]
    for label in ("ed25519", "curve25519"):
        public = doc["keys"][f"{label}:{device}"]
        check(re.fullmatch(r"[A-Za-z0-9+/]{43}", public), "invalid fingerprint")
        check(public.encode() in output.split(), "public key mismatch")


async def enroll(console, lab, peer, prompt):
    console.send((command(lab, peer) + " init\n").encode())
    await console.expect(INIT)
    console.send(b"y")
    output = await console.expect(prompt)
    query = await peer.matrix("POST", "/keys/query", {"device_keys": {peer.user: [peer.device]}})
    fingerprints(output, query["device_keys"][peer.user][peer.device])
    lab.mark("Guest published signed keys matching its device")


async def verify(console, lab, peer, prompt):
    device = peer.browser_device["device_id"]
    check(re.fullmatch(r"[A-Za-z0-9]+", device) and device == peer.remote_device, "unexpected device")
    console.send(f"{command(lab, peer)} verify {peer.element} {device}\n".encode())
    output = await console.expect(VERIFY)
    fingerprints(output, peer.browser_device)
    console.send(b"y")
    check(b"Verified Matrix device" in await console.expect(prompt), "device not verified")
    lab.mark("Guest verified both Element fingerprints")


def secure_command(lab, peer):
    check(re.fullmatch(r"![A-Za-z0-9._:+/=-]+", peer.room), "unexpected room ID")
    return (
        f"snout --matrix-join-secure {lab.name} --token {peer.guest_token} observer '{peer.room}'\n".encode()
    )


async def join(console, lab, peer, prompt):
    command = secure_command(lab, peer)
    console.send(command)
    raw = await console.expect(prompt)
    check(b"verify the peer's Matrix device before joining" in raw, "unverified device accepted")
    check(len(lab.grants) == 1, "unverified guest requested authorization")
    lab.mark("Guest refused the unverified peer")
    await verify(console, lab, peer, prompt)
    intro = b"Join this protected call? [y/N] "
    console.send(command)
    output = await console.expect(intro)
    for detail in (
        b"Camera off",
        b"Mic muted",
        b"Requires end-to-end protected media",
        b"Call membership is public",
        peer.element.encode(),
        peer.remote_device.encode(),
        lab.livekit.encode(),
        peer.browser_device["keys"]["ed25519:" + peer.remote_device].encode(),
    ):
        check(detail in output, "missing protected confirmation detail")
    check(len(lab.grants) == 1, "guest requested authorization before consent")
    console.send(b"y")
    await console.expect(b"Joining protected Matrix call...")
    lab.mark("Guest consented to a protected call")
    await console.expect(b"Verified Matrix media keys")
    lab.mark("Guest authenticated Element's Olm key delivery")


def validate(lab, output, chart, mic):
    check(b"End-to-end encrypted" in output, "guest did not show encryption status")
    check(b"Media server can access" not in output, "protected call downgraded")
    check(lab.guest.received_encryption == {Encryption.GCM}, "Element did not publish GCM video")
    if chart:
        check(lab.guest.offered_encryption == {Encryption.GCM}, "Snout did not publish GCM video")
    if mic:
        check(lab.guest.offered_audio == {Encryption.GCM}, "Snout did not publish GCM audio")
    lab.mark("Confirmed protected tracks and the guest encryption indicator")
