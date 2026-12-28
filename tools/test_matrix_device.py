#!/usr/bin/env python3
"""Exercise dedicated Matrix enrollment in QEMU against a disposable HTTPS fixture."""
import argparse
import copy
import http.server
import json
from pathlib import Path
import secrets
import shutil
import subprocess
import tempfile
import threading
import time
import urllib.parse

from fixture_tls import certificates
from test_corgit_guest_history import Console, PROMPT
from test_https8 import guest, run

ALICE = "@alice:example.org"
BOB = "@bob:example.org"
LOGIN = "/_matrix/client/v3/login"
PUBLISH = b"Create and publish keys for this dedicated device? [y/N] "
VERIFY = b"Did both fingerprints match exactly? [y/N] "
ROOM = "!lab:example.org"
CALL = "org.matrix.msc3401.call.member"
MEMBER = f"/_matrix/client/v3/rooms/{ROOM}/state/{CALL}/_{ALICE}_FRESH_m.call"
CONSENT = b"Join this protected call? [y/N] "
LOGOUT = b"Sign out and remove this session and its local identity? [y/N] "
ENCRYPTED = "m.room.encrypted"
TRUST = b"verify exactly one device"
RING = f"Ring {BOB} as a viewer? [y/N] ".encode()


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def reply(self, value, status=200):
        body = json.dumps(value).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def auth(self):
        auth = self.headers["Authorization"]
        assert auth and auth.startswith("Bearer ")
        return self.server.tokens[auth[7:]]

    def do_PUT(self):
        user, device = self.auth()
        path = urllib.parse.unquote(self.path)
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        lab = self.server
        if path.startswith(f"/_matrix/client/v3/sendToDevice/{ENCRYPTED}/"):
            recipient = (BOB, "PROVISIONED") if user == ALICE else (ALICE, "FRESH")
            ((target, devices),) = body["messages"].items()
            ((name, content),) = devices.items()
            assert (target, name) == recipient and user not in lab.deliveries
            assert content["algorithm"] == "m.olm.v1.curve25519-aes-sha2"
            curve = lab.keys[recipient]["keys"]["curve25519:" + name]
            assert list(content["ciphertext"]) == [curve]
            lab.deliveries[user] = {"type": ENCRYPTED, "content": content, "sender": user}
            return self.reply({})
        if path.startswith(f"/_matrix/client/v3/rooms/{ROOM}/send/{ENCRYPTED}/"):
            assert user in lab.deliveries and user not in lab.controls
            assert body["algorithm"] == "m.megolm.v1.aes-sha2"
            assert body["device_id"] == device
            assert body["sender_key"] == lab.keys[user, device]["keys"]["curve25519:" + device]
            assert not {"notification_type", "session_key", "m.mentions"}.intersection(body)
            reference = "$updated" if user == ALICE else "$ring"
            assert body["m.relates_to"] == {"rel_type": "m.reference", "event_id": reference}
            event = "$ring" if user == ALICE else "$declined"
            lab.controls[user] = {"type": ENCRYPTED, "content": body, "sender": user, "event_id": event,
                                  "origin_server_ts": time.time_ns() // 1_000_000}
            return self.reply({"event_id": event})
        assert (user, device) == (ALICE, "FRESH") and path == MEMBER
        if body:
            assert body["device_id"] == "FRESH" and body["membershipID"] == ALICE + ":FRESH"
            lab.saved = body
        self.server.writes.append("join" if body else "leave")
        self.server.member = body
        self.reply({"event_id": "$updated"})

    def sync(self):
        lab = self.server
        lab.syncs += 1
        rows = [
            {"type": "m.room.create", "state_key": "", "content": {"room_version": "11"}},
            {"type": "m.room.member", "state_key": ALICE, "content": {"membership": "join"}},
            {"type": "m.room.member", "state_key": BOB, "content": {"membership": "join"}},
            {"type": CALL, "event_id": "$call", "sender": BOB, "origin_server_ts": lab.origin,
             "state_key": f"_{BOB}_PROVISIONED_m.call",
             "content": {"application": "m.call", "scope": "m.room", "call_id": "",
                         "membershipID": BOB + ":PROVISIONED", "device_id": "PROVISIONED",
                         "foci_preferred": [lab.service], "focus_active": {"focus_selection": "multi_sfu"}}},
        ]
        if lab.mode in ("idle", "bad-claim", "late", "replay"):
            rows.pop()
        if lab.mode == "group":
            rows.append({"type": "m.room.member", "state_key": "@cat:example.org",
                         "content": {"membership": "join"}})
        if lab.mode != "plain":
            event = "$new" if lab.mode == "changed" and lab.syncs > 1 else "$encryption"
            rows.append({"type": "m.room.encryption", "state_key": "", "event_id": event,
                         "content": {"algorithm": "m.megolm.v1.aes-sha2"}})
        room = {"state_after": {"events": rows}, "timeline": {"events": []}}
        batch = {"next_batch": f"cursor{lab.syncs}", "rooms": {"join": {ROOM: room}}}
        member = lab.saved if lab.mode in ("late", "replay") else lab.member
        if member:
            rows.append({"type": CALL, "sender": ALICE, "state_key": f"_{ALICE}_FRESH_m.call",
                         "event_id": "$updated", "origin_server_ts": member["created_ts"],
                         "content": member})
            if lab.mode == "revoked":
                batch["device_lists"] = {"left": [BOB]}
            if lab.mode == "clear":
                batch["to_device"] = {"events": [{"type": "io.element.call.encryption_keys", "sender": BOB}]}
        if lab.mode == "late":
            # Deliver the encrypted notification first, then its room key
            # on a later /sync with no second copy of the notification.
            if lab.syncs == 1:
                room["timeline"]["events"] = [lab.controls[ALICE]]
            if lab.syncs == 2:
                batch["to_device"] = {"events": [lab.deliveries[ALICE]]}
        if lab.mode == "replay":
            room["timeline"]["events"] = [lab.controls[ALICE]]
        return self.reply(batch)

    def do_GET(self):
        if self.path == LOGIN:
            assert not self.headers.get("Authorization")
            flow = "m.login.sso" if self.server.sso else "m.login.password"
            return self.reply({"flows": [{"type": flow}]})
        if self.path == "/_matrix/client/versions":
            assert not self.headers.get("Authorization")
            return self.reply({"versions": ["v1.20"]})
        user, device = self.auth()
        if self.path == "/_matrix/client/v1/rtc/transports":
            return self.reply({"transports": [self.server.service]})
        if self.path.startswith("/_matrix/client/v3/sync?"):
            return self.sync()
        if urllib.parse.unquote(self.path) == MEMBER:
            return self.reply(self.server.member)
        if self.path == "/_matrix/client/v3/account/whoami":
            if user == ALICE and self.server.fail_identity:
                return self.reply({"errcode":"M_UNKNOWN"}, 503)
            return self.reply({"user_id": user, "device_id": device})
        if self.path == "/_matrix/client/v3/joined_rooms":
            return self.reply({"joined_rooms": ["!lab:example.org"]})
        raise AssertionError("unexpected GET")

    def do_POST(self):
        lab = self.server
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if self.path == LOGIN:
            assert not self.headers.get("Authorization")
            assert body["identifier"] == {"type": "m.id.user", "user": ALICE}
            assert body["type"] == "m.login.password" and not body["refresh_token"]
            assert "device_id" not in body and body["initial_device_display_name"]
            assert secrets.compare_digest(lab.password, body["password"])
            lab.tokens[lab.session] = (ALICE, "FRESH")
            return self.reply({"access_token": lab.session, "user_id": ALICE, "device_id": "FRESH"})
        user, device = self.auth()
        if self.path == "/_matrix/client/v3/logout":
            assert (user, device) == (ALICE, "FRESH") and body == {}
            del lab.tokens[lab.session]
            return self.reply({})
        if self.path == "/_matrix/client/v3/keys/query":
            ((peer, (target,)),) = body["device_keys"].items()
            keys = copy.deepcopy(lab.keys.get((peer, target)))
            if lab.corrupt == target and keys:
                keys["signatures"] = {}
            return self.reply({"failures": {}, "device_keys": {peer: {target: keys} if keys else {}}})
        if self.path == "/_matrix/client/v3/keys/claim":
            assert body["one_time_keys"] == {BOB: {"PROVISIONED": "signed_curve25519"}}
            name, claim = lab.otks[BOB, "PROVISIONED"].popitem()
            if lab.mode == "bad-claim":
                claim["signatures"] = {}
            return self.reply({"one_time_keys": {BOB: {"PROVISIONED": {name: claim}}}, "failures": {}})
        assert self.path == "/_matrix/client/v3/keys/upload"
        otks = lab.otks.setdefault((user, device), {})
        if body:
            keys = body["device_keys"]
            assert (keys["user_id"], keys["device_id"]) == (user, device)
            assert "signatures" in keys
            assert all(k.startswith("signed_curve25519:") for k in body["one_time_keys"])
            lab.keys[user, device] = keys
            otks.update(body["one_time_keys"])
            if lab.lost:
                lab.lost = False
                lab.pending = body
                return self.reply({"errcode": "M_UNKNOWN"}, 503)
            if lab.pending is not None:
                assert lab.pending == body
                lab.pending = None
        self.reply({"one_time_key_counts": {"signed_curve25519": len(otks)}})


def exercise(proc, lab):
    console = Console(proc)
    console.expect(b"tty1 login: ", 110)
    console.command("corgi", b"Password: ")
    console.command("")
    console.check("sudo chown corgi /etc/matrix.token && echo READY", b"READY")
    host = f"10.0.2.2:{lab.server_port}"
    guest_session = f"matrix {host} device alice"
    external = f"matrix {host} --token /etc/matrix.token device bob"

    def check(cmd, expected, question=None, answer=b"y", forbidden=None):
        out = console.command(cmd, question or PROMPT, 35)
        if question:
            proc.stdin.write(answer)
            proc.stdin.flush()
            out += console.expect(PROMPT, 45)
        out = b"\n".join(out)
        for hidden in (lab.provisioned, lab.session, lab.password):
            assert hidden.encode() not in out, "credential disclosed"
        assert expected in out, (expected, out[-400:])
        assert forbidden is None or forbidden not in out

    check(external + " logout", b"cannot log in or out")
    check(external + " init", b"operation cancelled", PUBLISH, b"n")
    assert not lab.keys
    for program in ["matrix", "snout"]:
        help_text = b"\n".join(console.command(program + " --help"))
        for control in (b"join-secure", b"wait-secure", b"start-secure", b"generated chart",
                        b"C then Y", b"four-digit", b"half-duplex"):
            assert control in help_text, (program, control)
    lab.lost = True
    check(external + " init", b"delivery unknown", PUBLISH)
    assert lab.pending and lab.otks[BOB, "PROVISIONED"]
    check(external + " renew", b"Ed25519")
    assert lab.pending is None
    check(external + " init", b"device already registered")
    check(external.replace("device bob", "device duplicate") + " init", b"device already registered")
    check(external + " show", b"Curve25519")
    for change, restore in [("chmod 644", "chmod 600"), ("sudo chown root", "sudo chown corgi")]:
        console.check(change + " bob/.device-head && echo CHANGED", b"CHANGED")
        check(external + " show", b"private Matrix device storage unavailable")
        console.check(restore + " bob/.device-head && echo RESTORED", b"RESTORED")
        check(external + " show", b"Ed25519")
    print("Provisioned Matrix device passed consent, upload retry and duplicate registration checks")
    lab.sso = True
    check(guest_session + " login " + ALICE, b"does not support password login")
    lab.sso = False
    lab.fail_identity = True
    check(guest_session + " login " + ALICE, b"HTTPS request failed", b"Password (hidden, Esc cancels): ",
          lab.password.encode() + b"\n")
    assert lab.tokens == {lab.provisioned: (BOB, "PROVISIONED")}
    lab.fail_identity = False
    check(guest_session + " login " + ALICE, b"Signed in as", b"Password (hidden, Esc cancels): ",
          lab.password.encode() + b"\n")
    check(guest_session + " login " + ALICE, b"already exists")
    check(guest_session + " init", b"Ed25519", PUBLISH)
    check(f"matrix {host} --token alice/session rooms", b"!lab:example.org")
    check(f"matrix {host} --token alice/session device alice show", b"Ed25519")
    check("matrix 10.0.2.2:1 --token alice/session device alice show", b"different homeserver")
    check("matrix 10.0.2.2:1 --token alice/session rooms", b"different homeserver")
    check("matrix 10.0.2.2:1 device alice logout", b"different homeserver")
    check(guest_session + " renew", b"Curve25519")
    assert lab.otks[ALICE, "FRESH"]
    print("Dedicated password login, authority binding and key renewal passed")
    verify = guest_session + " verify " + BOB + " PROVISIONED"
    lab.corrupt = "PROVISIONED"
    check(verify, b"invalid Matrix device signature")
    lab.corrupt = None
    check(verify, b"operation cancelled", VERIFY, b"n")
    protected = f"matrix {host} --token alice/session join-secure alice '{ROOM}'"
    start = f"snout --matrix-start-secure {host} --token alice/session alice '{ROOM}'"
    wait = f"snout --matrix-wait-secure {host} --token /etc/matrix.token bob '{ROOM}'"
    lab.mode, lab.syncs, lab.writes, lab.member = "protected", 0, [], {}
    lab.origin = time.time_ns() // 1_000_000
    lab.service = {"type": "livekit", "url": "wss://sfu.example.org",
                   "livekit_service_url": "https://auth.example.org"}
    check(protected, b"verify the peer")
    check(start, TRUST)
    check(wait, TRUST)
    check(verify, b"Verified Matrix device", VERIFY)
    lab.mode = "plain"
    check(protected, b"expected unchanged encrypted Element room state")
    lab.mode = "protected"
    check(f"snout --matrix-join-secure {host} --token alice/session alice '{ROOM}'",
          b"operation cancelled", CONSENT, b"n")
    lab.mode, lab.syncs = "changed", 0
    check(protected, b"membership changed", CONSENT)
    assert not lab.writes
    for mode, expected in [("revoked", b"membership changed"), ("clear", b"refusing cleartext")]:
        lab.mode, lab.writes = mode, []
        check(protected, expected, CONSENT)
        assert lab.writes == ["join", "leave"] and not lab.member
    print("Protected calls rejected unverified peers, changed policy, device revocation and cleartext keys")
    check(external + " verify " + ALICE + " FRESH", b"Verified Matrix device", VERIFY)
    lab.writes, lab.deliveries, lab.controls = [], {}, {}
    lab.mode = "group"
    check(start, b"exactly two joined users")
    check(wait, b"exactly two joined users")
    lab.mode = "bad-claim"
    check(start, b"operation cancelled", RING, b"n")
    check(start, b"invalid Matrix device signature", RING)
    assert not lab.writes and not lab.deliveries
    lab.mode = "idle"
    console.command(start, RING, 40)
    proc.stdin.write(b"y")
    proc.stdin.flush()
    console.expect(f"Ringing {BOB}   [Q] Cancel".encode(), 30)
    proc.stdin.write(b"q")
    proc.stdin.flush()
    assert b"call cancelled" in b"\n".join(console.expect(PROMPT, 30))
    assert lab.writes == ["join", "leave"] and not lab.member
    lab.mode, lab.syncs = "late", 0
    check(wait, b"Declined Matrix call", b"[D] Decline   [Q] Cancel", b"d")
    assert list(lab.controls) == [ALICE, BOB] and lab.writes == ["join", "leave"]
    lab.mode = "replay"
    check(wait, b"stopped waiting", b"[Q] Cancel", b"q", b"Incoming Matrix call")
    assert lab.writes == ["join", "leave"]
    print("Two verified devices rang and declined with a late room key and a replayed notification")
    check(verify, b"Device already verified")
    check(verify.replace(" verify ", " forget "), b"Removed local trust",
          b"Forget fingerprint verification and the local Olm session? [y/N] ")
    check(verify, b"operation cancelled", VERIFY, b"n")
    check(guest_session + " logout", b"operation cancelled", LOGOUT, b"n")
    assert len(lab.tokens) == 2
    check(guest_session + " logout", b"Signed out", LOGOUT)
    assert lab.tokens == {lab.provisioned: (BOB, "PROVISIONED")}
    check(guest_session + " show", b"private token file")
    check(external + " show", b"Ed25519")
    print("Fingerprint verification, canceled logout and session-local revocation passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("-a", "--arch", choices=("x86_64", "aarch64"), default="x86_64")
    parser.add_argument("--accel", action="store_true")
    parser.add_argument("--matrix", type=Path, help="inject a matrix-device executable into the disposable disk")
    parser.add_argument("--snout", type=Path, help="inject the matching Snout executable")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="corgos-device-") as tmp, \
            http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler) as lab:
        work = Path(tmp)
        lab.provisioned = secrets.token_urlsafe()
        lab.password = secrets.token_hex(8) + '"\\'
        lab.session = secrets.token_urlsafe()
        lab.tokens = {lab.provisioned: (BOB, "PROVISIONED")}
        lab.keys, lab.otks = {}, {}
        lab.lost, lab.sso = False, False
        lab.pending, lab.corrupt = None, None
        ctx = certificates(work)
        lab.socket = ctx.wrap_socket(lab.socket, server_side=True, do_handshake_on_connect=False)
        cmd = guest(args.arch, args.accel, work)
        fs = work / "target" / f"rootfs-{args.arch}"
        for app, replacement in (("matrix", args.matrix), ("snout", args.snout)):
            if replacement:
                dest = fs / "bin" / app
                # The assembled tree may use hard links to existing build outputs.
                dest.unlink()
                shutil.copy2(replacement, dest)
        token = fs / "etc/matrix.token"
        token.write_text(lab.provisioned + "\n")
        token.chmod(0o600)
        run.mkext2.build_ext2_image(fs, work / f"disk-{args.arch}.img", size_mib=64)
        token.unlink()
        thread = threading.Thread(target=lab.serve_forever, daemon=True)
        thread.start()
        try:
            with subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as proc:
                try:
                    exercise(proc, lab)
                finally:
                    proc.kill()
        finally:
            lab.shutdown()
            thread.join()


if __name__ == "__main__":
    main()
