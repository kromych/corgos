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

from fixture_tls import certificates
from test_corgit_guest_history import Console, PROMPT
from test_https8 import guest, run

ALICE = "@alice:example.org"
BOB = "@bob:example.org"
LOGIN = "/_matrix/client/v3/login"
PUBLISH = b"Create and publish keys for this dedicated device? [y/N] "
VERIFY = b"Did both fingerprints match exactly? [y/N] "
LOGOUT = b"Sign out and remove this session and its local identity? [y/N] "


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

    def do_GET(self):
        if self.path == LOGIN:
            assert not self.headers.get("Authorization")
            flow = "m.login.sso" if self.server.sso else "m.login.password"
            return self.reply({"flows": [{"type": flow}]})
        user, device = self.auth()
        if self.path == "/_matrix/client/v3/account/whoami":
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

    def check(cmd, expected, question=None, answer=b"y"):
        out = console.command(cmd, question or PROMPT, 35)
        if question:
            proc.stdin.write(answer)
            proc.stdin.flush()
            out += console.expect(PROMPT, 45)
        out = b"\n".join(out)
        for hidden in (lab.provisioned, lab.session, lab.password):
            assert hidden.encode() not in out, "credential disclosed"
        assert expected in out, (expected, out[-400:])

    check(external + " logout", b"cannot log in or out")
    check(external + " init", b"operation cancelled", PUBLISH, b"n")
    assert not lab.keys
    lab.lost = True
    check(external + " init", b"delivery unknown", PUBLISH)
    assert lab.pending and lab.otks[BOB, "PROVISIONED"]
    check(external + " renew", b"Ed25519")
    assert lab.pending is None
    check(external + " init", b"device already registered")
    check(external.replace("device bob", "device duplicate") + " init", b"device already registered")
    check(external + " show", b"Curve25519")
    print("Provisioned Matrix device passed consent, upload retry and duplicate registration checks")
    lab.sso = True
    check(guest_session + " login " + ALICE, b"does not support password login")
    lab.sso = False
    check(guest_session + " login " + ALICE, b"Signed in as", b"Password (hidden, Esc cancels): ",
          lab.password.encode() + b"\n")
    check(guest_session + " login " + ALICE, b"already exists")
    check(guest_session + " init", b"Ed25519", PUBLISH)
    check(f"matrix {host} --token alice/session rooms", b"!lab:example.org")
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
    check(verify, b"Verified Matrix device", VERIFY)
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
        if args.matrix:
            dest = fs / "bin/matrix"
            # The assembled tree may use hard links to existing build outputs.
            dest.unlink()
            shutil.copy2(args.matrix, dest)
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
