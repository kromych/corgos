#!/usr/bin/env python3
"""Exercise Matrix discovery, consent, membership and failed grants as corgi on local TLS."""
import argparse
import base64
import hashlib
import hmac
import http.server
import json
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse

from fixture_tls import certificates
from test_corgit_guest_history import Console, PROMPT
from test_https8 import ROOT, guest

SYNC = (ROOT / "corgos/net/tests/fixtures/social/matrixrtc.json").read_bytes()
ROOM = "!lab:example.org"
ELEMENT = (ROOT / "corgos/net/tests/fixtures/social/matrixrtc-element.json").read_bytes()
CALL = "org.matrix.msc3401.call.member"
ROOM_PATH = f"/_matrix/client/v3/rooms/{ROOM}"
STATE_PATH = f"{ROOM_PATH}/state/{CALL}/_@bob:example.org_VIEW_m.call"
TOKEN_PATH = "/_matrix/client/v1/rtc/livekit/get_token"
OPENID = "/_matrix/client/v3/user/@bob:example.org/openid/request_token"
NOTICE = "org.matrix.msc4075.rtc.notification"
DECLINE = "org.matrix.msc4310.rtc.decline"
JOIN_MODES = ("decline", "changed", "denied", "replaced", "openid", "sticky", "worker")


def fixture_grant():
    def compact(data):
        return json.dumps(data, separators=(",", ":")).encode()

    def mapping(*fields):
        return base64.b64encode(hashlib.sha256(compact(fields)).digest()).decode().rstrip("=")

    def encode(data):
        return base64.urlsafe_b64encode(data).rstrip(b"=")

    body = {"sub": mapping("@bob:example.org", "@bob:example.org:VIEW"), "exp": int(time.time()) + 600,
            "video": {"roomJoin": True, "canSubscribe": True, "room": mapping(ROOM, "m.call#room")}}
    payload = encode(compact({"alg": "HS256"})) + b"." + encode(compact(body))
    return (payload + b"." + encode(hmac.digest(secrets.token_bytes(32), payload, "sha256"))).decode()


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def respond(self, data, code=200):
        body = data if isinstance(data, bytes) else json.dumps(data).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    @property
    def service(self):
        return f"https://10.0.2.2:{self.server.server_port}/auth"

    @property
    def signal(self):
        if self.server.mode == "worker":
            return f"wss://10.0.2.2:{self.server.server_port}"
        return "wss://sfu.example.org"

    def controls(self, query):
        server = self.server
        current = time.time_ns() // 1_000_000
        incoming = server.mode.startswith("wait-")
        doc = json.loads(ELEMENT)
        room = doc["rooms"]["join"][ROOM]
        caller = room["state_after"]["events"][3]
        caller["origin_server_ts"] = current
        caller["content"]["foci_preferred"][0].update(livekit_service_url=self.service, url=self.signal)
        if "since" not in query:
            assert query["full_state"] == ["true"]
            if incoming:
                room["timeline"]["events"] = [{
                    "type": NOTICE, "sender": "@ada:example.org", "event_id": "$notice",
                    "origin_server_ts": current, "content": {
                        "notification_type": "notification", "m.call.intent": "video", "sender_ts": current,
                        "lifetime": 2200 if server.mode == "wait-missed" else 90000,
                        "slot_id": "m.call#ROOM", "msc4354_sticky_key": "m.call#ROOM",
                        "m.mentions": {"room": True, "user_ids": []},
                        "m.relates_to": {"rel_type": "m.reference", "event_id": "$call"},
                    }}]
            else:
                room["state_after"]["events"].pop()
            return self.respond(doc)
        assert query["since"] == ["element-1"]
        update = {}
        if server.writes == ["join"]:
            me = {"type": CALL, "event_id": "$corgi", "origin_server_ts": current,
                  "sender": "@bob:example.org", "state_key": "_@bob:example.org_VIEW_m.call",
                  "content": server.active}
            update = {"state_after": {"events": [me]}}
        elif server.mode == "wait-elsewhere":
            caller.update(sender="@bob:example.org", state_key="_@bob:example.org_CAM_m.call", event_id="$other")
            caller["content"]["membershipID"] = "@bob:example.org:CAM"
            update = {"state_after": {"events": [caller]}}
        elif server.mode == "start-declined":
            assert server.writes == ["join", "ring"]
            update = {"timeline": {"events": [{
                "type": DECLINE, "event_id": "$declined", "sender": "@ada:example.org",
                "origin_server_ts": current, "content": {
                    "m.relates_to": {"rel_type": "m.reference", "event_id": "$out"},
                }}]}}
        elif server.mode == "start-answer":
            assert server.writes == ["join", "ring"]
            update = {"state_after": {"events": [caller]}}
        self.respond({"next_batch": "element-1", "rooms": {"join": {ROOM: update}}})

    def joined(self, query):
        server = self.server
        assert query["use_state_after"] == ["true"]
        server.syncs += 1
        if server.mode.startswith(("wait-", "start-")):
            return self.controls(query)
        if server.syncs <= 2:
            assert query["full_state"] == ["true"] and "since" not in query
            doc = json.loads(SYNC if server.mode == "sticky" else ELEMENT)
            if server.mode != "sticky":
                event = doc["rooms"]["join"][ROOM]["state_after"]["events"][3]
                event["origin_server_ts"] = time.time_ns() // 1_000_000
                event["content"]["foci_preferred"][0].update(livekit_service_url=self.service, url=self.signal)
                if server.mode == "changed" and server.syncs == 2:
                    event["content"] = {}
            return self.respond(doc)
        if server.syncs > 3:
            assert server.mode == "worker" and query["since"] == ["confirmed"]
            time.sleep(0.45)
            return self.respond({"next_batch": "confirmed"})
        assert server.syncs == 3
        event = {"event_id": "$corgi", "sender": "@bob:example.org",
                 "origin_server_ts": time.time_ns() // 1_000_000, "content": server.active}
        if server.mode == "sticky":
            assert query["since"] == ["snapshot-v1"]
            event.update(type="m.rtc.member", sticky={"duration_ms": 300000},
                         unsigned={"sticky_duration_remaining_ms": 299000})
            update = {"timeline": {"events": [event]}}
        else:
            assert query["since"] == ["element-1"]
            event.update(type=CALL, state_key="_@bob:example.org_VIEW_m.call")
            update = {"state_after": {"events": [event]}}
        self.respond({"next_batch": "confirmed", "rooms": {"join": {ROOM: update}}})

    def do_PUT(self):
        uri = urllib.parse.urlsplit(self.path)
        path = urllib.parse.unquote(uri.path)
        assert self.headers["Authorization"] == "Bearer fixture-only"
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        server = self.server
        if path.startswith(f"{ROOM_PATH}/send/{NOTICE}/"):
            assert server.mode.startswith("start-")
            assert body["m.relates_to"] == {"rel_type": "m.reference", "event_id": "$corgi"}
            assert body["notification_type"] == "ring" and body["lifetime"] == 30000
            assert body["m.mentions"]["room"] and body["slot_id"] == "m.call#ROOM"
            server.writes.append("ring")
            return self.respond({"event_id": "$out"})
        if path.startswith(f"{ROOM_PATH}/send/{DECLINE}/"):
            assert server.mode == "wait-decline"
            assert body == {"m.relates_to": {"rel_type": "m.reference", "event_id": "$notice"}}
            server.writes.append("decline")
            return self.respond({"event_id": "$declined"})
        if server.mode == "sticky":
            if path.startswith(ROOM_PATH + "/delayed_event/m.rtc.member/"):
                assert 10000 <= body["delay_ms"] <= 30000
                assert body["content"]["member"]["membership"] == "leave"
                server.delayed = body["content"]["member"]["id"]
                return self.respond({"delay_id": "dead-man"})
            assert path.startswith(ROOM_PATH + "/send/m.rtc.member/")
            assert "sticky_duration_ms=" in uri.query
            assert body["member"] == {"id": server.delayed, "membership": "join"}
            assert body["sticky_key"] == server.delayed and body["slot_id"] == "m.call#room"
            assert "published" not in body["transports"]
        else:
            assert path == STATE_PATH
            if body:
                assert body["membershipID"] == "@bob:example.org:VIEW"
                assert body["device_id"] == "VIEW" and body["application"] == "m.call"
                assert body["focus_active"]["focus_selection"] == "multi_sfu"
                assert body["foci_preferred"][0]["livekit_service_url"] == self.service
                assert 0 < body["org.corgos.generation"] < 2**53 and body["expires"] >= 60000
            else:
                assert server.active and server.mode != "replaced"
        server.active = body
        server.writes.append("join" if body else "leave")
        self.respond({"event_id": "$corgi"})

    def do_POST(self):
        path = urllib.parse.unquote(urllib.parse.urlsplit(self.path).path)
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        server = self.server
        if path == "/auth/sfu/get":
            assert "Authorization" not in self.headers and server.mode == "openid"
            assert body["room"] == ROOM and body["device_id"] == "VIEW"
            assert body["openid_token"]["access_token"] == "short-grant"
            server.writes.append("exchange")
            return self.respond({"jwt": "unused.secret", "url": "wss://unapproved.invalid"})
        assert self.headers["Authorization"] == "Bearer fixture-only"
        if path == OPENID:
            assert server.mode == "openid" and body == {}
            server.writes.append("openid")
            return self.respond({"access_token": "short-grant", "token_type": "Bearer",
                                 "matrix_server_name": "example.org", "expires_in": 60,
                                 "unknown": "ignored"})
        if path == "/_matrix/client/v1/delayed_events/dead-man/send":
            assert server.mode == "sticky" and body == {}
            server.writes.append("leave")
            return self.respond({"event_id": "$leave"})
        assert path == TOKEN_PATH
        sticky = server.mode == "sticky"
        assert body == {"room_id": ROOM, "member_id": server.delayed if sticky else "@bob:example.org:VIEW",
                        "slot_id": "m.call#room" if sticky else "m.call#ROOM",
                        "url": self.signal, "server_name": "example.org"}
        server.writes.append("grant")
        if server.mode == "worker":
            server.grant = fixture_grant()
            return self.respond({"jwt": server.grant})
        self.respond({"errcode": "M_FORBIDDEN", "error": "never display this"}, 403)

    def do_GET(self):
        uri = urllib.parse.urlsplit(self.path)
        self.server.paths.append(uri.path)
        if uri.path == "/rtc" and self.server.mode == "worker":
            assert self.headers["Authorization"] == f"Bearer {self.server.grant}"
            assert self.headers["Upgrade"].lower() == "websocket"
            assert urllib.parse.parse_qs(uri.query)["auto_subscribe"] == ["0"]
            self.server.writes.append("upgrade")
            self.server.ws_ready.set()
            # Withhold the upgrade to exercise Q while signaling is pending.
            self.server.ws_stop.wait(12)
            return
        versions = uri.path == "/_matrix/client/versions"
        assert self.headers.get("Authorization") == (None if versions else "Bearer fixture-only")
        if self.server.mode in JOIN_MODES or self.server.mode.startswith(("wait-", "start-")):
            if versions:
                if self.server.mode == "sticky":
                    return self.respond({"versions": ["v1.20"]})
                return self.respond({"versions": ["v1.17"], "unstable_features": {
                    "org.matrix.msc4354": True, "org.matrix.msc4143.stable": True,
                    "org.matrix.msc4195.stable": self.server.mode != "openid"}})
            if uri.path == "/_matrix/client/v1/rtc/transports":
                return self.respond({"transports": [
                    {"type": kind, "url": self.signal, "livekit_service_url": self.service}
                    for kind in ("m.livekit", "livekit")]})
            if uri.path == "/_matrix/client/v3/account/whoami":
                return self.respond({"user_id": "@bob:example.org", "device_id": "VIEW"})
            if urllib.parse.unquote(uri.path) == STATE_PATH:
                data = dict(self.server.active)
                if self.server.mode == "replaced":
                    data["org.corgos.generation"] += 1
                return self.respond(data)
            assert uri.path == "/_matrix/client/v3/sync", uri.path
            return self.joined(urllib.parse.parse_qs(uri.query))
        if versions:
            body = b'{"versions":["v1.20"]}'
        elif uri.path == "/_matrix/client/v1/rtc/transports":
            body = b'{"transports":[{"type":"m.livekit","url":"wss://unused.invalid"}]}'
        elif uri.path == "/_matrix/client/v3/sync":
            query = urllib.parse.parse_qs(uri.query)
            assert query["set_presence"] == ["offline"] and "since" not in query
            assert query["full_state"] == ["true"] and query["use_state_after"] == ["true"]
            room = json.loads(query["filter"][0])["room"]
            assert room["rooms"] == [ROOM]
            assert "m.room.encryption" in room["state"]["types"]
            assert "m.rtc.member" in room["timeline"]["types"]
            if self.server.mode == "redirect":
                self.send_response(302)
                self.send_header("Location", f"https://10.0.2.2:{self.server.server_port}/forbidden")
                self.end_headers()
                return
            body = SYNC
            if self.server.mode == "encrypted":
                body = body.replace(b"m.room.create", b"m.room.encryption")
        else:
            self.send_error(404)
            return
        self.respond(body)


def exercise(proc, server):
    console = Console(proc)
    console.expect(b"tty1 login: ", 110)
    console.command("corgi", b"Password: ")
    console.command("")
    console.command("echo fixture-only > matrix.token && chmod 644 matrix.token")
    host = f"10.0.2.2:{server.server_port}"
    matrix = f"matrix {host} --token matrix.token calls '{ROOM}'"
    snout = f"snout --matrix-calls {host} --token matrix.token '{ROOM}'"
    assert b"private token file" in b"\n".join(console.command(matrix))
    assert not server.paths
    console.command("chmod 600 matrix.token")
    for cmd, mode in [(matrix, "open"), (snout, "open"), (snout, "encrypted"), (matrix, "redirect")]:
        server.mode = mode
        server.paths.clear()
        out = b"\n".join(console.command(cmd + " && echo SUCCESS"))
        assert server.paths == ["/_matrix/client/versions", "/_matrix/client/v1/rtc/transports",
                                "/_matrix/client/v3/sync"], (server.paths, out[-220:])
        assert not any(x in out for x in (b"fixture-only", b"unused.invalid", b"@bob", b"snapshot-v1"))
        if mode == "open":
            assert b"@ada:example.org (1)" in out and b"m.livekit advertised" in out, out
            assert b"No call joined" in out and b"SUCCESS" in out.splitlines()
        else:
            assert b"@ada" not in out and b"SUCCESS" not in out.splitlines()
            assert (b"encrypted room" if mode == "encrypted" else b"redirect refused") in out, out
    print("Matrix and Snout passed local HTTPS discovery, private token, encrypted room and redirect checks")
    join = f"matrix {host} --token matrix.token join '{ROOM}'"
    for mode, error, writes in [
        ("decline", b"join cancelled", []),
        ("changed", b"no active video publisher", []),
        ("denied", b"permission denied", ["join", "grant", "leave"]),
        ("replaced", b"leave unconfirmed", ["join", "grant"]),
        ("openid", b"grant destination differs", ["join", "openid", "exchange", "leave"]),
        ("sticky", b"permission denied", ["join", "grant", "leave"]),
    ]:
        server.mode = mode
        server.syncs = 0
        server.writes = []
        before = console.command(join, b"Join as a viewer? [y/N] ", 30)
        proc.stdin.write(b"n" if mode == "decline" else b"y")
        proc.stdin.flush()
        out = b"\n".join(before + console.expect(PROMPT, 30))
        assert error in out and writes == server.writes, (mode, out[-550:], server.writes)
        assert b"Camera off" in out and b"Mic muted" in out and b"Media server can access" in out
        assert not any(value in out for value in (b"fixture-only", b"short-grant", b"never display this",
                                                    b"unused.secret", b"unapproved.invalid", b"dead-man"))
        print(f"Matrix {mode} passed")
    for mode, key, expected, writes in [
        ("wait-decline", b"d", b"Declined Matrix call", ["decline"]),
        ("wait-elsewhere", b"a", b"Answered on another device", []),
        ("wait-answer", b"a", b"permission denied", ["join", "grant", "leave"]),
        ("wait-missed", b"", b"Missed Matrix call", []),
        ("start-declined", b"", b"Call declined", ["join", "ring", "leave"]),
        ("start-cancel", b"q", b"call cancelled", ["join", "ring", "leave"]),
        ("start-answer", b"", b"permission denied", ["join", "ring", "grant", "leave"]),
    ]:
        server.mode = mode
        server.syncs, server.writes = 0, []
        action = mode.split("-")[0]
        cmd = snout.replace("--matrix-calls", f"--matrix-{action}")
        if action == "wait":
            before = console.command(cmd, b"[Q] Cancel", 25)
            before += console.expect(b"[D] Decline   [Q] Cancel", 20)
        else:
            before = console.command(cmd, b"Ring @ada:example.org as a viewer? [y/N] ", 25)
            assert not server.writes
            proc.stdin.write(b"y")
            proc.stdin.flush()
            before += console.expect(b"Ringing @ada:example.org   [Q] Cancel", 20)
        if key:
            proc.stdin.write(key)
            proc.stdin.flush()
        out = b"\n".join(before + console.expect(PROMPT, 30))
        assert expected in out and server.writes == writes, (mode, out[-500:], server.writes)
        assert b"Camera off" in out and b"Mic muted" in out and b"Media server can access" in out
        print(f"Matrix {mode} passed")
    server.mode = "worker"
    server.syncs, server.writes = 0, []
    server.ws_ready = threading.Event()
    server.ws_stop = threading.Event()
    try:
        before = console.command(snout.replace("--matrix-calls", "--matrix-join"), b"Join as a viewer? [y/N] ", 30)
        proc.stdin.write(b"y")
        proc.stdin.flush()
        before += console.expect(b"[Q] Hang up", 25)
        assert server.ws_ready.wait(10), console.pending[-300:]
        proc.stdin.write(b"q")
        proc.stdin.flush()
        output = b"\n".join(before + console.expect(PROMPT, 10))
        assert b"Left Matrix call" in output, output[-500:]
        assert server.writes == ["join", "grant", "upgrade", "leave"], server.writes
        assert b"fixture-only" not in output and server.grant.encode() not in output
    finally:
        server.ws_stop.set()
    print("Matrix private receiver handoff, scoped grant and Q during signaling passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("-a", "--arch", choices=("x86_64", "aarch64"), default="x86_64")
    parser.add_argument("--accel", action="store_true")
    parser.add_argument("--skip-build", action="store_true")
    args = parser.parse_args()
    if not args.skip_build:
        subprocess.run([sys.executable, "-Bu", "run.py", "--build-only", "-r", "-a", args.arch],
                       cwd=ROOT, check=True)
    with tempfile.TemporaryDirectory(prefix="corgos-matrix-") as tmp, \
            http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        work = Path(tmp)
        server.paths = []
        ctx = certificates(work)
        server.socket = ctx.wrap_socket(server.socket, server_side=True, do_handshake_on_connect=False)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with subprocess.Popen(guest(args.arch, args.accel, work), stdin=subprocess.PIPE,
                                  stdout=subprocess.PIPE) as proc:
                try:
                    exercise(proc, server)
                finally:
                    proc.kill()
        finally:
            server.shutdown()
            thread.join()


if __name__ == "__main__":
    main()
