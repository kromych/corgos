#!/usr/bin/env python3
"""Run both MatrixRTC discovery commands as corgi against a local HTTPS fixture."""
import argparse
import http.server
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import urllib.parse

from fixture_tls import certificates
from test_corgit_guest_history import Console
from test_https8 import ROOT, guest

SYNC = (ROOT / "corgos/net/tests/fixtures/social/matrixrtc.json").read_bytes()
ROOM = "!lab:example.org"


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_GET(self):
        uri = urllib.parse.urlsplit(self.path)
        self.server.paths.append(uri.path)
        versions = uri.path == "/_matrix/client/versions"
        assert self.headers.get("Authorization") == (None if versions else "Bearer fixture-only")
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
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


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
