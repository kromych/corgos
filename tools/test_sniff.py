#!/usr/bin/env python3
"""Test Sniff in a disposable guest over a loopback HTTPS connection."""
import argparse
import http.server
import os
from pathlib import Path
import select
import subprocess
import sys
import tempfile
import threading
import time

from fixture_tls import certificates
from test_https8 import ROOT, guest


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_GET(self):
        self.server.requests.append(self.path)
        if self.path == "/start":
            self.send_response(302)
            self.send_header("Location", "/books/one")
            self.end_headers()
            return
        if self.path == "/huge":
            self.send_response(200)
            self.send_header("Content-Length", str(512 * 1024 + 1))
            self.end_headers()
            return
        if self.path == "/books/one":
            body = (b"<title>Reading room</title><h1>First &amp; only</h1>"
                    b"<script>not visible</script><a href='two'>Follow me</a>"
                    b"<img src='/ignored' alt='Cover'>" + b"<!-- hidden -->" * 6000)
        elif self.path == "/books/two":
            body = b"<h1>Second page</h1>"
        else:
            return self.send_error(404)
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def exercise(proc, server, graphics):
    pending = b""

    def expect(marker):
        nonlocal pending
        deadline = time.monotonic() + 75
        while marker not in pending:
            if proc.poll() is not None or time.monotonic() >= deadline:
                raise RuntimeError(f"missing {marker!r}, console tail {pending[-1100:]!r}")
            if select.select([proc.stdout], [], [], 0.2)[0]:
                pending = (pending + os.read(proc.stdout.fileno(), 8192))[-65536:]
        before, _, pending = pending.partition(marker)
        return before

    def send(line):
        proc.stdin.write(line.encode())
        proc.stdin.flush()

    expect(b"tty1 login: ")
    send("corgi\n")
    expect(b"Password: ")
    send("\n")
    prompt = b"corgos:/home/corgi$ "
    expect(prompt)
    url = f"https://10.0.2.2:{server.server_port}"
    send(f"sniff --dump {url}/start\n")
    output = expect(prompt)
    assert b"First & only" in output and b"not visible" not in output, output
    assert f"[1] {url}/books/two".encode() in output and b"Cover" in output, output
    send(f"sniff --dump {url}/huge && echo WRONG\n")
    output = expect(prompt)
    assert b"Page exceeds 512 KiB" in output and b"WRONG" not in output.splitlines(), output
    send(f"sniff {url}/books/one\n")
    expect(b"Follow me")
    send("\t\n")
    expect(b"Second page")
    send("b")
    expect(b"Follow me")
    send("q")
    expect(prompt)
    assert server.requests == ["/start", "/books/one", "/huge", "/books/one", "/books/two"], server.requests
    print("Sniff as corgi passed HTTPS, redirect, body limit, interactive link and cached Back checks")
    if graphics:
        send("desktop --browser --smoke --frames 1\n")
        output = expect(prompt)
        assert b"[desktop-smoke] PASS" in output, output
        print("Sniff as corgi passed desktop compositor smoke test")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("-a", "--arch", choices=("x86_64", "aarch64"), default="x86_64")
    parser.add_argument("--accel", action="store_true")
    parser.add_argument("--skip-build", action="store_true")
    args = parser.parse_args()
    if not args.skip_build:
        subprocess.run([sys.executable, "-Bu", "run.py", "--build-only", "-r", "-a", args.arch],
                       cwd=ROOT, check=True)
    with tempfile.TemporaryDirectory(prefix="corgos-sniff-") as tmp, \
            http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        work = Path(tmp)
        server.requests = []
        ctx = certificates(work)
        server.socket = ctx.wrap_socket(server.socket, server_side=True, do_handshake_on_connect=False)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            cmd = guest(args.arch, args.accel, work)
            graphics = args.arch == "x86_64"
            if graphics:
                cmd.remove("-nographic")
                cmd.extend(["-display", "none", "-device", "VGA,xres=1280,yres=800"])
            with subprocess.Popen(cmd, stdin=subprocess.PIPE,
                                  stdout=subprocess.PIPE) as proc:
                try:
                    exercise(proc, server, graphics)
                finally:
                    proc.kill()
        finally:
            server.shutdown()
            thread.join()


if __name__ == "__main__":
    main()
