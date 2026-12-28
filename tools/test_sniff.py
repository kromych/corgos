#!/usr/bin/env python3
"""Test Sniff in a disposable guest over a loopback HTTPS connection."""
import argparse
from contextlib import contextmanager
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
        assert self.headers.get("Accept-Encoding") == "identity"
        assert self.headers.get("Accept") == "text/html, text/plain"
        assert not self.headers.get("Cookie") and not self.headers.get("Authorization")
        mobile = "(Mobile) Sniff/" in self.headers["User-Agent"]
        assert self.headers.get("Sec-CH-UA-Mobile") == ("?1" if mobile else None)
        if mobile:
            self.server.mobile.append(self.path)
        redirect = self.server.redirects.get(self.path)
        if redirect:
            status, target = redirect
            self.send_response(status)
            self.send_header("Location", target)
            self.send_header("Set-Cookie", "temporary=fixture")
            self.end_headers()
            return
        if self.path == "/huge":
            self.send_response(200)
            self.send_header("Content-Length", str(2 * 1024 * 1024 + 1))
            self.end_headers()
            return
        if self.path == "/books/index?q=1":
            body = b"<h1>Caf\xe9</h1><a href='two'>Next</a>"
        elif self.path == "/books/one":
            body = (b"<title>Reading room</title><h1>First &amp; only</h1>"
                    b"<script>not visible</script><a href='two'>Follow me</a>"
                    b"<img src='/ignored' alt='Cover'>" + b"<!-- hidden -->" * 6000)
        elif self.path == "/books/two":
            body = b"<h1>Second page</h1>"
        elif self.path == "/limit":
            # The body fits exactly. Including the final URL and newline in
            # the same pipe can require the writer to wait for the reader.
            suffix = b"--><p>Last byte arrived</p>"
            body = b"<!--" + b"x" * (2 * 1024 * 1024 - len(suffix) - 4) + suffix
        elif self.path == "/news":
            body = b"<script>" + b"x" * 1152000 + b"</script><h1>News headlines</h1>"
        elif self.path == "/ads":
            body = (b"<a href='//ads.doubleclick.net/r'>Ad</a>"
                    b"<a href='/deal' rel='sponsored'>Sponsor</a><a href='/books/two'>Article</a>")
        else:
            return self.send_error(404)
        self.send_response(200)
        if self.path == "/books/index?q=1":
            self.send_header("Content-Type", 'text/html; Charset="ISO-8859-1"')
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def exercise(proc, server, other, graphics):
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
    dest = f"https://10.0.2.2:{other.server_port}"
    server.redirects = {
        "/start": (302, "/books/one"),
        "/move": (301, f"{dest}/books/index#ignored"),
        "/downgrade": (307, "http://10.0.2.2/"),
        "/loop": (308, "/loop"),
    }
    other.redirects = {"/books/index": (303, "?q=1#part")}
    send(f"sniff --dump {url}/start\n")
    output = expect(prompt)
    assert b"First & only" in output and b"not visible" not in output, output
    assert f"[1] {url}/books/two".encode() in output and b"Cover" in output, output
    send(f"sniff --dump {url}/huge && echo WRONG\n")
    output = expect(prompt)
    assert b"Page exceeds 2 MiB" in output and b"WRONG" not in output.splitlines(), output
    send(f"sniff {url}/books/one\n")
    expect(b"Follow me")
    send("\t\n")
    expect(b"Second page")
    send("b")
    expect(b"Follow me")
    send("q")
    expect(prompt)
    assert server.requests == ["/start", "/books/one", "/huge", "/books/one", "/books/two"], server.requests
    send(f"sniff --mobile --dump {url}/move\n")
    output = expect(prompt)
    assert b"Caf?" in output and f"[1] {dest}/books/two".encode() in output, output
    assert other.requests == ["/books/index", "/books/index?q=1"], other.requests
    assert server.mobile == ["/move"] and other.mobile == other.requests
    send(f"sniff --dump {url}/limit\n")
    output = expect(prompt)
    assert b"Last byte arrived" in output, output[-150:]
    send(f"sniff --dump {url}/news\n")
    output = expect(prompt)
    assert b"News headlines" in output and b"xxxxx" not in output, output[-150:]
    send(f"sniff --dump {url}/ads\n")
    output = expect(prompt)
    assert f"[1] {url}/books/two".encode() in output and b"doubleclick" not in output, output
    send(f"sniff --show-ads --dump {url}/ads\n")
    output = expect(prompt)
    assert f"[3] {url}/books/two".encode() in output and b"doubleclick" in output, output
    for path in ("downgrade", "loop"):
        send(f"sniff --dump {url}/{path}\n")
        output = expect(prompt)
        assert b"Redirect refused" in output, output
    assert server.requests.count("/loop") == 9, server.requests
    print("Sniff as corgi passed HTTPS redirects across origins, downgrade and loop refusal, "
          "Latin-1, mobile requests, large pages, body limit, interactive link and cached Back checks")
    if graphics:
        send("desktop --browser --smoke --frames 1\n")
        output = expect(prompt)
        assert b"[desktop-smoke] PASS" in output, output
        print("Sniff as corgi passed desktop compositor smoke test")


@contextmanager
def site(ctx):
    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        server.requests = []
        server.mobile = []
        server.socket = ctx.wrap_socket(server.socket, server_side=True, do_handshake_on_connect=False)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield server
        finally:
            server.shutdown()
            thread.join()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("-a", "--arch", choices=("x86_64", "aarch64"), default="x86_64")
    parser.add_argument("--accel", action="store_true")
    parser.add_argument("--skip-build", action="store_true")
    args = parser.parse_args()
    if not args.skip_build:
        subprocess.run([sys.executable, "-Bu", "run.py", "--build-only", "-r", "-a", args.arch],
                       cwd=ROOT, check=True)
    with tempfile.TemporaryDirectory(prefix="corgos-sniff-") as tmp:
        work = Path(tmp)
        ctx = certificates(work)
        with site(ctx) as server, site(ctx) as other:
            cmd = guest(args.arch, args.accel, work)
            graphics = args.arch == "x86_64"
            if graphics:
                cmd.remove("-nographic")
                cmd.extend(["-display", "none", "-device", "VGA,xres=1280,yres=800"])
            with subprocess.Popen(cmd, stdin=subprocess.PIPE,
                                  stdout=subprocess.PIPE) as proc:
                try:
                    exercise(proc, server, other, graphics)
                finally:
                    proc.kill()


if __name__ == "__main__":
    main()
