#!/usr/bin/env python3
"""Check the host curl adapter against a disposable local smart HTTPS server."""
import http.server
import os
from pathlib import Path
import ssl
import subprocess
import sys
import tempfile
import threading

from test_corgit import Handler
from test_https8 import ROOT, certificates


class Server(http.server.ThreadingHTTPServer):
    def handle_error(self, request, client_address):
        # The first call intentionally uses the system trust store.
        exc = sys.exc_info()[1]
        if not isinstance(exc, ssl.SSLError) or exc.reason != "TLSV1_ALERT_UNKNOWN_CA":
            super().handle_error(request, client_address)


def exercise(work, env, port):
    corgit = ROOT / "target/release/corgit"

    def git(*args):
        return subprocess.check_output(["git", *args], cwd=work, env=env).strip()

    def client(*args, refuse=False):
        result = subprocess.run([corgit, *args], cwd=work, env=env, capture_output=True, timeout=30)
        assert result.returncode == int(refuse), (args, result)
        assert b"Bearer fixture" not in result.stdout + result.stderr
        return result.stdout

    git("init", "-qb", "main", "fixture")
    git("init", "--bare", "-qb", "main", "sink")
    # Span many HTTPS chunks without a large fixture.
    content = os.urandom(128 * 1024)
    (work / "fixture/file").write_bytes(content)
    git("-C", "fixture", "add", "file")
    git("-C", "fixture", "commit", "-qm", "first")
    git("-C", "fixture", "tag", "-a", "sample", "-m", "tag")
    head = git("-C", "fixture", "rev-parse", "HEAD")
    base = f"https://127.0.0.1:{port}"
    source = base + "/src.git"
    dest = base + "/sink.git"
    client("ls-remote", source, refuse=True)
    env["CURL_CA_BUNDLE"] = str(work / "ca.pem")
    assert client("ls-remote", source).strip() == git("ls-remote", "fixture")
    client("clone", source, "copy")
    assert (work / "copy/file").read_bytes() == content
    git("-C", "copy", "fsck", "--strict")
    client("-C", "copy", "push", dest, "main", refuse=True)
    secret = work / "token"
    secret.write_text("Authorization: Bearer fixture\n")
    secret.chmod(0o644)
    prefix = ["--auth-file", str(secret), "-C", "copy"]
    client(*prefix, "push", dest, "main", refuse=True)
    secret.chmod(0o600)
    client(*prefix, "push", dest, "main")
    client(*prefix, "push", dest, "sample")
    assert git("-C", "sink", "rev-parse", "HEAD") == head
    assert git("-C", "sink", "rev-parse", "sample^{}") == head
    client(*prefix, "fetch", dest, "main")
    assert git("-C", "copy", "rev-parse", "FETCH_HEAD") == head
    git("-C", "sink", "fsck", "--strict")
    print("Host HTTPS trust, authorization, discovery, clone, branch and tag push and fetch passed")


def main():
    with tempfile.TemporaryDirectory(prefix="corgit-host-") as temp, \
            Server(("127.0.0.1", 0), Handler) as server:
        work = Path(temp)
        server.work = work
        server.env = dict(PATH=os.environ["PATH"], HOME=temp, GIT_CONFIG_NOSYSTEM="1",
                          GIT_AUTHOR_NAME="Test", GIT_AUTHOR_EMAIL="test@example.invalid",
                          GIT_COMMITTER_NAME="Test", GIT_COMMITTER_EMAIL="test@example.invalid")
        context = certificates(work, loopback=True)
        server.socket = context.wrap_socket(server.socket, server_side=True, do_handshake_on_connect=False)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            exercise(work, server.env, server.server_port)
        finally:
            server.shutdown()
            thread.join()


if __name__ == "__main__":
    main()
