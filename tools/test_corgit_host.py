#!/usr/bin/env python3
"""Check the host curl and SSH adapters against disposable loopback Git peers."""
import argparse
import http.server
import os
from pathlib import Path
import ssl
import subprocess
import sys
import tempfile
import threading

from fixture_tls import certificates
from test_corgit import Handler, ROOT
from test_corgit_static import exercise_static


class Server(http.server.ThreadingHTTPServer):
    def handle_error(self, request, client_address):
        # The first call intentionally uses the system trust store.
        exc = sys.exc_info()[1]
        if not isinstance(exc, ssl.SSLError) or exc.reason != "TLSV1_ALERT_UNKNOWN_CA":
            super().handle_error(request, client_address)


def large_pack(work, env, corgit, url, source):
    """Exceed the old 64 MiB limit in both directions with a shared history."""
    def run(*args):
        return subprocess.check_output(args, cwd=work, env=env, timeout=180).strip()

    old = run("git", "-C", "copy", "rev-parse", "HEAD")
    for i in range(9):
        (work / source / f"blob-{i}").write_bytes(os.urandom(8 * 1024 * 1024))
        if i % 3 == 2:
            run("git", "-C", source, "add", ".")
            run("git", "-C", source, "commit", "-qm", f"24 MiB of incompressible data through {i}")
    head = run("git", "-C", source, "rev-parse", "HEAD")
    if url.startswith("ssh://"):
        remote, dest, auth = "upstream", "fixture.git", []
    else:
        remote, dest, auth = "backup", "sink", ["--auth-file", "token"]
        run(corgit, "-C", source, "remote", "add", remote, url.removesuffix("/src.git") + "/sink.git")
    assert run("git", "-C", dest, "rev-parse", "HEAD") == old
    run(corgit, *auth, "-C", source, "push", remote, "main")
    assert run("git", "-C", source, "rev-parse", f"refs/remotes/{remote}/main") == head
    assert run("git", "-C", dest, "rev-parse", "HEAD") == head
    assert not (work / source / ".git/objects/pack/corgit-outgoing.lock").exists()
    run("git", "-C", dest, "fsck", "--strict")
    run(corgit, "-C", "copy", "fetch", "origin", "main")
    assert run("git", "-C", "copy", "rev-parse", "refs/remotes/origin/main") == head
    assert run("git", "-C", "copy", "rev-parse", "FETCH_HEAD") == head
    assert run("git", "-C", "copy", "rev-parse", "HEAD") == old
    run(corgit, "clone", url, "large")
    assert run("git", "-C", "large", "rev-parse", "HEAD") == head
    for i in range(9):
        assert (work / "large" / f"blob-{i}").read_bytes() == (work / source / f"blob-{i}").read_bytes()
    for repo in ("copy", "large"):
        run("git", "-C", repo, "fsck", "--strict")
    print(f"Host {url.split(':')[0].upper()} 72 MiB push, incremental fetch and working clone passed")


def exercise(work, env, port, corgit, large):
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
    assert git("-C", "copy", "remote", "get-url", "origin").decode() == source
    assert git("-C", "copy", "rev-parse", "refs/remotes/origin/main") == head
    client("-C", "copy", "remote", "add", "backup", dest)
    git("-C", "copy", "fsck", "--strict")
    client("-C", "copy", "push", dest, "main", refuse=True)
    secret = work / "token"
    secret.write_text("Authorization: Bearer fixture\n")
    secret.chmod(0o644)
    prefix = ["--auth-file", str(secret), "-C", "copy"]
    client(*prefix, "push", dest, "main", refuse=True)
    secret.chmod(0o600)
    client(*prefix, "push", dest, "main")
    client(*prefix, "push", "backup", "main")
    assert git("-C", "copy", "rev-parse", "refs/remotes/backup/main") == head
    client(*prefix, "push", dest, "sample")
    assert git("-C", "sink", "rev-parse", "HEAD") == head
    assert git("-C", "sink", "rev-parse", "sample^{}") == head
    client(*prefix, "fetch", dest, "main")
    assert git("-C", "copy", "rev-parse", "FETCH_HEAD") == head
    (work / "fixture/file").write_bytes(content + b"changed")
    git("-C", "fixture", "commit", "-qam", "next")
    tip = git("-C", "fixture", "rev-parse", "HEAD")
    client("-C", "copy", "fetch", base + "/short.git", "main", refuse=True)
    assert git("-C", "copy", "rev-parse", "FETCH_HEAD") == head
    assert not (work / "copy/.git/objects/pack/corgit-incoming.lock").exists()
    client("-C", "copy", "fetch", "origin", "main")
    assert git("-C", "copy", "rev-parse", "refs/remotes/origin/main") == tip
    assert git("-C", "copy", "rev-parse", "HEAD") == head
    client("-C", "copy", "pull", "origin", "main")
    assert (work / "copy/file").read_bytes() == content + b"changed"
    client(*prefix, "push", "backup", "main")
    assert git("-C", "sink", "rev-parse", "HEAD") == tip
    assert git("-C", "copy", "rev-parse", "refs/remotes/backup/main") == tip
    assert b"Bearer fixture" not in (work / "copy/.git/config").read_bytes()
    git("-C", "sink", "fsck", "--strict")
    print("Host HTTPS trust, authorization, discovery, clone, branch and tag push and fetch passed")
    if large:
        large_pack(work, env, corgit, source, "fixture")


def exercise_ssh(work, corgit, large):
    from test_corgit_ssh import peer

    with peer(work) as (url, expected, env):
        env["CORGIT_SSH_CONFIG"] = str(work / "client.conf")

        def run(*args):
            return subprocess.check_output(args, cwd=work, env=env, timeout=30)

        assert run(corgit, "ls-remote", url) == expected
        run(corgit, "clone", url, "copy")
        assert (work / "copy/large").read_bytes() == (work / "src/large").read_bytes()
        (work / "copy/file").write_text("hello CorgOS\\n")
        new = run(corgit, "-C", "copy", "commit", "--author", "Test <test@example.invalid>",
                  "-m", "second", "file").strip()
        assert new in run(corgit, "-C", "copy", "push", "origin", "main")
        assert run("git", "-C", "copy", "rev-parse", "refs/remotes/origin/main").strip() == new
        run(corgit, "-C", "copy", "tag", "tested")
        assert new in run(corgit, "-C", "copy", "push", url, "tested")
        assert new in run(corgit, "-C", "src", "fetch", url, "main")
        assert run("git", "-C", "src", "rev-parse", "FETCH_HEAD").strip() == new
        run(corgit, "-C", "src", "remote", "add", "upstream", url)
        run(corgit, "-C", "src", "pull", "upstream", "main")
        assert run("git", "-C", "src", "rev-parse", "refs/remotes/upstream/main").strip() == new
        assert run("git", "-C", "src", "rev-parse", "HEAD").strip() == new
        for name in ("fixture.git", "copy", "src"):
            run("git", "-C", name, "fsck", "--strict")
        if large:
            large_pack(work, env, corgit, url, "src")
        (work / "pins").write_text("")
        refusal = subprocess.run([corgit, "ls-remote", url], env=env, cwd=work,
                                 timeout=30, capture_output=True)
        assert refusal.returncode == 1 and not refusal.stdout
        print("Host SSH clone, commit, branch and tag push, fetch, pull and unknown host rejection passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ssh", action="store_true", help="Also run the loopback OpenSSH fixture")
    parser.add_argument("--large", action="store_true", help="Also push, fetch and clone 72 MiB packs")
    parser.add_argument("--corgit", type=Path, default=ROOT / "target/release/corgit")
    args = parser.parse_args()
    corgit = args.corgit.resolve()
    if args.ssh:
        from test_corgit_ssh import fixture_dir
        with fixture_dir("corgit-host-ssh-") as temp:
            exercise_ssh(Path(temp), corgit, args.large)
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
            exercise(work, server.env, server.server_port, corgit, args.large)
            exercise_static(server, corgit)
        finally:
            server.shutdown()
            thread.join()


if __name__ == "__main__":
    main()
