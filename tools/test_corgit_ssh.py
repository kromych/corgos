#!/usr/bin/env python3
"""Check Corgit against native Git with a one-use SSH identity on loopback."""
import argparse
import contextlib
import os
from pathlib import Path
import pwd
import re
import select
import shlex
import shutil
import socketserver
import subprocess
import sys
import tempfile
import threading
import time


def fixture_dir(prefix):
    # On Linux sshd checks every ancestor of AuthorizedKeysFile. A shared
    # /tmp is writable by other accounts even with the sticky bit set.
    tmp = Path(tempfile.gettempdir())
    if sys.platform.startswith("linux") and tmp.stat().st_mode & 0o022:
        tmp = Path(pwd.getpwuid(os.getuid()).pw_dir)
    return tempfile.TemporaryDirectory(prefix=prefix, dir=tmp)


@contextlib.contextmanager
def peer(work, rekey_limit=None):
    """Never use installed host identities, login files or a user's repositories."""
    assert not os.geteuid() == 0, "Run the loopback fixture as an ordinary user"
    user = pwd.getpwuid(os.geteuid()).pw_name
    assert re.fullmatch(r"[A-Za-z0-9._-]+", user)
    sshd = shutil.which("sshd") or "/usr/sbin/sshd"
    git = shutil.which("git")
    assert git and Path(sshd).is_file()
    env = dict(PATH=os.environ["PATH"], HOME=str(work), GIT_CONFIG_NOSYSTEM="1",
               GIT_AUTHOR_NAME="Test", GIT_AUTHOR_EMAIL="test@example.invalid",
               GIT_COMMITTER_NAME="Test", GIT_COMMITTER_EMAIL="test@example.invalid")

    def execute(*args):
        return subprocess.check_output(args, env=env, cwd=work, timeout=30)
    for key in ("host", "client"):
        execute("ssh-keygen", "-q", "-t", "ecdsa", "-b", "256", "-N", "", "-f", key)
    public = " ".join((work / "host.pub").read_text().split()[:2])
    auth = work / "authorized"
    auth.write_text("restrict " + (work / "client.pub").read_text())
    auth.chmod(0o600)
    repo = work / "fixture.git"
    execute(git, "init", "-q", "-b", "main", "src")
    (work / "src/file").write_text("hello world\n")
    (work / "src/large").write_bytes(os.urandom(1152 * 1024))
    execute(git, "-C", "src", "add", ".")
    execute(git, "-C", "src", "commit", "-qm", "first")
    execute(git, "clone", "-q", "--bare", "src", str(repo))
    # Restrict the endpoint to two literal commands and one temporary directory.
    helper = work / "service"
    helper.write_text("#!/bin/sh\ncase \"$SSH_ORIGINAL_COMMAND\" in\n" + "".join(
        f"  \"git-{s} '/fixture.git'\") exec {shlex.quote(git)} {s} {shlex.quote(str(repo))} ;;\n"
        for s in ("upload-pack", "receive-pack")) + "  *) exit 1 ;;\nesac\n")
    helper.chmod(0o700)
    config = work / "sshd_config"
    config.write_text(f"""HostKey "{work}/host"
AuthorizedKeysFile "{auth}"
AllowUsers {user}
PermitRootLogin no
AuthenticationMethods publickey
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
DisableForwarding yes
PermitTTY no
PermitUserRC no
{f"RekeyLimit {rekey_limit}" if rekey_limit else ""}
ForceCommand {shlex.quote(str(helper))}
""")
    execute(sshd, "-t", "-f", str(config))

    class Service(socketserver.BaseRequestHandler):
        def handle(self):
            with (work / "ssh.log").open("ab") as log:
                subprocess.run([sshd, "-i", "-e", "-f", str(config)], env=env, cwd=work,
                               stdin=self.request, stdout=self.request, stderr=log, timeout=150)

    with socketserver.ThreadingTCPServer(("127.0.0.1", 0), Service) as listener:
        port = listener.server_address[1]
        (work / "pins").write_text(f"[127.0.0.1]:{port} {public}\n")
        (work / "client.conf").write_text(f"""Host *
  UserKnownHostsFile "{work}/pins"
  GlobalKnownHostsFile /dev/null
  IdentityFile "{work}/client"
  StrictHostKeyChecking yes
  IdentitiesOnly yes
  BatchMode yes
  IdentityAgent none
""")
        thread = threading.Thread(target=listener.serve_forever, daemon=True)
        thread.start()
        try:
            url = f"ssh://{user}@127.0.0.1:{port}/fixture.git"
            env["GIT_SSH_COMMAND"] = "ssh -F " + shlex.quote(str(work / "client.conf"))
            expected = execute(git, "ls-remote", url)
            assert expected == execute(git, "ls-remote", str(repo))
            yield url, expected, env
        except BaseException:
            if (work / "ssh.log").exists():
                print((work / "ssh.log").read_text()[-900:], file=sys.stderr)
            raise
        finally:
            listener.shutdown()
            thread.join()


def exercise(proc, url, expected, bulk, expected_blob, large=False):
    pending = b""

    def expect(marker):
        nonlocal pending
        deadline = time.monotonic() + (330 if bulk else 120)
        while marker not in pending:
            if proc.poll() is not None or time.monotonic() >= deadline:
                raise RuntimeError(f"no {marker!r}, tail {pending[-400:]!r}")
            if select.select([proc.stdout], [], [], 0.2)[0]:
                pending = (pending + os.read(proc.stdout.fileno(), 8192))[-16384:]
        output, _, pending = pending.partition(marker)
        return output.splitlines()

    def command(line, marker=b"corgos:/home/corgi$ "):
        proc.stdin.write(line.encode() + b"\n")
        proc.stdin.flush()
        return expect(marker)

    expect(b"tty1 login: ")
    command("corgi", b"Password: ")
    command("")
    url = url.replace("127.0.0.1", "10.0.2.2")
    pins = ".ssh/corgit_known_hosts"
    key = ".ssh/id_ecdsa"
    command(f"mkdir .ssh && chmod 700 .ssh && cat /usr/share/client > {key} && chmod 600 {key}")
    command(f"cat /usr/share/bad-host > {pins} && chmod 600 {pins}")
    lines = command(f"corgit ls-remote {url} || echo REFUSED")
    assert b"REFUSED" in lines and not any(b"\t" in line for line in lines), lines
    command(f"cat /usr/share/good-host > {pins} && chmod 600 {pins}")
    lines = command(f"corgit ls-remote {url}")
    assert sorted(line for line in lines if b"\t" in line) == sorted(expected.splitlines()), lines
    print("Verified required host pin and binary Git advertisement over SSH")
    lines = command(f"corgit clone {url} work && cat work/file")
    assert b"hello world" in lines, lines
    assert expected_blob in command("corgit hash-object work/large")
    original = next(line.split(b"\t")[0] for line in expected.splitlines() if line.endswith(b"\trefs/heads/main"))
    lines = command("corgit clone --bare work before && corgit -C before rev-parse main")
    assert original in lines, lines
    print("Verified the cloned 1152 KiB blob against Git")
    for name in bulk:
        command(f"cat /usr/share/{name} > work/{name}")
    files = " ".join(["file", *bulk])
    lines = command(f"echo changed > work/file && corgit -C work commit --author 'Test <test@example.org>' -m ssh {files}")
    head = next((line for line in lines if re.fullmatch(b"[0-9a-f]{40}", line)), None)
    assert head, lines
    lines = command(f"corgit -C work push {url} main")
    assert any(head in line for line in lines), lines
    lines = command(f"corgit -C work tag sent HEAD && corgit -C work push {url} sent")
    assert any(head in line for line in lines), lines
    if large:
        assert head + b" -> FETCH_HEAD" in command(f"corgit -C before fetch {url} main")
        assert b"8388608" in command("corgit -C before cat-file -s FETCH_HEAD:" + bulk[-1])
        assert original in command("corgit -C before rev-parse main")
        print("Verified SSH fetch above 64 MiB and reopened the received pack")
    # Use a second writer to attempt a rewind. Check the actual advertised
    # tip after each refusal and successful update, including an empty pack
    # when the remote already has the new tip through its tag.
    def check_main(tip):
        lines = command(f"corgit ls-remote {url}")
        assert tip + b"\trefs/heads/main" in lines, lines
        assert head + b"\trefs/tags/sent" in lines, lines

    for flag in ("", "--force-with-lease=" + original.decode()):
        lines = command(f"corgit -C before push {flag} {url} main || echo REFUSED")
        assert b"REFUSED" in lines, lines
        check_main(head)
    for flag in ("--force-with-lease=" + head.decode(), "--force"):
        lines = command(f"corgit -C before push {flag} {url} main")
        assert original + b" -> refs/heads/main" in lines, lines
        check_main(original)
        lines = command(f"corgit -C work push {url} main")
        assert head + b" -> refs/heads/main" in lines, lines
        check_main(head)
    print("SSH rewind protection, explicit leases, force and tag preservation passed")
    return head


def main():
    from test_https8 import ROOT, certificates, guest, run
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("-a", "--arch", choices=("x86_64","aarch64"), default="x86_64")
    parser.add_argument("--accel", action="store_true")
    parser.add_argument("--skip-build", action="store_true")
    sizes = parser.add_mutually_exclusive_group()
    sizes.add_argument("--bulk", action="store_true", help="Push 20 MiB of fresh incompressible blobs")
    sizes.add_argument("--large", action="store_true", help="Push and fetch a 72 MiB pack over SSH")
    args = parser.parse_args()
    if not args.skip_build:
        subprocess.run([sys.executable, "-Bu", "run.py", "--build-only", "-r", "-a", args.arch],
                       cwd=ROOT, check=True)
    # Force the native CorgOS client through multiple rekeys in both directions.
    limit = "2M" if args.bulk or args.large else "256K"
    with fixture_dir("corgit-ssh-") as td, peer(Path(td), limit) as (url, expected, env):
        work = Path(td)
        certificates(work)
        cmd = guest(args.arch, args.accel, work)
        root = work / "target" / f"rootfs-{args.arch}"
        files = root / "usr/share"
        (files / "client").write_bytes((work / "client").read_bytes())
        pins = (work / "pins").read_text().replace("127.0.0.1", "10.0.2.2")
        (files / "good-host").write_text(pins)
        (files / "bad-host").write_text(pins.split()[0] + " " + (work / "client.pub").read_text())
        count, mib, disk = (5, 4, 128) if args.bulk else (0, 0, 48)
        if args.large:
            count, mib, disk = 9, 8, 768
            (root / "etc/limits.conf").write_text("1000 128 256 512 128 0\n")
            cmd[cmd.index("-m") + 1] = "3072M"
        bulk = [f"fresh{i}" for i in range(count)]
        for name in bulk:
            (files / name).write_bytes(os.urandom(mib * 1024 * 1024))
        run.mkext2.build_ext2_image(root, work / f"disk-{args.arch}.img", size_mib=disk)
        with subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as proc:
            try:
                blob = subprocess.check_output(
                    ["git", "-C", str(work / "fixture.git"), "rev-parse", "main:large"], env=env
                ).strip()
                head = exercise(proc, url, expected, bulk, blob, args.large)
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
        def git(*args):
            return subprocess.check_output(["git", "-C", str(work / "fixture.git"), *args], env=env)
        git("fsck", "--strict")
        assert git("rev-parse", "main", "sent").splitlines() == [head,head]
        assert git("show", "main:file") == b"changed\n"
        for name in bulk:
            assert git("show", f"main:{name}") == (files / name).read_bytes()
        if bulk:
            print(f"Verified all {count * mib} MiB uploaded through SSH channel window updates")
        print("Verified SSH commit, branch push and tag against native git fsck --strict")


if __name__ == "__main__":
    main()
