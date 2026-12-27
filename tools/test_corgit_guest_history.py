#!/usr/bin/env python3
r"""Exercise two parallel Corgit packed clones and branch switches in CorgOS.

Use a trusted, idle, fully packed local SHA-1 repository. The disposable 4 GiB
guest receives a bare mirror containing every pack (even unreachable objects)
and the local heads and tags. Allow about 32 GiB of free space under target/
for a current Linux run. Only the test image changes corgi's resource limits.

Example command
  python3 tools/test_corgit_guest_history.py --source ../linux --tag v7.3-rc3 \
      --arch aarch64 --accel
"""
import argparse
import hashlib
import os
from pathlib import Path
import posixpath
import re
import select
import shutil
import struct
import subprocess
import sys
import tempfile
import time

from test_corgit_history import git, inventory, refs
from test_https8 import ROOT, guest


TARGET = ROOT / "target"
SEED = TARGET / "release/examples/seed_ext2"
PROMPT = b"corgos:/home/corgi$ "
REPOS = ("linux-a", "linux-b")


def blob_id(data):
    digest = hashlib.sha1(f"blob {len(data)}\0".encode())
    digest.update(data)
    return digest.hexdigest().encode()


def tree(source, commit):
    files = {}
    for record in git(source, "ls-tree", "-rz", commit).split(b"\0")[:-1]:
        meta, name = record.split(b"\t", 1)
        mode, _, oid = meta.split()
        files[name] = (int(mode, 8), oid)
    return files


def expected_index(files):
    # Corgit writes a stage-zero v2 index with zeroed stat fields. Construct
    # it from native Git's tree listing, including link and executable modes.
    data = bytearray(struct.pack(">4sII", b"DIRC", 2, len(files)))
    for name, (mode, oid) in sorted(files.items()):
        data.extend(struct.pack(">24xI12x20sH", mode, bytes.fromhex(oid.decode()), len(name)))
        data.extend(name)
        data.extend(bytes(8 - (62 + len(name)) % 8))
    data.extend(hashlib.sha1(data).digest())
    return blob_id(data)


def samples(source, files, other):
    # Only pass simple, bounded operands to the guest shell. The index check
    # covers every pathname, including ones that cannot be sampled this way.
    safe = re.compile(rb"[a-zA-Z0-9_./+-]{1,180}").fullmatch
    regular = [p for p, (mode, _) in files.items() if mode in (0o100644, 0o100755) and safe(p)]
    if not regular:
        raise RuntimeError("no regular file available to sample")
    changed = next((p for p in regular if p in other and files[p] != other[p]), None)
    longest = max(regular, key=lambda p: max(map(len, p.split(b"/"))))
    paths = [p for p in (b"Makefile", b"README", b"kernel/sched/core.c") if p in regular]
    paths.extend([changed or regular[0], longest, regular[-1]])
    hashes = {p.decode(): files[p][1] for p in paths}
    link = None
    for name, (mode, oid) in files.items():
        if mode == 0o120000 and safe(name):
            raw = git(source, "cat-file", "blob", oid)
            target = posixpath.normpath(posixpath.join(posixpath.dirname(name), raw))
            if safe(target) and target in files:
                link = (name.decode(), target.decode())
                break
    return expected_index(files), hashes, link


def mirror(source, tag, root):
    count, packs = inventory(source)
    branch = git(source, "symbolic-ref", "HEAD").strip().decode().removeprefix("refs/heads/")
    for name in (branch, tag):
        if not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_./+-]{0,127}", name):
            raise RuntimeError(f"unsupported guest shell operand {name!r}")
    git(source, "check-ref-format", f"refs/tags/{tag}")
    head = git(source, "rev-parse", "--verify", f"refs/heads/{branch}^{{commit}}").strip()
    detached = git(source, "rev-parse", "--verify", f"refs/tags/{tag}^{{commit}}").strip()
    if len(head) != 40 or head == detached:
        raise RuntimeError("choose a SHA-1 repository and a tag at a different commit from HEAD")
    listing = refs(source, "refs/heads", "refs/tags")
    before, after = tree(source, head), tree(source, detached)
    expected = {head: samples(source, before, after), detached: samples(source, after, before)}
    print(f"Seeding {count:,} packed objects, {len(listing.splitlines()):,} refs, "
          f"{len(before):,} entries at {branch} and {len(after):,} at {tag}", flush=True)

    # No host configuration, hooks, worktree data, remotes or reflogs.
    dest = root / "mirror"
    for name in ("refs/heads", "refs/tags", "objects/pack"):
        (dest / name).mkdir(parents=True)
    (dest / "HEAD").write_text(f"ref: refs/heads/{branch}\n")
    (dest / "packed-refs").write_bytes(listing)
    (dest / "config").write_text("[core]\n\tbare = true\n")
    for name, path in packs.items():
        if (not re.fullmatch(r"pack-[a-f0-9]{40}\.(pack|idx)", name)
                or path.is_symlink() or not path.is_file()):
            raise RuntimeError(f"unexpected pack file {path}")
        shutil.copyfile(path, dest / "objects/pack" / name)
    return branch, head, detached, blob_id(listing), expected


class Console:
    def __init__(self, proc):
        self.proc = proc
        self.pending = b""

    def expect(self, marker, timeout):
        deadline = time.monotonic() + timeout
        while marker not in self.pending:
            if self.proc.poll() is not None or time.monotonic() >= deadline:
                raise RuntimeError(f"missing {marker!r}, console tail {self.pending[-1200:]!r}")
            if select.select([self.proc.stdout], [], [], 0.2)[0]:
                data = os.read(self.proc.stdout.fileno(), 16384)
                if not data:
                    raise RuntimeError(f"guest disconnected, console tail {self.pending[-1200:]!r}")
                self.pending = (self.pending + data)[-65536:]
        before, _, self.pending = self.pending.partition(marker)
        return before.splitlines()

    def command(self, text, marker=PROMPT, timeout=120):
        self.proc.stdin.write(text.encode() + b"\n")
        self.proc.stdin.flush()
        return self.expect(marker, timeout)

    def check(self, text, line):
        lines = self.command(text)
        if line not in lines:
            raise RuntimeError(f"{text!r} expected {line!r}, got {lines[-8:]!r}")


def free_space(disk):
    with disk.open("rb") as image:
        image.seek(1024 + 12)
        blocks, inodes, _, log_block = struct.unpack("<4I", image.read(16))
        return blocks * (1024 << log_block), inodes


def pair(console, disk, label, commands, markers, timeout):
    console.check("sync && echo SYNCED", b"SYNCED")
    before, available = free_space(disk)
    print(f"Starting {label}", flush=True)
    start = time.monotonic()
    logs = [f"{label}-{repo}.log" for repo in REPOS]
    launch = " ".join(f"corgit {args} > {log} &" for args, log in zip(commands, logs))
    jobs = console.command(launch + " jobs -l")
    running = [line for line in jobs if b"Running" in line and b"corgit " in line]
    print(f"{label} jobs", running, flush=True)
    report = 30
    while True:
        output = [console.command(f"cat {log}") for log in logs]
        elapsed = time.monotonic() - start
        if all(marker in lines for marker, lines in zip(markers, output)):
            break
        if (elapsed >= timeout or not any(b"Running" in line for line in jobs)
                or any(line.startswith(b"corgit:") for lines in output for line in lines)):
            raise RuntimeError((label, elapsed, jobs, output, console.command("ps")[-15:]))
        if elapsed >= report:
            left, unused = free_space(disk)
            print(f"{label} {elapsed:.1f}s, {(before-left)/2**20:.1f} MiB, "
                  f"{available-unused:,} inodes used", [lines[-2:] for lines in output],
                  console.command("free")[-4:], flush=True)
            report = elapsed + 30
        time.sleep(1)
        jobs = console.command("jobs -l")
    console.check("wait && sync && echo SYNCED", b"SYNCED")
    if len(running) != 2:
        raise RuntimeError(f"{label} did not have two simultaneous jobs: {running!r}")
    left, unused = free_space(disk)
    print(f"{label} completed in {elapsed:.1f}s, net {(before-left)/2**20:.1f} MiB, "
          f"{available-unused:,} inodes", console.command("cat /proc/iostat")[:4], flush=True)


def verify(console, repo, branch, commit, listing, expected):
    index, hashes, link = expected
    symbolic = f"ref: refs/heads/{branch}".encode() if branch else commit
    console.check(f"cat {repo}/.git/HEAD", symbolic)
    console.check(f"corgit -C {repo} rev-parse HEAD", commit)
    console.check(f"corgit -C {repo} show-ref > refs.txt && corgit hash-object refs.txt", listing)
    console.check(f"corgit hash-object {repo}/.git/index", index)
    for name, oid in hashes.items():
        console.check(f"corgit hash-object {repo}/{name}", oid)
    if link:
        name, target = link
        lines = console.command(f"ls -l {repo}/{name}")
        if not any(line.startswith(b"lrwx") for line in lines):
            raise RuntimeError(f"missing symlink {repo}/{name}")
        lines = console.command(f"stat {repo}/{name} {repo}/{target}")
        inodes = re.findall(rb" ino=(\d+) ", b"\n".join(lines))
        if len(inodes) != 2 or inodes[0] != inodes[1]:
            raise RuntimeError(f"wrong link target {lines!r}")
    print(f"Verified {repo} HEAD {commit.decode()}, refs, index and {len(hashes)} files"
          + (" plus a symbolic link" if link else ""), flush=True)


def exercise(console, args, disk, branch, head, detached, listing, expected):
    console.expect(b"tty1 login: ", 180)
    console.command("corgi", b"Password: ")
    console.command("")
    if not any(line.startswith(b"uid=1000(corgi)") for line in console.command("id")):
        raise RuntimeError("expected the ordinary corgi account")
    limits = b"\n".join(console.command("ulimit"))
    if b"(-m): 1024 MiB" not in limits or b"(-f): 8192 MiB" not in limits:
        raise RuntimeError(f"wrong guest limits {limits!r}")
    console.check("corgit -C /mirror rev-parse HEAD", head)
    pair(console, disk, "clone", [f"clone --packed /mirror {p}" for p in REPOS],
         [f"Cloned /mirror into {p}".encode() for p in REPOS], args.timeout)
    for repo in REPOS:
        verify(console, repo, branch, head, listing, expected[head])
    for label, action, commit, symref in [
        ("tag", f"checkout --detach refs/tags/{args.tag}", detached, None),
        ("branch", f"switch {branch}", head, branch),
    ]:
        pair(console, disk, label, [f"-C {repo} {action}" for repo in REPOS],
             [b"HEAD at " + commit] * 2, args.timeout)
        for repo in REPOS:
            verify(console, repo, symref, commit, listing, expected[commit])
    console.check("sync && echo SYNCED", b"SYNCED")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--tag", required=True)
    parser.add_argument("-a", "--arch", choices=("x86_64", "aarch64"), default="x86_64")
    parser.add_argument("--accel", action="store_true")
    parser.add_argument("--skip-build", action="store_true", help="reuse built guest and seed_ext2")
    parser.add_argument("--timeout", type=int, default=7200, help="seconds per pair of guest jobs")
    args = parser.parse_args()
    source = args.source.resolve(strict=True)
    if TARGET.resolve().is_relative_to(source):
        parser.error("the source repository must not contain the build directory")
    if args.timeout <= 0:
        parser.error("--timeout must be positive")
    if not args.skip_build:
        subprocess.run([sys.executable, "-Bu", "run.py", "--build-only", "-r", "-a", args.arch],
                       cwd=ROOT, check=True, timeout=1800)
        subprocess.run(["cargo", "build", "--release", "--locked", "-p", "corgos_fs",
                        "--example", "seed_ext2"], cwd=ROOT, check=True, timeout=600)
    with tempfile.TemporaryDirectory(prefix="corgit-guest-history-", dir=TARGET) as tmp:
        work = Path(tmp)
        # guest() creates an HTTPS test root. This test needs neither a CA nor a NIC.
        (work / "ca.pem").touch()
        cmd = guest(args.arch, args.accel, work)
        cmd[cmd.index("-m") + 1] = "4096M"
        for i in reversed(range(len(cmd) - 1)):
            if cmd[i] == "-netdev" or (cmd[i] == "-device" and ",netdev=" in cmd[i + 1]):
                del cmd[i:i + 2]
        root = work / "target" / f"rootfs-{args.arch}"
        (root / "etc/rc.sh").write_text("true\n")
        (root / "etc/limits.conf").write_text("1000 128 256 1024 8192 0\n")
        fixture = mirror(source, args.tag, root)
        disk = work / f"disk-{args.arch}.img"
        disk.rename(disk.with_suffix(".small"))
        subprocess.run([SEED, root, disk], check=True, timeout=1800)
        with disk.open("rb") as image:
            image.seek(1024 + 104)
            if image.read(16) != b"CORGOS-EXT2-ROOT":
                raise RuntimeError("test disk lacks the root UUID, rebuild seed_ext2")
        print(f"Booting {args.arch} guest", flush=True)
        with subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as proc:
            try:
                exercise(Console(proc), args, disk, *fixture)
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()


if __name__ == "__main__":
    main()
