#!/usr/bin/env python3
"""Compare native Git and an ordinary CorgOS user against a disposable HTTPS peer."""
import argparse
import http.server
import os
import re
from pathlib import Path
import select
import struct
import subprocess
import sys
import tempfile
import threading
import time

from fixture_tls import certificates
from test_corgit_static import StaticHandler, prepare_static
import test_corgit_partial as partial
import test_corgit_workers as workers

ROOT = Path(__file__).resolve().parents[1]

# The first upstream Linux commit is a complete repository with no parents.
LINUX = "1da177e4c3f41524e886b7f1b8a0c1fc7321cac2"
CLONE_RESPONSE_LIMIT = 32 * 1024 ** 3 + 8  # Pack and v0 NAK packet
STACK_REQUESTS = 224  # Keep the complete reply within expect()'s 16 KiB buffer.


class Handler(StaticHandler):
    def log_message(self, *_):
        pass

    def do_GET(self):
        self.serve_git(True)

    def do_POST(self):
        self.serve_git(False)

    def serve_git(self, discovery):
        if self.path.startswith(("/workers.git/", "/serial.git/", "/quota-worker.git/",
                                 "/unfinished.git/", "/bad-record.git/")):
            return workers.serve(self, discovery)
        if self.path == "/static.pack" or self.path.startswith("/static.git/"):
            return self.serve_static(discovery)
        match = re.fullmatch(r"/(src|cut|sink|large|stream|short|quota|v2)\.git/(info/refs\?service=)?git-(upload|receive)-pack", self.path)
        if not match or bool(match[2]) != discovery:
            return self.send_error(404)
        if match[1] == "sink":
            if self.headers.get("Authorization") != "Bearer fixture":
                return self.send_error(403)
            repo = "sink"
        elif match[3] == "upload":
            repo = "fixture"
        else:
            return self.send_error(404)
        service = match[3] + "-pack"
        command = ["git", service, "--stateless-rpc"]
        env = self.server.env
        if match[1] == "v2":
            if hasattr(self.server, "v2_auth"):
                self.server.v2_auth.append("Authorization" in self.headers)
            if self.headers.get("Git-Protocol") != "version=2":
                return self.send_error(400)
            env = dict(env, GIT_PROTOCOL="version=2")
            command[1:1] = ["-c", "uploadpack.allowFilter=true"]
        if discovery:
            command.append("--advertise-refs")
            line = f"# service=git-{service}\n"
            response = f"{4+len(line):04x}{line}0000".encode()
            body = b""
            kind = "advertisement"
        else:
            if self.headers.get("Content-Type") != f"application/x-git-{service}-request":
                return self.send_error(400)
            if self.headers.get("Transfer-Encoding") or len(self.headers.get_all("Content-Length", ())) != 1:
                return self.send_error(400)
            n = int(self.headers["Content-Length"])
            limit = (80 if match[3] == "receive" else 1) * 1024 ** 2
            if n < 1 or n > limit:
                return self.send_error(400)
            body = self.rfile.read(n)
            if match[1] == "v2" and b"command=fetch\n" in body:
                self.server.v2_fetches.append(body)
                missing = getattr(self.server, "missing_blob", None)
                if missing and b"want " + missing + b"\n" in body:
                    return self.send_error(503)
            response = b""
            kind = "result"
        response += subprocess.check_output(command + ["."], env=env,
                                            cwd=self.server.work / repo, input=body, timeout=20)
        if match[1] == "cut":
            response = response[:-1]
        elif match[1] == "quota" and not discovery:
            # Finish the HTTP body exactly one pack byte over the default cap.
            # The final write must fail before pack verification.
            assert response.startswith(b"0008NAK\nPACK")
            response = memoryview(response)[:8 + 64 * 1024 ** 2 + 1]
        self.send_response(200)
        self.send_header("Content-Type", f"application/x-git-{service}-{kind}")
        if match[1] == "large" and not discovery:
            # The header alone should fail, before the client notices the missing body.
            self.send_header("Content-Length", str(CLONE_RESPONSE_LIMIT + 1))
            self.end_headers()
        elif match[1] == "short" and not discovery:
            # The Git pack is complete, but the HTTP transfer is not.
            self.send_header("Content-Length", str(len(response) + 1))
            self.end_headers()
            self.wfile.write(response)
        elif match[1] == "stream" and discovery:
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            self.wfile.write((b"4000\r\n" + bytes(16384) + b"\r\n") * 128 + b"1\r\nx\r\n0\r\n\r\n")
        elif match[1] == "quota" and not discovery:
            # A server generating a large history may pause beyond the
            # ordinary 15 s socket timeout before sending its first block.
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            time.sleep(16)
            for off in range(0, len(response), 65536):
                chunk = response[off:off + 65536]
                self.wfile.write(f"{len(chunk):x}\r\n".encode())
                self.wfile.write(chunk)
                self.wfile.write(b"\r\n")
            self.wfile.write(b"0\r\n\r\n")
        elif discovery or len(response) > 8 * 1024 * 1024:
            self.send_header("Content-Length", str(len(response)))
            self.end_headers()
            self.wfile.write(response)
        else:
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            for off in range(0, len(response), 29):
                chunk = response[off:off + 29]
                self.wfile.write(f"{len(chunk):x}\r\n".encode() + chunk + b"\r\n")
            self.wfile.write(b"0\r\n\r\n")


def fixture(work, arch, server, self_clone, linux, large=False, parallel=False, checkout=False,
            partial_clone=False):
    from test_https8 import run

    repo = work / "fixture"
    repo.mkdir()
    env = dict(PATH=os.environ["PATH"], HOME=str(work), GIT_CONFIG_NOSYSTEM="1",
               GIT_AUTHOR_NAME="Test", GIT_AUTHOR_EMAIL="test@example.invalid",
               GIT_COMMITTER_NAME="Test", GIT_COMMITTER_EMAIL="test@example.invalid")

    def git(*args):
        return subprocess.check_output(["git", *args], cwd=repo, env=env)

    server.work = work
    server.env = env
    server.v2_fetches = []
    root = work / "target" / f"rootfs-{arch}"
    if partial_clone:
        server.v2_auth = []
        samples = partial.prepare(repo, git)
        return "partial", samples["tip"], samples
    if checkout:
        git("init", "-q", "-b", "main")
        # A complete path batch followed by one different object. Repeated
        # IDs exercise deduplication without producing a large test pack.
        rows = bytearray()
        for name, payload, names in (
            ("shared", b"shared data\n", [f"d{i // 128:02}/f{i:04}" for i in range(8192) if i != 8065]),
            # The pack fits a 1 MiB limit. The decoded file exceeds even
            # the old 4 MiB staging buffer and must still run on the worker.
            ("expanded", bytes((4 << 20) + (64 << 10)), ["d63/f8065"]),
            ("last", b"last file\n", ["last"]),
        ):
            (repo / name).write_bytes(payload)
            oid = git("hash-object", "-w", name).strip().decode()
            for path in names:
                rows.extend(f"100644 {oid}\t{path}\n".encode())
        subprocess.run(["git", "update-index", "--index-info"], env=env, cwd=repo,
                       input=bytes(rows), check=True)
        git("commit", "-qm", "Two checkout batches")
        run.mkext2.build_ext2_image(root, work / f"disk-{arch}.img", size_mib=512)
        return "checkout", git("rev-parse", "HEAD").strip(), {
            "tree": git("write-tree").strip(), "expanded": git("hash-object", "expanded").strip(),
        }
    if parallel:
        server.workers = workers.prepare(repo, env)
        return None, server.workers[0], server.workers
    if large:
        git("init", "-q", "-b", "main")
        git("init", "--bare", "-q", "-b", "main", "../sink")
        samples = {}
        for i in range(9):
            name = f"block-{i}"
            (repo / name).write_bytes(os.urandom(8 * 1024 * 1024))
            git("add", name)
        # Exercise the exact decoded-object limit used by the firmware
        # submodule without another 64 MiB of network traffic.
        with (repo / "block-pflash").open("wb") as flash:
            flash.truncate(64 << 20)
        git("add", "block-pflash")
        git("commit", "-qm", "Nine incompressible blobs and one 64 MiB pflash image")
        git("repack", "-ad")
        assert next((repo / ".git/objects/pack").glob("*.pack")).stat().st_size > 64 * 1024 ** 2
        run.mkext2.build_ext2_image(root, work / f"disk-{arch}.img", size_mib=1024)
        for path in repo.glob("block-*"):
            samples[path.name] = git("rev-parse", "HEAD:" + path.name).strip()
        return git("ls-remote", ".").splitlines(), git("rev-parse", "HEAD").strip(), samples
    if self_clone or linux:
        # Expose just the requested commit and its history to the loopback peer.
        # Never include the developer's working files, configuration or remotes.
        env["GIT_ALLOW_PROTOCOL"] = "file"
        git("init", "-q", "--bare", "-b", "main")
        if linux:
            env.update(GIT_NO_LAZY_FETCH="1", GIT_NO_REPLACE_OBJECTS="1")
            source = linux.resolve(strict=True)
            git("fetch", "-q", "--no-tags", str(source), f"{LINUX}:refs/heads/main")
            assert git("rev-list", "--parents", "-1", "HEAD").strip() == LINUX.encode()
            names = ("README", "Makefile", "kernel/sched.c")
        else:
            git("fetch", "-q", "--no-tags", str(ROOT), "HEAD:refs/heads/main")
            names = ("Readme.md", "Cargo.lock", "corgos/git/src/worktree.rs")
        git("fsck", "--strict")
        run.mkext2.build_ext2_image(root, work / f"disk-{arch}.img", size_mib=3072 if linux else 1536)
        samples = {name: git("rev-parse", "HEAD:" + name).strip() for name in names}
        return git("ls-remote", ".").splitlines(), git("rev-parse", "HEAD").strip(), samples

    git("init", "-q", "-b", "main")
    for line in ("first", "second"):
        (repo / "file").write_text(line + "\n")
        git("add", "file")
        git("commit", "-qm", line)
    git("tag", "sample")
    git("checkout", "-qb", "large")
    # Cross the 256 KiB IPC window and the first indirect ext2 blocks.
    (repo / "file").write_bytes(bytes(range(256)) * 8192 + b"corgit")
    git("commit", "-qam", "large binary")
    git("tag", "payload-id", "HEAD:file")
    (root / "usr/share/stack-requests").write_bytes(git("rev-parse", "HEAD:file") * STACK_REQUESTS)
    git("checkout", "-q", "main")
    git("repack", "-ad")
    git("pack-refs", "--all")
    git("init", "--bare", "-q", "-b", "main", "../sink")
    dest = root / "usr/share/fixture.git"
    # Just refs and a pack. No host hooks, identity files or local configuration.
    (dest / "objects/pack").mkdir(parents=True)
    (dest / "refs/heads").mkdir(parents=True)
    (dest / "refs/tags").mkdir()
    for name in ("HEAD", "packed-refs"):
        (dest / name).write_bytes((repo / ".git" / name).read_bytes())
    for item in (repo / ".git/objects/pack").iterdir():
        if item.suffix in (".idx", ".pack"):
            (dest / "objects/pack" / item.name).write_bytes(item.read_bytes())
    # The source is a sibling of fixture.git. Pin the first commit while
    # the referenced repository advertises the second as its default.
    parent = root / "usr/share/parent"
    parent.mkdir()
    git("-C", parent, "init", "-q", "--template=", "-b", "main")
    (parent / ".gitmodules").write_text(
        '[submodule "fixture"]\npath = libs/dep\nurl = ../fixture.git\n')
    git("-C", parent, "add", ".gitmodules")
    git("-C", parent, "update-index", "--add", "--cacheinfo",
        "160000", git("rev-parse", "HEAD^").decode().strip(), "libs/dep")
    git("-C", parent, "commit", "-qm", "pin first")
    run.mkext2.build_ext2_image(root, work / f"disk-{arch}.img", size_mib=64)
    return git("ls-remote", ".").splitlines(), git("rev-parse", "HEAD").strip(), None


def linux_pair(command, url, disk, samples):
    def counters():
        # This guest uses one VirtIO root. Count at the block device so
        # metadata rewrites are visible even when net disk use is unchanged.
        lines = command("cat /proc/iostat")
        for line in lines:
            fields = line.split()
            if fields[:2] == [b"vda", b"virtio-blk"]:
                _, sector_size, reads, writes, read_sectors, written_sectors = map(int, fields[2:8])
                return reads, writes, read_sectors * sector_size, written_sectors * sector_size
        raise RuntimeError(("No VirtIO root statistics", lines))

    def free():
        with disk.open("rb") as image:
            image.seek(1024 + 12)
            blocks, inodes, _, log_block = struct.unpack("<4I", image.read(16))
            return blocks * (1024 << log_block), inodes

    assert b"SYNCED" in command("sync && echo SYNCED")
    initial_io = counters()
    before, available = free()
    print("Cloning Linux", LINUX, "twice as corgi over loopback HTTPS", flush=True)
    start = time.monotonic()
    for name in ("a", "b"):
        command(f"corgit clone {url}/src.git linux-{name} > {name}.log &")
    jobs = command("jobs -l")
    assert sum(b"Running" in line and b"corgit clone" in line for line in jobs) == 2, jobs
    finished = {}
    report = 0
    while len(finished) != 2:
        time.sleep(1)
        for name in ("a", "b"):
            if name in finished:
                continue
            lines = command(f"cat {name}.log")
            if any(b"corgit:" in line for line in lines):
                raise RuntimeError((name, lines))
            if f"Cloned into linux-{name}".encode() in lines:
                finished[name] = time.monotonic() - start
        elapsed = time.monotonic() - start
        if elapsed > 3600:
            raise TimeoutError((finished, command("jobs -l"), command("ps")))
        if elapsed >= report:
            left, unused = free()
            print(f"{elapsed:.1f}s, {(before - left) / 2**20:.1f} MiB, {available - unused} inodes",
                  command("free"), flush=True)
            report = elapsed + 30
        if len(finished) < 2 and not any(b"Running" in line for line in command("jobs -l")):
            # Recheck both logs after the last job exited between the two commands.
            for name in ("a", "b"):
                lines = command(f"cat {name}.log")
                assert f"Cloned into linux-{name}".encode() in lines, (name, lines)
                finished.setdefault(name, time.monotonic() - start)
    command("wait")
    assert b"SYNCED" in command("sync && echo SYNCED")
    left, unused = free()
    reads, writes, received, sent = (b - a for a, b in zip(initial_io, counters()))
    assert reads >= 0 and writes > 0 and received >= 0 and sent > 0
    print(f"Root I/O through sync: {reads:,} reads ({received / 2**20:.1f} MiB), "
          f"{writes:,} writes ({sent / 2**20:.1f} MiB)", flush=True)
    print("Clone times in seconds", finished,
          f"{(before - left) / 2**20:.1f} MiB and {available - unused} inodes total", flush=True)
    for name in ("a", "b"):
        git = f"corgit -C linux-{name}"
        assert LINUX.encode() in command(f"{git} rev-parse HEAD")
        for path, oid in samples.items():
            assert oid in command(f"{git} hash-object {path}"), (name, path)
        # Corgit's v2 index has zeroed stat fields, so every entry is reproducible.
        index = command(f"{git} hash-object .git/index")
        assert b"2b76469e85ec3b8d61707cff2c5be936776cb0cf" in index, index
    print("Verified both Linux tips, indexes and sample files")


def check_stack_map(command):
    # A single short job can finish between snapshots or sleep in IPC.
    # Run two ordinary readers so a CPU can be sampled in Corgit while
    # another reader is waiting for the filesystem.
    frame = re.compile(rb"#\d+ 0x[0-9a-f]{16} rva=0x[0-9a-f]+ corgit!.+\+0x[0-9a-f]+")
    for _ in range(2):
        for job in ("a", "b"):
            command("corgit -C /usr/share/fixture.git cat-file --batch-check "
                    f"< /usr/share/stack-requests > lookups-{job} &")
        for _ in range(20):
            snapshot = command("sudo cat /proc/stacks")
            found = next((line for line in snapshot if frame.fullmatch(line.strip())), None)
            if found or not any(b"Running" in line for line in command("jobs -l")):
                break
            time.sleep(0.11)
        command("wait")
        for job in ("a", "b"):
            results = command(f"cat lookups-{job}")
            assert sum(line.endswith(b" blob 2097158") for line in results) == STACK_REQUESTS, results[-5:]
        if found:
            print("Corgit stack frame resolved", found.decode())
            return
    raise AssertionError(("no resolved Corgit frame", snapshot[-24:]))


def exercise(proc, server, expected, head, samples, linux_disk=None, large=False, static_blob=None):
    pending = b""

    def expect(marker, timeout=120):
        nonlocal pending
        deadline = time.monotonic() + timeout
        while marker not in pending:
            if proc.poll() is not None or time.monotonic() >= deadline:
                raise RuntimeError(f"no {marker!r}, tail {pending[-400:]!r}")
            if select.select([proc.stdout], [], [], 0.2)[0]:
                pending = (pending + os.read(proc.stdout.fileno(), 8192))[-16384:]
        output, _, pending = pending.partition(marker)
        return output.splitlines()

    def command(line, marker=b"corgos:/home/corgi$ ", timeout=120):
        proc.stdin.write(line.encode() + b"\n")
        proc.stdin.flush()
        return expect(marker, timeout)

    expect(b"tty1 login: ")
    command("corgi", b"Password: ")
    command("")
    url = f"https://10.0.2.2:{server.server_port}"
    if expected == "partial":
        return partial.check(command, url, samples, server)
    if expected == "checkout":
        for name, memory in (("overlap", 768), ("serial", 128)):
            assert b"RAISED" in command(f"sudo ulimit -U corgi -m {memory} && echo RAISED")
            lines = command(f"corgit clone --depth=1 --filter=blob:none {url}/v2.git {name} && echo DONE",
                            timeout=600)
            assert b"DONE" in lines, lines[-8:]
            assert any(b"Writing verified files during fetch" in line for line in lines) == (name == "overlap")
            # A long checkout should keep its own counts advancing, both
            # while waiting for the child and in the low-memory serial path.
            counts = [int(n) for n in re.findall(rb"Checking out files  (\d+)/8193", b"\n".join(lines))]
            if any(re.search(rb"Checking out files  (?:[2-9]|\d{2,})\.\ds", line) for line in lines):
                assert any(0 < n < 8192 for n in counts), lines[-8:]
                assert counts == sorted(counts), counts
            # The repeated 12-byte blob counts once per path. Together
            # with the larger file this takes the displayed total to 4.1 MiB.
            assert b"(4.1 MiB checked out), 8193 files" in b"\n".join(lines), lines[-8:]
            assert head in command(f"corgit -C {name} rev-parse HEAD")
            assert samples["tree"] in command(f"corgit -C {name} write-tree", timeout=300)
            # Confirm data around the worker boundary and the final file.
            for path in ("d00/f0000", "d62/f8063", "d63/f8064", "d63/f8191"):
                assert b"shared data" in command(f"cat {name}/{path}")
            assert samples["expanded"] in command(f"corgit hash-object {name}/d63/f8065")
            assert b"last file" in command(f"cat {name}/last")
            print(f"Verified {name} checkout and Git tree across 8193 paths, "
                  f"{len(counts)} progress updates", flush=True)
        assert b"CHANGED" in command("sudo ulimit -U corgi -m 768 -f 1 && echo CHANGED")
        lines = command(f"corgit clone --depth=1 --filter=blob:none {url}/v2.git capped || echo FAILED",
                        timeout=600)
        assert b"FAILED" in lines and b"1 MiB file size limit" in b"\n".join(lines), lines[-12:]
        assert b"Writing verified files during fetch" in b"\n".join(lines)
        assert b"shared data" in command("cat capped/d63/f8064")
        for path in ("d63/f8065", "d63/f8066", "last", ".git/HEAD", ".git/index",
                     ".git/refs/heads/main", ".git/objects/pack/corgit-incoming.lock"):
            assert b"LEAK" not in command(f"ls capped/{path} && echo LEAK"), path
        processes = command("sudo ps")
        assert any(b"PPID" in line for line in processes), processes
        assert not any(b"/bin/corgit" in line for line in processes), processes
        print("Verified checkout worker file limit, cleanup and unpublished index and refs", flush=True)
        return
    if expected is None:
        return workers.check(command, url, samples)
    lines = command(f"corgit ls-remote {url}/src.git")
    assert [line for line in lines if b"\t" in line] == expected, lines
    lines = command(f"corgit ls-remote {url}/cut.git || echo REFUSED")
    assert b"REFUSED" in lines and not any(b"\t" in line for line in lines), lines
    print("Corgit HTTPS discovery matches git ls-remote and rejects a truncated reply")
    lines = command(f"corgit ls-remote {url}/stream.git || echo REFUSED")
    assert b"REFUSED" in lines and b"corgit: remote response exceeds 2097152 bytes" in lines, lines
    lines = command(f"corgit clone {url}/large.git large || echo REFUSED")
    expected_error = f"corgit: remote response exceeds {CLONE_RESPONSE_LIMIT} bytes".encode()
    assert b"Cloning large..." in lines, lines
    assert lines.index(b"Discovering remote refs...") < lines.index(b"Waiting for pack..."), lines
    assert b"REFUSED" in lines and expected_error in lines, lines
    print("Corgit reports the response limit for both streamed and declared oversize replies")
    if linux_disk:
        return linux_pair(command, url, linux_disk, samples)
    if large:
        lines = command(f"corgit clone {url}/quota.git capped || echo REFUSED", timeout=1200)
        diagnostic = b"corgit: write would exceed the 64 MiB file size limit (see ulimit -a)"
        assert b"REFUSED" in lines and diagnostic in lines, lines
        assert sum(b"Waiting for HTTPS pack data" in line for line in lines) >= 2, lines
        lines = command("sudo dmesg --limits")
        assert any(b"uid=1000 resource=file_bytes limit=67108864 " in line
                   and b"last_comm=corgit" in line.split() for line in lines), lines
        lines = command("sudo ulimit -U corgi -f 128 && echo RAISED")
        assert b"RAISED" in lines, lines
        print("Corgit reports the default file size limit and dmesg identifies the refused write")
    if samples:
        if not large:
            # Exercise the native delta workers with a real repository.
            # The small fixture separately checks the installed defaults.
            assert b"RAISED" in command("sudo ulimit -U corgi -m 1024 && echo RAISED")
        print("Cloning", "72 MiB fixture" if large else "CorgOS", "at", head.decode(), "as corgi over loopback HTTPS", flush=True)
        start = time.monotonic()
        lines = command(f"corgit clone {url}/src.git repo && echo CLONED", timeout=1200)
        assert b"CLONED" in lines, lines
        for stage in (b"Receiving and indexing", b"Resolving deltas in parallel"):
            if any(stage in line for line in lines):
                print(stage.decode())
        print(f"HTTPS clone and checkout in {time.monotonic() - start:.2f} seconds", flush=True)
        assert head in command("corgit -C repo rev-parse HEAD")
        for name, oid in samples.items():
            lines = command(f"corgit -C repo hash-object {name}")
            assert oid in lines, (name, lines)
        assert b"SYNCED" in command("sync && echo SYNCED")
        print(f"Verified HEAD and {len(samples)} files in {time.monotonic() - start:.1f} seconds")
        if large:
            assert b"8388608" in command("corgit -C repo cat-file -s HEAD:block-8")
            assert b"67108864" in command("corgit -C repo cat-file -s HEAD:block-pflash")
            command("echo 'Authorization: Bearer fixture' > token && chmod 600 token")
            lines = command(f"corgit --auth-file token -C repo push {url}/sink.git main", timeout=600)
            assert head + b" -> refs/heads/main" in lines, lines
            print("CorgOS large HTTPS clone, disk index, reopened object and push passed as corgi")
            return
        # Edit the actual checkout as the ordinary user. Keep the upstream
        # and the developer's repository read-only throughout the test.
        client = "corgit -C repo "
        assert head in command(client + "rev-parse origin/main")
        lines = command(client + "remote -v --no-color")
        for action in ("fetch", "push"):
            assert f"origin\t{url}/src.git ({action})".encode() in lines, lines
        lines = command(client + "branch -a")
        assert b"* \x1b[32mmain\x1b[0m" in lines, lines
        assert b"  \x1b[31mremotes/origin/main\x1b[0m" in lines, lines
        assert b"  origin/main" in command(client + "branch -r | cat")
        start = time.monotonic()
        assert b"BRANCHED" in command(client + "switch -c self-test && echo BRANCHED", timeout=300)
        print(f"Branch switch in {time.monotonic() - start:.2f} seconds", flush=True)
        assert b"READY" in command(client + "config user.name Corgi && echo READY")
        assert b"READY" in command(client + "config user.email corgi@example.invalid && echo READY")
        path = "corgos/git/self-test.txt"
        assert b"STAGED" in command(f"echo selected > repo/{path} && {client}add {path} && echo STAGED")
        assert b"CHANGED" in command(f"echo later > repo/{path} && echo CHANGED")
        start = time.monotonic()
        lines = command(client + "status --porcelain -uno", timeout=300)
        assert b"AM " + path.encode() in lines, lines
        print(f"Tracked status in {time.monotonic() - start:.2f} seconds", flush=True)
        lines = command(client + "commit -m self-test", timeout=300)
        assert any(re.fullmatch(b"[a-f0-9]{40}", line) for line in lines), lines
        assert head in command(client + "rev-parse 'HEAD^'")
        assert head in command(client + "rev-parse 'HEAD@{1}'")
        assert b"selected" in command(client + "show HEAD:" + path)
        assert b"later" in command("cat repo/" + path)
        print("CorgOS self-clone branch, stage, commit and reflog passed as corgi")
        return
    check_stack_map(command)
    lines = command(f"corgit clone --depth 1 --filter=blob:none {url}/v2.git thin && cat thin/file")
    assert b"second" in lines, lines
    stats = [line for line in lines if b"Clone stats: " in line]
    assert len(stats) == 1 and b" network (packs)" in stats[0] and b" 0 B network" not in stats[0], lines
    assert b" written (7 B checked out)" in stats[0], lines
    assert head in command("cat thin/.git/shallow")
    lines = command("corgit -C thin rev-list HEAD")
    assert [line for line in lines if re.fullmatch(b"[a-f0-9]{40}", line)] == [head], lines
    assert any(line.strip() == b"promisor = true" for line in command("cat thin/.git/config"))
    print("CorgOS HTTPS Git v2 shallow filtered clone reopened with the tip checked out")

    lines = command(f"corgit clone {url}/static.git resumed && corgit -C resumed hash-object file")
    assert static_blob in lines, lines
    print("CorgOS Git v2 static pack checkout matches the original after an interrupted GET")

    lines = command("corgit clone --recurse /usr/share/parent nested && cat nested/libs/dep/file")
    assert b"first" in lines, lines
    stats = [line for line in lines if b"Clone stats: " in line]
    assert len(stats) == 1 and b" 0 B network" in stats[0] and b" 2 files" in stats[0], lines
    assert b" 1 submodule" in stats[0], lines
    print("Verified pinned submodule and aggregate HTTPS and local clone statistics as corgi")

    lines = command("corgit clone /usr/share/fixture.git checkout && cat checkout/file")
    assert b"second" in lines, lines
    assert head in command("corgit -C checkout rev-parse sample")
    lines = command("corgit init --bare sink && corgit -C checkout push ../sink main")
    assert head + b" -> refs/heads/main" in lines, lines
    assert head in command("corgit -C sink rev-parse main")
    print("Corgit packed local clone, checkout, tag and bare push passed as corgi")
    author = "'Test User <test@example.invalid>'"
    lines = command(f"echo third > checkout/file && corgit -C checkout commit --author {author} -m third file")
    commits = [line for line in lines if re.fullmatch(b"[a-f0-9]{40}", line)]
    assert len(commits) == 1 and commits[0] != head, lines
    new = commits[0]
    assert b"parent " + head in command("corgit -C checkout cat-file -p HEAD")
    assert new + b" -> refs/heads/main" in command("corgit -C checkout push ../sink main")
    assert new in command("corgit -C sink rev-parse main")
    assert b"third" in command("corgit clone sink again && cat again/file")
    assert b"REFUSED" in command("corgit -C /usr/share/fixture.git push /home/corgi/sink main || echo REFUSED")
    assert new in command("corgit -C sink rev-parse main")
    print("Corgit edit, commit, fast-forward push, fresh clone and rejected rewind passed")
    # Keep the next transport scenario on its original branch. Use the
    # disposable second clone for a complete index and recovery exercise.
    work = "corgit -C again "
    assert b"READY" in command(work + "config user.name Corgi && echo READY")
    assert b"READY" in command(work + "config user.email corgi@example.invalid && echo READY")
    long = "tracked-" + "z" * 70
    assert b"STAGED" in command(f"echo staged > again/{long} && {work}add . && echo STAGED")
    assert b"EDITED" in command(f"echo later > again/{long} && echo EDITED")
    assert b"AM " + long.encode() in command(work + "status --porcelain")
    assert long.encode() in command(work + "diff --cached --name-only")
    assert long.encode() in command(work + "diff --name-only")
    lines = command(work + "commit -m staged")
    assert any(re.fullmatch(b"[a-f0-9]{40}", line) for line in lines), lines
    assert b"staged" in command(work + "show HEAD:" + long)
    assert b"staged" in command("echo HEAD:" + long + " | " + work + "cat-file --batch")
    assert b"later" in command("cat again/" + long)
    assert new in command(work + "rev-parse 'HEAD@{1}'")
    assert new in command(work + "rev-parse 'HEAD~1'")
    assert any(b"staged" in line for line in command(work + "log -n 1 --oneline"))
    assert any(b"staged" in line for line in command(work + "reflog -n 1"))
    assert b"HEAD at " + new in command(work + "reset --mixed 'HEAD~1'")
    assert b"later" in command("cat again/" + long)
    lines = command("rm -r again && echo CLEANED")
    assert b"CLEANED" in lines, lines
    print("Corgit long names, staging, history, reflog and mixed reset passed as corgi")
    # Restore sink after checking an exact lease, then advance a local branch.
    prefix = "corgit -C checkout "
    fixture = "corgit -C /usr/share/fixture.git "
    stale = "--force-with-lease=" + head.decode()
    lease = "--force-with-lease=" + new.decode()
    assert b"REFUSED" in command(fixture + f"push {stale} /home/corgi/sink main || echo REFUSED")
    assert head + b" -> refs/heads/main" in command(fixture + f"push {lease} /home/corgi/sink main")
    assert new + b" -> refs/heads/main" in command(prefix + "push ../sink main")
    assert b"HEAD at " + head in command(prefix + "checkout -b topic sample")
    assert b"second" in command("cat checkout/file")
    command("echo dirty > checkout/file")
    assert b"REFUSED" in command(prefix + "checkout main || echo REFUSED")
    assert b"dirty" in command("cat checkout/file")
    command("echo second > checkout/file")
    assert b"HEAD at " + new in command(prefix + "pull ../sink main")
    assert b"third" in command("cat checkout/file")
    assert head in command(prefix + "rev-parse ORIG_HEAD")
    assert new in command(prefix + "rev-parse FETCH_HEAD")
    assert b"HEAD at " + new in command(prefix + "checkout main")
    assert b"DONE" in command(prefix + "branch -d topic && echo DONE")
    assert b"DONE" in command(prefix + f"tag -a release --author {author} -m release && echo DONE")
    assert b"tag" in command(prefix + "cat-file -t release")
    assert b"DONE" in command(prefix + "push ../sink release && echo DONE")
    assert b"tag" in command("corgit -C sink cat-file -t release")
    print("Corgit exact leases, checkout protection, local pull and published tag passed")
    def commit_file(name, value):
        lines = command(f"echo {value} > checkout/{name} && {prefix}commit --author {author} -m {name} {name}")
        ids = [line for line in lines if re.fullmatch(b"[a-f0-9]{40}", line)]
        assert len(ids) == 1, lines
        return ids[0]

    assert b"HEAD at " + new in command(prefix + "checkout -b experiment")
    left = commit_file("left", "left")
    assert b"DONE" in command(prefix + "branch replay && echo DONE")
    assert b"HEAD at " + new in command(prefix + "checkout main")
    right = commit_file("right", "right")
    assert b"REFUSED" in command(prefix + "merge --ff-only experiment || echo REFUSED")
    assert b"DONE" in command(prefix + f"merge --author {author} -m joined experiment && echo DONE")
    parents = [line for line in command(prefix + "cat-file -p HEAD") if line.startswith(b"parent ")]
    assert parents == [b"parent " + right, b"parent " + left], parents
    assert b"HEAD at " + left in command(prefix + "switch replay")
    assert b"DONE" in command(prefix + f"rebase --author {author} {right.decode()} && echo DONE")
    assert left in command(prefix + "rev-parse ORIG_HEAD")
    assert b"parent " + right in command(prefix + "cat-file -p HEAD")
    lines = command("cat checkout/left && cat checkout/right")
    assert b"left" in lines and b"right" in lines, lines
    replay = commit_file("file", "replay")
    assert b"DONE" in command(prefix + "switch main && echo DONE")
    current = commit_file("file", "current")
    for op in (f"merge --author {author} -m joined replay", f"rebase --author {author} main"):
        if op.startswith("rebase"):
            assert b"HEAD at " + replay in command(prefix + "switch replay")
        lines = command(prefix + op + " || echo REFUSED")
        assert b"REFUSED" in lines and any(b"conflict at file" in line for line in lines), lines
        conflict_tip, expected_file = (current, b"current") if op.startswith("merge") else (replay, b"replay")
        assert conflict_tip in command(prefix + "rev-parse HEAD")
        assert expected_file in command("cat checkout/file")
    print("Corgit two-parent merge, linear rebase and conflict preservation passed")
    # Resolve on a disposable branch. Pausing and aborting must leave
    # the user's active index and checkout exactly where they were.
    assert b"DONE" in command(prefix + "switch -c paused && echo DONE")
    for op, target in (("rebase", "main"), ("merge", "-m integration main")):
        lines = command(prefix + f"{op} --resolve --author {author} {target} || echo PAUSED")
        assert b"PAUSED" in lines and any(b"paused" in line for line in lines), lines
        assert b"UU file" in command(prefix + "status --porcelain")
        stages = command(prefix + "ls-files -u")
        assert sum(line.endswith(b"\tfile") for line in stages) == 3, stages
        assert replay in command(prefix + "rev-parse HEAD")
        assert b"replay" in command("cat checkout/file")
        assert b"REFUSED" in command(prefix + op + " --continue || echo REFUSED")
        if op == "rebase":
            assert b"current" in command(prefix + "resolve --show-ours file")
            assert b"DONE" in command(prefix + "rebase --abort && echo DONE")
            assert replay in command(prefix + "rev-parse HEAD")
    assert b"DONE" in command("echo combined > checkout/edit && " + prefix + "resolve --file edit file && echo DONE")
    assert b"replay" in command("cat checkout/file")
    assert b"DONE" in command(prefix + "merge --continue && echo DONE")
    assert b"combined" in command("cat checkout/file")
    assert replay in command(prefix + "rev-parse 'HEAD^1'")
    assert current in command(prefix + "rev-parse 'HEAD^2'")
    print("Corgit conflict stages, protected rebase abort and resolved merge passed as corgi")
    blob = next(line.split(b"\t", 1)[0] for line in expected if line.endswith(b"refs/tags/payload-id"))
    assert b"HEAD at " + head in command(prefix + "checkout -b big-check sample")
    assert b"DONE" in command(prefix + "merge --ff-only large && echo DONE")
    assert b"2097158" in command(prefix + "cat-file -s payload-id")
    assert blob in command(prefix + "hash-object file")
    for op in (f"merge --author {author} -m conflict main", f"rebase --author {author} main"):
        lines = command(prefix + op + " || echo REFUSED")
        assert b"REFUSED" in lines and any(b"conflict at file" in line for line in lines), lines
        assert blob in command(prefix + "hash-object file")
    assert b"current" in command(prefix + "checkout main && cat checkout/file")
    print("Corgit 2 MiB binary update, exact blob ID and conflicting history checks passed")

    # The history exercises advanced main through a two-parent merge.
    assert current in command(prefix + "rev-parse main")
    lines = command(f"corgit clone {url}/src.git wire && cat wire/file")
    assert b"second" in lines, lines
    assert head in command("corgit -C wire rev-parse sample")
    sink = f"{url}/sink.git"
    assert b"REFUSED" in command(f"corgit -C checkout push {sink} main || echo REFUSED")
    command("echo 'Authorization: Bearer fixture' > token && chmod 600 token")
    git = "corgit --auth-file token"
    lines = command(f"{git} -C checkout push {sink} main")
    assert current + b" -> refs/heads/main" in lines, lines
    lines = command(f"{git} -C checkout push {sink} sample")
    assert head + b" -> refs/tags/sample" in lines, lines
    lines = command(f"{git} -C wire fetch {sink} main")
    assert current + b" -> FETCH_HEAD" in lines, lines
    assert b"REFUSED" in command(f"{git} -C wire push {sink} main || echo REFUSED")
    lines = command(f"{git} -C wire push --force {sink} main")
    assert head + b" -> refs/heads/main" in lines, lines
    assert current + b" -> refs/heads/main" in command(f"{git} -C checkout push {sink} main")
    lines = command(f"{git} -C wire pull {sink} main && cat wire/file")
    assert b"HEAD at " + current in lines and b"current" in lines, lines
    print("Verified HTTPS clone, authenticated push, tag, fetch, rewind rejection, explicit force and pull")


def main():
    from test_https8 import guest

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("-a", "--arch", choices=("x86_64", "aarch64"), default="x86_64")
    parser.add_argument("--accel", action="store_true")
    parser.add_argument("--skip-build", action="store_true")
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--workers", action="store_true",
                        help="Compare concurrent native indexing and its fallback to native Git")
    source.add_argument("--partial", action="store_true",
                        help="Deepen and unshallow a filtered clone and retrieve historical blobs")
    source.add_argument("--checkout", action="store_true",
                        help="Check native writes overlapping a filtered fetch and the serial fallback")
    source.add_argument("--large", action="store_true",
                        help="Check the 64 MiB file limit, then clone, check and push a 72 MiB HTTPS fixture")
    source.add_argument("--self-clone", action="store_true",
                        help="Clone the full committed CorgOS HEAD instead of the small test fixture")
    source.add_argument("--linux-pair", type=Path, metavar="REPO",
                        help="Clone the first upstream Linux commit twice using a local Linux repository")
    args = parser.parse_args()
    if not args.skip_build:
        subprocess.run([sys.executable, "-Bu", "run.py", "--build-only", "-r", "-a", args.arch],
                       cwd=ROOT, check=True)
    with tempfile.TemporaryDirectory(prefix="corgit-") as tmp, \
            http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        work = Path(tmp)
        context = certificates(work)
        server.socket = context.wrap_socket(server.socket, server_side=True, do_handshake_on_connect=False)
        cmd = guest(args.arch, args.accel, work)
        if args.self_clone or args.linux_pair or args.large or args.workers or args.checkout:
            cmd[cmd.index("-m") + 1] = "3072M"
        expected, head, samples = fixture(work, args.arch, server, args.self_clone, args.linux_pair,
                                          args.large, args.workers, args.checkout, args.partial)
        static_blob = prepare_static(server, "10.0.2.2") if not samples else None
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as proc:
                try:
                    disk = work / f"disk-{args.arch}.img" if args.linux_pair else None
                    exercise(proc, server, expected, head, samples, disk, args.large, static_blob)
                    if args.checkout:
                        # A fast writer failure can cancel before the last request starts.
                        assert len(server.v2_fetches) in (8, 9)
                    if not samples:
                        assert server.offsets == [0, len(server.static[1]) // 2], server.offsets
                        initial, blobs = server.v2_fetches
                        assert b"deepen 1\n" in initial and b"filter blob:none\n" in initial
                        tip = subprocess.check_output(["git", "rev-parse", "HEAD:file"],
                                                      cwd=work / "fixture", env=server.env)
                        assert b"want " + tip in blobs and b"filter " not in blobs
                    if args.large:
                        assert subprocess.check_output(["git", "rev-parse", "HEAD"], env=server.env,
                                                       cwd=work / "sink").strip() == head
                    if not samples or args.large:
                        subprocess.run(["git", "fsck", "--strict"], env=server.env,
                                       cwd=work / "sink", check=True)
                finally:
                    proc.terminate()
                    try:
                        proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        proc.kill()
        finally:
            server.shutdown()
            thread.join()


if __name__ == "__main__":
    main()
