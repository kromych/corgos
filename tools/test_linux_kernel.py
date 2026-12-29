#!/usr/bin/env python3
"""Build pinned Linux sources with Alpine tools inside a named x86-64 CorgOS jail.

See linux-kbuild.md for provisioning. Only the optional --fetch uses the
network during fixture creation. No guest binary is executed on the host.
"""

from __future__ import annotations

import argparse
import base64
from functools import partial
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.parse
import urllib.request

HERE = Path(__file__).resolve().parent
REVISION = "a10a019dd4c7c57bef6b8dda962c8881ad220af2"
# SHA-256 of the exact NUL-separated output of git ls-tree -rz for REVISION.
TREE = "ca38941ef5ee0b8fcb483e2e71fa8b4fe35ada7d446851339a6017a17d26aab5"
MIRROR = "https://dl-cdn.alpinelinux.org/alpine/v3.22/main/x86_64/"
PINS = json.loads((HERE / "linux-kbuild-apks.json").read_text())
DIFFUTILS = "diffutils-3.12-r0.apk"
APPLETS = """
sh ash cat cp mkdir uname pwd sed grep awk cut head tail sort printf tr od echo touch
dirname basename expr rm mv which find xargs readlink test true false sleep env ls ln
date chmod install sha256sum tar gzip dd wc uniq cmp truncate yes realpath sync
chown chgrp hexdump du df free timeout hostname id whoami stat tee nproc seq ps rev
xxd md5sum rmdir cksum sha1sum comm patch egrep fgrep kill zcat strings fold paste split
""".split()
STAGES = ("smoke", "fixdep", "config", "object", "kernel")
SMOKE_C = """\
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/uio.h>
#include <unistd.h>

// fixdep reads the pinned bpf.h in one call, crossing a 256 KiB VFS window.
static int regular_file(void) {
    static char header[290938], again[sizeof header + 1];
    int fd = open("/src/include/uapi/linux/bpf.h", O_RDONLY);
    if (fd < 0 || read(fd, header, sizeof header) != sizeof header || read(fd, again, 1) != 0)
        return 6;
    if (pread(fd, again, sizeof again, 0) != sizeof header || memcmp(header, again, sizeof header)
        || lseek(fd, 0, SEEK_CUR) != sizeof header || lseek(fd, 0, SEEK_SET) != 0)
        return 7;
    memset(again, 0, sizeof again);
    size_t split = 262145;
    struct iovec chunks[] = {{again, split}, {again + split, sizeof again - split}};
    if (readv(fd, chunks, 2) != sizeof header || memcmp(header, again, sizeof header)
        || lseek(fd, 0, SEEK_CUR) != sizeof header)
        return 8;
    close(fd);
    return 0;
}

int main(void) {
    int status = regular_file();
    if (status)
        return status;
    int p[2];
    char buf[6];
    struct iovec iov[] = {{NULL, 0}, {buf, 2}, {buf + 2, 4}};
    struct iovec parts[] = {{"abc", 3}, {NULL, 0}, {"def", 3}};
    if (pipe2(p, O_NONBLOCK) || writev(p[1], parts, 3) != 6)
        return 1;
    if (readv(p[0], iov, 3) != 6 || memcmp(buf, "abcdef", 6))
        return 2;
    if (readv(p[0], iov, 3) != -1 || errno != EAGAIN)
        return 3;
    if (write(p[1], "xy", 2) != 2 || readv(p[0], iov, 3) != 2 || memcmp(buf, "xy", 2))
        return 4;
    close(p[1]);
    if (readv(p[0], iov, 3) != 0)
        return 5;
    close(p[0]);
    puts("LINUX_CC_OK");
    return 0;
}
"""


def require(condition, message):
    if not condition:
        raise ValueError(message)


def package(cache: Path, name: str, digest: str, fetch: bool) -> Path:
    target = cache / name
    if not target.is_file():
        require(fetch, f"missing {name}, rerun preparation with --fetch")
        with urllib.request.urlopen(MIRROR + urllib.parse.quote(name), timeout=120) as src:
            data = src.read((64 << 20) + 1)
        require(hashlib.sha256(data).hexdigest() == digest, f"download mismatch for {name}")
        target.write_bytes(data)
    require(hashlib.sha256(target.read_bytes()).hexdigest() == digest, f"bad cache for {name}")
    return target


def tools(root: Path, cache: Path, fetch: bool) -> None:
    # Extract selected payloads only. Never run package scripts. Resolve all link
    # destinations before installing links so extraction cannot follow them.
    links = {}
    cache.mkdir(parents=True, exist_ok=True)
    for name, digest in PINS.items():
        path = package(cache, name, digest, fetch)
        with tarfile.open(path, "r:gz", ignore_zeros=True) as archive:
            for member in archive:
                n = member.name
                if member.isdir() or not n.startswith(("bin/", "lib/", "usr/", "sbin/")):
                    continue
                if name == DIFFUTILS and n != "usr/bin/diff":
                    continue
                if name.startswith("coreutils-") and n not in (
                    "bin/coreutils", "bin/mktemp", "usr/bin/readlink", "usr/bin/realpath"
                ):
                    continue
                if (n.startswith(("usr/share/man/", "usr/share/doc/", "usr/share/locale/"))
                        or n.endswith(("/lto1", "/lto-dump", "-lto-dump")) or "/plugin/" in n):
                    continue
                dst = root / n
                require(".." not in dst.parts, f"unsafe entry in {name}")
                dst.parent.mkdir(parents=True, exist_ok=True)
                if member.issym() or member.islnk():
                    if member.islnk() or member.linkname.startswith("/"):
                        dest = root / member.linkname.lstrip("/")
                    else:
                        dest = dst.parent / member.linkname
                    require(dest.resolve().is_relative_to(root), f"unsafe link for {n}")
                    links[dst] = os.path.relpath(dest, dst.parent)
                else:
                    require(member.isfile(), f"unexpected entry for {n}")
                    with archive.extractfile(member) as reader, dst.open("wb") as out:
                        shutil.copyfileobj(reader, out)
                    dst.chmod(0o755 if member.mode & 0o111 else 0o644)
    for link, dest in links.items():
        if not link.exists():
            link.symlink_to(dest)
    for name in APPLETS:
        link = root / "bin" / name
        if not link.exists():
            link.symlink_to("busybox")
    (root / "usr/bin/env").symlink_to("../../bin/busybox")
    (root / "bin/diff").symlink_to("../usr/bin/diff")
    for folder in ("etc", "tmp", "dev", "proc", "root"):
        (root / folder).mkdir(exist_ok=True)
    (root / "etc/passwd").write_text("root:x:0:0:root:/root:/bin/sh\n")
    (root / "test.c").write_text(SMOKE_C)


def sources(checkout: Path, out: Path) -> None:
    # Read the pinned tree from a Corgit or Git checkout. Copy no .git metadata,
    # packs, untracked files, previously compiled output or remotes.
    listing = subprocess.check_output(["git", "-C", str(checkout), "ls-tree", "-rz", REVISION])
    require(hashlib.sha256(listing).hexdigest() == TREE, "unexpected Linux tree")
    for item in listing.rstrip(b"\0").split(b"\0"):
        meta, name = item.split(b"\t", 1)
        mode, kind, oid = meta.split()
        rel = Path(os.fsdecode(name))
        require(kind == b"blob" and mode in (b"100644", b"100755", b"120000"), f"bad {rel}")
        src = checkout / rel
        dst = out / rel
        if mode == b"120000":
            data = os.fsencode(os.readlink(src))
        else:
            require(stat.S_ISREG(src.lstat().st_mode), f"missing file {rel}")
            data = src.read_bytes()
        actual = hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest().encode()
        require(actual == oid, f"local modification in {rel}")
        dst.parent.mkdir(parents=True, exist_ok=True)
        if mode == b"120000":
            require(not data.startswith(b"/"), f"absolute link {rel}")
            dst.symlink_to(os.fsdecode(data))
        else:
            with dst.open("xb") as stream:
                stream.write(data)
            dst.chmod(0o755 if mode == b"100755" else 0o644)


def prepare(dest: Path, checkout: Path, cache: Path, fetch: bool) -> None:
    require(not dest.exists(), "use a fresh fixture directory")
    dest.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=dest.parent) as temp:
        stage = Path(temp)
        root = stage / "root"
        root.mkdir()
        tools(root, cache, fetch)
        print("Verifying and staging Linux", REVISION, flush=True)
        sources(checkout, root / "src")
        # Register the preloaded tree without inflating it inside the jail utility.
        data = (REVISION + "\n").encode()
        with tarfile.open(stage / "register.tar", "w", format=tarfile.USTAR_FORMAT) as out:
            entry = tarfile.TarInfo("etc/build")
            entry.size = len(data)
            out.addfile(entry, io.BytesIO(data))
        inodes, size = 1, 0
        for path in root.rglob("*"):
            require(path.name != ".git" and path.suffix != ".pack", f"unexpected metadata {path}")
            info = path.lstat()
            if stat.S_ISLNK(info.st_mode):
                require(path.resolve().is_relative_to(root), f"unsafe symlink {path}")
            elif stat.S_ISREG(info.st_mode):
                size += info.st_size
            inodes += 1
        manifest = dict(revision=REVISION, apks=PINS, inodes=inodes, regular_bytes=size)
        (stage / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
        stage.rename(dest)
        print(f"Staged {size} regular bytes, {inodes} inodes in {dest / 'root'}", flush=True)


def image(mkext2, host: Path, disk: Path, jail: str, root: Path) -> None:
    """Project root into this disposable filesystem without copying the host tree."""
    mount = host / "jails" / jail
    mount.mkdir(parents=True)

    class Builder(mkext2.Ext2Builder):
        def populate_dir(self, host_dir, ino, parent_ino):
            super().populate_dir(root if host_dir == mount else host_dir, ino, parent_ino)

        def write_block(self, bno, data):
            # Population writes immutable data blocks. Only metadata modified
            # during finalization needs to stay in the normal in-memory map.
            if self.populating:
                stream.seek(bno * mkext2.BLOCK_SIZE)
                stream.write(data)
            else:
                super().write_block(bno, data)

    class PopulatedDisk:
        def open(self, mode):
            # mkext2 normally creates the output here. Reuse the same stream
            # so truncating to its existing logical size preserves file data.
            require(mode == "wb", "unexpected image mode")
            return stream

    size = 4 << 30
    builder = Builder(total_blocks=size // mkext2.BLOCK_SIZE, inodes_per_group=8192)
    with disk.open("wb") as stream:
        stream.truncate(size)
        builder.populating = True
        builder.populate_dir(host, 2, 2)
        builder.populating = False
        builder.finalize(PopulatedDisk())
    free = builder.free_blocks * mkext2.BLOCK_SIZE >> 20
    print(f"Free disk space {free} MiB, free inodes {builder.free_inodes}", flush=True)


def inspect(send, jail: str) -> dict[str, int]:
    output = send(f"jail inspect {jail}")
    fields = re.findall(r"^ +(procs|mem|disk|cpu): +(\d+)", output, re.MULTILINE)
    require(len(fields) == len(dict(fields)) == 4, f"incomplete or ambiguous jail inspect for {jail}")
    return {name: int(value) for name, value in fields}


def exercise(send, jail: str, stage: str, expected_bytes: int | None = None,
             *, poll_timeout: int | None = None, check_diff: bool = False) -> None:
    before = inspect(send, jail)
    require(not before["procs"] and not before["mem"], "build jail is busy")
    if expected_bytes is not None:
        require(before["disk"] == expected_bytes, f"disk usage {before['disk']}, expected {expected_bytes}")
    started = time.monotonic()
    try:
        if check_diff:
            # objtool runs diff through the shell with -I to ignore marked lines.
            step(send, jail, "/bin/sh -c 'diff -I ^. /etc/build /etc/passwd'")
        build(send, jail, stage, poll_timeout=poll_timeout)
    finally:
        elapsed = time.monotonic() - started
        after = inspect(send, jail)
        print(f"Linux {stage} elapsed={elapsed:.2f}s cpu={after['cpu'] - before['cpu']}ms "
              f"disk_delta={after['disk'] - before['disk']}B", flush=True)
    require(not after["procs"] and not after["mem"], "guest processes or memory still charged")
    if expected_bytes is not None:
        # Only change limits in a disposable QEMU guest.
        result = send(f"jail limits {jail} --disk 0 && echo RESCANNED")
        require("RESCANNED" in result.splitlines(), "could not rescan jail")
        require(inspect(send, jail)["disk"] == after["disk"], "jail disk usage changed on rescan")


def step(send, jail: str, command: str, pattern: str | None = None) -> str:
    started = time.monotonic()
    output = send(f"jail exec {jail} {command} && echo LINUX_STEP_OK").replace("\r", "")
    print(f"Step elapsed={time.monotonic() - started:.2f}s", flush=True)
    require("LINUX_STEP_OK" in output.splitlines(), f"failed {command}")
    if pattern:
        require(re.search(pattern, output, re.MULTILINE), f"missing {pattern} after {command}")
    return output


def make_target(send, jail: str, target: str, directory: str, timeout: int | None) -> None:
    command = f"/usr/bin/make -C /src ARCH=x86_64 -j1 {target}"
    if timeout is None:
        # A pinned SSH wrapper owns the foreground command and its exit status.
        step(send, jail, command)
        return

    # QEMU console output does not reset the idle lock. Poll from the foreground
    # while the jail runs make. The directory is fresh and each target has its
    # own status file, so a missing child or an old artifact cannot signal success.
    path = f"{directory}/{target.replace('/', '_')}"
    started = time.monotonic()
    send(f"jail exec {jail} /bin/sh -c '{command} >{path}.log 2>&1; echo MAKE_EXIT_$? >{path}.status' &")
    while (remaining := timeout - (time.monotonic() - started)) > 0:
        time.sleep(min(15, remaining))
        print(f"Building {target} elapsed={time.monotonic() - started:.2f}s", flush=True)
        if not inspect(send, jail)["procs"]:
            step(send, jail, f"/bin/busybox tail -n 32 {path}.log")
            output = step(send, jail, f"/bin/busybox cat {path}.status")
            statuses = [line for line in output.splitlines() if line.startswith("MAKE_EXIT_")]
            require(statuses == ["MAKE_EXIT_0"], f"{target} failed or missing exit status: {statuses}")
            return
    raise TimeoutError(f"{target} exceeded {timeout}s")


def artifact(run, path: str, kind: str) -> None:
    header = run(f"/usr/bin/readelf -h {path}", r"^ +Class: +ELF64$")
    require(re.search(rf"^ +Type: +(?:{kind})\b", header, re.MULTILINE)
            and re.search(r"^ +Machine: +Advanced Micro Devices X86-64$", header, re.MULTILINE),
            f"unexpected ELF type or machine for {path}")
    run(f"/bin/busybox sha256sum {path}", rf"^[0-9a-f]{{64}}\s+{re.escape(path)}$")


def prepare_sorttable(run, directory: str) -> None:
    """Link a local I/O adapter with Kbuild's existing host objects."""
    data = (HERE / "linux-sorttable-io.c").read_bytes()
    src = f"{directory}/sorttable-io.c"
    # Keep each line within the guest console's command buffer. This also
    # works on previously staged checkouts without changing any Linux source.
    for i in range(0, len(data), 240):
        part = base64.b64encode(data[i:i + 240]).decode("ascii")
        run(f"/bin/sh -c 'echo {part} | /bin/busybox base64 -d >> {src}'")
    run(f"/bin/busybox sha256sum {src}", rf"^{hashlib.sha256(data).hexdigest()}\s+{re.escape(src)}$")
    run(f"/usr/bin/gcc -O2 -Wl,--wrap=mmap,--wrap=munmap -o {directory}/sorttable "
        f"/src/scripts/sorttable.o /src/scripts/elf-parse.o {src} -lpthread")
    run(f"/bin/busybox cp {directory}/sorttable /src/scripts/sorttable")


def sorted_entries(dump: str, start: int, end: int) -> int:
    """Decode the pinned x86-64 relative exception table in objdump -s output."""
    table = bytearray()
    for row in dump.splitlines():
        match = re.fullmatch(r"\s*([0-9a-f]{16}) ((?:[0-9a-f]{8} ){1,4}) .*", row)
        if match:
            require(int(match[1], 16) == start + len(table), "non-contiguous exception table")
            table.extend(bytes.fromhex(match[2]))
    require(table and len(table) == end - start and len(table) % 12 == 0, "invalid exception table")
    ips = [i * 12 + entry[0] for i, entry in enumerate(struct.iter_unpack("<iiI", table))]
    require(ips == sorted(ips), "unsorted exception table")
    return len(ips)


def check_sorttable(run) -> None:
    symbols = run("/bin/sh -c 'nm -n /src/vmlinux | grep -E "
                  "\" (main_extable_sort_needed|__start___ex_table|__stop___ex_table)$\"'")

    def symbol(name):
        matches = re.findall(rf"^([0-9a-f]{{16}}) [A-Za-z] {name}$", symbols, re.M)
        require(len(matches) == 1, f"missing or duplicate {name}")
        return int(matches[0], 16)

    flag = symbol("main_extable_sort_needed")
    run(f"/usr/bin/objdump -s --start-address={flag:#x} --stop-address={flag + 4:#x} /src/vmlinux",
        rf"^ +{flag:x} 00000000 ")
    start, end = symbol("__start___ex_table"), symbol("__stop___ex_table")
    # Keep each hex dump below the QEMU console's 32 KiB receive window.
    block = 4096
    dumps = (run(f"/usr/bin/objdump -s -j __ex_table --start-address={p:#x} "
                 f"--stop-address={min(p + block, end):#x} /src/vmlinux")
             for p in range(start, end, block))
    count = sorted_entries("\n".join(dumps), start, end)
    print(f"PASS {count} sorted Linux exception entries, main_extable_sort_needed=0")


def build(send, jail: str, stage: str, *, poll_timeout: int | None = None) -> None:
    run = partial(step, send, jail)
    run("/bin/busybox cat /etc/build", rf"^{REVISION}$")
    run("/usr/bin/gcc --version", r"^gcc .*14\.2\.0")
    run("/usr/bin/gcc /test.c -o /tmp/hello")
    run("/tmp/hello", r"^LINUX_CC_OK$")
    run("/usr/bin/make -C /src ARCH=x86_64 -j1 kernelversion", r"^7\.3\.0-rc3$")
    if stage == "smoke":
        return

    # This pre-configuration submake uses the same host include as Kbuild.
    run("/usr/bin/make -C /src -f scripts/Makefile.build srctree=. srcroot=. objtree=. "
        "obj=scripts/basic HOSTCC=gcc 'KBUILD_HOSTCFLAGS=-O2 -Iscripts/include' scripts/basic/fixdep")
    artifact(run, "/src/scripts/basic/fixdep", "EXEC|DYN")
    run("/bin/busybox test -s /src/scripts/basic/.fixdep.cmd")
    # Bison may exit successfully even if its m4 pipe appears to return
    # premature EOF. Check both fresh outputs, including on reused jails.
    temp = run("/bin/mktemp -d /tmp/kbuild.XXXXXXXXXX")
    match = re.search(r"^/tmp/kbuild\.[A-Za-z0-9]{10}$", temp, re.MULTILINE)
    require(match, "could not create build output directory")
    prefix = match[0] + "/parser.tab"
    run(f"/usr/bin/bison -o {prefix}.c --defines={prefix}.h -t -l /src/scripts/kconfig/parser.y")
    run(f"/bin/busybox test -s {prefix}.c")
    run(f"/bin/busybox test -s {prefix}.h")
    if stage == "fixdep":
        return

    make = partial(make_target, send, jail, directory=match[0], timeout=poll_timeout)
    make("tinyconfig")
    for key in ("CONFIG_EXPERT", "CONFIG_X86_64", "CONFIG_SLUB_TINY", "CONFIG_CC_OPTIMIZE_FOR_SIZE"):
        run(f"/bin/busybox grep '^{key}=y$' /src/.config", rf"^{key}=y$")
    if stage == "config":
        return
    make("init/main.o")
    artifact(run, "/src/init/main.o", "REL")
    if stage == "object":
        return
    prepare_sorttable(run, match[0])
    make("vmlinux")
    run(f"/bin/busybox cmp {match[0]}/sorttable /src/scripts/sorttable")
    artifact(run, "/src/vmlinux", "EXEC|DYN")
    check_sorttable(run)


def check_manifest(manifest: dict) -> bool:
    """Accept the exact previous fixture as well as the updated GNU diff fixture."""
    previous = {name: digest for name, digest in PINS.items() if name != DIFFUTILS}
    require(manifest["revision"] == REVISION and manifest["apks"] in (PINS, previous), "unexpected fixture")
    return DIFFUTILS in manifest["apks"]


def execute(args) -> None:
    manifest = json.loads((args.fixture / "manifest.json").read_text())
    check_diff = check_manifest(manifest)
    require(re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]{0,30}", args.jail), "invalid jail name")
    require(args.timeout > 0, "timeout must be positive")
    if args.remote:
        def send(command):
            print(">", command, flush=True)
            result = subprocess.run([str(args.remote.resolve()), command], text=True, errors="replace",
                                    stdout=subprocess.PIPE, timeout=args.timeout)
            print(result.stdout, flush=True)
            result.check_returncode()
            return result.stdout

        exercise(send, args.jail, args.stage, check_diff=check_diff)
        return

    from test_jails import Jail, run

    def preload(host, disk):
        image(run.mkext2, host, disk, args.jail, args.fixture / "root")

    with tempfile.TemporaryDirectory(prefix="linux-kbuild-", dir=args.fixture.parent) as work:
        guest = Jail("x86_64", Path(work), args.fixture / "register.tar",
                     memory_mib=1536, prepare_disk=preload)
        try:
            guest.enter()
            output = guest.command(f"jail create {args.jail} /linux/test.tar --net-none "
                                   "&& echo LINUX_READY", timeout=args.timeout)
            require("LINUX_READY" in output.splitlines(), "could not register Linux build jail")
            exercise(lambda cmd: guest.command(cmd, timeout=args.timeout), args.jail,
                     args.stage, manifest["regular_bytes"] + len(REVISION) + 1,
                     poll_timeout=args.timeout, check_diff=check_diff)
        finally:
            guest.stop()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument("--prepare", type=Path, help="create a fixture in a new directory")
    modes.add_argument("--fixture", type=Path, help="use a previously prepared fixture")
    parser.add_argument("--source", type=Path, help="pinned Linux checkout for preparation")
    parser.add_argument("--cache", type=Path, help="local APK cache, defaults to a sibling apk/ directory")
    parser.add_argument("--fetch", action="store_true", help="download missing hash-pinned packages")
    parser.add_argument("--stage", choices=STAGES, default="smoke")
    parser.add_argument("--jail", default="kb")
    parser.add_argument("--timeout", type=int, default=14400, help="wall seconds allowed per command")
    parser.add_argument("--remote", type=Path, metavar="EXE",
                        help="local pinned-SSH wrapper accepting one command for an already prepared jail")
    args = parser.parse_args()
    if args.prepare:
        if not args.source or args.remote:
            parser.error("--prepare requires --source and cannot use --remote")
        dest = args.prepare.resolve()
        prepare(dest, args.source.resolve(), args.cache or dest.parent / "apk", args.fetch)
    else:
        if args.source or args.fetch or args.cache:
            parser.error("--source, --fetch and --cache are preparation options")
        execute(args)
        print(f"Linux {args.stage} passed")


if __name__ == "__main__":
    main()
