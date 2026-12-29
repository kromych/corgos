#!/usr/bin/env python3
"""Run an offline Alpine workload in two disposable CorgOS jails.

Run python3 tools/test_jails.py --fetch once to populate the pinned APK cache
and exercise both architectures. Repeat offline with python3 tools/test_jails.py.
Use -a aarch64 or -a x86_64 for one guest. Each guest prints its commands.
The binaries run under the Linux personality, including the Linux port of
OpenBSD netcat. No distribution files are installed on the host or live media.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import hashlib
import io
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
import tempfile
import time
import urllib.request

from test_snout import Guest, ROOT, run

MIRROR = "https://dl-cdn.alpinelinux.org/alpine/v3.22/main"
ARCHES = ("x86_64", "aarch64")
# Package, input path, install path, SHA-256 in ARCHES order. Include only
# regular files needed by the guest, resolving the two library ABI aliases here.
PACKAGES = (
    ("busybox-1.37.0-r24.apk", "bin/busybox", "bin/busybox",
     "1c3138a1842c863c899d5d5a4b49aef813eae37ebbe94649f3382cde0fdd86c1",
     "8771168337e078615fee25a7133e8198f189659b9d7dbc5960747af1b6a446c7"),
    ("busybox-extras-1.37.0-r24.apk", "bin/busybox-extras", "bin/busybox-extras",
     "24242a3b9f518d86020dfc4207352f9ded100128e9ef2f8e1d29533e5cfddbc2",
     "cb01627b03a617bf6c4697e4ef71d982aa6c25d87b3071d90fe157c7809a6bc7"),
    ("netcat-openbsd-1.229.1-r0.apk", "usr/bin/nc", "usr/bin/nc",
     "96369d18fb88457b7a1316c1dfd6330d1a41b13a25710a902b901954b0edf5b1",
     "f9adc9def6aa99c8530c4986ca432ae92e4a3773730a65ff0ba4e749d05feb63"),
    ("libbsd-0.12.2-r0.apk", "usr/lib/libbsd.so.0.12.2", "usr/lib/libbsd.so.0",
     "22f0a114fb8cbe8d828f48b9fe44f0119d7131fcfa5370c9841b017f2f678137",
     "8a51acec613887f12a294685465c17b0d03f2c9b1adfae805d8e6b8d8421cd77"),
    ("libmd-1.1.0-r0.apk", "usr/lib/libmd.so.0.1.0", "usr/lib/libmd.so.0",
     "47294e0d7bf7763ae4e22f49b1bd6ee8fc3cd0af1b86e1cc8a5a352abd4e8d08",
     "b1624431ed1932069c17b02f21e1fb2c8d4db42c3be1e2f8c5a22ccac27b78aa"),
    ("musl-1.2.5-r13.apk", "lib/ld-musl-{arch}.so.1", "lib/ld-musl-{arch}.so.1",
     "359890bc7c4dc5fee7a85192de60a471c987e4664767288578beca60a44db2c8",
     "d616c430bcbe0bf452b7f6ea2669f2cad14e85644a7599f4f495115d021742ef"),
)
MESSAGE = b"CorgOS jail-data 123456789\n"
LIMIT = 2 * 1024 * 1024


def package(cache: Path, arch: str, name: str, digest: str, fetch: bool) -> bytes:
    path = cache / f"{arch}-{name}"
    missing = not path.exists()
    if missing:
        if not fetch:
            raise FileNotFoundError(f"{path} is missing. Use --fetch to populate the cache.")
        url = f"{MIRROR}/{arch}/{name}"
        print("Fetching", url)
        with urllib.request.urlopen(url, timeout=45) as response:
            data = response.read(LIMIT + 1)
    else:
        with path.open("rb") as source:
            data = source.read(LIMIT + 1)
    if len(data) > LIMIT or hashlib.sha256(data).hexdigest() != digest:
        raise ValueError(f"invalid size or digest for {path}")
    if missing:
        cache.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(dir=cache, delete=False) as out:
            out.write(data)
        Path(out.name).replace(path)
    return data


def build_archive(arch: str, archive: Path, cache: Path, fetch: bool) -> None:
    """Read verified APK bytes directly, never unpacking package paths onto the host."""
    files = {"etc/message": MESSAGE, "tmp/ready": b"ok\n"}
    for name, src, dst, *hashes in PACKAGES:
        data = package(cache, arch, name, hashes[ARCHES.index(arch)], fetch)
        # APK v2 concatenates signature, metadata and data sections.
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz", ignore_zeros=True) as apk:
            member = apk.getmember(src.format(arch=arch))
            if not member.isfile() or not 0 < member.size <= LIMIT:
                raise ValueError(f"invalid package member {member.name}")
            files[dst.format(arch=arch)] = apk.extractfile(member).read()
    with tarfile.open(archive, "w", format=tarfile.USTAR_FORMAT) as out:
        for path, data in files.items():
            entry = tarfile.TarInfo(path)
            entry.size = len(data)
            entry.mode = 0o644 if path.startswith(("etc/", "tmp/")) else 0o755
            out.addfile(entry, io.BytesIO(data))


class Jail(Guest):
    """Boot one disposable VM. The fixture can be imported from /linux/test.tar."""

    prompt = b"corgos:/# "

    def __init__(self, arch: str, work: Path, archive_path: Path, *, prepare_disk=None, memory_mib=512):
        work.mkdir(parents=True, exist_ok=True)
        cfg = run.ARCH_CONFIG[arch]
        boot = work / "fixtures"
        boot.mkdir(exist_ok=True)
        shutil.copyfile(archive_path, boot / "test.tar")
        size = max(128, archive_path.stat().st_size * 4 // 2**20 + 64)
        esp, ovmf, disk = run.assemble_images(
            arch, True, False, output_dir=work, disk_mib=size, bootstrap_dir=boot,
        )
        if prepare_disk:
            prepare_disk(work / "target" / f"rootfs-{arch}", disk)
        cmd = [
            f"qemu-system-{arch}", "-nodefaults", "-machine", cfg["machine"], "-cpu", cfg["cpu"],
            "-m", f"{memory_mib}M", "-smp", "2", *cfg["semihosting"],
            "-chardev", "stdio,id=con0", "-device", "virtio-serial-pci,disable-legacy=on",
            "-device", "virtconsole,chardev=con0", "-serial", f"file:{work / 'uart.log'}",
            "-drive", f"format=raw,file=fat:rw:{esp}",
            "-drive", f"if=pflash,format=raw,file={ovmf / cfg['ovmf_code'].name},readonly=on",
            "-drive", f"if=pflash,format=raw,file={ovmf / cfg['ovmf_vars'].name}",
            "-drive", f"id=disk0,file={disk},format=raw,if=none",
            "-device", "virtio-blk-pci,drive=disk0,disable-legacy=on",
            "-netdev", "user,id=n0,restrict=on", "-device", "virtio-net-pci,netdev=n0,disable-legacy=on",
            "-device", "virtio-rng-pci", "-nographic",
        ]
        self.pending = b""
        self.proc = subprocess.Popen(cmd, cwd=ROOT, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                     stderr=subprocess.STDOUT)

    def enter(self):
        self.prompt = Guest.prompt
        self.login()
        for command in ("cat /proc/jails", "jail inspect linux"):
            denied = self.check(command, ok=False)
            if "ID NAME PROCS" in denied or "Processes and sockets" in denied:
                raise RuntimeError("unprivileged account saw host jail information")
        self.send("exit")
        self.prompt = Jail.prompt
        self.expect(b"tty1 login: ", 180)
        self.send("root")
        self.expect(b"Password: ")
        self.send("corgos")
        self.expect(self.prompt)
        require(r"\bjails\b", self.check("ls /proc"))
        snapshot(self)

    def command(self, cmd: str, timeout: int = 120) -> str:
        print(">", cmd, flush=True)
        self.send(cmd)
        text = self.expect(self.prompt, timeout).decode(errors="replace").replace("\r", "")
        print(text, end="", flush=True)
        return text

    def check(self, cmd: str, *, ok: bool = True) -> str:
        marker = "JAIL_OK" if ok else "JAIL_REFUSED"
        output = self.command(f"{cmd} {'&&' if ok else '||'} echo {marker}")
        if marker not in output.splitlines():
            raise RuntimeError(f"missing {marker} after {cmd!r}")
        return output


def require(pattern: str, output: str) -> re.Match:
    match = re.search(pattern, output, re.MULTILINE)
    if not match:
        raise RuntimeError(f"expected /{pattern}/ in {output[-450:]!r}")
    return match


def busy(name: str, cmd: str) -> str:
    return f"jail exec {name} /bin/busybox {cmd}"


def wait_listener(g: Jail, name: str, port: int, proto: str = "tcp") -> str:
    deadline = time.monotonic() + 90
    while True:
        report = g.check(f"jail inspect {name}")
        if re.search(rf"fd=\d+ {proto} local_port={port}\b", report):
            return report
        if time.monotonic() >= deadline:
            raise RuntimeError(f"{name} listener on {port} did not start: {report[-600:]}")
        g.check("sleep 1")


def checksum(g: Jail, name: str, path: str, data: bytes) -> None:
    result = g.check(busy(name, f"sha256sum {path}"))
    require(rf"^{hashlib.sha256(data).hexdigest()} +{re.escape(path)}$", result)


def long_names(g: Jail, prefix: str) -> None:
    # These collide in the original 63-byte directory record.
    names = ["x" * 63 + suffix for suffix in (".dtso", ".pkt")]
    g.check(prefix + "mkdir /tmp/names")
    for name in names:
        g.check(prefix + f"cp /etc/message /tmp/names/{name}")
    # BusyBox colors its terminal output even in single-column mode.
    listing = re.sub(r"\x1b\[[0-9;]*m", "", g.check(prefix + "ls -1 /tmp/names")).splitlines()
    if any(listing.count(name) != 1 for name in names):
        raise RuntimeError(f"long directory names lost or duplicated: {listing}")
    print("PASS distinct directory entries sharing a 63-byte prefix")


def storage(g: Jail) -> None:
    for name in PEERS:
        g.check(f"jail create {name} /linux/test.tar")
        maps = g.check(busy(name, "cat /proc/self/maps"))
        require(r"^[0-9a-f]+-[0-9a-f]+ r-xp [0-9a-f]+ 00:00 0 /bin/busybox$", maps)
        stack = require(r"^([0-9a-f]+)-([0-9a-f]+) rw-p 00000000 00:00 0 \[stack\]$", maps)
        if int(stack[2], 16) - int(stack[1], 16) != 2 * 1024 * 1024:
            raise RuntimeError("unexpected main stack reservation")
        g.check(busy(name, "cp /etc/message /tmp/pending"))
        checksum(g, name, "/tmp/pending", MESSAGE)
        g.check(busy(name, f"sh -c 'echo {name} >> /tmp/pending'"))
        checksum(g, name, "/tmp/pending", MESSAGE + f"{name}\n".encode())
        g.check(busy(name, "mv /tmp/pending /tmp/item"))
        g.check(busy(name, "test -e /tmp/pending"), ok=False)
    for name in PEERS:
        checksum(g, name, "/tmp/item", MESSAGE + f"{name}\n".encode())
        g.check(busy(name, "test -e /tmp/item"))
        g.check(busy(name, "rm /tmp/item"))
        g.check(busy(name, "test -e /tmp/item"), ok=False)
        checksum(g, name, "/etc/message", MESSAGE)
    long_names(g, busy("one", ""))
    print("PASS separate roots and create, append, rename, readback and unlink")


PEERS = {"one": 18080, "two": 18081}


@dataclass(frozen=True)
class Usage:
    disk: int
    denied: int
    tx: int
    rx: int
    filtered: int
    procs: int


def usage(g: Jail, name: str) -> Usage:
    out = g.check(f"jail stat {name}")
    disk = require(r"disk: +(\d+) / \d+ bytes \(denied=(\d+)\)", out)
    net = require(r"net: +tx=(\d+)B rx=(\d+)B .*filtered=(\d+)", out)
    count = require(r"procs: +(\d+) /", out)
    return Usage(*map(int, disk.groups() + net.groups() + count.groups()))


def snapshot(g: Jail, *names: str) -> None:
    out = g.check("cat /proc/jails")
    header = "ID NAME PROCS CPU_MS MEM_BYTES DISK_BYTES TX_BYTES RX_BYTES FILTERED"
    lines = out.splitlines()
    rows = [line.split() for line in lines[lines.index(header) + 1:] if line[:1].isdigit()]
    if [row[1] for row in rows] != ["linux", *names]:
        raise RuntimeError(f"unexpected jail table {rows}")
    for index, row in enumerate(rows, start=1):
        ident, name, procs, cpu, mem, disk, tx, rx, filtered = row
        if int(ident) != index or min(int(cpu), int(mem)) < 0:
            raise RuntimeError(f"invalid jail row {row}")
        stat = usage(g, name)
        if tuple(map(int, (procs, disk, tx, rx, filtered))) != (
                stat.procs, stat.disk, stat.tx, stat.rx, stat.filtered):
            raise RuntimeError(f"procfs disagrees with jail stat {stat} vs {row}")


def limits(g: Jail) -> None:
    before = usage(g, "one")
    # Multiple non-append writes must only charge the new file length, even
    # before enabling a quota. Exercise replacement, truncation and removal.
    g.check(busy("one", 'sh -c \'test ! -e "" && test ! -x ""\''))
    for path in ("a", "b"):
        g.check(busy("one", f"dd if=/dev/zero of=/tmp/{path} bs=4096 count=3"))
    if usage(g, "one").disk != before.disk + 24576:
        raise RuntimeError("jail counted previous offsets as new file growth")
    g.check(busy("one", "mv -f /tmp/a /tmp/b"))
    if usage(g, "one").disk != before.disk + 12288:
        raise RuntimeError("replacing a file did not release its charge")
    g.check(busy("one", "cp /etc/message /tmp/b"))
    if usage(g, "one").disk != before.disk + len(MESSAGE):
        raise RuntimeError("truncation did not release the previous length")
    g.check(busy("one", "rm /tmp/b"))
    if usage(g, "one").disk != before.disk:
        raise RuntimeError("unlinked file still contributes to the jail total")
    g.check(f"jail limits one --disk {before.disk + 32}")
    g.check(busy("one", "cp /bin/busybox /tmp/large"), ok=False)
    after = usage(g, "one")
    if after.denied <= before.denied or after.disk > before.disk + 32:
        raise RuntimeError(f"disk quota was not enforced: {before} -> {after}")
    g.check("jail limits one --disk 0")
    g.check(busy("one", "rm -f /tmp/large"))
    # Keep the daemon alive while one more process tries to enter the same jail.
    g.check("jail limits one --procs 1")
    rejected = g.check(busy("one", "cat /etc/message"), ok=False)
    require(r"errno=-11\b", rejected)
    if usage(g, "one").procs != 1:
        raise RuntimeError("process ceiling did not retain only the original server")
    checksum(g, "two", "/etc/message", MESSAGE)
    g.check("jail limits one --procs 0")
    checksum(g, "one", "/etc/message", MESSAGE)
    print("PASS disk and process limits isolated to one jail and restored")


def http(g: Jail, src: str, dst: str, *, denied: bool = False) -> None:
    path = "/tmp/blocked" if denied else "/tmp/http"
    command = busy(src, f"wget -O {path} http://127.0.0.1:{PEERS[dst]}/message")
    before, peer_before = usage(g, src), usage(g, dst)
    g.check(command, ok=not denied)
    after, peer_after = usage(g, src), usage(g, dst)
    tx, rx = after.tx - before.tx, after.rx - before.rx
    if denied:
        if tx or rx or after.filtered <= before.filtered:
            raise RuntimeError(f"egress denial not accounted for in {src}")
        g.check(busy(src, "test -s /tmp/blocked"), ok=False)
    else:
        checksum(g, src, path, MESSAGE)
        peer_bytes = (peer_after.rx - peer_before.rx, peer_after.tx - peer_before.tx)
        if (tx, rx) != peer_bytes or tx <= 0 or rx < len(MESSAGE):
            raise RuntimeError(f"mismatched HTTP traffic counters for {src} -> {dst}: {(tx, rx)} vs {peer_bytes}")
        g.check(busy(src, "rm /tmp/http"))


def deny(g: Jail, name: str, direction: str, proto: str, port: int) -> None:
    g.check(f"jail fw add {name} deny {direction} {proto} 127.0.0.1/32 {port}")
    require(rf"port={port} \(hits=0\)", g.check(f"jail fw show {name}"))


def restore(g: Jail, name: str, port: int, *, udp: bool = False) -> None:
    report = g.check(f"jail inspect {name}")
    require(rf"port={port} \(hits=[1-9]\d*\)", report)
    denied = "in udp" if udp else "out tcp"
    allowed = "out tcp" if udp else "in tcp"
    require(rf"{denied} peer=127\.0\.0\.1 port={port} deny rule=0", report)
    require(rf"{allowed} peer=127\.0\.0\.1 port=\d+ allow default", report)
    require(r"abi=Linux exe=/bin/busybox-extras", report)
    require(rf"fd=\d+ tcp local_port={PEERS[name]}\b", report)
    snapshot(g, *PEERS)
    g.check(f"jail fw flush {name}")
    if "deny rule=" in g.check(f"jail inspect {name}"):
        raise RuntimeError("stale decision after firewall replacement")
    require(r"egress=allow .*ingress=allow .*rules=0", g.check(f"jail fw show {name}"))


def netcat(g: Jail, src: str, dst: str, *, udp: bool) -> None:
    """Use the Linux build of OpenBSD netcat, redirecting files within the jail."""
    proto = "udp" if udp else "tcp"
    nc = "/usr/bin/nc -4 -n" + (" -u" if udp else "")
    port = PEERS[dst] + (200 if udp else 100)
    path = f"/tmp/{proto}"
    server = f"exec {nc} -l -d -w 2 127.0.0.1 {port} > {path}"
    g.command(busy(dst, f"sh -c '{server}'") + " &")
    wait_listener(g, dst, port, proto)
    if usage(g, dst).procs != 2:
        raise RuntimeError(f"{dst} expected netcat and httpd")

    def send(file: str) -> None:
        client = f"exec {nc} -w 1 127.0.0.1 {port} < {file}"
        g.check(busy(src, f"sh -c '{client}'"))

    if udp:
        # Deny after bind and before the first packet, then allow a different
        # payload on this very same listener. A denied datagram must disappear.
        deny(g, dst, "in", proto, port)
        before, peer_before = usage(g, src), usage(g, dst)
        send("/tmp/ready")
        after, peer_after = usage(g, src), usage(g, dst)
        if (after.tx - before.tx != len(b"ok\n") or peer_after.rx != peer_before.rx
                or peer_after.filtered <= peer_before.filtered):
            raise RuntimeError(f"ingress denial not accounted for in {dst}")
        http(g, dst, src)
        restore(g, dst, port, udp=True)
    before, peer_before = usage(g, src), usage(g, dst)
    send("/etc/message")
    g.check("sleep 2")
    after, peer_after = usage(g, src), usage(g, dst)
    if after.tx - before.tx != len(MESSAGE) or peer_after.rx - peer_before.rx != len(MESSAGE):
        raise RuntimeError(f"wrong {proto} byte count for {src} -> {dst}")
    checksum(g, dst, path, MESSAGE)
    if peer_after.procs != 1:
        raise RuntimeError(f"{proto} listener did not exit after transfer")
    print(f"PASS {proto} {src} -> {dst}, {len(MESSAGE)} bytes")


def exercise(g: Jail) -> None:
    storage(g)
    g.check(busy("one", "cat /proc/jails"), ok=False)
    g.check("jail fw add one deny in tcp any 18090")
    g.check("jail exec one /usr/bin/nc -4 -n -l -d -w 1 127.0.0.1 18090", ok=False)
    require(r"bind tcp port=18090 deny rule=0", g.check("jail inspect one"))
    g.check("jail fw flush one")
    for name, port in PEERS.items():
        g.command(f"jail exec {name} /bin/busybox-extras httpd -f -p {port} -h /etc &")
    for name, port in PEERS.items():
        wait_listener(g, name, port)
    limits(g)
    for src, dst in (("one", "two"), ("two", "one")):
        http(g, src, dst)
        deny(g, src, "out", "tcp", PEERS[dst])
        http(g, src, dst, denied=True)
        http(g, dst, src)
        restore(g, src, PEERS[dst])
        http(g, src, dst)
        netcat(g, src, dst, udp=False)
        netcat(g, src, dst, udp=True)
    for name in PEERS:
        g.check(f"jail kill {name} -9")
        if usage(g, name).procs:
            raise RuntimeError(f"jail {name} still has running processes")
        report = g.check(f"jail inspect {name}")
        require(r"mem: +0 /", report)
        peak = require(r"Peak charges since creation: mem_bytes=([1-9]\d*) procs=(\d+)", report)
        if int(peak[2]) < 2:
            raise RuntimeError("peak missed the HTTP server and client")
        require(r"egress=allow .*ingress=allow .*rules=0", g.check(f"jail fw show {name}"))
    snapshot(g, *PEERS)
    print("PASS HTTP, live ingress and egress rules, reverse traffic, host snapshots and cleanup")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("-a", "--arch", choices=(*ARCHES, "all"), default="all")
    parser.add_argument("--cache", type=Path, default=ROOT / "target/jail-fixtures")
    parser.add_argument("--fetch", action="store_true", help="download missing pinned fixtures from Alpine")
    parser.add_argument("--no-build", action="store_true", help="use existing release images")
    args = parser.parse_args()
    arches = ARCHES if args.arch == "all" else (args.arch,)
    for arch in arches:
        with tempfile.TemporaryDirectory(prefix=f"corgos-jails-{arch}-") as root:
            work = Path(root)
            archive = work / "linux.tar"
            build_archive(arch, archive, args.cache, args.fetch)
            if not args.no_build:
                run.build_arch(arch, True)
            guest = Jail(arch, work, archive)
            try:
                guest.enter()
                exercise(guest)
            finally:
                guest.stop()
        print(f"PASS {arch} Alpine jails")


if __name__ == "__main__":
    main()
