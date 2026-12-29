#!/usr/bin/env python3
"""Run unmodified FreeBSD 14.4 PIEs and their own runtime linker in QEMU.

Pass --fetch to populate the local fixture cache. Subsequent runs are offline.
Only the specified files are copied to the guest. Nothing enters live media.
"""

from __future__ import annotations

import argparse
import hashlib
import io
from pathlib import Path
import tarfile
import tempfile
import urllib.request

from test_jails import ARCHES, Jail, ROOT, long_names, run, snapshot, usage, wait_listener

# SHA-256 of base.txz from each release MANIFEST on download.freebsd.org.
BASE = {
    "x86_64": ("amd64", "amd64", "769f60a6eea2938ad6b7943cfbcc17dfaf7d1f7ba59a32b869a00349302df853"),
    "aarch64": ("arm64", "aarch64", "c456bf75ee3d0b4da0b0b527402b0a9e61497f02756b2cc5801b51e80b3f90c4"),
}
FILES = {
    "bin/chmod", "usr/bin/touch",
    "bin/echo", "bin/cat", "bin/pwd", "bin/cp", "bin/ln", "bin/ls", "bin/mkdir", "bin/sh",
    "usr/bin/true", "usr/bin/false", "usr/bin/nc", "usr/bin/uname", "usr/bin/make", "libexec/ld-elf.so.1",
    "lib/libc.so.7", "lib/libutil.so.9", "lib/libtinfow.so.9", "lib/libedit.so.8",
    "lib/libipsec.so.4", "lib/libsbuf.so.6", "lib/libstats.so.0", "lib/libm.so.5",
}
MESSAGE = "CorgOS FreeBSD file and network check"
MAX_ARCHIVE = 200 * 1024 * 1024


def release(arch: str, cache: Path, fetch: bool) -> Path:
    machine, abi, expected = BASE[arch]
    archive = cache / f"{abi}-base.txz"
    if not archive.is_file():
        if not fetch:
            raise FileNotFoundError(f"Use --fetch to populate {archive}")
        url = f"https://download.freebsd.org/releases/{machine}/{abi}/14.4-RELEASE/base.txz"
        cache.mkdir(parents=True, exist_ok=True)
        print("Fetching", url)
        with tempfile.TemporaryDirectory(dir=cache) as temp:
            part = Path(temp) / "base.txz"
            with urllib.request.urlopen(url, timeout=120) as response, part.open("wb") as out:
                while chunk := response.read(1 << 20):
                    if out.tell() + len(chunk) > MAX_ARCHIVE:
                        raise ValueError(f"oversized response for {url}")
                    out.write(chunk)
            verify(part, expected)
            part.replace(archive)
    else:
        verify(archive, expected)
    return archive


def verify(path: Path, expected: str) -> None:
    digest = hashlib.sha256()
    if path.stat().st_size > MAX_ARCHIVE:
        raise ValueError(f"oversized fixture {path}")
    with path.open("rb") as f:
        while chunk := f.read(1 << 20):
            digest.update(chunk)
    if digest.hexdigest() != expected:
        raise ValueError(f"incorrect digest for {path}")


def build_archive(source: Path, dest: Path) -> None:
    wanted = FILES.copy()
    with tarfile.open(dest, "w", format=tarfile.USTAR_FORMAT) as output:
        with tarfile.open(source, "r|xz") as base:
            for member in base:
                name = member.name.removeprefix("./")
                # The arm64 archive stores the bytes of the ln/link pair under link.
                if name == "bin/link" and member.isfile():
                    name = "bin/ln"
                if name not in wanted or not member.isfile():
                    continue
                data = base.extractfile(member).read()
                if data[:4] != b"\x7fELF" or data[7] != 9:
                    raise ValueError(f"{name} lacks the FreeBSD ELF brand")
                meta = tarfile.TarInfo(name)
                meta.mode, meta.size = 0o755, len(data)
                output.addfile(meta, io.BytesIO(data))
                wanted.remove(name)
                if not wanted:
                    break
        if wanted:
            raise ValueError(f"missing FreeBSD files {sorted(wanted)}")
        for path, text in (
            ("etc/message", MESSAGE + "\n"),
            ("tmp/ready", "ok\n"),
            ("tmp/smoke.mk", "all:\n\t/bin/echo recipe-complete\n"),
        ):
            data = text.encode()
            meta = tarfile.TarInfo(path)
            meta.mode, meta.size = 0o644, len(data)
            output.addfile(meta, io.BytesIO(data))


def expect_line(output: str, value: str) -> None:
    if value not in output.splitlines():
        raise RuntimeError(f"missing {value!r} in {output[-600:]!r}")


def exercise(g: Jail) -> None:
    for name in ("client", "server"):
        g.check(f"jail create {name} /linux/test.tar")
    prefix = "jail exec client "
    expect_line(g.check(prefix + "/bin/echo hello"), "hello")
    expect_line(g.check(prefix + '/bin/sh -c "echo shell-ready"'), "shell-ready")
    expect_line(g.check(prefix + "/bin/pwd"), "/")
    expect_line(g.check(prefix + "/usr/bin/uname -s"), "FreeBSD")
    expect_line(g.check(prefix + "/usr/bin/make -r -V .MAKE.OS"), "FreeBSD")
    expect_line(g.check(prefix + "/usr/bin/make -r -f /tmp/smoke.mk all"), "recipe-complete")
    g.check(prefix + "/usr/bin/true")
    g.check(prefix + "/usr/bin/false", ok=False)
    g.check(prefix + "/bin/mkdir /tmp/copy")
    g.check(prefix + "/bin/cp /etc/message /tmp/copy/data")
    expect_line(g.check(prefix + "/bin/ls -1 /tmp/copy"), "data")
    expect_line(g.check(prefix + "/bin/cat /tmp/copy/data"), MESSAGE)
    # Kernel link recipes use these tools on the version file and final ELF.
    for mode in ("0755", "0644"):
        result = g.check(prefix + f"/bin/chmod {mode} /tmp/copy/data")
        if "Function not implemented" in result:
            raise RuntimeError("chmod could not probe ACL support")
        g.check(prefix + "/bin/sh -c 'test -x /tmp/copy/data'", ok=mode == "0755")
    g.check(prefix + "/usr/bin/touch /tmp/copy/data")
    expect_line(g.check(prefix + "/bin/cat /tmp/copy/data"), MESSAGE)
    g.check(prefix + "/bin/ln /tmp/copy/data /tmp/hard")
    g.check(prefix + "/bin/ln -s hard /tmp/relative")
    expect_line(g.check(prefix + "/bin/cat /tmp/relative"), MESSAGE)
    g.check("jail exec server /bin/cat /tmp/copy/data", ok=False)
    long_names(g, prefix + "/bin/")
    print("PASS FreeBSD startup, file and directory operations, independent roots")
    # Both nc processes are stock FreeBSD binaries, including their socket ABI.
    g.command("jail exec server /usr/bin/nc -4 -n -l -d -w 3 127.0.0.1 19091 > /jails/server/tmp/result &")
    report = wait_listener(g, "server", 19091)
    for marker in ("abi=FreeBSD", "exe=/usr/bin/nc", "local_port=19091"):
        if marker not in report:
            raise RuntimeError(f"missing {marker} in {report[-600:]!r}")
    g.check(prefix + "/usr/bin/nc -4 -n -w 1 127.0.0.1 19091 < /jails/client/tmp/copy/data")
    g.check("sleep 3")
    expect_line(g.check("jail exec server /bin/cat /tmp/result"), MESSAGE)
    client, server = usage(g, "client"), usage(g, "server")
    snapshot(g, "client", "server")
    if client.tx != len(MESSAGE) + 1 or client.tx != server.rx or server.procs or client.procs:
        raise RuntimeError(f"unexpected peer status {client} {server}")
    if "faulted with" in g.command("dmesg | grep fault"):
        raise RuntimeError("unexpected guest process crash")
    print("PASS FreeBSD netcat, process and socket inspection, byte counts and cleanup")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("-a", "--arch", choices=ARCHES)
    parser.add_argument("--cache", type=Path, default=ROOT / "target" / "jail-fixtures")
    parser.add_argument("--fetch", action="store_true")
    parser.add_argument("--no-build", action="store_true")
    args = parser.parse_args()
    for arch in ([args.arch] if args.arch else ARCHES):
        with tempfile.TemporaryDirectory(prefix=f"corgos-freebsd-{arch}-") as root:
            work = Path(root)
            archive = work / "freebsd.tar"
            build_archive(release(arch, args.cache, args.fetch), archive)
            if not args.no_build:
                run.build_arch(arch, True)
            guest = Jail(arch, work, archive)
            try:
                guest.enter()
                exercise(guest)
            finally:
                guest.stop()
        print(f"PASS {arch} FreeBSD jails")


if __name__ == "__main__":
    main()
