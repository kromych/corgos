#!/usr/bin/env python3
"""Exercise FreeBSD 14.4's own build tools in a named CorgOS jail.

python3 tools/test_freebsd_kernel.py --fetch -a x86_64
python3 tools/test_freebsd_kernel.py --no-build --wait4
python3 tools/test_freebsd_kernel.py --no-build --buildkernel --timeout 86400
python3 tools/test_freebsd_kernel.py --exec ./guest-command --jail build

--exec runs a single guest command string through the named executable. Supply
a dedicated, idle, already configured jail with a matching /usr/src and toolchain.
Probes create a unique directory under /usr/obj. --buildkernel also builds
the configured GENERIC kernel there, without modules or the threaded CTF
merger. The build uses LLVM utilities and a single linker thread. On amd64
it builds wc from FreeBSD source without Casper.

--wait4 compiles and runs tools/freebsd_wait4.c inside the jail. In QEMU the
test source is added to the disposable fixture. With --exec, stage that same
source at /tmp/freebsd_wait4.c inside the named jail before running the probe.
The harness verifies its Corgit object ID before compilation.
"""

from __future__ import annotations

import argparse
import hashlib
import io
from pathlib import Path
import re
import secrets
import subprocess
import tarfile
import tempfile
import time

from freebsd_kernel_image import ReleaseDisk, archives
from test_jails import ARCHES, Jail, ROOT, require, run

SOURCE = "/usr/src/sys/libkern/murmur3_32.c"  # standard entry in sys/conf/files
SOURCE_ID = "f3f4f4acf0e66c260b26a5c462dba90421eb6df1"
NM = "/usr/bin/llvm-nm"
LD = "/usr/bin/ld.lld --threads=1"
PIE_CC = "/usr/bin/cc -fPIE -pie -O2 -Wl,--threads=1"
WAIT_SOURCE = Path(__file__).with_name("freebsd_wait4.c")
WAIT_PATH = "/tmp/" + WAIT_SOURCE.name
EMPTY_ID = "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391"
MACHINE = {"x86_64": "amd64", "aarch64": "arm64"}


class Adapter:
    def __init__(self, path: Path):
        self.path = path.resolve(strict=True)

    def command(self, command: str, timeout: int = 90) -> str:
        print(">", command, flush=True)
        reply = subprocess.run(
            [self.path, command], stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout,
        )
        output = reply.stdout.decode(errors="replace").replace("\r", "")
        print(output, flush=True)
        reply.check_returncode()
        return output


class Probe:
    def __init__(self, shell: Jail | Adapter, arch: str, name: str, timeout: int):
        self.shell = shell
        self.name = name
        self.timeout = timeout
        self.machine = MACHINE[arch]
        self.abi = "aarch64" if arch == "aarch64" else "amd64"
        self.prefix = f"jail exec {name} "
        self.obj = "/usr/obj/probe-" + secrets.token_hex(4)
        self.started = time.monotonic()
        state = self.stats("initial")
        self.root = require(r"root=(/[a-zA-Z0-9_./-]+)\)", state)[1]
        if self.root == "/" or ".." in self.root.split("/"):
            raise RuntimeError("unexpected jail root")

    def stats(self, phase: str, *, live: bool = False) -> str:
        print(f"\n[{time.monotonic() - self.started:.1f}s] {phase}", flush=True)
        output = self.shell.command(f"jail inspect {self.name}", self.timeout)
        procs = int(require(r"procs: +(\d+) /", output)[1])
        memory = int(require(r"mem: +(\d+) /", output)[1])
        if not live and (procs or memory):
            raise RuntimeError(f"expected idle jail, found {procs} processes and {memory} bytes")
        return output

    def check(self, command: str) -> str:
        output = self.shell.command(f"{command} && echo KBUILD_OK || echo KBUILD_FAILED", self.timeout)
        require(r"^KBUILD_OK$", output)
        return output

    def execute(self, command: str) -> str:
        return self.check(self.prefix + command)

    def object_id(self, path: str) -> str:
        output = self.check(f"corgit hash-object {self.root}{path}")
        value = require(r"^[0-9a-f]{40}$", output)[0]
        if value == EMPTY_ID:
            raise RuntimeError(f"empty guest output {path}")
        return value

    def check_elf(self, path: str, *, program: bool) -> None:
        # File creation and linker success can still leave an all-zero mmap output.
        output = self.check(f"xxd -p -l 20 {self.root}{path}")
        machine = "3e00" if self.abi == "amd64" else "b700"
        kind = "0[23]00" if program else "0100"  # ET_EXEC or ET_DYN vs. ET_REL
        require(rf"^7f454c4602010109[0-9a-f]{{16}}{kind}{machine}$", output)

    def elf_id(self, path: str, *, program: bool = False) -> str:
        self.check_elf(path, program=program)
        return self.object_id(path)

    def wait4(self) -> None:
        source = WAIT_SOURCE.read_bytes()
        digest = hashlib.sha1(f"blob {len(source)}\0".encode() + source).hexdigest()
        if self.object_id(WAIT_PATH) != digest:
            raise RuntimeError(f"unexpected guest wait4 source at {WAIT_PATH}")
        binary = f"{self.obj}/wait4"
        self.execute(f"{PIE_CC} {WAIT_PATH} -o {binary}")
        self.elf_id(binary, program=True)
        output = self.execute(binary)
        for retry in (0, 1):
            match = require(rf"^WAIT4_OK retry={retry} cpu=(\d+)\.(\d{{6}}) status=7$", output)
            if not (int(match[1]) or int(match[2])):
                raise RuntimeError("no scheduled child CPU reported")
        self.stats("wait4 and copyout retry")
        print("PASS FreeBSD wait4 child accounting and retry", flush=True)

    def exercise(self, full: bool, wait4: bool = False) -> None:
        machine, obj = self.machine, self.obj
        require(rf"^FreeBSD .* 14\.4-RELEASE .* {machine}$", self.execute("/usr/bin/uname -a"))
        if self.object_id(SOURCE) != SOURCE_ID:
            raise RuntimeError("unexpected FreeBSD kernel input")
        self.execute(f"/bin/mkdir {obj}")
        if wait4:
            self.wait4()
        output = self.execute("/usr/bin/make -V MAKE_VERSION -V MACHINE -V MACHINE_ARCH")
        require(rf"^20251111\n{machine}\n{self.abi}$", output)
        for command in ("/usr/bin/awk 'NR == 3 { print }'", "/usr/bin/sed -n '3p'"):
            require(r"^# The common user-driven targets are", self.execute(command + " /usr/src/Makefile"))
        self.stats("build tools")
        config = self.execute(
            f'/bin/sh -c "cd /usr/src/sys/{machine}/conf && '
            f'exec /usr/sbin/config -d {obj}/GENERIC -s /usr/src/sys GENERIC"'
        )
        require(rf"^Kernel build directory is {obj}/GENERIC$", config)
        makefile = f"{obj}/GENERIC/Makefile"
        require(r"^KERN_IDENT=GENERIC$", self.execute(f"/usr/bin/sed -n '1p' {makefile}"))
        self.object_id(makefile)
        self.stats("GENERIC configuration")
        require(r"^FreeBSD clang version 19\.", self.execute("/usr/bin/cc --version"))
        require(r"^LLD 19\.", self.execute("/usr/bin/ld.lld --version"))
        # /usr/include provides the release's machine/ and x86/ include layouts.
        self.execute(f"/usr/bin/cc -O2 -ffreestanding -fno-builtin -D_KERNEL -nostdinc "
                     f"-I/usr/src/sys -I/usr/include -c {SOURCE} -o {obj}/unit.o")
        compiled = self.elf_id(f"{obj}/unit.o")
        self.stats("compiled one kernel translation unit")
        self.execute(f"{LD} -r {obj}/unit.o -o {obj}/linked.o")
        if self.elf_id(f"{obj}/linked.o") == compiled:
            raise RuntimeError("linked output is identical to the compiler input")
        # genoffset.sh requests decimal values and genassym.sh uses nm's defaults.
        symbols = self.execute(f"{NM} -t d {obj}/linked.o")
        for name in ("murmur3_32_hash", "murmur3_32_hash32"):
            require(rf"^[0-9]+ +T +{name}$", symbols)
        self.check(f"ls -l {self.root}{obj}")
        self.stats("relocatable link")
        print("PASS FreeBSD kernel configuration, object compilation and relocatable link", flush=True)
        if full:
            self.buildkernel()

    def kernel_command(self) -> str:
        env = ""
        if self.machine == "amd64":
            # Both amd64 VDSO scripts call wc directly. Match usr.bin/wc's
            # MK_CASPER=no build and leave the installed utility untouched.
            source = "/usr/src/usr.bin/wc/wc.c"
            wc = f"{self.obj}/wc"
            self.execute(f"{PIE_CC} {source} -lxo -o {wc}")
            self.elf_id(wc, program=True)
            require(r"^ *8706 +/usr/src/usr\.bin/wc/wc\.c$", self.execute(f"{wc} -c {source}"))
            env = f"/usr/bin/env PATH={self.obj}:/usr/bin:/bin:/usr/sbin:/sbin "
        # Use the GENERIC configuration just created by config(8). ctfmerge
        # requires FreeBSD worker threads. Keep normal DWARF debugging info.
        return (f"{env}/usr/bin/make -C {self.obj}/GENERIC -DNO_MODULES -DWITHOUT_CTF -D_SKIP_DEPEND "
                f'NM={NM} SIZE=/usr/bin/llvm-size OBJCOPY=/usr/bin/llvm-objcopy LD="{LD}" '
                'CCLDFLAGS="--ld-path=/usr/bin/ld.lld -Wl,--threads=1" all')

    def buildkernel(self) -> None:
        task = self.kernel_command()
        if isinstance(self.shell, Adapter):
            self.execute(f"/bin/sh -c '{task}'")
        else:
            # Keep compiler output separate from live jail inspections.
            result = f"{self.obj}/result"
            log = f"{self.obj}/build.log"
            self.shell.command(
                f"{self.prefix}/bin/sh -c '{task} >{log} 2>&1 && echo BUILT >{result} || echo FAILED >{result}' &"
            )
            limit = time.monotonic() + self.timeout
            while time.monotonic() < limit:
                time.sleep(10)
                report = self.stats("building GENERIC", live=True)
                if re.search(r"procs: +0 /", report):
                    # The release's tail needs Casper. Keep the last 32 lines in awk.
                    self.execute("/usr/bin/awk '{a[NR%32]=$0} END {for(i=(NR>32?NR-31:1);"
                                 f"i<=NR;i++) print a[i%32]}}' {log}")
                    require(r"^BUILT$", self.execute(f"/bin/cat {result}"))
                    break
            else:
                raise TimeoutError("GENERIC build exceeded --timeout")
        kernel = f"{self.obj}/GENERIC/kernel"
        self.check_elf(kernel, program=True)
        # Hash through stdin so the whole kernel need not fit in Corgit.
        require(r"^[0-9a-f]{64}$", self.execute(f"/bin/sh -c '/sbin/sha256 -q < {kernel}'"))
        require(r"^[0-9a-f]{16} T mi_startup$", self.execute(
            f"/bin/sh -c '{NM} -n {kernel} | grep mi_startup'"))
        for path, section in ((kernel, ".gnu_debuglink"), (kernel + ".debug", ".debug_info")):
            require(rf"\] {re.escape(section)} +PROGBITS\b", self.execute(
                f"/bin/sh -c '/usr/bin/llvm-readelf -SW {path} | grep -F {section}'"))
        self.stats("GENERIC kernel")
        print("PASS buildkernel GENERIC")


def exercise(shell, args, expected=None):
    probe = Probe(shell, args.arch, args.jail, args.timeout)
    try:
        if expected is not None:
            report = shell.command(f"jail stat {args.jail}")
            measured = int(require(r"disk: +(\d+) /", report)[1])
            if measured != expected:
                raise RuntimeError(f"initial disk accounting {measured}, expected {expected}")
        probe.exercise(args.buildkernel, args.wait4)
        if expected is not None:
            # Only rescan the disposable guest. Never modify a remote policy.
            before = probe.stats("before disk rescan")
            after = probe.check(f"jail limits {args.jail} --disk 0")
            counts = [int(require(r"disk: +(\d+) /", report)[1]) for report in (before, after)]
            if counts[0] != counts[1]:
                raise RuntimeError(f"jail disk accounting changed on rescan: {counts}")
    finally:
        shell.command("dmesg | grep unimplemented || echo no-unimplemented")
        shell.command("dmesg | grep fault || echo no-faults")
        probe.stats("final", live=True)


def main() -> None:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("-a", "--arch", choices=ARCHES, default="x86_64")
    parser.add_argument("--cache", type=Path, default=ROOT / "target/jail-fixtures")
    parser.add_argument("--fetch", action="store_true")
    parser.add_argument("--no-build", action="store_true", help="reuse CorgOS release binaries")
    parser.add_argument("--exec", type=Path, dest="adapter")
    parser.add_argument("--jail", default="kbuild")
    parser.add_argument("--wait4", action="store_true", help="also compile and run the FreeBSD wait4 regression")
    parser.add_argument("--buildkernel", action="store_true", help="also require a linked GENERIC kernel")
    parser.add_argument("--timeout", type=int, default=1800, help="wall seconds allowed per command or build")
    args = parser.parse_args()
    if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_-]{0,30}", args.jail) or args.timeout <= 0:
        parser.error("invalid jail name or timeout")
    if args.adapter:
        if args.fetch:
            parser.error("--fetch is only for disposable guests")
        exercise(Adapter(args.adapter), args)
        return

    inputs = archives(args.arch, args.cache, args.fetch)
    if not args.no_build:
        run.build_arch(args.arch, True)
    with tempfile.TemporaryDirectory(prefix="corgos-kernel-") as tmp:
        work = Path(tmp)
        # Register the pre-populated root with a tiny, known-size import.
        seed = WAIT_SOURCE.read_bytes() if args.wait4 else b"FreeBSD 14.4-RELEASE\n"
        marker = work / "seed.tar"
        with tarfile.open(marker, "w", format=tarfile.USTAR_FORMAT) as archive:
            item = tarfile.TarInfo(WAIT_PATH.lstrip("/") if args.wait4 else "tmp/kbuild-release")
            item.size = len(seed)
            archive.addfile(item, io.BytesIO(seed))

        def prepare(root, disk):
            nonlocal expected
            expected = ReleaseDisk(root / "jails" / args.jail, inputs).build(root, disk) + len(seed)

        expected = 0
        guest = Jail(args.arch, work, marker, prepare_disk=prepare, memory_mib=1536)
        try:
            guest.enter()
            registered = guest.command(f"jail create {args.jail} /linux/test.tar --net-none", args.timeout)
            require(r"\[jail\] Created jail", registered)
            exercise(guest, args, expected)
        finally:
            guest.stop()


if __name__ == "__main__":
    main()
