#!/usr/bin/env python3
"""Build, disk/initrd image assembly, and QEMU launcher for CorgOS.

Builds the UEFI bootloader, userspace servers, POSIX apps, and upper-half
microkernel (linking a gzip-compressed `initrd.tar.gz` into `.initrd`) for
`x86_64` or `aarch64`, packs a sparse ext2 root image, and boots QEMU locally
or on a remote Linux KVM host over SSH.

Known limitations:
- On macOS, `CORGOS_TOOLCHAIN` defaults to `stable-aarch64-apple-darwin`.
- Invokes Cargo with `--frozen` using the vendored crates and sysroots built
  by `tools/build_sysroot.py`.
- `--accel` uses HVF on macOS and KVM on Linux or `--kvm-host`.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import logging
import os
import platform
import shutil
import struct
import subprocess
import sys
import tarfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "tools"))
import mkext2  # noqa: E402
import wifi_firmware  # noqa: E402
from check_user_elf import check_user_elf  # noqa: E402
from symbolize_crash import MAX_MAP_BYTES, MAX_MAP_ROWS  # noqa: E402

logging.basicConfig(level=logging.INFO, format="%(asctime)s - %(levelname)s - %(message)s")
logger = logging.getLogger(__name__)

TOOLCHAIN = os.environ.get(
    "CORGOS_TOOLCHAIN",
    "stable-aarch64-apple-darwin" if sys.platform == "darwin" else "",
)
SYSROOT = ROOT / "target" / "sysroot"
USER_ARM_SYSROOT = ROOT / "target" / "sysroot-user-arm-pic"
USER_X64_SYSROOT = ROOT / "target" / "sysroot-user-x64"
KERNEL_SYSROOT = ROOT / "target" / "sysroot-kernel-pic"
KERNEL_X64_V2_SYSROOT = ROOT / "target" / "sysroot-kernel-x64-v2-pic"
USER_X64_V2_SYSROOT = ROOT / "target" / "sysroot-user-x64-v2"

NUM_PROC = 4
MEMORY = "512M"
TEST_SSH_MEDIA_HELP = "Lab builds only: allow authenticated root SSH playback and Bluetooth control"
TEST_SSH_MEDIA_MARKER = b"CORGOS_TEST_SSH_MEDIA_ENABLED"
X86_V2_CPU = "Haswell-v2,-avx,-avx2,-bmi1,-bmi2,-fma,-f16c,-movbe,-abm,-tsc-deadline,-pcid,-invpcid"

SERVERS = [
    "init",
    "seriald",
    "blkdevd",
    "ahcid",
    "nvmed",
    "rtl8168d",
    "iwlwifid",
    "ath10kd",
    "xhcid",
    "bluetoothd",
    "netd",
    "vfsd",
    "posixd",
    "gfxd",
    "audiod",
]
APPS = [
    "sh",
    "ls",
    "cat",
    "echo",
    "mkdir",
    "rm",
    "stat",
    "uname",
    "perf",
    "posixtest",
    "stresstest",
    "buildgit",
    "corgit",
    "pkgget",
    "linux_elf_probe",
    "sshd",
    "scp",
    "sftp_server",
    "date",
    "ntpdate",
    "jail",
    "ip",
    "ping",
    "nslookup",
    "iperf",
    "ps",
    "kill",
    "free",
    "du",
    "tree",
    "uptime",
    "iostat",
    "netstat",
    "lspci",
    "lsusb",
    "lsbth",
    "lsblk",
    "iso",
    "dd",
    "mount",
    "umount",
    "reboot",
    "poweroff",
    "shutdown",
    "clear",
    "dmesg",
    "e2fsck",
    "mkfs",
    "btop",
    "btctl",
    "screensaver",
    "desktop",
    "screenshot",
    "display",
    "fetch",
    "cowsay",
    "ssh",
    "volume",
    "aynid",
    "bark",
    "howl",
    "record",
    "hostname",
    "ddns",
    "tcpdump",
    "sleep",
    "sysctl",
    "id",
    "whoami",
    "chmod",
    "chown",
    "useradd",
    "passwd",
    "su",
    "ulimit",
    "geoip",
    "find",
    "grep",
    "xxd",
    "man",
    "minesweeper",
    "tetris",
    "loderunner",
    "install",
    "nano",
    "sudo",
    "tmux",
    "tmuxd",
    "pawpost",
    "mail",
    "cal",
    "feeds",
    "irc",
    "matrix",
    "sniff",
    "snout",
    "view",
    "more",
    "less",
    "acpi",
    "efivar",
]

# Same host /bin policy as corgos_abi::perm::ROOT_ONLY_APPS.
ROOT_ONLY_APPS = {"acpi", "dmesg", "e2fsck", "efivar", "perf", "screenshot", "sshd", "tcpdump"}

# Keep local additions and substitutions out of published installation media.
LIVE_MUSIC_SHA256 = {
    "01_corgi_meadow.mp3": "1ee2aebb31250b5683b3edc8b2956c3abde93b0df138535c0633c000853ee8ce",
    "02_midnight_microkernel.mp3": "230f8a2d9b3be9ea57b680551e94a3dd8077840a78432e45cc559fea2ab8a0fb",
    "03_upper_half_groove.mp3": "64ddb9a1f641891fdab4253bb7d4ca830be08b57f7b0670c6db7fb572161cb0e",
    "04_cardigan_lullaby.mp3": "3f1a8f2aba630ac9999c50df3877084659ae79f6beab38d9a4a1add4d7af328f",
}

ARCH_CONFIG = {
    "x86_64": {
        "cpu": "Haswell-v2,-tsc-deadline,-pcid,-invpcid",
        "machine": "q35",
        "semihosting": ["-device", "isa-debug-exit"],
        "log_device": "com1",
        "ovmf_code": ROOT / "edk2-uefi/ovmf-x64/OVMF_CODE.fd",
        "ovmf_vars": ROOT / "edk2-uefi/ovmf-x64/OVMF_VARS.fd",
        "boot_efi": "bootx64.efi",
        "boot_ini": "corgos-boot-x86_64.ini",
        "kernel_target": "x86_64-unknown-none",
        "user_target": "x86_64-unknown-linux-none",
    },
    "aarch64": {
        "cpu": "neoverse-v1",
        "machine": "virt,gic-version=3",
        "semihosting": ["-semihosting"],
        "log_device": '"pl011@9000000"',
        "ovmf_code": ROOT / "edk2-uefi/aarch64/QEMU_EFI-silent-pflash.raw",
        "ovmf_vars": ROOT / "edk2-uefi/aarch64/vars-template-pflash.raw",
        "boot_efi": "bootaa64.efi",
        "boot_ini": "corgos-boot-aarch64.ini",
        "kernel_target": "aarch64-unknown-none-softfloat",
        "user_target": "aarch64-unknown-none",
    },
}


def ensure_sysroot() -> None:
    # The builder checks all three libraries for every target under its lock.
    subprocess.run([sys.executable, str(ROOT / "tools" / "build_sysroot.py")], cwd=ROOT, check=True)


def run_cargo(args: list[str], rustflags: str, extra_env: dict[str, str] | None = None) -> None:
    env = os.environ.copy()
    if TOOLCHAIN:
        env["RUSTUP_TOOLCHAIN"] = TOOLCHAIN
    env["RUSTFLAGS"] = rustflags
    if extra_env:
        env.update(extra_env)
    subprocess.run(["cargo", "build", "--frozen", *args], cwd=ROOT, env=env, check=True)


def check_ssh_media(posixd: bytes, test_ssh_media: bool) -> None:
    if (TEST_SSH_MEDIA_MARKER in posixd) != test_ssh_media:
        mode = "with" if test_ssh_media else "without"
        raise ValueError(f"posixd SSH media policy mismatch. Rebuild {mode} --test-ssh-media.")


def pack_compressed_initrd(arch: str, release: bool, test_ssh_media: bool = False) -> Path:
    """Pack userspace microkernel servers into a deterministic USTAR tar and gzip-compress it."""
    cfg = ARCH_CONFIG[arch]
    mode = "release" if release else "debug"
    user_dir = ROOT / "target" / cfg["user_target"] / mode

    tar_buf = io.BytesIO()
    with tarfile.open(fileobj=tar_buf, mode="w", format=tarfile.USTAR_FORMAT) as tf:
        for srv in SERVERS:
            src = user_dir / srv
            data = src.read_bytes()
            if srv == "posixd":
                check_ssh_media(data, test_ssh_media)
            ti = tarfile.TarInfo(name=srv)
            ti.size = len(data)
            ti.mode = 0o755
            ti.mtime = 0
            ti.uid = 0
            ti.gid = 0
            ti.uname = ""
            ti.gname = ""
            tf.addfile(ti, io.BytesIO(data))
    raw_tar = tar_buf.getvalue()
    gz_bytes = gzip.compress(raw_tar, compresslevel=9, mtime=0)

    out_gz = ROOT / "target" / f"initrd-{arch}-{mode}.tar.gz"
    out_gz.parent.mkdir(parents=True, exist_ok=True)
    if not out_gz.exists() or out_gz.read_bytes() != gz_bytes:
        out_gz.write_bytes(gz_bytes)
    ratio = (100.0 * len(gz_bytes) / len(raw_tar)) if raw_tar else 0.0
    logger.info(
        f"Packed compressed initrd ({arch}): {len(raw_tar) // 1024} KiB -> "
        f"{len(gz_bytes) // 1024} KiB ({ratio:.1f}%) at {out_gz.name}"
    )
    return out_gz


def build_arch(
    arch: str,
    release: bool,
    debug_pt_protect: bool = False,
    x86_v2: bool = False,
    kernel_lto: bool = False,
    test_ssh_media: bool = False,
) -> None:
    if kernel_lto and not release:
        raise ValueError("Kernel LTO requires a release build")
    if arch == "x86_64":
        # Verify the exact files that the Bluetooth loaders embed with include_bytes!.
        wifi_firmware.embedded_notices()
    revision = get_git_rev()
    ensure_sysroot()
    profile = ["--release"] if release else []
    use_v2 = arch == "x86_64" and x86_v2
    isa_tag = "x86-64-v2" if use_v2 else ("x86-64-v3" if arch == "x86_64" else "ARMv8.4-A")
    logger.info(
        f"Building CorgOS for {arch} ({isa_tag}, release={release}, debug_pt_protect={debug_pt_protect})..."
    )

    # 1. UEFI bootloader
    boot_args = profile + ["--target", f"{arch}-unknown-uefi", "-p", "boot_loader"]
    if use_v2:
        boot_args += ["--features", "x86_64_v2"]
    run_cargo(boot_args, f"--sysroot {SYSROOT}")

    # 2. Userspace servers and POSIX apps (built before kernel_start so compressed initrd can be linked in)
    u_lds = ROOT / "build" / "user.lds"
    if arch == "x86_64":
        u_sysroot = USER_X64_V2_SYSROOT if use_v2 else USER_X64_SYSROOT
        u_cpu = "x86-64-v2" if use_v2 else "x86-64-v3"
        chacha_cfg = "sse2" if use_v2 else "avx2"
        uflags = (
            f"--sysroot {u_sysroot} -C target-cpu={u_cpu} "
            f'--cfg chacha20_backend="{chacha_cfg}" '
            '--cfg getrandom_backend="custom" '
            f"-C force-frame-pointers=yes -C relocation-model=pic -C link-arg=-pie -C link-arg=--no-dynamic-linker -C link-arg=-T{u_lds}"
        )
    else:
        uflags = (
            f"--sysroot {USER_ARM_SYSROOT} -C target-cpu=neoverse-v1 -C target-feature=-sve "
            '--cfg getrandom_backend="custom" '
            f"-C force-frame-pointers=yes -C relocation-model=pic -C link-arg=-pie -C link-arg=--no-dynamic-linker -C link-arg=-T{u_lds}"
        )
    run_cargo(
        profile
        + [
            "--target",
            ARCH_CONFIG[arch]["user_target"],
            "-p",
            "corgos_servers",
            "-p",
            "corgos_apps",
        ],
        uflags,
        extra_env={"CORGOS_TEST_SSH_MEDIA": "1" if test_ssh_media else "0"},
    )

    user_dir = ROOT / "target" / ARCH_CONFIG[arch]["user_target"] / ("release" if release else "debug")
    for binary in SERVERS + APPS:
        check_user_elf(user_dir / binary, arch)

    # 3. Pack and gzip-compress initrd.tar so kernel_start links it into `.initrd`
    initrd_gz = pack_compressed_initrd(arch, release, test_ssh_media)

    # 4. Upper-half microkernel (preserve frame pointers + DWARF debuginfo + linked compressed `.initrd`)
    k_lds = ROOT / "build" / "kernel.lds"
    if arch == "x86_64":
        k_sysroot = KERNEL_X64_V2_SYSROOT if use_v2 else KERNEL_SYSROOT
        k_cpu = "x86-64-v2" if use_v2 else "x86-64-v3"
        kflags = (
            f"--sysroot {k_sysroot} -C target-cpu={k_cpu} "
            f"-C target-feature=-sse,-sse2,-avx,-avx2,-fma,-f16c "
            f"-C force-frame-pointers=yes -C debuginfo=2 "
            '--cfg chacha20_backend="soft" '
        )
    else:
        kflags = (
            f"--sysroot {KERNEL_SYSROOT} -C target-cpu=neoverse-v1 -C target-feature=-sve,-neon "
            f"-C force-frame-pointers=yes -C debuginfo=2 "
            '--cfg chacha20_backend="soft" '
        )
    kflags += (
        "-C relocation-model=pic -C code-model=small -C link-arg=-pie "
        f"-C link-arg=--no-dynamic-linker -C link-arg=--build-id=sha1 -C link-arg=-T{k_lds}"
    )
    kfeat_list = ["kernel_build"]
    if debug_pt_protect:
        kfeat_list.append("debug_pt_protect")
    if use_v2:
        kfeat_list.append("x86_64_v2")
    kfeatures = ",".join(kfeat_list)
    kernel_env = {"CORGOS_EMBEDDED_INITRD": str(initrd_gz)}
    if kernel_lto:
        # Scope Cargo's profile overrides to this invocation. The loader and
        # the programs in the initrd keep their normal release settings.
        logger.info("Kernel link: fat LTO, one codegen unit")
        kernel_env.update(CARGO_PROFILE_RELEASE_LTO="fat", CARGO_PROFILE_RELEASE_CODEGEN_UNITS="1")
    run_cargo(
        profile
        + [
            "--target",
            ARCH_CONFIG[arch]["kernel_target"],
            "-p",
            "kernel_start",
            "--features",
            kfeatures,
        ],
        kflags,
        extra_env=kernel_env,
    )
    if release:
        manifest, content = release_manifest(arch, use_v2, revision, test_ssh_media)
        manifest.write_text(content, encoding="ascii")


def release_manifest(arch: str, v2: bool, rev: str, test_ssh_media: bool = False) -> tuple[Path, str]:
    """Bind the reusable Live inputs to one completed build and CPU target."""
    cfg = ARCH_CONFIG[arch]
    kernel = ROOT / "target" / cfg["kernel_target"] / "release" / "kernel_start"
    loader = ROOT / "target" / f"{arch}-unknown-uefi" / "release" / "boot_loader.efi"
    users = ROOT / "target" / cfg["user_target"] / "release"
    cpu = ("x-v2" if v2 else "x-v3") if arch == "x86_64" else "av84"
    header = _kernel_symbols(kernel, rev, [])[0]
    if not header.split()[-1].startswith(cpu + "-"):
        raise ValueError(f"kernel target does not match {cpu}, rebuild the requested architecture")
    rows = [header]
    for path in [kernel, loader, *(users / name for name in (*SERVERS, *APPS))]:
        data = path.read_bytes()
        if path.name == "posixd":
            check_ssh_media(data, test_ssh_media)
        rows.append(f"{hashlib.sha256(data).hexdigest()}  {path.name}")
    return kernel.with_name("live-inputs.sha256"), "\n".join(rows) + "\n"


def get_version() -> str:
    """Use the same workspace version as the kernel and userland."""
    metadata = subprocess.check_output(
        ["cargo", "metadata", "--frozen", "--no-deps", "--format-version", "1"], cwd=ROOT
    )
    return next(p["version"] for p in json.loads(metadata)["packages"] if p["name"] == "corgos_abi")


def make_linux_jail(rootfs: Path) -> Path:
    """Create the default jail directories before the bootstrap import sets its own modes."""
    jail = rootfs / "linux"
    for name in (".", "bin", "etc", "tmp", "dev", "proc", "usr", "lib", "lib64"):
        path = jail / name
        path.mkdir()
        path.chmod(0o755)
    return jail


def stage_motds(rootfs: Path, arch: str, version: str) -> None:
    (rootfs / "etc" / "motd").write_text(f"CorgOS {version} ({arch})\n", encoding="utf-8")
    motd = rootfs / "linux" / "etc" / "motd"
    generated = not os.path.lexists(motd)
    motd.write_text(
        f"CorgOS-Linux-Jail {version} ({arch}) — Confined Linux ELF64 Personality\n", encoding="utf-8"
    )
    if generated:
        motd.chmod(0o644)


def get_git_rev() -> str:
    try:
        rev = subprocess.check_output(["git", "rev-parse", "--short", "HEAD"], cwd=ROOT, text=True).strip()
        # Match the revision embedded by corgos/abi/build.rs.
        return rev if 4 <= len(rev) <= 12 and all(c in "0123456789abcdefABCDEF" for c in rev) else "dev"
    except (OSError, subprocess.CalledProcessError):
        return "dev"


def _kernel_symbols(elf_path: Path, rev: str, symbols: list[str]) -> list[str]:
    """Read identity and executable extent from this exact kernel, including its CPU target."""
    elf = elf_path.read_bytes()
    if elf[:6] != b"\x7fELF\x02\x01":
        raise ValueError(f"{elf_path}: expected little-endian ELF64")
    machine = struct.unpack_from("<H", elf, 18)[0]
    phoff, shoff = struct.unpack_from("<QQ", elf, 32)
    phsize, phnum, shsize, shnum, stridx = struct.unpack_from("<5H", elf, 54)
    loads = []
    for i in range(phnum):
        kind, flags, _, va, _, size = struct.unpack_from("<II4Q", elf, phoff + i * phsize)
        if kind == 1:  # PT_LOAD
            loads.append((va, va + size, flags))
    base = min(start for start, _, _ in loads)
    strings = struct.unpack_from("<Q", elf, shoff + stridx * shsize + 24)[0]
    sections = {}
    for i in range(shnum):
        name, off, size = struct.unpack_from("<I20xQQ", elf, shoff + i * shsize)
        name = elf[strings + name:elf.index(b"\0", strings + name)]
        if name in (b".note.gnu.build-id", b".corgos.target"):
            sections[name] = elf[off:off + size]
    note = sections.get(b".note.gnu.build-id", b"")
    cpu = sections.get(b".corgos.target", b"")
    if (len(note) != 36 or note[:16] != struct.pack("<III4s", 4, 20, 3, b"GNU\0")
            or {b"x-v2": 62, b"x-v3": 62, b"av84": 183}.get(cpu) != machine):
        raise ValueError(f"{elf_path}: missing or inconsistent kernel symbol identity")
    kernel_id = f"{cpu.decode('ascii')}-{note[16:].hex()}"
    lines = [f"# corgos {rev} {machine} kernel 0 {kernel_id}"]
    for line in symbols:
        addr, name = line.split(" ", 1)
        pc = int(addr, 16)
        if name in ("_kernel_start", "_text_start"):
            continue
        if any(start <= pc < end and flags & 1 for start, end, flags in loads):
            lines.append(f"{pc - base:x} {name}")
    return lines


def _symbol_header(elf_path: Path, name: str, rev: str) -> str:
    """Identify a native PIE by the same loaded extent as the stack sampler."""
    with elf_path.open("rb") as elf:
        header = elf.read(64)
        if header[:6] != b"\x7fELF\x02\x01":
            raise ValueError(f"{elf_path}: expected little-endian ELF64")
        machine = struct.unpack_from("<H", header, 18)[0]
        end = 0
        phoff = struct.unpack_from("<Q", header, 32)[0]
        stride, count = struct.unpack_from("<HH", header, 54)
        elf.seek(phoff)
        for _ in range(count):
            kind, va, memsz = struct.unpack_from("<I12xQ16xQ", elf.read(stride))
            if kind == 1:  # PT_LOAD
                end = max(end, va + memsz)
    return f"# corgos {rev} {machine} {name} {(end + 4095) & ~4095}"


def _symbol_label(raw: str) -> str:
    """Keep the method name visible when nm expands long Rust generics."""
    name = raw.split(" (.llvm.", 1)[0].strip()
    if len(name) > 64:
        # Skip generic arguments, retaining the outer <Type as Trait>::method.
        label = []
        depth = 0
        for i, ch in enumerate(name):
            if ch == "<" and i:
                if not depth and name[i-2:i] == "::":
                    del label[-2:]
                depth += 1
            elif ch == ">" and depth and name[i-1] != "-":
                depth -= 1
            elif not depth:
                label.append(ch)
        if not depth and label:
            name = "".join(label)
    if len(name) > 64:
        name = name[:20] + "..." + name[-41:]
    if not (name.isascii() and name.isprintable()):
        name = "".join(c if " " <= c <= "~" else "?" for c in name)
    return name


def _extract_maps(files: dict[Path, Path], rev: str) -> None:
    """Run nm once per image. Both LLVM and GNU nm prefix each file with a path heading."""
    try:
        nm_out = subprocess.check_output(
            ["nm", "-n", "-C", "--defined-only", *files], text=True, errors="replace",
        )
    except (OSError, subprocess.CalledProcessError) as exc:
        logger.warning("Skipping optional symbol maps: %s", exc)
        return
    maps = {str(path): [] for path in files}
    lines = next(iter(maps.values())) if len(maps) == 1 else None
    for line in nm_out.splitlines():
        if line.endswith(":") and line[:-1] in maps:
            lines = maps[line[:-1]]
            continue
        parts = line.split(None, 2)
        if lines is None or len(parts) != 3 or parts[1] not in ("t", "T"):
            continue
        name = _symbol_label(parts[2])
        if name and not name.startswith(("$x", "$d", ".L")):
            lines.append(f"{int(parts[0], 16):x} {name}")
    for src, dst in files.items():
        symbols = maps[str(src)]
        if not symbols:
            logger.warning("No text symbols for %s", src)
            continue
        if dst.name == "kernel.syms":
            symbols = _kernel_symbols(src, rev, symbols)
        else:
            symbols.insert(0, _symbol_header(src, src.name, rev))
        data = ("\n".join(symbols) + "\n").encode("ascii")
        rows = len(symbols) - 1
        if not 1 <= rows <= MAX_MAP_ROWS or len(data) > MAX_MAP_BYTES:
            raise ValueError(f"{src}: symbol map exceeds stack reader bounds "
                             f"({rows}/{MAX_MAP_ROWS} rows, {len(data)}/{MAX_MAP_BYTES} bytes)")
        if any(len(row.split(" ", 1)[0]) > 8 for row in symbols[1:]):
            raise ValueError(f"{src}: symbol map RVA exceeds 32 bits")
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_bytes(data)
        dst.chmod(0o600)


def extract_nm_syms(elf_path: Path, dst_path: Path) -> None:
    """Export a single compact map for a custom root filesystem."""
    _extract_maps({elf_path: dst_path}, get_git_rev())


def stage_symbols(rootfs: Path, kernel_path: Path, user_dir: Path, rev: str) -> None:
    """Install private maps for the kernel, initrd services and native /bin programs."""
    directory = rootfs / "etc/syms"
    directory.mkdir(parents=True, exist_ok=True)
    directory.chmod(0o700)
    files = {kernel_path: rootfs / "etc/kernel.syms"}
    for name in [*SERVERS, *APPS]:
        if name != "linux_elf_probe":
            files[user_dir / name] = directory / f"{name}.syms"
    _extract_maps(files, rev)


def stage_live_account(rootfs: Path) -> None:
    """Request the local corgi account only on fresh QEMU and Live roots."""
    marker = rootfs / "etc/corgi-live"
    marker.write_bytes(b"corgos-live-test-v1\n")
    marker.chmod(0o600)


def stage_license(rootfs: Path, arch: str) -> None:
    """Include the CorgOS notice in both development and distribution images."""
    directory = rootfs / "usr/share/licenses/corgos"
    directory.mkdir(parents=True, exist_ok=True)
    directory.parent.chmod(0o755)
    directory.chmod(0o755)
    dst = directory / "LICENSE"
    shutil.copyfile(ROOT / "LICENSE", dst)
    dst.chmod(0o644)
    if arch == "x86_64":
        # Embedded Bluetooth firmware also ships without /lib/firmware.
        for name, data in wifi_firmware.embedded_notices().items():
            notice = directory / name
            notice.write_bytes(data)
            notice.chmod(0o644)
    for name, source in [
        ("vodozemac-LICENSE", "vodozemac/LICENSE"),
        ("base64-LICENSE", "base64/LICENSE-APACHE"),
    ]:
        notice = directory / name
        shutil.copyfile(ROOT / "vendor/matrix" / source, notice)
        notice.chmod(0o644)
    for source in sorted((ROOT / "vendor/rtc").iterdir()):
        if source.name.endswith(("-LICENSE", "-PATENTS", "-AUTHORS")):
            notice = directory / source.name
            shutil.copyfile(source, notice)
            notice.chmod(0o644)


def stage_hwdata(rootfs: Path) -> None:
    """Reassemble chunked `data/hwdata/pci.ids.gz.*` into `/usr/share/hwdata/pci.ids.gz`."""
    hwdata_src = ROOT / "data" / "hwdata"
    parts = sorted(hwdata_src.glob("pci.ids.gz.*"))
    if not parts:
        return
    blob = b"".join(p.read_bytes() for p in parts)
    # Verify gzip stream integrity before embedding into any rootfs image.
    gzip.decompress(blob)
    dst_dir = rootfs / "usr" / "share" / "hwdata"
    dst_dir.mkdir(parents=True, exist_ok=True)
    dst_dir.chmod(0o755)
    dst = dst_dir / "pci.ids.gz"
    dst.write_bytes(blob)
    dst.chmod(0o644)


def stage_manpages(rootfs: Path) -> None:
    """Copy manual pages from `data/man/` into `/usr/share/man/`."""
    man_src = ROOT / "data" / "man"
    if not man_src.exists():
        return
    man_dst = rootfs / "usr" / "share" / "man"
    shutil.copytree(man_src, man_dst)
    # copytree preserves the checkout's modes, even for a private build.
    man_dst.chmod(0o755)
    for path in man_dst.rglob("*"):
        path.chmod(0o755 if path.is_dir() else 0o644)


def stage_music(rootfs: Path, *, live: bool) -> None:
    """Install the bundled tracks on Live media and all local MP3s in QEMU."""
    source = ROOT / "assets/music"
    tracks = [source / name for name in LIVE_MUSIC_SHA256] if live else sorted(source.glob("*.mp3"))
    if not tracks:
        return
    directory = rootfs / "usr/share/music"
    directory.mkdir(parents=True)
    directory.chmod(0o755)
    for track in tracks:
        if live and (track.is_symlink() or not track.is_file()):
            raise ValueError(f"Expected a regular file for bundled track {track}")
        dst = directory / track.name
        shutil.copyfile(track, dst)
        dst.chmod(0o644)
        if live and hashlib.sha256(dst.read_bytes()).hexdigest() != LIVE_MUSIC_SHA256[track.name]:
            raise ValueError(f"Bundled track failed SHA-256 verification: {track.name}")


def set_rootfs_modes(rootfs: Path) -> None:
    """Make generated system paths independent of the host umask. Leave imported jail modes alone."""
    for name in (".", "bin", "etc", "var", "usr", "usr/share"):
        path = rootfs / name
        if path.is_dir():
            path.chmod(0o755)
    syms = rootfs / "etc/syms"
    syms.mkdir(exist_ok=True)
    syms.chmod(0o700)
    # Live media retain the unstripped kernel ELF for the root-only installer.
    payload = rootfs / "usr/share/corgos-boot"
    if payload.is_dir():
        payload.chmod(0o700)
    for path in (rootfs / "etc/kernel.syms", *syms.glob("*.syms"), *payload.glob("*")):
        if path.is_file():
            path.chmod(0o600)
    for path in (rootfs / "etc/rc.sh", rootfs / "etc/motd"):
        if path.is_file():
            path.chmod(0o644)


def assemble_images(
    arch: str,
    release: bool,
    autorun_test: bool,
    bootstrap_dir: Path | None = None,
    gdb_wait: bool = False,
    disk_mib: int | None = None,
    rc_cmd: str | None = None,
    reuse_disk: bool = False,
    disk_img_override: Path | None = None,
    netconsole: str | None = None,
    panic_reboot: bool = False,
    test_resilience: bool = False,
    max_cpus: int | None = None,
    max_mem_mib: int | None = None,
    console_log: bool = False,
    doom_wad: Path | None = None,
    output_dir: Path | None = None,
    test_ssh_media: bool = False,
) -> tuple[Path, Path, Path]:
    cfg = ARCH_CONFIG[arch]
    mode = "release" if release else "debug"
    user_dir = ROOT / "target" / cfg["user_target"] / mode
    check_ssh_media((user_dir / "posixd").read_bytes(), test_ssh_media)
    output = ROOT if output_dir is None else output_dir
    esp = output / "esp"
    ovmf = output / "ovmf"
    rootfs = output / "target" / f"rootfs-{arch}"
    disk_img = disk_img_override if disk_img_override is not None else (output / f"disk-{arch}.img")
    disk_img.parent.mkdir(parents=True, exist_ok=True)

    for d in (esp, ovmf, rootfs):
        if d.exists():
            shutil.rmtree(d)
    (esp / "efi" / "boot").mkdir(parents=True)
    ovmf.mkdir(parents=True)
    (rootfs / "bin").mkdir(parents=True)
    (rootfs / "etc").mkdir(parents=True)

    # Copy UEFI firmware, boot_loader, and upper-half microkernel
    shutil.copy(cfg["ovmf_code"], ovmf)
    shutil.copy(cfg["ovmf_vars"], ovmf)
    shutil.copy(
        ROOT / "target" / f"{arch}-unknown-uefi" / mode / "boot_loader.efi",
        esp / "efi" / "boot" / cfg["boot_efi"],
    )
    shutil.copy(
        ROOT / "target" / cfg["kernel_target"] / mode / "kernel_start",
        esp / "corgos",
    )

    rev = get_git_rev()
    stage_symbols(rootfs, esp / "corgos", user_dir, rev)
    stage_license(rootfs, arch)

    # Populate persistent ext2 rootfs with `/bin/*` CorgOS POSIX utilities,
    # `/etc/host_secret` (outside jail), and the isolated `/linux` chroot jail for Linux ELF64 binaries.
    linux_jail = make_linux_jail(rootfs)
    if bootstrap_dir is not None and bootstrap_dir.exists():
        logger.info(f"Merging bootstrap Linux ELF64 rootfs from {bootstrap_dir} into /linux jail...")
        shutil.copytree(bootstrap_dir, linux_jail, symlinks=True, dirs_exist_ok=True)
    for app in APPS:
        raw = bytearray((user_dir / app).read_bytes())
        if app == "linux_elf_probe" and len(raw) >= 16:
            # Stamp `EI_OSABI = ELFOSABI_LINUX` (3) and install inside `/linux/bin/`.
            raw[7] = 3
            dst = linux_jail / "bin" / app
        else:
            dst = rootfs / "bin" / app
        dst.write_bytes(raw)
        os.chmod(dst, 0o700 if app in ROOT_ONLY_APPS else 0o755)
    stage_motds(rootfs, arch, get_version())
    stage_live_account(rootfs)
    host_secret = rootfs / "etc" / "host_secret"
    host_secret.write_text(
        "CORGOS-HOST-SECRET-OUTSIDE-LINUX-JAIL\n", encoding="utf-8"
    )
    os.chmod(host_secret, 0o600)
    for priv_dir in (rootfs / "root", rootfs / "etc" / "ssh", rootfs / "var" / "cores"):
        priv_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(priv_dir, 0o700)
    for pub_dir in (rootfs / "home", rootfs / "var" / "run"):
        pub_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(pub_dir, 0o755)
    stage_hwdata(rootfs)
    stage_manpages(rootfs)
    stage_music(rootfs, live=False)
    if doom_wad is not None and doom_wad.exists():
        doom_dir = rootfs / "usr" / "share" / "doom"
        doom_dir.mkdir(parents=True, exist_ok=True)
        shutil.copy2(doom_wad, doom_dir / doom_wad.name)
    if rc_cmd is not None:
        (rootfs / "etc" / "rc.sh").write_text(rc_cmd.rstrip() + "\n", encoding="utf-8")
    elif autorun_test:
        (rootfs / "etc" / "rc.sh").write_text(
            "uname\nls /\nls /bin\ne2fsck\nposixtest\nstresstest\nperf\nshutdown\n", encoding="utf-8"
        )

    set_rootfs_modes(rootfs)
    # Leave headroom for the packaged applications, symbol maps and temporary files.
    default_mib = 128 if bootstrap_dir is not None and bootstrap_dir.exists() else 64
    eff_disk_mib = disk_mib if disk_mib is not None else default_mib
    if not (reuse_disk and disk_img.exists()):
        mkext2.build_ext2_image(rootfs, disk_img, size_mib=eff_disk_mib)

    # Write boot configuration INI
    wait_line = "wait_for_start = true\n" if gdb_wait else ""
    nc_line = f'netconsole = "{netconsole}"\n' if netconsole else ""
    pr_line = "panic_reboot = true\n" if (panic_reboot or test_resilience) else ""
    tr_line = "test_resilience = true\n" if test_resilience else ""
    mc_line = f"max_cpus = {max_cpus}\n" if (max_cpus is not None and max_cpus > 0) else ""
    mm_line = f"max_mem_mib = {max_mem_mib}\n" if (max_mem_mib is not None and max_mem_mib > 0) else ""
    cl_line = "console_log = true\n" if (console_log or autorun_test or test_resilience or gdb_wait) else ""
    (esp / cfg["boot_ini"]).write_text(
        f'revision = "{rev}"\nlog_device = {cfg["log_device"]}\nlog_level = info\n'
        f"{wait_line}{nc_line}{pr_line}{tr_line}{mc_line}{mm_line}{cl_line}",
        encoding="utf-8",
    )
    return esp, ovmf, disk_img


def drive_console(cmd: list[str], commands: str, timeout_s: int | None, use_vcon: bool, reuse_disk: bool) -> int:
    """Drive prompts while enforcing one deadline across reads, writes and exit."""
    import select
    import time

    lines = iter(ln for ln in commands.splitlines() if ln.strip())
    line = next(lines, None)
    # Only answer login prompts on newly provisioned test images.
    login_stage = 2 if reuse_disk else 0
    deadline = time.monotonic() + (120 if timeout_s is None else timeout_s)
    with subprocess.Popen(
        cmd, cwd=ROOT, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, bufsize=0
    ) as proc:
        assert proc.stdout is not None and proc.stdin is not None
        rx, tx = proc.stdout.fileno(), proc.stdin.fileno()
        os.set_blocking(tx, False)
        buf = b""
        try:
            while True:
                rem = deadline - time.monotonic()
                if rem <= 0:
                    return 124
                if not select.select([rx], [], [], rem)[0]:
                    return 124
                chunk = os.read(rx, 4096)
                if not chunk:
                    break
                sys.stdout.buffer.write(chunk)
                sys.stdout.buffer.flush()
                buf = (buf + chunk)[-256:]
                stripped = buf.rstrip()
                if login_stage == 0 and stripped.endswith(b"login:"):
                    payload = b"root\n"
                    login_stage = 1
                elif login_stage == 1 and stripped.endswith(b"Password:"):
                    payload = b"corgos\n"
                    login_stage = 2
                elif line is not None and b"corgos:" in buf and stripped.endswith((b"$", b"#")):
                    payload = (line + "\n").encode("utf-8")
                    line = next(lines, None)
                else:
                    continue
                buf = b""
                pending = memoryview(payload)
                while pending:
                    rem = deadline - time.monotonic()
                    if rem <= 0 or not select.select([], [tx], [], rem)[1]:
                        return 124
                    # Pace the 16-byte PL011/16550A FIFO. VirtIO handles full buffers.
                    n = os.write(tx, pending if use_vcon else pending[:8])
                    if not n:
                        return 1
                    pending = pending[n:]
                    if not use_vcon and pending:
                        time.sleep(0.005)
            rc = proc.wait(timeout=max(0, deadline - time.monotonic()))
            if line is not None:
                logger.error("Guest exited before accepting all --stdin-cmd lines")
                return 1
            return rc
        except subprocess.TimeoutExpired:
            return 124
        except BrokenPipeError:
            return 1
        finally:
            if proc.poll() is None:
                proc.kill()


def run_qemu(
    arch: str,
    accel: bool,
    release: bool,
    autorun_test: bool,
    timeout_s: int | None,
    bootstrap_dir: Path | None = None,
    gdb_port: int | None = None,
    qemu_gdb_port: int | None = None,
    memory: str = MEMORY,
    disk_mib: int | None = None,
    rc_cmd: str | None = None,
    reuse_disk: bool = False,
    stdin_cmd: str | None = None,
    virtio_console: bool = True,
    ssh_port: int | None = None,
    console2_port: int | None = None,
    kvm_host: str | None = None,
    disk_img_override: Path | None = None,
    x86_v2: bool = False,
    usb_storage: Path | None = None,
    usb_net: bool = False,
    no_virtio_net: bool = False,
    usb_rootfs: bool = False,
    netconsole: str | None = None,
    panic_reboot: bool = False,
    test_resilience: bool = False,
    smp: int = NUM_PROC,
    max_cpus: int | None = None,
    max_mem_mib: int | None = None,
    console_log: bool = False,
    audio: bool = False,
    doom_wad: Path | None = None,
    cpu_model: str | None = None,
    test_ssh_media: bool = False,
) -> int:
    cfg = ARCH_CONFIG[arch]
    esp, ovmf, disk_img = assemble_images(
        arch,
        release,
        autorun_test,
        bootstrap_dir,
        gdb_wait=(gdb_port is not None),
        disk_mib=disk_mib,
        rc_cmd=rc_cmd,
        reuse_disk=reuse_disk,
        disk_img_override=disk_img_override,
        netconsole=netconsole,
        panic_reboot=panic_reboot,
        test_resilience=test_resilience,
        max_cpus=max_cpus,
        max_mem_mib=max_mem_mib,
        console_log=console_log,
        doom_wad=doom_wad,
        test_ssh_media=test_ssh_media,
        # Automated checks rebuild the ESP and variable store from scratch.
        output_dir=ROOT / "target" / "qemu-test" / arch
        if disk_img_override is not None and (autorun_test or test_resilience)
        else None,
    )

    remote_kvm = kvm_host is not None
    eff_accel = accel or remote_kvm
    if cpu_model:
        cpu = cpu_model
    elif arch == "x86_64" and x86_v2:
        cpu = X86_V2_CPU
    else:
        cpu = "host" if eff_accel else cfg["cpu"]
    accel_args: list[str] = []
    if eff_accel:
        if remote_kvm or platform.system() != "Darwin":
            accel_args = ["-enable-kvm"]
        else:
            accel_args = ["-accel", "hvf"]

    use_vcon = virtio_console and gdb_port is None
    if gdb_port is not None:
        console_args = ["-serial", f"tcp:127.0.0.1:{gdb_port},server=on,wait=off"]
    elif use_vcon:
        # Route early UEFI/kernel UART logs write-only to stderr (`uart0`) while giving
        # VirtIO-Console exclusive, un-muxed ownership of `stdio` (`con0`) — avoids QEMU's
        # 32-byte `mux=on` ring overflow and prevents mid-line stdout interleaving between
        # OVMF VirtIO-Console and 16550A/PL011 UART output.
        console_args = [
            "-chardev",
            "stdio,id=con0",
            "-chardev",
            "file,id=uart0,path=/dev/stderr,append=on",
            "-device",
            "virtio-serial-pci,disable-legacy=on",
            "-device",
            "virtconsole,chardev=con0",
            "-serial",
            "chardev:uart0",
        ]
    else:
        console_args = ["-serial", "stdio"]
    if console2_port is not None:
        console_args += [
            "-chardev",
            f"socket,id=con1,host=127.0.0.1,port={console2_port},server=on,wait=off",
            "-device",
            "virtio-serial-pci,disable-legacy=on",
            "-device",
            "virtconsole,chardev=con1",
        ]
    qemu_gdb_args = ["-gdb", f"tcp:127.0.0.1:{qemu_gdb_port}"] if qemu_gdb_port is not None else []
    netdev_arg = f"user,id=net0,hostfwd=tcp:127.0.0.1:{ssh_port}-:22" if ssh_port else "user,id=net0"
    semihost_args = [] if (eff_accel and arch == "aarch64") else cfg["semihosting"]

    if remote_kvm:
        assert kvm_host is not None
        rdir = "/tmp/corgos-kvm"
        subprocess.run(["ssh", kvm_host, f"mkdir -p {rdir}/esp {rdir}/ovmf"], check=True)
        subprocess.run(["rsync", "-az", "--delete", f"{esp}/", f"{kvm_host}:{rdir}/esp/"], check=True)
        subprocess.run(
            [
                "rsync",
                "-az",
                str(ovmf / cfg["ovmf_code"].name),
                str(ovmf / cfg["ovmf_vars"].name),
                f"{kvm_host}:{rdir}/ovmf/",
            ],
            check=True,
        )
        subprocess.run(["rsync", "-az", str(disk_img), f"{kvm_host}:{rdir}/{disk_img.name}"], check=True)
        esp_path = f"{rdir}/esp"
        ovmf_code_path = f"{rdir}/ovmf/{cfg['ovmf_code'].name}"
        ovmf_vars_path = f"{rdir}/ovmf/{cfg['ovmf_vars'].name}"
        disk_path = f"{rdir}/{disk_img.name}"
        if usb_storage is not None:
            subprocess.run(
                ["rsync", "-az", str(usb_storage), f"{kvm_host}:{rdir}/{usb_storage.name}"],
                check=True,
            )
            usb_disk_path = f"{rdir}/{usb_storage.name}"
        else:
            usb_disk_path = None
    else:
        esp_path = str(esp)
        ovmf_code_path = str(ovmf / cfg["ovmf_code"].name)
        ovmf_vars_path = str(ovmf / cfg["ovmf_vars"].name)
        disk_path = str(disk_img)
        usb_disk_path = str(usb_storage) if usb_storage is not None else None

    net_args: list[str] = []
    if not no_virtio_net:
        net_args += [
            "-netdev",
            netdev_arg,
            "-device",
            "virtio-net-pci,netdev=net0,disable-legacy=on",
        ]
    usb_args: list[str] = []
    blk_args: list[str] = []
    if usb_rootfs:
        usb_disk_path = disk_path
    else:
        blk_args += [
            "-drive",
            f"id=disk0,file={disk_path},format=raw,if=none",
            "-device",
            "virtio-blk-pci,drive=disk0,disable-legacy=on",
        ]
    if usb_disk_path is not None or usb_net:
        usb_args += ["-device", "qemu-xhci,id=xhci"]
        if usb_disk_path is not None:
            usb_args += [
                "-drive",
                f"id=usbdisk0,file={usb_disk_path},format=raw,if=none",
                "-device",
                "usb-storage,bus=xhci.0,drive=usbdisk0",
            ]
        if usb_net:
            usb_netdev = netdev_arg.replace("id=net0", "id=usbnet0") if not no_virtio_net else netdev_arg
            usb_net_id = "usbnet0" if not no_virtio_net else "net0"
            usb_args += [
                "-netdev",
                usb_netdev,
                "-device",
                f"usb-net,bus=xhci.0,netdev={usb_net_id}",
            ]

    audio_args: list[str] = []
    if audio:
        audio_args = [
            "-audiodev",
            "none,id=snd0",
            "-device",
            "intel-hda",
            "-device",
            "hda-duplex,audiodev=snd0",
        ]

    qemu_cmd = [
        f"qemu-system-{arch}",
        "-nodefaults",
        "-machine",
        cfg["machine"],
        *accel_args,
        "-cpu",
        cpu,
        "-m",
        memory,
        "-smp",
        str(smp),
        *semihost_args,
        *qemu_gdb_args,
        *console_args,
        "-drive",
        f"format=raw,file=fat:rw:{esp_path}",
        "-drive",
        f"if=pflash,format=raw,file={ovmf_code_path},readonly=on",
        "-drive",
        f"if=pflash,format=raw,file={ovmf_vars_path}",
        *blk_args,
        *net_args,
        *usb_args,
        *audio_args,
        "-device", "virtio-rng-pci",
        "-nographic",
    ]
    if remote_kvm:
        import shlex

        assert kvm_host is not None
        remote_line = " ".join(shlex.quote(a) for a in qemu_cmd)
        ssh_opts = ["ssh", "-o", "BatchMode=yes"]
        if console2_port is not None:
            ssh_opts += ["-L", f"127.0.0.1:{console2_port}:127.0.0.1:{console2_port}"]
        if ssh_port is not None:
            ssh_opts += ["-L", f"127.0.0.1:{ssh_port}:127.0.0.1:{ssh_port}"]
        cmd = ssh_opts + [kvm_host, remote_line]
    else:
        cmd = qemu_cmd
    logger.info("Running: " + " ".join(cmd))
    if timeout_s is None and stdin_cmd is None:
        return subprocess.run(cmd, cwd=ROOT).returncode

    if stdin_cmd is not None:
        return drive_console(cmd, stdin_cmd, timeout_s, use_vcon, reuse_disk)

    proc = subprocess.Popen(
        cmd,
        cwd=ROOT,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        errors="replace",
    )
    try:
        out, err = proc.communicate(timeout=timeout_s)
        rc = proc.returncode
    except subprocess.TimeoutExpired:
        proc.kill()
        out, err = proc.communicate()
        rc = 124
    if err:
        sys.stdout.write(err)
        if not err.endswith("\n"):
            sys.stdout.write("\n")
    if out:
        sys.stdout.write(out)
    sys.stdout.flush()
    return rc


def main() -> int:
    parser = argparse.ArgumentParser(description="Build and run CorgOS on QEMU")
    parser.add_argument("-r", "--release", action="store_true", default=True, help="Build in release mode (default)")
    parser.add_argument("--debug", action="store_true", help="Build in debug mode")
    parser.add_argument("--kernel-lto", action="store_true", help="Enable fat LTO and one codegen unit for the release kernel")
    parser.add_argument("--debug-pt-protect", action="store_true", help="Enable hardware R/O page-table enforcement")
    parser.add_argument("--accel", action="store_true", help="Enable hardware acceleration")
    parser.add_argument("--build-only", action="store_true", help="Only build, do not launch QEMU")
    parser.add_argument("--test-ssh-media", action="store_true", help=TEST_SSH_MEDIA_HELP)
    parser.add_argument("-b", "--build-all", action="store_true", help="Build for both x86_64 and aarch64")
    parser.add_argument("--test", action="store_true", help="Run automated POSIX self-test and exit")
    parser.add_argument("--timeout", type=int, default=30, help="Timeout in seconds for --test mode")
    parser.add_argument("--bootstrap-dir", type=Path, default=None, help="Merge extracted .deb/.rpm bootstrap rootfs")
    parser.add_argument("--gdb-port", type=int, default=None, help="Expose CorgOS in-kernel gdbstub over TCP serial port")
    parser.add_argument("--qemu-gdb", type=int, default=None, help="Expose QEMU's built-in GDB stub on TCP port")
    parser.add_argument("--mem", type=str, default=MEMORY, help="QEMU RAM size (e.g. 512M, 2048M, 4096M)")
    parser.add_argument("--smp", type=int, default=NUM_PROC, help="QEMU virtual CPU count (default: 4)")
    parser.add_argument("--cpu-model", help="QEMU CPU for local software emulation (e.g. EPYC-Rome-v2)")
    parser.add_argument("--max-cpus", type=int, default=None, help="Write max_cpus=<N> into boot INI to cap active CPUs")
    parser.add_argument("--max-mem-mib", type=int, default=None, help="Write max_mem_mib=<M> into boot INI to cap usable RAM in MiB")
    parser.add_argument("--disk-mib", type=int, default=None, help="ext2 root disk image size in MiB (sparse)")
    parser.add_argument("--disk-img", type=Path, default=None, help="Override output ext2 disk image path")
    parser.add_argument("--rc-cmd", type=str, default=None, help="Override /etc/rc.sh commands to autorun on boot")
    parser.add_argument("--stdin-cmd", type=str, default=None, help="Send interactive shell commands over serial stdin once prompt appears")
    parser.add_argument("--reuse-disk", action="store_true", help="Reuse existing disk-<arch>.img without reformatting")
    parser.add_argument("--no-virtio-console", action="store_true", help="Use legacy 16550A/PL011 UART instead of VirtIO-Console")
    parser.add_argument("--ssh-port", type=int, default=None, help="Forward host 127.0.0.1:PORT -> guest TCP port 22 (SSH)")
    parser.add_argument("--console2-port", type=int, default=None, help="Attach secondary VirtIO-Console (tty1) on TCP 127.0.0.1:PORT for live perf")
    parser.add_argument("--kvm-host", type=str, default=None, help="Run x86_64 QEMU with KVM acceleration over SSH on remote host (e.g. xps-8930.local)")
    parser.add_argument("--x86-v2", action="store_true", help="Build and target x86-64-v2 (no AVX/AVX2/BMI2, e.g. Intel Celeron N4100)")
    parser.add_argument("--usb-storage", type=Path, default=None, help="Attach a raw disk image via qemu-xhci + usb-storage")
    parser.add_argument("--usb-net", action="store_true", help="Attach a CDC-ECM USB Ethernet adapter via qemu-xhci + usb-net")
    parser.add_argument("--no-virtio-net", action="store_true", help="Omit virtio-net-pci (use USB NIC or loopback instead)")
    parser.add_argument("--usb-rootfs", action="store_true", help="Attach root ext2 disk over qemu-xhci + usb-storage instead of virtio-blk-pci")
    parser.add_argument("--netconsole", type=str, default=None, help="Stream kernel/console logs over UDP to IP:PORT (e.g. 10.0.2.2:16666)")
    parser.add_argument("--panic-reboot", action="store_true", help="Reboot via hardware reset on kernel panic instead of exiting QEMU")
    parser.add_argument("--test-resilience", action="store_true", help="Run automated live daemon-crash + kernel-panic reboot resilience test")
    parser.add_argument("--console-log", action="store_true", help="Mirror kernel/daemon logs to hardware console in addition to the dmesg ring")
    parser.add_argument("--audio", action="store_true", help="Attach QEMU Intel HDA audio device (-device intel-hda -device hda-duplex)")
    parser.add_argument("--doom-wad", type=Path, default=None, help="Stage an IWAD file into /usr/share/doom/ on the rootfs image")
    parser.add_argument("-a", "--arch", choices=["x86_64", "aarch64"], help="Target architecture")
    args = parser.parse_args()
    if args.cpu_model and (args.accel or args.kvm_host):
        parser.error("--cpu-model requires local software emulation without --accel or --kvm-host")

    if args.kernel_lto and args.debug:
        parser.error("--kernel-lto requires a release build")
    release = not args.debug
    if args.build_all:
        for a in ("x86_64", "aarch64"):
            build_arch(
                a, release, args.debug_pt_protect,
                x86_v2=(args.x86_v2 and a == "x86_64"), kernel_lto=args.kernel_lto,
                test_ssh_media=args.test_ssh_media,
            )
        return 0
    if not args.arch:
        parser.error("Specify -a x86_64 | aarch64 or -b")
    build_arch(
        args.arch, release, args.debug_pt_protect, x86_v2=args.x86_v2,
        kernel_lto=args.kernel_lto, test_ssh_media=args.test_ssh_media,
    )
    if args.build_only:
        return 0
    eff_timeout = args.timeout if (args.test or args.test_resilience or args.rc_cmd is not None or args.stdin_cmd is not None) else None
    return run_qemu(
        args.arch,
        args.accel,
        release,
        args.test,
        eff_timeout,
        args.bootstrap_dir,
        args.gdb_port,
        args.qemu_gdb,
        memory=args.mem,
        disk_mib=args.disk_mib,
        rc_cmd=args.rc_cmd,
        reuse_disk=args.reuse_disk,
        stdin_cmd=args.stdin_cmd,
        virtio_console=not args.no_virtio_console,
        ssh_port=args.ssh_port,
        console2_port=args.console2_port,
        kvm_host=args.kvm_host,
        disk_img_override=args.disk_img,
        x86_v2=args.x86_v2,
        usb_storage=args.usb_storage,
        usb_net=args.usb_net,
        no_virtio_net=args.no_virtio_net,
        usb_rootfs=args.usb_rootfs,
        netconsole=args.netconsole,
        panic_reboot=args.panic_reboot,
        test_resilience=args.test_resilience,
        smp=args.smp,
        max_cpus=args.max_cpus,
        max_mem_mib=args.max_mem_mib,
        console_log=args.console_log,
        audio=args.audio,
        doom_wad=args.doom_wad,
        cpu_model=args.cpu_model,
        test_ssh_media=args.test_ssh_media,
    )


if __name__ == "__main__":
    sys.exit(main())
