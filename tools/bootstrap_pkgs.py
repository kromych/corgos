#!/usr/bin/env python3
"""Bootstrap Linux ELF64 userland binaries and C/Rust toolchains (`gcc`, `rustc`,
`cargo`, `binutils`, `make`, `curl`, `tar`, and `git` build dependencies) from
upstream Debian (`.deb`) or local Fedora (`.rpm`) packages into a `/linux`
chroot jail rootfs directory.

Usage (on a host with network access):
    # Stage gcc + rustc + git build dependencies:
    python3 tools/bootstrap_pkgs.py --arch x86_64 --format deb --profile toolchain
    python3 run.py -a x86_64 --bootstrap-dir target/bootstrap-x86_64

    # Or extract local .deb / .rpm archives:
    python3 tools/bootstrap_pkgs.py --arch x86_64 --local-pkg gcc.rpm --local-pkg rust.rpm

Offline self-test (no network needed):
    python3 tools/bootstrap_pkgs.py --self-test

Known limitations:
- `--format deb` downloads only the explicit package lists below from Debian
  Bookworm `main` without resolving transitive dependencies.
- `--format rpm` does not fetch from remote repositories; download `.rpm` files
  separately and pass them via `--local-pkg` (requires `bsdtar` or
  `rpm2cpio` + `cpio` on the host).
"""

from __future__ import annotations

import argparse
import gzip
import io
import lzma
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# Minimal bootstrap profile (curl + tar + make + core shell utils)
DEB_MINIMAL_PACKAGES = [
    "libc6",
    "libgcc-s1",
    "zlib1g",
    "libssl3",
    "libcurl4",
    "libnghttp2-14",
    "libidn2-0",
    "libunistring2",
    "libpsl5",
    "libbrotli1",
    "libzstd1",
    "ca-certificates",
    "curl",
    "tar",
    "gzip",
    "make",
    "coreutils",
    "bash",
    "perl-base",
]

# C and Rust toolchain profile inside `/linux` jail covering transitive
# git dependencies (expat -> zlib -> openssl -> curl -> pcre2) and git itself.
DEB_TOOLCHAIN_PACKAGES = DEB_MINIMAL_PACKAGES + [
    # GCC + Binutils + C headers/runtime
    "gcc",
    "gcc-12",
    "cpp",
    "cpp-12",
    "binutils",
    "binutils-common",
    "libc6-dev",
    "libc-dev-bin",
    "linux-libc-dev",
    "libgcc-12-dev",
    "libgmp10",
    "libmpfr6",
    "libmpc3",
    "libisl23",
    # Rust, Cargo, and `lld` toolchain
    "rustc",
    "cargo",
    "libstd-rust-dev",
    "lld",
    # Build orchestration & POSIX tools needed by autotools/Configure/Makefile
    "autoconf",
    "m4",
    "pkg-config",
    "sed",
    "gawk",
    "grep",
    "diffutils",
    "findutils",
    "xz-utils",
    # Git transitive library headers (for incremental or full from-source builds)
    "zlib1g-dev",
    "libssl-dev",
    "libexpat1",
    "libexpat1-dev",
    "libcurl4-openssl-dev",
    "libpcre2-8-0",
    "libpcre2-dev",
]

# Equivalent Fedora and Red Hat Enterprise Linux `.rpm` package names for `--format rpm` staging
RPM_TOOLCHAIN_PACKAGES = [
    "glibc",
    "glibc-devel",
    "kernel-headers",
    "gcc",
    "binutils",
    "make",
    "rust",
    "cargo",
    "lld",
    "bash",
    "coreutils",
    "tar",
    "gzip",
    "xz",
    "sed",
    "gawk",
    "grep",
    "diffutils",
    "findutils",
    "perl-interpreter",
    "curl",
    "ca-certificates",
    "zlib-devel",
    "openssl-devel",
    "expat-devel",
    "pcre2-devel",
    "libcurl-devel",
]

JAIL_BUILD_GIT_SCRIPT = """#!/bin/bash
set -euo pipefail

echo "=== CorgOS /linux Jail Toolchain & Git Self-Host Builder ==="
echo "[1/4] Verifying GCC and Rust inside /linux jail..."
gcc --version | head -n 1
rustc --version

mkdir -p /tmp/toolchain-smoke /src
cat <<'EOF' > /tmp/toolchain-smoke/hello.c
#include <stdio.h>
int main(void) { puts("JAILED-GCC-OK"); return 0; }
EOF
gcc -O2 /tmp/toolchain-smoke/hello.c -o /tmp/toolchain-smoke/hello_c
/tmp/toolchain-smoke/hello_c

cat <<'EOF' > /tmp/toolchain-smoke/hello.rs
fn main() { println!("JAILED-RUSTC-OK"); }
EOF
rustc -O /tmp/toolchain-smoke/hello.rs -o /tmp/toolchain-smoke/hello_rs
/tmp/toolchain-smoke/hello_rs

echo "[2/4] Downloading & building git transitive dependencies in topological order:"
echo "      expat -> zlib -> openssl -> curl -> pcre2 -> git"
PREFIX=/usr/local
cd /src

download_and_extract() {
    local name="$1" url="$2"
    if [ ! -d "$name" ]; then
        echo "  -> fetching $name from $url"
        curl -fSL "$url" -o "${name}.tar.gz"
        mkdir -p "$name"
        tar -xzf "${name}.tar.gz" -C "$name" --strip-components=1
    fi
}

download_and_extract expat   "https://github.com/libexpat/libexpat/releases/download/R_2_6_4/expat-2.6.4.tar.gz"
download_and_extract zlib    "https://zlib.net/zlib-1.3.1.tar.gz"
download_and_extract openssl "https://www.openssl.org/source/openssl-3.3.2.tar.gz"
download_and_extract curl    "https://curl.se/download/curl-8.11.0.tar.gz"
download_and_extract pcre2   "https://github.com/PCRE2Project/pcre2/releases/download/pcre2-10.44/pcre2-10.44.tar.gz"
download_and_extract git     "https://mirrors.edge.kernel.org/pub/software/scm/git/git-2.47.1.tar.gz"

echo "[3/4] Building dependencies in topological order..."
(cd /src/expat   && ./configure --prefix="$PREFIX" --without-docbook && make -j4 && make install)
(cd /src/zlib    && ./configure --prefix="$PREFIX" && make -j4 && make install)
(cd /src/openssl && ./Configure --prefix="$PREFIX" no-tests && make -j4 && make install_sw)
(cd /src/curl    && ./configure --prefix="$PREFIX" --with-openssl="$PREFIX" --with-zlib="$PREFIX" && make -j4 && make install)
(cd /src/pcre2   && ./configure --prefix="$PREFIX" && make -j4 && make install)

echo "[4/4] Building git itself against freshly compiled dependencies..."
(cd /src/git && make -j4 prefix="$PREFIX" USE_LIBPCRE2=YesPlease CURLDIR="$PREFIX" OPENSSLDIR="$PREFIX" ZLIB_PATH="$PREFIX" EXPATDIR="$PREFIX" NO_TCLTK=YesPlease NO_GETTEXT=YesPlease all install)
"$PREFIX/bin/git" --version
echo "=== CorgOS Jailed Self-Hosted Git Build COMPLETE ==="
"""

DEB_ARCH = {"x86_64": "amd64", "aarch64": "arm64"}
DEBIAN_MIRROR = "https://deb.debian.org/debian"


def parse_ar_entries(data: bytes) -> dict[str, bytes]:
    """Parse a standard Unix `ar` archive (used by Debian `.deb` packages)."""
    if not data.startswith(b"!<arch>\n"):
        raise ValueError("Invalid .deb: missing !<arch> magic")
    pos = 8
    entries: dict[str, bytes] = {}
    while pos + 60 <= len(data):
        hdr = data[pos : pos + 60]
        pos += 60
        name = hdr[0:16].decode("ascii", errors="replace").strip().rstrip("/")
        size = int(hdr[48:58].decode("ascii").strip())
        payload = data[pos : pos + size]
        pos += size
        if pos % 2 == 1:
            pos += 1
        entries[name] = payload
    return entries


def extract_deb(deb_bytes: bytes, dest_root: Path) -> int:
    """Extract `data.tar.{gz,xz,zst,}` from a `.deb` archive into `dest_root` with path-traversal checks."""
    entries = parse_ar_entries(deb_bytes)
    data_name = next((k for k in entries if k.startswith("data.tar")), None)
    if data_name is None:
        raise ValueError("Invalid .deb: missing data.tar.* member")
    raw = entries[data_name]

    if data_name.endswith(".gz"):
        tar_stream = io.BytesIO(gzip.decompress(raw))
    elif data_name.endswith(".xz"):
        tar_stream = io.BytesIO(lzma.decompress(raw))
    elif data_name.endswith(".tar"):
        tar_stream = io.BytesIO(raw)
    elif data_name.endswith(".zst"):
        proc = subprocess.run(["zstd", "-d", "-c"], input=raw, capture_output=True, check=True)
        tar_stream = io.BytesIO(proc.stdout)
    else:
        raise ValueError(f"Unsupported .deb data compression: {data_name}")

    extracted = 0
    dest_resolved = dest_root.resolve()
    with tarfile.open(fileobj=tar_stream, mode="r:") as tf:
        for member in tf.getmembers():
            rel = Path(member.name.lstrip("./"))
            if not str(rel) or ".." in rel.parts:
                continue
            target = (dest_resolved / rel).resolve()
            if not str(target).startswith(str(dest_resolved)):
                continue
            if member.isdir():
                target.mkdir(parents=True, exist_ok=True)
            elif member.isfile():
                target.parent.mkdir(parents=True, exist_ok=True)
                src_f = tf.extractfile(member)
                if src_f is not None:
                    target.write_bytes(src_f.read())
                    os.chmod(target, member.mode & 0o777)
                    extracted += 1
            elif member.issym():
                target.parent.mkdir(parents=True, exist_ok=True)
                if target.exists() or target.is_symlink():
                    target.unlink()
                target.symlink_to(member.linkname)
                extracted += 1
    return extracted


def extract_rpm(rpm_path: Path, dest_root: Path) -> int:
    """Extract an `.rpm` payload using `rpm2cpio` + `cpio` (or `bsdtar`) into `dest_root`."""
    dest_root.mkdir(parents=True, exist_ok=True)
    if shutil.which("bsdtar"):
        subprocess.run(["bsdtar", "-xf", str(rpm_path), "-C", str(dest_root)], check=True)
        return sum(1 for _ in dest_root.rglob("*") if _.is_file())
    if shutil.which("rpm2cpio") and shutil.which("cpio"):
        p1 = subprocess.Popen(["rpm2cpio", str(rpm_path)], stdout=subprocess.PIPE)
        subprocess.run(["cpio", "-idmu"], stdin=p1.stdout, cwd=dest_root, check=True)
        p1.wait()
        return sum(1 for _ in dest_root.rglob("*") if _.is_file())
    raise RuntimeError("Need `bsdtar` or `rpm2cpio`+`cpio` installed to extract .rpm packages")


def install_jail_build_script(dest_root: Path) -> Path:
    script_path = dest_root / "usr" / "local" / "bin" / "build-git-in-jail.sh"
    script_path.parent.mkdir(parents=True, exist_ok=True)
    script_path.write_text(JAIL_BUILD_GIT_SCRIPT, encoding="utf-8")
    os.chmod(script_path, 0o755)
    return script_path


def parse_debian_packages_index(index_text: str) -> dict[str, str]:
    """Parse Debian `Packages` index into `{package_name: relative_deb_filename}`."""
    mapping: dict[str, str] = {}
    cur_pkg: str | None = None
    for line in index_text.splitlines():
        if not line.strip():
            cur_pkg = None
        elif line.startswith("Package: "):
            cur_pkg = line[9:].strip()
        elif line.startswith("Filename: ") and cur_pkg:
            mapping[cur_pkg] = line[10:].strip()
    return mapping


def download_debian_bootstrap(arch: str, out_dir: Path, packages: list[str]) -> None:
    deb_arch = DEB_ARCH[arch]
    idx_url = f"{DEBIAN_MIRROR}/dists/bookworm/main/binary-{deb_arch}/Packages.gz"
    print(f"[bootstrap] Fetching Debian Bookworm index: {idx_url}")
    with urllib.request.urlopen(idx_url, timeout=30) as resp:
        index_text = gzip.decompress(resp.read()).decode("utf-8", errors="replace")
    pkg_map = parse_debian_packages_index(index_text)

    out_dir.mkdir(parents=True, exist_ok=True)
    total_files = 0
    for pkg in packages:
        rel = pkg_map.get(pkg)
        if not rel:
            print(f"[bootstrap] WARN: package `{pkg}` not found in index, skipping")
            continue
        url = f"{DEBIAN_MIRROR}/{rel}"
        print(f"[bootstrap] Downloading {pkg} <- {url}")
        with urllib.request.urlopen(url, timeout=60) as resp:
            deb_bytes = resp.read()
        n = extract_deb(deb_bytes, out_dir)
        total_files += n
        print(f"[bootstrap] Extracted {pkg}: {n} files")
    script = install_jail_build_script(out_dir)
    print(f"[bootstrap] Done: {total_files} files + {script} staged in {out_dir}")


def make_ar_member(name: str, payload: bytes) -> bytes:
    hdr = f"{name:<16}{'0':<12}{'0':<6}{'0':<6}{'100644':<8}{len(payload):<10}`\n".encode("ascii")
    pad = b"\n" if len(payload) % 2 == 1 else b""
    return hdr + payload + pad


def run_self_test() -> int:
    """Offline host self-test: synthesizes compliant `.deb` (`ar` + `data.tar.gz`) toolchain
    packages (`gcc`, `rustc`, `curl`), extracts them into a jail root, installs the git builder
    script, and verifies every required package & symlink."""
    tar_buf = io.BytesIO()
    with tarfile.open(fileobj=tar_buf, mode="w:gz") as tf:
        for path in ("./usr/bin/curl", "./usr/bin/gcc", "./usr/bin/rustc"):
            elf_payload = b"\x7fELF\x02\x01\x01\x03" + bytes(56)
            ti = tarfile.TarInfo(path)
            ti.size = len(elf_payload)
            ti.mode = 0o755
            tf.addfile(ti, io.BytesIO(elf_payload))

        li = tarfile.TarInfo("./bin/curl")
        li.type = tarfile.SYMTYPE
        li.linkname = "/usr/bin/curl"
        tf.addfile(li)

    deb = (
        b"!<arch>\n"
        + make_ar_member("debian-binary", b"2.0\n")
        + make_ar_member("data.tar.gz", tar_buf.getvalue())
    )

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        n = extract_deb(deb, root)
        assert n == 4, f"Expected 4 extracted entries, got {n}"
        for bin_name in ("curl", "gcc", "rustc"):
            p = root / "usr" / "bin" / bin_name
            assert p.read_bytes()[:8] == b"\x7fELF\x02\x01\x01\x03"
        assert (root / "bin" / "curl").is_symlink()
        assert os.readlink(root / "bin" / "curl") == "/usr/bin/curl"
        script = install_jail_build_script(root)
        txt = script.read_text(encoding="utf-8")
        assert "gcc -O2" in txt and "rustc -O" in txt and "expat" in txt and "git" in txt

    # Verify toolchain profile covers GCC + Rust + all git transitive deps
    for req in ("gcc", "binutils", "libc6-dev", "rustc", "cargo", "make", "curl", "zlib1g-dev", "libssl-dev", "libexpat1-dev", "libpcre2-dev"):
        assert req in DEB_TOOLCHAIN_PACKAGES, f"Missing {req} in DEB_TOOLCHAIN_PACKAGES"
    for req in ("gcc", "rust", "cargo", "make", "curl", "zlib-devel", "openssl-devel", "expat-devel", "pcre2-devel"):
        assert req in RPM_TOOLCHAIN_PACKAGES, f"Missing {req} in RPM_TOOLCHAIN_PACKAGES"

    sample = "Package: gcc\nFilename: pool/main/g/gcc-defaults/gcc_12.2.0_amd64.deb\n\nPackage: rustc\nFilename: pool/main/r/rustc/rustc_1.63.0_amd64.deb\n"
    parsed = parse_debian_packages_index(sample)
    assert parsed["gcc"].endswith("_amd64.deb") and parsed["rustc"].endswith("_amd64.deb")

    print("[PASS] bootstrap_pkgs.py offline self-test passed (.deb toolchain + gcc/rustc/git jail script)")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Bootstrap CorgOS /linux jail with .deb/.rpm ELF64 tools")
    parser.add_argument("--arch", choices=["x86_64", "aarch64"], default="x86_64")
    parser.add_argument("--format", choices=["deb", "rpm"], default="deb")
    parser.add_argument(
        "--profile",
        choices=["minimal", "toolchain"],
        default="toolchain",
        help="Package set: minimal (curl/tar/make) or toolchain (gcc+rustc+cargo+git deps)",
    )
    parser.add_argument("--out", type=Path, help="Output bootstrap rootfs directory")
    parser.add_argument("--local-pkg", type=Path, action="append", default=[], help="Extract local .deb or .rpm files")
    parser.add_argument("--self-test", action="store_true", help="Run offline extraction self-test")
    args = parser.parse_args()

    if args.self_test:
        return run_self_test()

    out_dir = args.out or (ROOT / "target" / f"bootstrap-{args.arch}")
    if args.local_pkg:
        out_dir.mkdir(parents=True, exist_ok=True)
        for p in args.local_pkg:
            if p.suffix == ".deb":
                n = extract_deb(p.read_bytes(), out_dir)
            elif p.suffix == ".rpm":
                n = extract_rpm(p, out_dir)
            else:
                raise ValueError(f"Unknown package format: {p}")
            print(f"[bootstrap] Extracted {p.name}: {n} files -> {out_dir}")
        install_jail_build_script(out_dir)
        return 0

    if args.format == "deb":
        pkgs = DEB_TOOLCHAIN_PACKAGES if args.profile == "toolchain" else DEB_MINIMAL_PACKAGES
        download_debian_bootstrap(args.arch, out_dir, pkgs)
        return 0
    raise RuntimeError(
        "For --format rpm, download the RPM_TOOLCHAIN_PACKAGES set with `dnf download` and pass via --local-pkg"
    )


if __name__ == "__main__":
    sys.exit(main())
