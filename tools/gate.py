#!/usr/bin/env python3
"""Formal commit and push gate for CorgOS.

Enforces three invariants before commits or pushes are accepted:
1. Structural and safety checks via tools/check_limits.py (every unsafe item
   documented with a SAFETY proof, files <= 200K, functions <= 500 lines, and
   no runtime hardware busy-polling).
2. Zero Clippy warnings (-D warnings) across every present target configuration
   in the workspace (host crates and tests, UEFI loader, kernel, userspace).
3. Passing test suites (host unit/integration tests, formal proofs, bootstrap
   package extractor self-test, and in push mode optional dual-arch QEMU and
   GDB verification).

Limitations:
- Push-mode QEMU verification requires qemu-system-x86_64 and qemu-system-aarch64
  on PATH; if absent (for example in a container without QEMU), set
  CORGOS_SKIP_QEMU_GATE=1 or run on a host with QEMU installed.
- Cargo runs with --frozen and requires the checked-in lockfile and vendored crates.
"""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SYSROOT = ROOT / "target" / "sysroot"
KERNEL_SYSROOT = ROOT / "target" / "sysroot-kernel-pic"
USER_ARM_SYSROOT = ROOT / "target" / "sysroot-user-arm-pic"
USER_X64_SYSROOT = ROOT / "target" / "sysroot-user-x64"
K_LDS = ROOT / "build" / "kernel.lds"
U_LDS = ROOT / "build" / "user.lds"

HOST_CRATES = [
    ("corgos/abi", "corgos_abi"),
    ("corgos/boot/loader", "boot_loader"),
    ("corgos/boot/logger", "boot_logger"),
    ("corgos/audio", "corgos_audio"),
    ("corgos/fs", "corgos_fs"),
    ("corgos/usb", "corgos_usb"),
    ("corgos/wifi", "corgos_wifi"),
    ("corgos/net", "corgos_net"),
    ("corgos/rtc", "corgos_rtc"),
    ("corgos/matrix_device", "corgos_matrix_device"),
    ("corgos/nvme", "corgos_nvme"),
    ("corgos/pkg", "corgos_pkg"),
    ("corgos/elf_posix", "corgos_elf_posix"),
    ("corgos/gdb", "corgos_gdb"),
    ("corgos/gfx", "corgos_gfx"),
    ("corgos/git", "corgos_git"),
    ("formal", "corgos_formal"),
    ("support/page_bitmap", "page_bitmap"),
    ("support/ini_file", "ini_file"),
    ("support/sha1", "corgos_sha1"),
    ("support/uefi_guids", "uefi_guids"),
]


def workspace_members() -> set[str]:
    """Read active workspace member paths from Cargo.toml so intermediate commits can be gated."""
    cargo_toml = (ROOT / "Cargo.toml").read_text(encoding="utf-8")
    members: set[str] = set()
    in_members = False
    for raw in cargo_toml.splitlines():
        line = raw.split("#", 1)[0].strip()
        if line.startswith("members") and "[" in line:
            in_members = True
            continue
        if in_members:
            if "]" in line:
                in_members = False
                continue
            token = line.strip().strip(",").strip('"').strip("'")
            if token:
                members.add(token)
    return members


def run_step(name: str, cmd: list[str], rustflags: str | None = None) -> None:
    print(f"[gate] {name}", flush=True)
    env = os.environ.copy()
    if rustflags is not None:
        env["RUSTFLAGS"] = rustflags
    else:
        env.pop("RUSTFLAGS", None)
    proc = subprocess.run(cmd, cwd=ROOT, env=env, text=True, capture_output=True)
    if proc.returncode != 0:
        sys.stderr.write(proc.stdout)
        sys.stderr.write(proc.stderr)
        raise SystemExit(f"[gate] FAIL: {name} exited with {proc.returncode}")


def ensure_sysroots(members: set[str]) -> None:
    needs_cross = bool(
        members & {"corgos/boot/loader", "corgos/kernel/start", "corgos/user/servers", "corgos/user/apps"}
    )
    if not needs_cross:
        return
    if not (
        (SYSROOT / "lib" / "rustlib" / "x86_64-unknown-uefi" / "lib" / "liballoc.rlib").exists()
        and (KERNEL_SYSROOT / "lib" / "rustlib" / "x86_64-unknown-none" / "lib" / "liballoc.rlib").exists()
        and (KERNEL_SYSROOT / "lib" / "rustlib" / "aarch64-unknown-none-softfloat" / "lib" / "liballoc.rlib").exists()
        and (USER_ARM_SYSROOT / "lib" / "rustlib" / "aarch64-unknown-none" / "lib" / "liballoc.rlib").exists()
        and (USER_X64_SYSROOT / "lib" / "rustlib" / "x86_64-unknown-linux-none" / "lib" / "liballoc.rlib").exists()
    ):
        run_step("Build custom no_std sysroots", [sys.executable, str(ROOT / "tools" / "build_sysroot.py")])


def run_commit_gate() -> None:
    members = workspace_members()

    # 1. File size, function length, no-polling, and 100% unsafe SAFETY documentation.
    run_step("Structural and unsafe safety check", [sys.executable, str(ROOT / "tools" / "check_limits.py")])

    run_step("Vendored crate checksums", [sys.executable, str(ROOT / "tools" / "check_vendor.py")])

    # 2. Clippy (-D warnings) across every workspace target present in this revision.
    ensure_sysroots(members)
    host_pkgs = [pkg for rel, pkg in HOST_CRATES if rel in members and (ROOT / rel / "Cargo.toml").exists()]
    if host_pkgs:
        cmd = ["cargo", "clippy", "--frozen", "--tests"]
        for pkg in host_pkgs:
            cmd += ["-p", pkg]
        cmd += ["--", "-D", "warnings"]
        run_step("Clippy host crates and tests (-D warnings)", cmd)

    if "corgos/boot/loader" in members:
        for target in ("x86_64-unknown-uefi", "aarch64-unknown-uefi"):
            run_step(
                f"Clippy boot_loader {target} (-D warnings)",
                ["cargo", "clippy", "--frozen", "--target", target, "-p", "boot_loader", "--", "-D", "warnings"],
                rustflags=f"--sysroot {SYSROOT}",
            )

    if "corgos/kernel/start" in members and K_LDS.exists():
        pie = (
            "-C relocation-model=pic -C code-model=small -C link-arg=-pie "
            f"-C link-arg=--no-dynamic-linker -C link-arg=--build-id=sha1 -C link-arg=-T{K_LDS}"
        )
        run_step(
            "Clippy kernel_start x86-64-v3 (-D warnings)",
            [
                "cargo", "clippy", "--frozen", "--target", "x86_64-unknown-none",
                "-p", "kernel_start", "--features", "kernel_build,debug_pt_protect",
                "--", "-D", "warnings",
            ],
            rustflags=(
                f"--sysroot {KERNEL_SYSROOT} -C target-cpu=x86-64-v3 "
                f"-C target-feature=-sse,-sse2,-avx,-avx2,-fma,-f16c "
                '--cfg chacha20_backend="soft" '
                f"{pie}"
            ),
        )
        run_step(
            "Clippy kernel_start ARMv8.4-A (-D warnings)",
            [
                "cargo", "clippy", "--frozen", "--target", "aarch64-unknown-none-softfloat",
                "-p", "kernel_start", "--features", "kernel_build,debug_pt_protect",
                "--", "-D", "warnings",
            ],
            rustflags=(
                f"--sysroot {KERNEL_SYSROOT} -C target-cpu=neoverse-v1 -C target-feature=-sve,-neon "
                '--cfg chacha20_backend="soft" '
                f"{pie}"
            ),
        )

    user_pkgs = [
        pkg
        for rel, pkg in (("corgos/user/servers", "corgos_servers"), ("corgos/user/apps", "corgos_apps"))
        if rel in members
    ]
    if user_pkgs and U_LDS.exists():
        p_args: list[str] = []
        for pkg in user_pkgs:
            p_args += ["-p", pkg]
        run_step(
            "Clippy userspace x86-64-v3 (-D warnings)",
            ["cargo", "clippy", "--frozen", "--target", "x86_64-unknown-linux-none", *p_args, "--", "-D", "warnings"],
            rustflags=(
                f"--sysroot {USER_X64_SYSROOT} -C target-cpu=x86-64-v3 "
                f'--cfg chacha20_backend="avx2" '
                '--cfg getrandom_backend="custom" '
                f"-C relocation-model=pic -C link-arg=-pie -C link-arg=--no-dynamic-linker -C link-arg=-T{U_LDS}"
            ),
        )
        run_step(
            "Clippy userspace ARMv8.4-A (-D warnings)",
            ["cargo", "clippy", "--frozen", "--target", "aarch64-unknown-none", *p_args, "--", "-D", "warnings"],
            rustflags='--cfg getrandom_backend="custom" ' f"--sysroot {USER_ARM_SYSROOT} -C target-cpu=neoverse-v1 -C target-feature=-sve -C relocation-model=pic -C link-arg=-pie -C link-arg=--no-dynamic-linker -C link-arg=-T{U_LDS}",
        )

    # 3. Host crate unit/integration tests and formal verification proofs.
    test_pkgs = [pkg for pkg in host_pkgs if pkg != "uefi_guids"]
    if test_pkgs:
        cmd = ["cargo", "test", "--release", "--frozen"]
        for pkg in test_pkgs:
            cmd += ["-p", pkg]
        run_step("Host tests and formal verification suite", cmd)

    bootstrap = ROOT / "tools" / "bootstrap_pkgs.py"
    if bootstrap.exists():
        run_step("Bootstrap extractor self-test", [sys.executable, str(bootstrap), "--self-test"])

    man_test = ROOT / "tools" / "test_manpages.py"
    if man_test.exists():
        run_step("Inbox manual page coverage check", [sys.executable, str(man_test)])

    run_step("Generated root filesystem modes", [sys.executable, str(ROOT / "tools" / "test_rootfs_modes.py")])
    run_step("Offline network firmware packaging", [sys.executable, str(ROOT / "tools" / "test_wifi_firmware.py")])
    run_step("Offline crash symbols", [sys.executable, str(ROOT / "tools" / "test_symbolize_crash.py")])


def run_push_gate() -> None:
    run_commit_gate()
    if os.environ.get("CORGOS_SKIP_QEMU_GATE") == "1":
        print("[gate] Skipping live QEMU verification (CORGOS_SKIP_QEMU_GATE=1)", flush=True)
        return
    if not (shutil.which("qemu-system-x86_64") and shutil.which("qemu-system-aarch64")):
        print("[gate] Skipping live QEMU verification (QEMU binaries not on PATH)", flush=True)
        return
    verify = ROOT / "tools" / "verify_all.py"
    if not verify.exists():
        return
    cmd = [sys.executable, str(verify), "--skip-static"]
    kvm_host = os.environ.get("CORGOS_KVM_HOST")
    if kvm_host:
        cmd += ["--kvm-host", kvm_host]
    run_step("Live GDB/LLDB and dual-arch QEMU verification", cmd)


def install_hooks() -> None:
    subprocess.run(["git", "config", "core.hooksPath", ".githooks"], cwd=ROOT, check=True)
    for hook in ("pre-commit", "pre-push"):
        p = ROOT / ".githooks" / hook
        if p.exists():
            os.chmod(p, 0o755)
    print("[gate] Configured git core.hooksPath = .githooks")


def main() -> int:
    parser = argparse.ArgumentParser(description="CorgOS formal commit/push quality gate")
    parser.add_argument(
        "--mode",
        choices=["commit", "push"],
        default="commit",
        help="commit: limits + unsafe proofs + 7-target clippy + host/formal tests; push: adds live GDB/QEMU",
    )
    parser.add_argument(
        "--install-hooks",
        action="store_true",
        help="Configure git core.hooksPath to use .githooks in this repository",
    )
    args = parser.parse_args()
    if args.install_hooks:
        install_hooks()
        return 0
    if args.mode == "commit":
        run_commit_gate()
    else:
        run_push_gate()
    print(f"[gate] PASS ({args.mode})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
