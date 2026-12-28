#!/usr/bin/env python3
"""Build offline Rust bare-metal and UEFI sysroots (`core`, `compiler_builtins`,
`alloc`) from the installed `rust-src` component into `target/sysroot*`.

Skips any target whose `libcore.rlib`, `libcompiler_builtins.rlib`, and
`liballoc.rlib` already exist and are nonempty.

Known limitations:
- Requires the `rust-src` rustup component for `CORGOS_TOOLCHAIN`.
- Defaults `CORGOS_TOOLCHAIN` and the host `rustlib` symlink to
  `aarch64-apple-darwin`.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SYSROOT = ROOT / "target" / "sysroot"
def detect_host_triple() -> str:
    try:
        out = subprocess.check_output(["rustc", "-vV"], text=True)
        for line in out.splitlines():
            if line.startswith("host:"):
                return line.split(":", 1)[1].strip()
    except Exception:
        pass
    return "aarch64-apple-darwin" if sys.platform == "darwin" else "x86_64-unknown-linux-gnu"


HOST_TRIPLE = detect_host_triple()
TOOLCHAIN = os.environ.get("CORGOS_TOOLCHAIN", f"stable-{HOST_TRIPLE}")

TARGETS: dict[str, list[str]] = {
    "x86_64-unknown-uefi": ["-C", "opt-level=2"],
    "aarch64-unknown-uefi": ["-C", "opt-level=2"],
    "x86_64-unknown-none": [
        "-C",
        "opt-level=2",
        "-C",
        "target-cpu=x86-64-v3",
        "-C",
        "target-feature=-mmx,-sse,-sse2,-avx,-avx2,-fma,-f16c,-x87",
    ],
    "aarch64-unknown-none-softfloat": [
        "-C",
        "opt-level=2",
        "-C",
        "target-feature=+v8.4a,-neon,-fp-armv8",
    ],
    "aarch64-unknown-none": [
        "-C",
        "opt-level=2",
        "-C",
        "target-feature=+v8.4a",
    ],
}

# Separate user sysroot for x86_64-v3 with AVX2, SSE, and `fma` enabled.
USER_ARM_SYSROOT = ROOT / "target" / "sysroot-user-arm-pic"
USER_X64_SYSROOT = ROOT / "target" / "sysroot-user-x64"
# Separate x86-64-v2 sysroots for CPUs without AVX/AVX2/BMI2 (such as Intel Celeron N4100).
KERNEL_SYSROOT = ROOT / "target" / "sysroot-kernel-pic"
KERNEL_X64_V2_SYSROOT = ROOT / "target" / "sysroot-kernel-x64-v2-pic"
USER_X64_V2_SYSROOT = ROOT / "target" / "sysroot-user-x64-v2"


def find_toolchain_root() -> Path:
    rustup_home = Path(os.environ.get("RUSTUP_HOME", Path.home() / ".rustup"))
    tc = rustup_home / "toolchains" / TOOLCHAIN
    if not tc.exists():
        raise RuntimeError(f"Rust toolchain not found at {tc}")
    return tc


def link_host_rustlib(sysroot: Path, tc_root: Path) -> None:
    src_rustlib = tc_root / "lib" / "rustlib"
    dst_rustlib = sysroot / "lib" / "rustlib"
    dst_rustlib.mkdir(parents=True, exist_ok=True)
    host = HOST_TRIPLE
    for item in [host, "etc"]:
        src = src_rustlib / item
        dst = dst_rustlib / item
        if src.exists() and not dst.exists():
            os.symlink(src, dst)
    # Also symlink toolchain lib directory entries (librustc_driver, etc.) if needed.
    for entry in (tc_root / "lib").iterdir():
        if entry.name == "rustlib":
            continue
        dst = sysroot / "lib" / entry.name
        if not dst.exists():
            os.symlink(entry, dst)


def build_target(sysroot: Path, tc_root: Path, target: str, extra_flags: list[str]) -> None:
    lib_dir = sysroot / "lib" / "rustlib" / target / "lib"
    lib_dir.mkdir(parents=True, exist_ok=True)
    core_rlib = lib_dir / "libcore.rlib"
    cb_rlib = lib_dir / "libcompiler_builtins.rlib"
    alloc_rlib = lib_dir / "liballoc.rlib"
    # A failed build can leave an incomplete set. Rebuild dependants
    # after their prerequisite, even if an older output still exists.
    def built(path: Path, dependency: Path | None = None) -> bool:
        return path.is_file() and path.stat().st_size > 0 and (
            dependency is None or path.stat().st_mtime_ns >= dependency.stat().st_mtime_ns
        )

    need_core = not built(core_rlib)
    need_cb = need_core or not built(cb_rlib, core_rlib)
    if not need_cb and built(alloc_rlib, cb_rlib):
        return

    rust_src = tc_root / "lib" / "rustlib" / "src" / "rust" / "library"
    rustc = str(tc_root / "bin" / "rustc")
    env = os.environ.copy()
    env["RUSTC_BOOTSTRAP"] = "1"
    env["RUSTUP_TOOLCHAIN"] = TOOLCHAIN

    common = [
        rustc,
        "--edition=2024",
        "--crate-type=rlib",
        f"--target={target}",
        "-C",
        "panic=abort",
        "-C",
        "debuginfo=0",
        "-Z",
        "force-unstable-if-unmarked",
        "--cap-lints=allow",
    ] + extra_flags

    if need_core:
        print(f"[sysroot] building core for {target} ({sysroot.name})...")
        subprocess.run(
            common + ["--crate-name=core", str(rust_src / "core" / "src" / "lib.rs"), "-o", str(core_rlib)],
            env=env,
            check=True,
        )

    # compiler_builtins expects `unmangled-names`, `mem`, `arch`, `f16_enabled`, `f128_enabled`.
    if need_cb:
        print(f"[sysroot] building compiler_builtins for {target} ({sysroot.name})...")
        cb_src = rust_src / "compiler-builtins" / "compiler-builtins" / "src" / "lib.rs"
        if not cb_src.exists():
            cb_src = rust_src / "compiler-builtins" / "src" / "lib.rs"
        subprocess.run(
            common
            + [
                "--crate-name=compiler_builtins",
                "--cfg=feature=\"compiler-builtins\"",
                "--cfg=feature=\"unmangled-names\"",
                "--cfg=feature=\"arch\"",
                "--cfg=feature=\"core\"",
                "--cfg=feature=\"mem\"",
                "--cfg=feature=\"rustc-dep-of-std\"",
                "--cfg=f16_enabled",
                "--cfg=f128_enabled",
                "-C",
                "codegen-units=128",
                "--extern",
                f"core={core_rlib}",
                "-L",
                f"dependency={lib_dir}",
                str(cb_src),
                "-o",
                str(cb_rlib),
            ],
            env=env,
            check=True,
        )

    print(f"[sysroot] building alloc for {target} ({sysroot.name})...")
    alloc_stage = ROOT / "target" / "sysroot-src" / "alloc"
    if not alloc_stage.exists():
        alloc_stage.parent.mkdir(parents=True, exist_ok=True)
        shutil.copytree(rust_src / "alloc", alloc_stage)
        macros_rs = alloc_stage / "src" / "macros.rs"
        txt = macros_rs.read_text(encoding="utf-8")
        patched = txt.replace(").into().into().into().into().into().into()", ")")
        if patched != txt:
            macros_rs.write_text(patched, encoding="utf-8")
    subprocess.run(
        common
        + [
            "--crate-name=alloc",
            "--extern",
            f"core={core_rlib}",
            "--extern",
            f"compiler_builtins={cb_rlib}",
            "-L",
            f"dependency={lib_dir}",
            str(alloc_stage / "src" / "lib.rs"),
            "-o",
            str(alloc_rlib),
        ],
        env=env,
        check=True,
    )


def main() -> int:
    # Both architectures populate the same offline sysroots. Concurrent rustc
    # invocations for one output also share (and remove) intermediate objects.
    target = ROOT / "target"
    target.mkdir(exist_ok=True)
    with (target / "sysroot.lock").open("a") as lock:
        if os.name == "posix":
            import fcntl
            fcntl.flock(lock, fcntl.LOCK_EX)
        return build_sysroots()


def build_sysroots() -> int:
    tc_root = find_toolchain_root()
    for sr in (SYSROOT, KERNEL_SYSROOT, USER_ARM_SYSROOT, USER_X64_SYSROOT, KERNEL_X64_V2_SYSROOT, USER_X64_V2_SYSROOT):
        link_host_rustlib(sr, tc_root)

    # The kernel and its entire dependency graph must use the same PIE code model.
    kernel_flags = ["-C", "relocation-model=pic", "-C", "code-model=small"]
    for target, flags in TARGETS.items():
        if target == "aarch64-unknown-none":
            build_target(USER_ARM_SYSROOT, tc_root, target, flags + ["-C", "relocation-model=pic"])
        elif target in ("x86_64-unknown-none", "aarch64-unknown-none-softfloat"):
            build_target(KERNEL_SYSROOT, tc_root, target, flags + kernel_flags)
        else:
            build_target(SYSROOT, tc_root, target, flags)

    build_target(
        USER_X64_SYSROOT,
        tc_root,
        "x86_64-unknown-linux-none",
        ["-C", "opt-level=2", "-C", "target-cpu=x86-64-v3"],
    )
    build_target(
        KERNEL_X64_V2_SYSROOT,
        tc_root,
        "x86_64-unknown-none",
        [
            "-C",
            "opt-level=2",
            "-C",
            "target-cpu=x86-64-v2",
            "-C",
            "target-feature=-mmx,-sse,-sse2,-avx,-avx2,-fma,-f16c,-x87",
        ] + kernel_flags,
    )
    build_target(
        USER_X64_V2_SYSROOT,
        tc_root,
        "x86_64-unknown-linux-none",
        ["-C", "opt-level=2", "-C", "target-cpu=x86-64-v2"],
    )
    print("[sysroot] All offline sysroots ready.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
