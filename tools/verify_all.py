#!/usr/bin/env python3
"""End-to-end verification suite for CorgOS:
1. Code size, function length, no-polling, and unsafe `SAFETY:` proof checks (`tools/check_limits.py`).
2. Zero Clippy warnings (`-D warnings`) across all 7 target configurations.
3. Offline `.deb`/`.rpm` bootstrap extractor self-test (`tools/bootstrap_pkgs.py --self-test`).
4. Host unit/integration tests and formal verification.
5. Live LLDB/GDB breakpoint (`Z0`), multi-frame backtrace (`bt`), single-step, and detach on `x86_64` and `aarch64`.
6. Live 4-CPU SMP QEMU run on `x86-64-v3` with `--debug-pt-protect` (R/O PT probe, 9/9 POSIX suite, Linux jail, 4/4 stresstest).
7. Live 4-CPU SMP QEMU run on `ARMv8.4-A` with `--debug-pt-protect` (R/O PT probe, 9/9 POSIX suite, Linux jail, 4/4 stresstest).
8–9. Six daemon restarts and durable panic recovery on x86_64 and aarch64.

Known limitations:
- Cargo runs offline by default. Set CORGOS_ONLINE=1 to allow downloads.
- Steps 5–9 require `lldb`, `qemu-system-x86_64`, and `qemu-system-aarch64` (or `--kvm-host` for x86_64).
"""

from __future__ import annotations

import argparse
import os
import platform
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def run_step(
    name: str,
    cmd: list[str],
    required_substrings: list[str] | None = None,
    ok_codes: set[int] | None = None,
) -> None:
    print(f"\n=== [{name}] ===")
    env = os.environ.copy()
    env.pop("RUSTFLAGS", None)
    proc = subprocess.run(cmd, cwd=ROOT, env=env, text=True, capture_output=True)
    combined = proc.stdout + proc.stderr
    allowed = ok_codes or {0}
    if proc.returncode not in allowed:
        print(combined[-4000:])
        raise SystemExit(f"[FAIL] {name} exited with {proc.returncode} (expected {allowed})")
    if required_substrings:
        for needle in required_substrings:
            if needle not in combined:
                print(combined[-4000:])
                raise SystemExit(f"[FAIL] {name} missing expected output: {needle!r}")
    print(f"[PASS] {name}")


def main() -> int:
    parser = argparse.ArgumentParser(description="CorgOS master end-to-end verification suite")
    parser.add_argument(
        "--kvm-host",
        type=str,
        default=None,
        help="Remote Linux KVM host for x86_64 QEMU runs (e.g. xps-8930.local)",
    )
    parser.add_argument(
        "--no-accel",
        action="store_true",
        help="Disable hardware HVF/KVM acceleration for local QEMU tests",
    )
    parser.add_argument(
        "--skip-static",
        action="store_true",
        help="Skip static checks, clippy, and host tests (run only live GDB and QEMU gates)",
    )
    args = parser.parse_args()

    if not args.skip_static:
        # Keep host packages, sysroot targets and proof coverage in sync with the hooks.
        run_step(
            "1–4. Static checks, Clippy, host and formal tests",
            [sys.executable, str(ROOT / "tools" / "gate.py"), "--mode", "commit"],
        )
    run_step(
        "5. Live LLDB/GDB Breakpoint, Multi-Frame Backtrace & Step Test (x86_64 + aarch64)",
        [sys.executable, str(ROOT / "tools" / "test_gdb_live.py"), "--arch", "all", "--debug-pt-protect"],
        required_substrings=["ALL LIVE GDB/LLDB BREAKPOINT + BACKTRACE CHECKS PASSED!"],
    )
    smp_markers = [
        "[mm] Recursive PT mapping active (slots 510/509); debug hardware R/O write-fault probe PASSED",
        "[time] Realtime clock seeded from uefi-rtc:",
        "[seriald] VirtIO-Console DMA TTY online",
        "[netd] DHCPv4 lease acquired on ",
        "+ stack profiler (samples=",
        "[TEST 5/8 PASS] POSIX mmap/munmap + W^X + stack guards + RO copy_to_user + badge immutability verified",
        "[TEST 6/8 PASS] Networking (smoltcp 0.14)",
        "[TEST 7/8 PASS] Foreign Linux-ABI ELF64 chroot/jail confinement, rlimits & firewall verified",
        "[TEST 8/8 PASS] Self-hosting git topological DAG verified",
        "[TEST 9/9 PASS] Multi-user DAC permissions",
        "[IPC] Pool reuse, full CSpace and failed reply recovery passed",
        "[POSIXTEST] ALL 9/9 SUITES PASSED",
        "[STRESSTEST] ALL 4/4 MULTI-CPU STRESS PHASES PASSED",
    ]
    x64_cmd = [
        sys.executable, str(ROOT / "run.py"),
        "-a", "x86_64", "--debug-pt-protect", "--test", "--timeout", "45",
        "--disk-img", str(ROOT / "target" / "verify-disk-x86_64.img"),
    ]
    if args.kvm_host:
        x64_cmd += ["--kvm-host", args.kvm_host]
    run_step(
        "6. Live QEMU SMP + R/O PT + VirtIO-Console + DHCP + POSIX + Stress Test (x86-64-v3)",
        x64_cmd,
        required_substrings=[*smp_markers, "[gdb] gdbstub 0.7 ready over uart-16550a"],
        ok_codes={0, 15},
    )
    arm64_cmd = [
        sys.executable, str(ROOT / "run.py"),
        "-a", "aarch64", "--debug-pt-protect", "--test", "--timeout", "45",
        "--disk-img", str(ROOT / "target" / "verify-disk-aarch64.img"),
    ]
    if not args.no_accel and platform.system() == "Darwin" and platform.machine() == "arm64":
        arm64_cmd.append("--accel")
    run_step(
        "7. Live QEMU SMP + R/O PT + VirtIO-Console + DHCP + POSIX + Stress Test (ARMv8.4-A)",
        arm64_cmd,
        required_substrings=[*smp_markers, "[gdb] gdbstub 0.7 ready over uart-pl011"],
        ok_codes={0},
    )
    recovery_markers = [
        "[init] Validated 7-daemon dependency DAG:",
        "[RESILIENCE-TEST] PASS: vfsd recovered",
        "[RESILIENCE-TEST] PASS: blkdevd recovered",
        "[RESILIENCE-TEST] PASS: netd recovered",
        "[RESILIENCE-TEST] PASS: seriald recovered",
        "[RESILIENCE-TEST] PASS: gfxd recovered",
        "[RESILIENCE-TEST] PASS: audiod recovered",
        "Recovered durable crash from previous boot:",
        "Archived crash report",
        "[RESILIENCE-TEST] ALL PASS",
    ]
    x64_res_cmd = [
        sys.executable, str(ROOT / "run.py"),
        "-a", "x86_64", "--test-resilience", "--timeout", "45",
        "--disk-img", str(ROOT / "target" / "verify-resilience-x86_64.img"),
    ]
    if args.kvm_host:
        x64_res_cmd += ["--kvm-host", args.kvm_host]
    run_step(
        "8. Live Daemon Resilience & Durable Kernel Panic Reboot Test (x86-64-v3)",
        x64_res_cmd,
        required_substrings=recovery_markers,
        ok_codes={0, 15},
    )
    arm64_res_cmd = [
        sys.executable, str(ROOT / "run.py"),
        "-a", "aarch64", "--test-resilience", "--timeout", "45",
        "--disk-img", str(ROOT / "target" / "verify-resilience-aarch64.img"),
    ]
    run_step(
        "9. Live Daemon Resilience & Durable Kernel Panic Reboot Test (ARMv8.4-A)",
        arm64_res_cmd,
        required_substrings=recovery_markers,
        ok_codes={0},
    )
    print("\n============================================================")
    print("[ALL PASS] Live GDB/LLDB, dual-arch SMP, POSIX, stress, daemon and crash recovery tests passed.")
    print("============================================================")
    return 0


if __name__ == "__main__":
    sys.exit(main())
