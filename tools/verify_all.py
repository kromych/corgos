#!/usr/bin/env python3
"""End-to-end verification suite for CorgOS:
1. Code size, function length, no-polling, and unsafe `SAFETY:` proof checks (`tools/check_limits.py`).
2. Zero Clippy warnings (`-D warnings`) across all 7 target configurations.
3. Offline `.deb`/`.rpm` bootstrap extractor self-test (`tools/bootstrap_pkgs.py --self-test`).
4. Host unit/integration tests and formal verification.
5. Live LLDB/GDB breakpoint (`Z0`), multi-frame backtrace (`bt`), single-step, and detach on `x86_64` and `aarch64`.
6. Live 4-CPU SMP QEMU runs on AMD EPYC-Rome-v2 and the default x86-64-v3 CPU with `--debug-pt-protect`.
7. Live 4-CPU SMP QEMU run on `ARMv8.4-A` with `--debug-pt-protect` (R/O PT probe, 9/9 POSIX suite, Linux jail, 4/4 stresstest).
8–9. Six daemon restarts and durable panic recovery on x86_64 and aarch64.
10. Three x86_64 boots with a failed disk snapshot followed by a normal shutdown save.
11. Local console login, ordinary user file access and sudo on both architectures.

Known limitations:
- Cargo uses the checked-in lockfile and vendored sources offline.
- Steps 5–10 require local LLDB and both QEMU binaries. The AMD check always uses local TCG.
- `--amd-only` runs just the x86-64-v3 AMD guest. TCG filters unsupported features such as
  topoext, perfctr-core and XSAVES. This tests guest behavior with the advertised subset.
"""

from __future__ import annotations

import argparse
import os
import platform
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def check_kernel_log(log: str) -> None:
    """Fail before echoing any guest output that exposes a high-half address."""
    if re.search(r"(?i)(?<![0-9a-f])ffff[89a-f][0-9a-f]{11}(?![0-9a-f])", log):
        raise SystemExit("[FAIL] Kernel address found in guest log (output suppressed)")


def run_step(
    name: str,
    cmd: list[str],
    required_substrings: list[str] | None = None,
    ok_codes: set[int] | None = None,
) -> str:
    print(f"\n=== [{name}] ===")
    env = os.environ.copy()
    env.pop("RUSTFLAGS", None)
    proc = subprocess.run(cmd, cwd=ROOT, env=env, text=True, capture_output=True)
    combined = proc.stdout + proc.stderr
    if cmd[1] == str(ROOT / "run.py"):
        check_kernel_log(combined)
        if "[gdb] Waiting" in combined or "[gdb] Boot debug demo" in combined:
            raise SystemExit("[FAIL] Debugger started without boot opt-in")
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
    return combined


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
    parser.add_argument("--amd-only", action="store_true", help="Only run 4-vCPU EPYC-Rome-v2 with kernel LTO under local TCG")
    args = parser.parse_args()

    if not args.skip_static and not args.amd_only:
        # Keep host packages, sysroot targets and proof coverage in sync with the hooks.
        run_step(
            "1–4. Static checks, Clippy, host and formal tests",
            [sys.executable, str(ROOT / "tools" / "gate.py"), "--mode", "commit"],
        )
    if not args.amd_only:
        run_step(
            "5. Live LLDB/GDB Breakpoint, Multi-Frame Backtrace & Step Test (x86_64 + aarch64)",
            [sys.executable, str(ROOT / "tools" / "test_gdb_live.py"), "--arch", "all", "--debug-pt-protect"],
            required_substrings=["ALL LIVE GDB/LLDB BREAKPOINT + BACKTRACE CHECKS PASSED!"],
        )
    # These are host wall-clock budgets for software emulation, not guest
    # timeouts. A busy host can take over 45 seconds for one four-CPU boot.
    smp_markers = [
        "[gdb] Disabled",
        "[mm] Verified kernel segment permissions, direct aliases and boot stack guards",
        "[e2fsck] status=clean errors=0 warnings=0",
        "e2fsck startup status=clean errors=0 warnings=0",
        "[mm] Recursive PT mapping active, debug hardware R/O write-fault probe PASSED",
        "[time] Realtime clock seeded from uefi-rtc:",
        "[seriald] VirtIO-Console DMA TTY online",
        "[netd] DHCPv4 lease acquired on ",
        "+ stack profiler (samples=",
        "[ASLR] Text, stack, heap and mmap varied across repeated exec",
        "[TEST 5/8 PASS] POSIX mmap/munmap + W^X + stack guards + RO copy_to_user + badge immutability verified",
        "[TEST 6/8 PASS] Networking (smoltcp 0.14)",
        "[TEST 7/8 PASS] Foreign Linux-ABI ELF64 chroot/jail confinement, rlimits & firewall verified",
        "[TEST 8/8 PASS] Self-hosting git topological DAG verified",
        "[TEST 9/9 PASS] Multi-user DAC permissions",
        "[IPC] Pool reuse, full CSpace and failed reply recovery passed",
        "[debug] aspace=",
        "[LOG] independent writer active",
        "[LOG] writer resumed",
        "[POSIXTEST] ALL 9/9 SUITES PASSED",
        "[STRESSTEST] ALL 4/4 MULTI-CPU STRESS PHASES PASSED",
    ]
    # Keep the versioned AMD model independent of the host vendor, even
    # when --kvm-host accelerates the other x86 tests. Leave TCG warnings on.
    amd = run_step(
        "6a. AMD EPYC-Rome-v2 (TCG), SMP + R/O PT + POSIX + stress",
        [
            sys.executable, str(ROOT / "run.py"), "-a", "x86_64",
            "--cpu-model", "EPYC-Rome-v2", "--smp", "4", "--debug-pt-protect", "--kernel-lto",
            "--test", "--timeout", "120", "--disk-img", str(ROOT / "target" / "verify-disk-amd.img"),
        ],
        required_substrings=[
            *smp_markers, "Kernel link: fat LTO, one codegen unit", "Boot CPU vendor: AuthenticAMD", "x86-64-v3 verified:",
            "[smp] Online CPUs: 4/4", "MULTI-CPU STRESS PHASES PASSED (cpus=4/4",
        ],
        ok_codes={0, 15},
    )
    filtered = set(re.findall(r"TCG doesn't support requested feature: (.+)", amd))
    if filtered:
        print(f"[TCG] Unavailable features ({len(filtered)} distinct, repeated per CPU):")
        for feature in sorted(filtered):
            print(f"  {feature}")
    if args.amd_only:
        return 0
    x64_cmd = [
        sys.executable, str(ROOT / "run.py"),
        "-a", "x86_64", "--debug-pt-protect", "--test", "--timeout", "120",
        "--disk-img", str(ROOT / "target" / "verify-disk-x86_64.img"),
    ]
    if args.kvm_host:
        x64_cmd += ["--kvm-host", args.kvm_host]
    run_step(
        "6b. Live QEMU SMP + R/O PT + VirtIO-Console + DHCP + POSIX + Stress Test (x86-64-v3)",
        x64_cmd,
        required_substrings=smp_markers,
        ok_codes={0, 15},
    )
    arm64_cmd = [
        sys.executable, str(ROOT / "run.py"),
        "-a", "aarch64", "--debug-pt-protect", "--test", "--timeout", "120",
        "--disk-img", str(ROOT / "target" / "verify-disk-aarch64.img"),
    ]
    if not args.no_accel and platform.system() == "Darwin" and platform.machine() == "arm64":
        arm64_cmd.append("--accel")
    run_step(
        "7. Live QEMU SMP + R/O PT + VirtIO-Console + DHCP + POSIX + Stress Test (ARMv8.4-A)",
        arm64_cmd,
        required_substrings=smp_markers,
        ok_codes={0},
    )
    recovery_markers = [
        "[RESILIENCE-TEST] PASS: fatal exit retains address space until reset",
        "[RESILIENCE-TEST] PASS: timed out sync withdrawn before delivery",
        "[RESILIENCE-TEST] PASS: crash log deduplication and rotation",
        "[init] Validated 8-daemon dependency DAG:",
        " -> bluetoothd",
        "[RESILIENCE-TEST] PASS: vfsd recovered",
        "[RESILIENCE-TEST] PASS: blkdevd recovered",
        "[RESILIENCE-TEST] PASS: netd recovered",
        "[RESILIENCE-TEST] PASS: seriald recovered",
        "[RESILIENCE-TEST] PASS: gfxd recovered",
        "[RESILIENCE-TEST] PASS: audiod recovered",
        "Recovered durable crash from previous boot:",
        "[previous] reason=kernel_panic uptime_ms=",
        "[previous] interrupts irq=",
        "[e2fsck] status=clean errors=0 warnings=0",
        "Archived crash report",
        "[RESILIENCE-TEST] ALL PASS",
    ]
    x64_res_cmd = [
        sys.executable, str(ROOT / "run.py"),
        "-a", "x86_64", "--test-resilience", "--timeout", "120",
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
        "-a", "aarch64", "--test-resilience", "--timeout", "120",
        "--disk-img", str(ROOT / "target" / "verify-resilience-aarch64.img"),
    ]
    run_step(
        "9. Live Daemon Resilience & Durable Kernel Panic Reboot Test (ARMv8.4-A)",
        arm64_res_cmd,
        required_substrings=recovery_markers,
        ok_codes={0},
    )
    # The shell loads the whole startup file before running it. On this
    # disposable image each boot therefore stages the next boot's commands.
    # A read-only boot record must trigger a one-shot UEFI fallback, never
    # a chmod or replacement of the protected file by the shutdown path.
    script = """echo 'chmod 600 /.corgos-boot' > /etc/rc.sh
echo 'echo shutdown > /etc/rc.sh' >> /etc/rc.sh
echo reboot >> /etc/rc.sh
chmod 400 /.corgos-boot
reboot"""
    history_cmd = [
        sys.executable, str(ROOT / "run.py"), "-a", "x86_64",
        "--console-log", "--rc-cmd", script, "--timeout", "120",
        "--disk-img", str(ROOT / "target" / "verify-boot-history.img"),
    ]
    if args.kvm_host:
        history_cmd += ["--kvm-host", args.kvm_host]
    history = run_step(
        "10. Recover the shutdown summary from UEFI, then disk",
        history_cmd,
        required_substrings=["UEFI fallback=true", "Orderly poweroff complete"],
        ok_codes={0, 15},
    )
    reports = [line for line in history.splitlines() if "[previous] reason=reboot uptime_ms=" in line]
    if len(reports) != 2 or "source=uefi" not in reports[0] or "source=disk" not in reports[1]:
        raise SystemExit(f"[FAIL] Unexpected previous-boot records: {reports}")
    build = re.search(r"CorgOS \([^)]+\) v([\w.\-]+), git (\w+)", history)
    if not build or any(f"version={build[1]} git={build[2]}" not in line for line in reports):
        raise SystemExit(f"[FAIL] Missing or incorrect previous build: {reports}")
    for marker in ("memory total_bytes=", "interrupts irq=", "io devices=", "network rx_packets="):
        if history.count("[previous] " + marker) != 2:
            raise SystemExit(f"[FAIL] Missing or repeated previous-boot counters: {marker}")
    if history.count("[e2fsck] status=clean errors=0 warnings=0") != 3:
        raise SystemExit("[FAIL] Expected three clean startup checks")
    for arch in ("x86_64", "aarch64"):
        run_step(
            f"11. Local console users, permissions and sudo ({arch})",
            [sys.executable, str(ROOT / "tools/test_console.py"), "-a", arch, "--skip-build"],
            required_substrings=["Corgi login, private home and files", "Root execution history"],
        )

    print("\n============================================================")
    print("[ALL PASS] Live GDB/LLDB, dual-arch SMP, POSIX, stress, daemon and crash recovery tests passed.")
    print("============================================================")
    return 0


if __name__ == "__main__":
    sys.exit(main())
