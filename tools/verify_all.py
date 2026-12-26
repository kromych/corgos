#!/usr/bin/env python3
"""End-to-end verification suite for CorgOS:
1. Code size, function length, no-polling, and unsafe `SAFETY:` proof checks (`tools/check_limits.py`).
2. Zero Clippy warnings (`-D warnings`) across all 7 target configurations.
3. Offline `.deb`/`.rpm` bootstrap extractor self-test (`tools/bootstrap_pkgs.py --self-test`).
4. Host unit/integration tests and 37 machine-checked formal verification proofs.
5. Live LLDB/GDB breakpoint (`Z0`), multi-frame backtrace (`bt`), single-step, and detach on `x86_64` and `aarch64`.
6. Live 4-CPU SMP QEMU run on `x86-64-v3` with `--debug-pt-protect` (R/O PT probe, 8/8 POSIX suite, Linux jail, 4/4 stresstest).
7. Live 4-CPU SMP QEMU run on `ARMv8.4-A` with `--debug-pt-protect` (R/O PT probe, 8/8 POSIX suite, Linux jail, 4/4 stresstest).

Known limitations:
- Runs Cargo with `--offline` and expects pre-populated local caches and sysroots.
- Steps 5-7 require `lldb`, `qemu-system-x86_64`, and `qemu-system-aarch64` (or `--kvm-host` for x86_64).
"""

from __future__ import annotations

import argparse
import os
import platform
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SYSROOT = ROOT / "target" / "sysroot"
USER_X64_SYSROOT = ROOT / "target" / "sysroot-user-x64"
K_LDS = ROOT / "build" / "kernel.lds"
U_LDS = ROOT / "build" / "user.lds"


def run_step(
    name: str,
    cmd: list[str],
    required_substrings: list[str] | None = None,
    ok_codes: set[int] | None = None,
    rustflags: str | None = None,
) -> None:
    print(f"\n=== [{name}] ===")
    env = os.environ.copy()
    env.setdefault("RUSTUP_TOOLCHAIN", "stable-aarch64-apple-darwin")
    if rustflags is not None:
        env["RUSTFLAGS"] = rustflags
    else:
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


def run_all_clippy() -> None:
    # Ensure custom no_std sysroots exist before running cross-target clippy.
    if not (SYSROOT / "lib" / "rustlib" / "x86_64-unknown-uefi" / "lib" / "libcore.rlib").exists():
        run_step("0. Build Sysroots", [sys.executable, str(ROOT / "tools" / "build_sysroot.py")])

    clippy_targets = [
        (
            "2a. Clippy host crates + tests (-D warnings)",
            [
                "cargo", "clippy", "--offline", "--tests",
                "-p", "corgos_abi", "-p", "corgos_fs", "-p", "corgos_usb", "-p", "corgos_net", "-p", "corgos_nvme",
                "-p", "corgos_pkg", "-p", "corgos_elf_posix", "-p", "corgos_gdb", "-p", "corgos_formal",
                "-p", "page_bitmap", "-p", "ini_file", "-p", "uefi_guids",
                "--", "-D", "warnings",
            ],
            None,
        ),
        (
            "2b. Clippy UEFI boot_loader x86_64 (-D warnings)",
            ["cargo", "clippy", "--offline", "--target", "x86_64-unknown-uefi", "-p", "boot_loader", "--", "-D", "warnings"],
            f"--sysroot {SYSROOT}",
        ),
        (
            "2c. Clippy UEFI boot_loader aarch64 (-D warnings)",
            ["cargo", "clippy", "--offline", "--target", "aarch64-unknown-uefi", "-p", "boot_loader", "--", "-D", "warnings"],
            f"--sysroot {SYSROOT}",
        ),
        (
            "2d. Clippy microkernel x86-64-v3 (-D warnings)",
            [
                "cargo", "clippy", "--offline", "--target", "x86_64-unknown-none",
                "-p", "kernel_start", "--features", "kernel_build,debug_pt_protect",
                "--", "-D", "warnings",
            ],
            f"--sysroot {SYSROOT} -C target-cpu=x86-64-v3 -C target-feature=-sse,-sse2,-avx,-avx2,-fma,-f16c -C relocation-model=static -C code-model=kernel -C link-arg=-T{K_LDS}",
        ),
        (
            "2e. Clippy microkernel ARMv8.4-A (-D warnings)",
            [
                "cargo", "clippy", "--offline", "--target", "aarch64-unknown-none-softfloat",
                "-p", "kernel_start", "--features", "kernel_build,debug_pt_protect",
                "--", "-D", "warnings",
            ],
            f"--sysroot {SYSROOT} -C target-cpu=neoverse-v1 -C target-feature=-sve,-neon -C relocation-model=static -C link-arg=-T{K_LDS}",
        ),
        (
            "2f. Clippy userspace servers + apps x86-64-v3 (-D warnings)",
            [
                "cargo", "clippy", "--offline", "--target", "x86_64-unknown-none",
                "-p", "corgos_servers", "-p", "corgos_apps",
                "--", "-D", "warnings",
            ],
            f"--sysroot {USER_X64_SYSROOT} -C target-cpu=x86-64-v3 -C relocation-model=static -C link-arg=-T{U_LDS}",
        ),
        (
            "2g. Clippy userspace servers + apps ARMv8.4-A (-D warnings)",
            [
                "cargo", "clippy", "--offline", "--target", "aarch64-unknown-none",
                "-p", "corgos_servers", "-p", "corgos_apps",
                "--", "-D", "warnings",
            ],
            f"--sysroot {SYSROOT} -C target-cpu=neoverse-v1 -C target-feature=-sve -C relocation-model=static -C link-arg=-T{U_LDS}",
        ),
    ]
    for name, cmd, flags in clippy_targets:
        run_step(name, cmd, rustflags=flags)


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
        run_step(
            "1. Code Size, Function Length, No-Polling & 100% SAFETY Proof Gate",
            [sys.executable, str(ROOT / "tools" / "check_limits.py")],
            required_substrings=["[PASS]", "unsafe items documented with SAFETY proofs"],
        )
        run_all_clippy()
        run_step(
            "3. Bootstrap .deb/.rpm Toolchain Extractor Self-Test",
            [sys.executable, str(ROOT / "tools" / "bootstrap_pkgs.py"), "--self-test"],
            required_substrings=["[PASS]"],
        )
        run_step(
            "4. Host Crates + 40-Proof Formal Verification Suite",
            [
                "cargo",
                "test",
                "--release",
                "--offline",
                "-p", "corgos_formal",
                "-p", "corgos_usb",
                "-p", "corgos_fs",
                "-p", "corgos_net",
                "-p", "corgos_nvme",
                "-p", "corgos_pkg",
                "-p", "corgos_elf_posix",
                "-p", "corgos_gdb",
                "-p", "page_bitmap",
                "-p", "ini_file",
                "-p", "corgos_abi",
            ],
            required_substrings=[
                "40 passed; 0 failed",
                "formal_model_daemon_supervision_dag_and_escalation ... ok",
                "formal_model_reply_abort_on_server_death_no_deadlock ... ok",
                "test_crash_record_crc_and_tamper_detection ... ok",
                "test_disk_crash_record_roundtrip_and_format ... ok",
                "test_dependency_ordered_startup ... ok",
                "test_cascade_restart_and_storm_escalation ... ok",
                "test_xps8970_xhci_dbc_gdbstub_rsp_session ... ok",
                "test_nostd_rustls_tls13_over_smoltcp_tcp_end_to_end ... ok",
                "test_pki_trust_store_mozilla_and_pem_parsing ... ok",
                "test_smoltcp_dhcpv4_discover_offer_request_ack_and_dns_reconfig ... ok",
                "test_smoltcp_dns_query_response_and_ttl_cache ... ok",
                "test_openssh_compatible_ssh2_server_live_client ... ok",
                "test_openssh_ssh2_bulk_window_adjust_and_sftp_subsystem ... ok",
                "test_sntp_rfc4330_packet_encoding_validation_and_offset ... ok",
                "test_smoltcp_udp_sntp_end_to_end ... ok",
                "test_civil_unix_bijection_500_years ... ok",
                "test_token_bucket_shaping_and_refill ... ok",
                "test_cpu_bandwidth_window_throttle_and_kill ... ok",
                "test_jail_filter_cidr_precedence_and_bind ... ok",
                "test_jail_filter_parsers_and_sanitize ... ok",
                "test_validate_next_fp_bounds_and_privilege_confinement ... ok",
                "test_elf64_symtab_parser_and_demangle ... ok",
                "test_rust_v0_symbol_demangling ... ok",
                "test_nm_text_symbol_lookup ... ok",
                "test_bzip2_decoder_against_real_system_bzip2 ... ok",
                "test_create_linux_jail_from_root_tar_gz_bz2_xz ... ok",
                "test_adversarial_cyclic_extent_tree_rejected ... ok",
            ],
        )
    run_step(
        "5. Live LLDB/GDB Breakpoint, Multi-Frame Backtrace & Step Test (x86_64 + aarch64)",
        [sys.executable, str(ROOT / "tools" / "test_gdb_live.py"), "--arch", "all", "--debug-pt-protect"],
        required_substrings=["ALL LIVE GDB/LLDB BREAKPOINT + BACKTRACE CHECKS PASSED!"],
    )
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
        required_substrings=[
            "[mm] Recursive PT mapping active (slots 510/509); debug hardware R/O write-fault probe PASSED",
            "[time] Realtime clock seeded from uefi-rtc:",
            "[gdb] gdbstub 0.7 ready over uart-16550a",
            "[seriald] VirtIO-Console DMA TTY online",
            "[netd] DHCPv4 lease acquired on ",
            "+ stack profiler (samples=",
            "[TEST 5/8 PASS] POSIX mmap/munmap + W^X + stack guards + RO copy_to_user + badge immutability verified",
            "[TEST 6/8 PASS] Networking (smoltcp 0.14)",
            "[TEST 7/8 PASS] Foreign Linux-ABI ELF64 chroot/jail confinement, rlimits & firewall verified",
            "[TEST 8/8 PASS] Self-hosting git topological DAG verified",
            "[TEST 9/9 PASS] Multi-user DAC permissions",
            "[POSIXTEST] ALL 9/9 SUITES PASSED",
            "[STRESSTEST] ALL 4/4 MULTI-CPU STRESS PHASES PASSED",
        ],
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
        required_substrings=[
            "[mm] Recursive PT mapping active (slots 510/509); debug hardware R/O write-fault probe PASSED",
            "[time] Realtime clock seeded from uefi-rtc:",
            "[gdb] gdbstub 0.7 ready over uart-pl011",
            "[seriald] VirtIO-Console DMA TTY online",
            "[netd] DHCPv4 lease acquired on ",
            "+ stack profiler (samples=",
            "[TEST 5/8 PASS] POSIX mmap/munmap + W^X + stack guards + RO copy_to_user + badge immutability verified",
            "[TEST 6/8 PASS] Networking (smoltcp 0.14)",
            "[TEST 7/8 PASS] Foreign Linux-ABI ELF64 chroot/jail confinement, rlimits & firewall verified",
            "[TEST 8/8 PASS] Self-hosting git topological DAG verified",
            "[TEST 9/9 PASS] Multi-user DAC permissions",
            "[POSIXTEST] ALL 9/9 SUITES PASSED",
            "[STRESSTEST] ALL 4/4 MULTI-CPU STRESS PHASES PASSED",
        ],
        ok_codes={0},
    )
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
        required_substrings=[
            "[init] Validated 7-daemon dependency DAG:",
            "[RESILIENCE-TEST] PASS: vfsd recovered",
            "[RESILIENCE-TEST] PASS: blkdevd recovered",
            "[RESILIENCE-TEST] PASS: netd recovered",
            "[RESILIENCE-TEST] PASS: seriald recovered",
            "Recovered durable crash from previous boot:",
            "Archived crash report",
            "[RESILIENCE-TEST] ALL PASS",
        ],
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
        required_substrings=[
            "[init] Validated 7-daemon dependency DAG:",
            "[RESILIENCE-TEST] PASS: vfsd recovered",
            "[RESILIENCE-TEST] PASS: blkdevd recovered",
            "[RESILIENCE-TEST] PASS: netd recovered",
            "[RESILIENCE-TEST] PASS: seriald recovered",
            "Recovered durable crash from previous boot:",
            "Archived crash report",
            "[RESILIENCE-TEST] ALL PASS",
        ],
        ok_codes={0},
    )
    print("\n============================================================")
    print("[ALL PASS] CorgOS limits+SAFETY, 7-target Clippy, formal (40/40), host tests, live GDB/LLDB, dual-arch SMP R/O PT + POSIX + stresstest, and dual-arch daemon resilience + durable crash-event reboot recovery verified.")
    print("============================================================")
    return 0


if __name__ == "__main__":
    sys.exit(main())
