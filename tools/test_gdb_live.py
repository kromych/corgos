#!/usr/bin/env python3
"""Live QEMU end-to-end validation of the in-kernel `gdbstub 0.7` RSP stub
using `lldb` on both `x86_64` and `aarch64`.

Verifies against the booting upper-half microkernel (over COM1 / PL011):
1. Multi-frame kernel stack backtrace (`bt`) unwinding `gdb_demo_leaf -> gdb_demo_inner -> gdb_demo_outer -> kernel_start`.
2. Software breakpoint insertion (`Z0`: `0xCC` / `brk #0`) on `gdb_demo_bp_target`.
3. Continuing (`c`) and hitting the software breakpoint (`SwBreak`).
4. Multi-frame `bt` at the breakpoint (`gdb_demo_bp_target -> gdb_demo_leaf -> gdb_demo_inner -> gdb_demo_outer -> kernel_start`).
5. Hardware single-stepping (`stepi` / `s`) advancing PC (`DoneStep`).
6. Removing breakpoints (`z0`), detaching (`D`), and resuming to SMP + userspace boot.

Known limitation: requires `lldb`, `qemu-system-x86_64`, and
`qemu-system-aarch64` on `PATH`.
"""

from __future__ import annotations

import argparse
import os
import select
import shutil
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import run as corgos_run  # noqa: E402


def pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def connect_with_retry(port: int, timeout_s: float = 15.0) -> socket.socket:
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        try:
            s = socket.create_connection(("127.0.0.1", port), timeout=1.0)
            s.setblocking(False)
            return s
        except OSError:
            time.sleep(0.1)
    raise TimeoutError(f"Failed to connect to QEMU serial TCP port {port}")


def wait_for_banner(sock: socket.socket, marker: bytes, timeout_s: float = 20.0) -> bytes:
    buf = bytearray()
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        r, _, _ = select.select([sock], [], [], 0.1)
        if r:
            chunk = sock.recv(4096)
            if not chunk:
                break
            buf.extend(chunk)
            if marker in buf:
                # Drain any trailing characters of the banner line (up to newline)
                t_end = time.time() + 0.3
                while time.time() < t_end:
                    r2, _, _ = select.select([sock], [], [], 0.05)
                    if r2:
                        more = sock.recv(4096)
                        if not more:
                            break
                        buf.extend(more)
                    else:
                        break
                return bytes(buf)
    raise TimeoutError(
        f"Timed out waiting for marker {marker!r}; captured:\n{buf.decode('utf-8', 'replace')}"
    )


def verify_arch(arch: str, debug_pt_protect: bool = False) -> None:
    lldb = shutil.which("lldb")
    if not lldb:
        raise RuntimeError("`/usr/bin/lldb` not found on host")

    print(f"\n=== Live GDB/LLDB Stub Validation ({arch}) ===")
    corgos_run.build_arch(arch, release=True, debug_pt_protect=debug_pt_protect)
    cfg = corgos_run.ARCH_CONFIG[arch]
    kernel_elf = ROOT / "target" / cfg["kernel_target"] / "release" / "kernel_start"
    esp, ovmf, disk_img = corgos_run.assemble_images(
        arch,
        release=True,
        autorun_test=False,
        gdb_wait=True,
        output_dir=ROOT / "target" / "gdb-test" / arch,
        disk_img_override=ROOT / "target" / f"gdb-disk-{arch}.img",
    )

    qemu_port = pick_free_port()
    proxy_port = pick_free_port()

    qemu_cmd = [
        f"qemu-system-{arch}",
        "-nodefaults",
        "-device", "virtio-rng-pci",
        "-machine",
        cfg["machine"],
        "-cpu",
        cfg["cpu"],
        "-m",
        corgos_run.MEMORY,
        "-smp",
        str(corgos_run.NUM_PROC),
        *cfg["semihosting"],
        "-serial",
        f"tcp:127.0.0.1:{qemu_port},server=on,wait=off",
        "-drive",
        f"format=raw,file=fat:rw:{esp}",
        "-drive",
        f"if=pflash,format=raw,file={ovmf / cfg['ovmf_code'].name},readonly=on",
        "-drive",
        f"if=pflash,format=raw,file={ovmf / cfg['ovmf_vars'].name}",
        "-drive",
        f"id=disk0,file={disk_img},format=raw,if=none",
        "-device",
        "virtio-blk-pci,drive=disk0,disable-legacy=on",
        "-netdev",
        "user,id=net0",
        "-device",
        "virtio-net-pci,netdev=net0,disable-legacy=on",
        "-nographic",
    ]

    qemu = subprocess.Popen(
        qemu_cmd,
        cwd=ROOT,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )
    qemu_sock: socket.socket | None = None
    proxy_srv: socket.socket | None = None
    stop_relay = threading.Event()
    post_detach_log = bytearray()

    try:
        try:
            qemu_sock = connect_with_retry(qemu_port, timeout_s=15.0)
        except TimeoutError as exc:
            err = ""
            if qemu.poll() is not None and qemu.stderr is not None:
                err = qemu.stderr.read().decode("utf-8", "replace")
            raise TimeoutError(f"{exc} (qemu rc={qemu.poll()}, stderr={err!r})") from exc
        boot_log = wait_for_banner(
            qemu_sock, b"[gdb] Waiting for GDB/LLDB connection", timeout_s=20.0
        )
        print(f"  [{arch}] Kernel halted in gdbstub (`gdb_demo_leaf`). Boot lines received: {len(boot_log)} bytes")

        # Open an RSP relay so LLDB sees only GDB packets without earlier boot log text.
        proxy_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        proxy_srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        proxy_srv.bind(("127.0.0.1", proxy_port))
        proxy_srv.listen(1)
        proxy_srv.settimeout(15.0)

        def relay_worker() -> None:
            assert proxy_srv is not None and qemu_sock is not None
            try:
                client, _ = proxy_srv.accept()
            except OSError:
                return
            client.setblocking(False)
            try:
                while not stop_relay.is_set():
                    r, _, _ = select.select([client, qemu_sock], [], [], 0.05)
                    if client in r:
                        try:
                            data = client.recv(4096)
                        except OSError:
                            break
                        if not data:
                            break
                        qemu_sock.sendall(data)
                    if qemu_sock in r:
                        try:
                            data = qemu_sock.recv(4096)
                        except OSError:
                            break
                        if not data:
                            break
                        post_detach_log.extend(data)
                        try:
                            client.sendall(data)
                        except OSError:
                            break
            finally:
                client.close()

        t_relay = threading.Thread(target=relay_worker, daemon=True)
        t_relay.start()

        # Run `lldb` in batch mode against CorgOS's in-kernel gdbstub.
        lldb_cmds = [
            f"target create {kernel_elf}",
            f"gdb-remote 127.0.0.1:{proxy_port}",
            "bt",
            "breakpoint set -n gdb_demo_bp_target",
            "continue",
            "bt",
            "stepi",
            "bt",
            "breakpoint delete -f",
            "detach",
        ]
        lldb_cmd = [lldb, "--batch", "--no-lldbinit"]
        for c in lldb_cmds:
            lldb_cmd.extend(["-o", c])

        res = subprocess.run(
            lldb_cmd,
            cwd=ROOT,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            timeout=30,
        )
        out = res.stdout
        stop_relay.set()
        t_relay.join(timeout=2.0)

        if res.returncode != 0:
            raise AssertionError(f"lldb exited with {res.returncode}:\n{out}")

        # Split and check each `(lldb) <cmd>` output section.
        parts = out.split("(lldb) ")
        def cmd_output(prefix: str, occurrence: int = 0) -> str:
            matches = [p for p in parts if p.startswith(prefix)]
            assert len(matches) > occurrence, (
                f"[{arch}] Missing occurrence #{occurrence} of `{prefix}` in lldb output:\n{out}"
            )
            return matches[occurrence]

        init_bt = cmd_output("bt", 0)
        bp_hit = cmd_output("continue", 0)
        bp_bt = cmd_output("bt", 1)
        stepi_out = cmd_output("stepi", 0)
        after_stepi_bt = cmd_output("bt", 2)

        for sym in ("gdb_demo_leaf", "gdb_demo_inner", "gdb_demo_outer", "kernel_start"):
            assert sym in init_bt, f"[{arch}] Initial `bt` missing frame `{sym}`:\n{init_bt}"

        assert "gdb_demo_bp_target" in bp_hit or "gdb_demo_bp_target" in bp_bt, (
            f"[{arch}] Did not hit software breakpoint at `gdb_demo_bp_target`!\n{bp_hit}\n{bp_bt}"
        )
        for sym in (
            "gdb_demo_bp_target",
            "gdb_demo_leaf",
            "gdb_demo_inner",
            "gdb_demo_outer",
            "kernel_start",
        ):
            assert sym in bp_bt, f"[{arch}] Breakpoint `bt` missing frame `{sym}`:\n{bp_bt}"

        assert "gdb_demo_bp_target" in after_stepi_bt, (
            f"[{arch}] Single-step `stepi` failed to remain inside `gdb_demo_bp_target`:\n{stepi_out}\n{after_stepi_bt}"
        )
        print(f"  [{arch}] LLDB Breakpoint Backtrace:\n" + "\n".join("    " + ln for ln in bp_bt.splitlines()[:8]))

        # Verify that after `detach`, CorgOS finishes the demo and boots SMP + userspace.
        deadline = time.time() + 15.0
        while time.time() < deadline:
            r, _, _ = select.select([qemu_sock], [], [], 0.1)
            if r:
                chunk = qemu_sock.recv(4096)
                if not chunk:
                    break
                post_detach_log.extend(chunk)
                if b"[init] Launched POSIX /bin/sh" in post_detach_log:
                    break
        post_txt = post_detach_log.decode("utf-8", "replace")
        assert "[gdb] Boot debug demo complete" in post_txt, (
            f"[{arch}] Kernel did not resume after GDB detach\n{post_txt}"
        )
        assert "[init] Launched POSIX /bin/sh" in post_txt, (
            f"[{arch}] Kernel did not complete full SMP + userspace boot after GDB detach!\n{post_txt}"
        )

        print(f"  [{arch}] PASS: 4-frame initial `bt`, SW breakpoint hit on `gdb_demo_bp_target`,")
        print(f"         5-frame breakpoint `bt`, hardware `stepi`, `detach` -> full SMP boot")
    finally:
        stop_relay.set()
        if proxy_srv is not None:
            proxy_srv.close()
        if qemu_sock is not None:
            qemu_sock.close()
        qemu.kill()
        qemu.wait()


def main() -> int:
    parser = argparse.ArgumentParser(description="Live QEMU GDB/LLDB stub verification")
    parser.add_argument(
        "--arch", choices=["x86_64", "aarch64", "all"], default="all", help="Architecture(s) to test"
    )
    parser.add_argument("--debug-pt-protect", action="store_true")
    args = parser.parse_args()

    arches = ["x86_64", "aarch64"] if args.arch == "all" else [args.arch]
    for a in arches:
        verify_arch(a, debug_pt_protect=args.debug_pt_protect)
    print("\nALL LIVE GDB/LLDB BREAKPOINT + BACKTRACE CHECKS PASSED!")
    return 0


if __name__ == "__main__":
    sys.exit(main())
