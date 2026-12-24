#!/usr/bin/env python3
"""Benchmark 8 parallel ISO scp downloaders + 8 uploaders (16 concurrent streams) on KVM
while capturing live CorgOS `perf` counters and `perf profile` stack backtraces.

Runs QEMU + all 16 `scp -O` workers directly on `--kvm-host` (default `xps-8930.local`)
so results reflect CorgOS microkernel/network/storage throughput without LAN SSH tunnel overhead.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import shlex
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def recv_until_prompt(sock: socket.socket, timeout: float = 20.0) -> str:
    sock.settimeout(0.5)
    out = bytearray()
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            chunk = sock.recv(4096)
            if not chunk:
                break
            out.extend(chunk)
            tail = out[-256:]
            if (b"corgos:" in tail or b"corgos[tty1]:" in tail) and tail.rstrip().endswith(b"$"):
                break
        except socket.timeout:
            continue
    return out.decode("utf-8", errors="replace")


def send_con2_cmd(sock: socket.socket, cmd: str, timeout: float = 30.0) -> str:
    sock.sendall((cmd + "\n").encode("utf-8"))
    return recv_until_prompt(sock, timeout=timeout)


def main() -> int:
    ap = argparse.ArgumentParser(description="8x8 parallel ISO scp + live perf benchmark")
    ap.add_argument("-a", "--arch", choices=["x86_64", "aarch64"], default="x86_64")
    ap.add_argument("--kvm-host", default="xps-8930.local")
    ap.add_argument("--size-mib", type=int, default=16, help="Size of each ISO file in MiB")
    ap.add_argument("--streams", type=int, default=8, help="Downloaders AND uploaders each (8 = 16 total)")
    ap.add_argument("--mem", default="2048M")
    ap.add_argument("--disk-mib", type=int, default=1024)
    ap.add_argument("--ssh-port", type=int, default=2228)
    ap.add_argument("--console2-port", type=int, default=4448)
    ap.add_argument("--sample-sec", type=float, default=6.0, help="Profile sampling window during load")
    ap.add_argument("--timeout", type=int, default=180)
    ap.add_argument("--usb-net", action="store_true", help="Benchmark over qemu-xhci + usb-net (CDC-ECM)")
    ap.add_argument("--no-virtio-net", action="store_true", help="Omit virtio-net-pci")
    ap.add_argument("--usb-storage", type=Path, default=None, help="Attach a USB flash disk via qemu-xhci + usb-storage")
    ap.add_argument("--usb-rootfs", action="store_true", help="Mount rootfs over qemu-xhci + usb-storage (no virtio-blk)")
    ap.add_argument("--skip-build", action="store_true")
    args = ap.parse_args()

    with tempfile.TemporaryDirectory(prefix="corgos_scp_bench_") as td:
        tmp = Path(td)
        key_priv = tmp / "bench_ecdsa"
        key_pub = tmp / "bench_ecdsa.pub"
        subprocess.run(
            ["ssh-keygen", "-q", "-t", "ecdsa", "-b", "256", "-N", "", "-f", str(key_priv)],
            check=True,
        )
        os.chmod(key_priv, 0o600)

        # Build a deterministic pseudo-random payload of `size_mib` MiB (non-compressible)
        # and stage `/etc/ssh/authorized_keys` + `/bench/dl_0..N.iso` into the guest rootfs.
        stage = tmp / "rootfs"
        (stage / "etc" / "ssh").mkdir(parents=True)
        (stage / "bench").mkdir(parents=True)
        (stage / "etc" / "ssh" / "authorized_keys").write_text(
            key_pub.read_text(encoding="utf-8"), encoding="utf-8"
        )

        # Deterministic fast non-zero payload using SHA-256 counter blocks repeated in 1 MiB chunks.
        chunk_1m = bytearray()
        h = hashlib.sha256(b"corgos-bench-seed").digest()
        while len(chunk_1m) < 1024 * 1024:
            h = hashlib.sha256(h).digest()
            chunk_1m.extend(h)
        payload = bytes(chunk_1m) * args.size_mib
        payload_sha = hashlib.sha256(payload).hexdigest()

        for i in range(args.streams):
            (stage / "bench" / f"dl_{i}.iso").write_bytes(payload)

        # Copy key and one upload source file onto the remote KVM host and clear any stale QEMU.
        rdir = "/tmp/corgos-scp-bench"
        subprocess.run(
            [
                "ssh",
                "-o",
                "BatchMode=yes",
                args.kvm_host,
                f"pkill -f '[q]emu-system.*port={args.console2_port}' 2>/dev/null || true; rm -rf {rdir} && mkdir -p {rdir}",
            ],
            check=True,
        )
        up_local = tmp / "up_src.iso"
        up_local.write_bytes(payload)
        subprocess.run(
            ["scp", "-q", "-o", "BatchMode=yes", str(key_priv), str(up_local), f"{args.kvm_host}:{rdir}/"],
            check=True,
        )
        subprocess.run(
            ["ssh", "-o", "BatchMode=yes", args.kvm_host, f"chmod 600 {rdir}/bench_ecdsa"],
            check=True,
        )

        if not args.skip_build:
            subprocess.run(
                [sys.executable, str(ROOT / "run.py"), "-a", args.arch, "--build-only"],
                cwd=ROOT,
                check=True,
            )

        # Launch QEMU on KVM host via `run.py` with sshd started automatically on tty0
        # and interactive perf shell on tty1 (`--console2-port`).
        rc_cmd = "mkdir /etc/ssh; cat /linux/etc/ssh/authorized_keys > /etc/ssh/authorized_keys; mkdir /bench_up; sshd &"
        run_cmd = [
            sys.executable,
            str(ROOT / "run.py"),
            "-a",
            args.arch,
            "--kvm-host",
            args.kvm_host,
            "--mem",
            args.mem,
            "--disk-mib",
            str(args.disk_mib),
            "--timeout",
            str(args.timeout + 120),
            "--bootstrap-dir",
            str(stage),
            "--ssh-port",
            str(args.ssh_port),
            "--console2-port",
            str(args.console2_port),
            "--rc-cmd",
            rc_cmd,
        ]
        if args.usb_net:
            run_cmd.append("--usb-net")
        if args.no_virtio_net:
            run_cmd.append("--no-virtio-net")
        if args.usb_storage is not None:
            run_cmd += ["--usb-storage", str(args.usb_storage)]
        if args.usb_rootfs:
            run_cmd.append("--usb-rootfs")
        # Note: `run.py` rebuilds quickly when cached; launch in background and stream console0.
        qemu_log = tmp / "qemu.log"
        qemu_log_f = open(qemu_log, "wb")
        qemu_proc = subprocess.Popen(
            run_cmd,
            cwd=ROOT,
            stdin=subprocess.PIPE,
            stdout=qemu_log_f,
            stderr=subprocess.STDOUT,
        )

        try:
            # Wait for tty1 (`console2_port`) SSH tunnel + QEMU socket to come up and show shell prompt.
            t_wait = time.monotonic() + 90.0
            con2 = None
            while time.monotonic() < t_wait:
                if qemu_proc.poll() is not None:
                    raise RuntimeError(f"QEMU exited prematurely:\n{qemu_log.read_text(errors='replace')[-2000:]}")
                try:
                    s = socket.create_connection(("127.0.0.1", args.console2_port), timeout=2.0)
                    s.settimeout(1.0)
                    # Probe whether tty1 shell is live by sending a newline and looking for prompt.
                    s.sendall(b"\n")
                    banner = recv_until_prompt(s, timeout=4.0)
                    if "corgos[" in banner or "corgos:" in banner:
                        con2 = s
                        break
                    s.close()
                except OSError:
                    time.sleep(0.5)
            if con2 is None:
                raise RuntimeError("Timed out waiting for tty1 shell prompt")

            # Wait until `sshd` is listening on port 22 (verified via `netstat -l`).
            sshd_ready = False
            while time.monotonic() < t_wait:
                ns = send_con2_cmd(con2, "netstat -l", timeout=10.0)
                if ":22 " in ns and "LISTEN" in ns:
                    sshd_ready = True
                    break
                time.sleep(0.5)
            if not sshd_ready:
                raise RuntimeError("Timed out waiting for sshd LISTEN on port 22")

            perf_before = send_con2_cmd(con2, "perf")
            iostat_before = send_con2_cmd(con2, "iostat")

            # Launch `streams` downloaders + `streams` uploaders concurrently ON the KVM host
            # so there is zero macOS<->xps network latency in the measurement.
            n = args.streams
            remote_script = f"""
set -u
KEY={rdir}/bench_ecdsa
PORT={args.ssh_port}
OPTS="-O -i $KEY -P $PORT -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o BatchMode=yes -o ConnectTimeout=15"
T0=$(date +%s%N)
PIDS=""
for i in $(seq 0 {n - 1}); do
  (
    ts0=$(date +%s%N)
    scp $OPTS root@127.0.0.1:/linux/bench/dl_$i.iso {rdir}/got_$i.iso >/dev/null 2>{rdir}/dl_$i.err
    rc=$?
    ts1=$(date +%s%N)
    echo "DL $i rc=$rc ms=$(( (ts1 - ts0) / 1000000 ))" > {rdir}/dl_$i.res
  ) &
  PIDS="$PIDS $!"
done
for i in $(seq 0 {n - 1}); do
  (
    ts0=$(date +%s%N)
    scp $OPTS {rdir}/up_src.iso root@127.0.0.1:/bench_up/up_$i.iso >/dev/null 2>{rdir}/up_$i.err
    rc=$?
    ts1=$(date +%s%N)
    echo "UP $i rc=$rc ms=$(( (ts1 - ts0) / 1000000 ))" > {rdir}/up_$i.res
  ) &
  PIDS="$PIDS $!"
done
for p in $PIDS; do wait $p; done
T1=$(date +%s%N)
echo "WALL_MS=$(( (T1 - T0) / 1000000 ))"
cat {rdir}/dl_*.res {rdir}/up_*.res
for i in $(seq 0 {n - 1}); do
  if [ -f {rdir}/got_$i.iso ]; then
    sha256sum {rdir}/got_$i.iso
  fi
done
"""
            scp_proc = subprocess.Popen(
                ["ssh", "-o", "BatchMode=yes", args.kvm_host, "bash", "-s"],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            assert scp_proc.stdin is not None
            scp_proc.stdin.write(remote_script)
            scp_proc.stdin.close()

            # Let the 16 streams ramp up for 1.5 s, then capture a live `perf stacks` window.
            time.sleep(1.5)
            secs = max(2, int(args.sample_sec))
            prof_report = send_con2_cmd(
                con2,
                f"perf stacks {secs} --hz 500 --top 12",
                timeout=secs + 45.0,
            )
            perf_mid = send_con2_cmd(con2, "perf", timeout=20.0)
            netstat_mid = send_con2_cmd(con2, "netstat -a", timeout=20.0)
            ps_mid = send_con2_cmd(con2, "ps", timeout=20.0)

            try:
                stdout_scp, stderr_scp = scp_proc.communicate(timeout=args.timeout)
            except subprocess.TimeoutExpired:
                scp_proc.kill()
                stdout_scp, stderr_scp = scp_proc.communicate()
                print("[BENCH] WARNING: scp batch hit timeout")

            perf_after = send_con2_cmd(con2, "perf")
            iostat_after = send_con2_cmd(con2, "iostat")

            # Shut down via tty1
            con2.sendall(b"poweroff\n")
            con2.close()
            try:
                qemu_proc.wait(timeout=15)
            except subprocess.TimeoutExpired:
                qemu_proc.kill()

            print("================ BENCHMARK RESULTS ================")
            print(f"Expected payload SHA-256 ({args.size_mib} MiB each, {n} DL + {n} UL = {2*n*args.size_mib} MiB): {payload_sha}")
            print(stdout_scp)
            if stderr_scp.strip():
                print("STDERR:", stderr_scp)

            # Compute aggregate throughput
            wall_ms = 0
            dl_ok = 0
            ul_ok = 0
            dl_ms = []
            ul_ms = []
            sha_ok = 0
            for ln in stdout_scp.splitlines():
                if ln.startswith("WALL_MS="):
                    wall_ms = int(ln.split("=", 1)[1])
                elif ln.startswith("DL "):
                    parts = dict(p.split("=") for p in ln.split()[2:])
                    if parts.get("rc") == "0":
                        dl_ok += 1
                        dl_ms.append(int(parts["ms"]))
                elif ln.startswith("UP "):
                    parts = dict(p.split("=") for p in ln.split()[2:])
                    if parts.get("rc") == "0":
                        ul_ok += 1
                        ul_ms.append(int(parts["ms"]))
                elif payload_sha in ln:
                    sha_ok += 1

            total_mib = (dl_ok + ul_ok) * args.size_mib
            agg_mibs = (total_mib * 1000.0 / wall_ms) if wall_ms > 0 else 0.0
            print(f"SUMMARY: dl_ok={dl_ok}/{n} ul_ok={ul_ok}/{n} sha_ok={sha_ok}/{n} wall={wall_ms/1000:.2f}s aggregate={agg_mibs:.2f} MiB/s")
            if dl_ms:
                print(f"  DL latency ms: min={min(dl_ms)} avg={sum(dl_ms)//len(dl_ms)} max={max(dl_ms)}")
            if ul_ms:
                print(f"  UL latency ms: min={min(ul_ms)} avg={sum(ul_ms)//len(ul_ms)} max={max(ul_ms)}")

            print("\n================ PERF PROFILE (LIVE DURING 16x SCP) ================")
            print(prof_report.strip())
            print("\n================ PERF COUNTERS (BEFORE -> MID -> AFTER) ================")
            print("--- BEFORE ---\n" + perf_before.strip())
            print("--- MID ---\n" + perf_mid.strip())
            print("--- AFTER ---\n" + perf_after.strip())
            print("\n================ NETSTAT MID ================")
            print(netstat_mid.strip())
            print("\n================ PS MID ================")
            print(ps_mid.strip())
            print("\n================ IOSTAT AFTER ================")
            print(iostat_after.strip())
            return 0 if (dl_ok == n and ul_ok == n and sha_ok == n) else 1
        finally:
            if qemu_proc.poll() is None:
                qemu_proc.kill()
            subprocess.run(
                [
                    "ssh",
                    "-o",
                    "BatchMode=yes",
                    args.kvm_host,
                    f"pkill -f '[q]emu-system.*port={args.console2_port}' 2>/dev/null || true",
                ],
                check=False,
            )
            qemu_log_f.close()


if __name__ == "__main__":
    sys.exit(main())
