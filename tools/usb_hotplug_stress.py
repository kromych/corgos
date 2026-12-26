#!/usr/bin/env python3
"""Live QEMU xHCI USB hotplug/unplug stress test at varied intervals.

Boots CorgOS under QEMU with `-device qemu-xhci,id=xhci` and a QMP control socket,
then dynamically attaches and detaches USB Mass Storage, USB HID keyboard, USB HID
mouse, and USB Hub + downstream storage devices across intervals from 20 ms
up to 1 s. Checks enumeration, raw reads, writeback, stale descriptors and mounts,
and DMA reclamation after replug.
"""

from __future__ import annotations

import json
import os
import re
import select
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import run as corgos_run  # noqa: E402


class QmpClient:
    def __init__(self, sock: socket.socket) -> None:
        self.sock = sock
        self.sock.settimeout(10.0)
        self.buf = b""
        greeting = self._read_msg()
        assert "QMP" in greeting, f"unexpected QMP greeting: {greeting}"
        self.cmd("qmp_capabilities")

    def _read_msg(self) -> dict:
        while b"\n" not in self.buf:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise EOFError("QMP closed")
            self.buf += chunk
        line, self.buf = self.buf.split(b"\n", 1)
        return json.loads(line.decode("utf-8"))

    def cmd(self, execute: str, arguments: dict | None = None) -> dict:
        payload: dict = {"execute": execute}
        if arguments is not None:
            payload["arguments"] = arguments
        self.sock.sendall((json.dumps(payload) + "\n").encode("utf-8"))
        while True:
            msg = self._read_msg()
            if "return" in msg or "error" in msg:
                return msg


class SerialSession:
    def __init__(self, proc: subprocess.Popen[bytes]) -> None:
        self.proc = proc

    def pump(self, timeout: float = 0.05) -> str:
        assert self.proc.stdout is not None
        fd = self.proc.stdout.fileno()
        r, _, _ = select.select([fd], [], [], timeout)
        if not r:
            return ""
        data = os.read(fd, 8192)
        if not data:
            return ""
        return data.decode("utf-8", errors="replace")

    def wait_for(self, needle: str, timeout: float = 20.0) -> str:
        end = time.monotonic() + timeout
        out = []
        while time.monotonic() < end:
            chunk = self.pump(0.1)
            if chunk:
                out.append(chunk)
                if needle in "".join(out):
                    return "".join(out)
            if self.proc.poll() is not None:
                break
        raise TimeoutError(f"timed out waiting for {needle!r}; tail={''.join(out)[-400:]!r}")

    def run_cmd(self, cmd: str, marker: str, timeout: float = 20.0) -> str:
        assert self.proc.stdin is not None
        self.proc.stdin.write(f"{cmd}; echo; echo {marker}\n".encode("utf-8"))
        self.proc.stdin.flush()
        # Command echo can occur twice. Require the separate output line.
        return self.wait_for(f"\n{marker}\r\n", timeout)


def make_usb_disk(path: Path, tag: bytes, mib: int = 2) -> None:
    data = bytearray(mib * 1024 * 1024)
    data[0:len(tag)] = tag
    data[512:512 + len(tag)] = tag
    path.write_bytes(data)


def main() -> int:
    arch = "x86_64"
    print("[usb-stress] Building x86_64 CorgOS image...")
    corgos_run.build_arch(arch, release=True)
    with tempfile.TemporaryDirectory(prefix="corgos_usb_stress_") as tmp:
        tmp_dir = Path(tmp)
        esp, ovmf, disk_img = corgos_run.assemble_images(
            arch,
            release=True,
            autorun_test=False,
            rc_cmd="echo USB_STRESS_READY",
            output_dir=tmp_dir,
        )
        usb_a = tmp_dir / "usb_a.img"
        usb_b = tmp_dir / "usb_b.img"
        make_usb_disk(usb_a, b"CORGOS-USB-DISK-A-MARKER")
        make_usb_disk(usb_b, b"CORGOS-USB-DISK-B-MARKER", mib=4)

        source = tmp_dir / "source"
        source.mkdir()
        (source / "proof").write_text("CORGOS-USB-FS-PROOF\n")
        usb_c = tmp_dir / "usb_c.img"
        corgos_run.mkext2.build_ext2_image(source, usb_c, size_mib=4)

        cfg = corgos_run.ARCH_CONFIG[arch]
        # Inherit one end of a private socket pair. No filesystem socket or bind needed.
        control, guest = socket.socketpair()
        qemu_cmd = [
            f"qemu-system-{arch}",
            "-nodefaults",
            "-device", "virtio-rng-pci",
            "-machine",
            cfg["machine"],
            "-cpu",
            cfg["cpu"],
            "-smp",
            "2",
            "-m",
            "512M",
            "-drive",
            f"if=pflash,format=raw,readonly=on,file={ovmf / cfg['ovmf_code'].name}",
            "-drive",
            f"if=pflash,format=raw,file={ovmf / cfg['ovmf_vars'].name}",
            "-drive",
            f"format=raw,file=fat:rw:{esp}",
            "-drive",
            f"id=blk0,if=none,format=raw,file={disk_img}",
            "-device",
            "virtio-blk-pci,drive=blk0,disable-legacy=on",
            "-device",
            "qemu-xhci,id=xhci",
            "-blockdev",
            f"driver=raw,node-name=usba,file.driver=file,file.filename={usb_a}",
            "-blockdev",
            f"driver=raw,node-name=usbb,file.driver=file,file.filename={usb_b}",
            "-blockdev",
            f"driver=raw,node-name=usbc,file.driver=file,file.filename={usb_c}",
            "-serial",
            "stdio",
            "-chardev",
            f"socket,id=qmp,fd={guest.fileno()}",
            "-mon",
            "chardev=qmp,mode=control",
            "-nographic",
            *cfg["semihosting"],
        ]

        with guest:
            proc = subprocess.Popen(
                qemu_cmd,
                pass_fds=(guest.fileno(),),
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
            )
        try:
            qmp = QmpClient(control)
            sess = SerialSession(proc)
            boot = sess.wait_for("login: ", timeout=30.0)
            assert "USB_STRESS_READY" in boot
            assert proc.stdin is not None
            proc.stdin.write(b"root\n")
            proc.stdin.flush()
            sess.wait_for("Password: ")
            proc.stdin.write(b"corgos\n")
            proc.stdin.flush()
            sess.wait_for("corgos:/# ")

            # Measure the empty controller before exercising simultaneous devices.
            assert "error" not in qmp.cmd(
                "device_add", {"driver": "usb-storage", "id": "baseline", "drive": "usba", "bus": "xhci.0"}
            )
            time.sleep(0.5)
            assert "usb0" in sess.run_cmd("lsblk", "BASE_UP")
            assert "error" not in qmp.cmd("device_del", {"id": "baseline"})
            time.sleep(0.3)
            initial = re.findall(r"reclaimed .*?dma_pages=(\d+)/", sess.run_cmd("dmesg", "BASE_DOWN"))
            assert initial, "missing initial DMA usage"

            # Cycle schedule: varied intervals (ultra-fast 20ms bounce, 50ms, 100ms, 250ms, 500ms, 1.0s).
            intervals = [
                0.02, 0.05, 0.15, 0.02, 0.40, 0.10, 0.80, 0.05,
                0.25, 0.02, 0.50, 0.10, 0.30, 0.05, 0.60, 0.02,
                0.20, 1.00, 0.05, 0.35,
            ]
            print(f"[usb-stress] Running {len(intervals)} varied-interval plug/unplug cycles...")
            for idx, delay in enumerate(intervals):
                dev_id = f"stg_{idx}"
                kbd_id = f"kbd_{idx}"
                ms_id = f"ms_{idx}"
                drv = "usba" if (idx % 2 == 0) else "usbb"
                r1 = qmp.cmd(
                    "device_add",
                    {"driver": "usb-storage", "id": dev_id, "drive": drv, "bus": "xhci.0"},
                )
                assert "error" not in r1, f"device_add storage failed: {r1}"
                if idx % 3 == 0:
                    r2 = qmp.cmd("device_add", {"driver": "usb-kbd", "id": kbd_id, "bus": "xhci.0"})
                    assert "error" not in r2, f"device_add kbd failed: {r2}"
                if idx % 4 == 1:
                    r2m = qmp.cmd("device_add", {"driver": "usb-mouse", "id": ms_id, "bus": "xhci.0"})
                    assert "error" not in r2m, f"device_add mouse failed: {r2m}"

                time.sleep(delay)
                # On medium/slow intervals, verify live enumeration + block read before unplugging.
                if delay >= 0.25:
                    out = sess.run_cmd("lsusb; lsblk", f"CHECK_{idx}")
                    assert "usb0" in out or "Mass Storage" in out, (
                        f"cycle {idx}: expected USB device in lsusb/lsblk, got:\n{out}"
                    )

                r3 = qmp.cmd("device_del", {"id": dev_id})
                assert "error" not in r3, f"device_del storage failed: {r3}"
                if idx % 3 == 0:
                    r4 = qmp.cmd("device_del", {"id": kbd_id})
                    assert "error" not in r4, f"device_del kbd failed: {r4}"
                if idx % 4 == 1:
                    r4m = qmp.cmd("device_del", {"id": ms_id})
                    assert "error" not in r4m, f"device_del mouse failed: {r4m}"
                time.sleep(delay)

            # Verify slot-index stability: attach two USB drives simultaneously, unplug usb0,
            # ensure usb1 remains readable at /dev/usb1 without shifting!
            print("[usb-stress] Testing dual-drive slot stability (unplug usb0 while usb1 stays active)...")
            assert "error" not in qmp.cmd(
                "device_add", {"driver": "usb-storage", "id": "dual_a", "drive": "usba", "bus": "xhci.0"}
            )
            time.sleep(0.4)
            assert "error" not in qmp.cmd(
                "device_add", {"driver": "usb-storage", "id": "dual_b", "drive": "usbb", "bus": "xhci.0"}
            )
            time.sleep(0.4)
            dual_up = sess.run_cmd("lsblk", "DUAL_UP")
            assert "usb0" in dual_up and "usb1" in dual_up, f"expected usb0+usb1:\n{dual_up}"
            before_raw = usb_a.read_bytes()
            # Hold a raw writer open while the slot is unplugged, reused and opened anew.
            opened = sess.run_cmd("sh -c 'sleep 3; echo STALE' | dd of=/dev/usb0 bs=6 count=1 & sleep 0.1", "RAW_OPEN")
            assert "error" not in qmp.cmd("device_del", {"id": "dual_a"})
            time.sleep(0.4)
            dual_mid = sess.run_cmd(
                "lsblk; dd if=/dev/usb1 of=/tmp/u1 bs=512 count=1; cat /tmp/u1", "DUAL_MID"
            )
            assert re.search(r"(?m)^usb1 +disk +usb +4\.0M", dual_mid), f"missing usb1 listing:\n{dual_mid}"
            assert "CORGOS-USB-DISK-B-MARKER" in dual_mid, f"usb1 failed after usb0 unplug:\n{dual_mid}"
            assert "error" not in qmp.cmd(
                "device_add", {"driver": "usb-storage", "id": "raw_again", "drive": "usba", "bus": "xhci.0"}
            )
            time.sleep(0.5)
            raw = sess.run_cmd("dd if=/dev/usb0 of=/tmp/u0 bs=512 count=1; cat /tmp/u0; wait", "RAW_AGAIN")
            assert "CORGOS-USB-DISK-A-MARKER" in raw, f"fresh descriptor failed:\n{raw}"
            transcript = opened + dual_mid + raw
            assert "dd: write error (-19)" in raw, f"stale raw writer was not rejected:\n{transcript}"
            assert usb_a.read_bytes() == before_raw, "stale descriptor modified the reattached disk"
            assert "error" not in qmp.cmd("device_del", {"id": "raw_again"})
            assert "error" not in qmp.cmd("device_del", {"id": "dual_b"})
            time.sleep(0.4)

            # Keep a mounted filesystem across an unplug, then attempt writeback on the reused slot.
            print("[usb-stress] Testing stale USB mount after same-size disk replacement...")
            assert "error" not in qmp.cmd(
                "device_add", {"driver": "usb-storage", "id": "mounted", "drive": "usbc", "bus": "xhci.0"}
            )
            time.sleep(0.5)
            mounted = sess.run_cmd("mount /dev/usb0 /mnt; cat /mnt/proof", "MOUNTED")
            assert "CORGOS-USB-FS-PROOF" in mounted, f"USB mount/read failed:\n{mounted}"
            # Redirection keeps a descriptor on this mount alive until umount exits.
            busy = sess.run_cmd("umount /mnt/. </mnt/proof", "BUSY")
            assert "failed to unmount '/mnt/.' (err=-16)" in busy, f"expected EBUSY:\n{busy}"
            again = sess.run_cmd("umount /mnt; mount /dev/usb0 /mnt; cat /mnt/proof", "REMOUNT")
            assert "failed" not in again and "CORGOS-USB-FS-PROOF" in again, again
            live = sess.run_cmd("echo saved >/mnt/proof; sync; cat /mnt/proof", "LIVE_WRITE")
            assert re.search(r"(?m)^saved\r?$", live), f"USB write/read failed:\n{live}"
            assert b"saved\n" in usb_c.read_bytes(), "sync did not persist the live write"
            assert "error" not in qmp.cmd("device_del", {"id": "mounted"})
            time.sleep(0.5)
            before = usb_b.read_bytes()
            assert "error" not in qmp.cmd(
                "device_add", {"driver": "usb-storage", "id": "replacement", "drive": "usbb", "bus": "xhci.0"}
            )
            time.sleep(0.5)
            stale = sess.run_cmd("lsblk; echo DIRTY >/mnt/proof; umount /mnt", "STALE")
            assert re.search(r"(?m)^usb0 +disk +usb +4\.0M", stale), stale
            assert "cannot open '/mnt/proof' for write" in stale or "failed to unmount" in stale, (
                f"stale mount accepted a write:\n{stale}"
            )
            assert usb_b.read_bytes() == before, "stale writeback modified the replacement disk"
            assert "error" not in qmp.cmd("device_del", {"id": "replacement"})
            time.sleep(0.5)

            # Hub + downstream storage attach and whole-hub unplug!
            print("[usb-stress] Testing external usb-hub + downstream usb-storage hotplug/unplug...")
            r_hub = qmp.cmd(
                "device_add",
                {"driver": "usb-hub", "id": "hub0", "bus": "xhci.0", "port": "1"},
            )
            assert "error" not in r_hub, f"device_add hub failed: {r_hub}"
            time.sleep(0.5)
            r_hstg = qmp.cmd(
                "device_add",
                {
                    "driver": "usb-storage",
                    "id": "hub_stg",
                    "drive": "usba",
                    "bus": "xhci.0",
                    "port": "1.1",
                },
            )
            assert "error" not in r_hstg, f"device_add hub downstream storage failed: {r_hstg}"
            time.sleep(0.6)
            hub_out = sess.run_cmd("lsusb; lsblk", "HUB_UP")
            assert "usb0" in hub_out, f"hub downstream storage not visible in lsblk:\n{hub_out}"
            # Unplug whole hub directly while downstream storage is still attached.
            assert "error" not in qmp.cmd("device_del", {"id": "hub0"})
            time.sleep(0.5)
            hub_down = sess.run_cmd("lsusb; lsblk", "HUB_DOWN")
            assert "usb0" not in hub_down, f"stale /dev/usb0 survived hub unplug:\n{hub_down}"

            # Mid-I/O unplug: start a 2 MiB read from /dev/usb0 and yank the device mid-transfer.
            print("[usb-stress] Testing mid-transfer unplug recovery...")
            assert "error" not in qmp.cmd(
                "device_add", {"driver": "usb-storage", "id": "mid_stg", "drive": "usba", "bus": "xhci.0"}
            )
            time.sleep(0.5)
            assert proc.stdin is not None
            proc.stdin.write(b"dd if=/dev/usb0 of=/tmp/mid_read bs=65536 count=32; echo MID_DONE\n")
            proc.stdin.flush()
            time.sleep(0.03)
            assert "error" not in qmp.cmd("device_del", {"id": "mid_stg"})
            sess.wait_for("\nMID_DONE\r\n", timeout=15.0)
            time.sleep(0.3)

            # Final steady attach + verify real data integrity read via `dd` + inspect `dmesg` DMA count.
            print("[usb-stress] Final attach + block data integrity & DMA leak check...")
            assert "error" not in qmp.cmd(
                "device_add",
                {"driver": "usb-storage", "id": "final_stg", "drive": "usbb", "bus": "xhci.0"},
            )
            assert "error" not in qmp.cmd("device_add", {"driver": "usb-mouse", "id": "final_ms", "bus": "xhci.0"})
            time.sleep(0.5)
            final_out = sess.run_cmd(
                "lsusb; lsblk; dd if=/dev/usb0 of=/tmp/usb_hdr bs=512 count=1; cat /tmp/usb_hdr; dmesg",
                "FINAL_OK",
            )
            assert "CORGOS-USB-DISK-B-MARKER" in final_out, f"bad USB read payload:\n{final_out}"
            assert "reclaimed" in final_out, f"expected slot/DMA reclamation logs in dmesg:\n{final_out}"
            assert "FPU/SIMD context switch:" in final_out, "missing FPU/SIMD context switch log"
            assert "[sshd] CorgOS SSH-2 server listening on 0.0.0.0:22" in final_out, (
                "missing auto-started sshd log"
            )
            for line in final_out.splitlines():
                if "FPU/SIMD context switch:" in line or "[sshd] CorgOS SSH-2 server listening" in line:
                    print(f"[usb-stress] Verified boot log: {line.strip()}")
            assert "error" not in qmp.cmd("device_del", {"id": "final_stg"})
            assert "error" not in qmp.cmd("device_del", {"id": "final_ms"})
            time.sleep(0.5)
            down = sess.run_cmd("lsblk; dmesg", "ALL_DOWN")
            assert not re.search(r"(?m)^usb[0-9] +disk", down), "stale block disk after final unplug"
            dma_counts = re.findall(r"reclaimed .*?dma_pages=(\d+)/", down)
            assert len(dma_counts) >= 3 and dma_counts[-1] == initial[-1], (
                f"DMA pages failed to return to baseline {initial[-1]}: {dma_counts}"
            )
            print(f"[usb-stress] DMA pages returned to {dma_counts[-1]} after unplug")
            proc.stdin.write(b"shutdown\n")
            proc.stdin.flush()
            proc.wait(timeout=10)
            print("[usb-stress] PASS: all rapid/varied-interval USB hotplug/unplug & hub cycles succeeded with 0 DMA leaks.")
            return 0
        finally:
            control.close()
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()


if __name__ == "__main__":
    raise SystemExit(main())
