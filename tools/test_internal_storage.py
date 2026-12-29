#!/usr/bin/env python3
"""Boot disposable GPT disks through QEMU's real AHCI and NVMe interfaces.

Uses existing x86_64 release artifacts. No VirtIO block device, host disks or
shared boot directories are attached. Each guest receives a fresh OVMF store.
"""

from __future__ import annotations

import argparse
import hashlib
import re
import shutil
import statistics
import struct
import subprocess
import sys
import tempfile
import uuid
import zlib
from pathlib import Path
from typing import BinaryIO

import test_live_install as live
import run

CFG = run.ARCH_CONFIG["x86_64"]
ROOT_GUID = "22222222-3333-4444-8555-666666660097"
MISSING_GUID = "22222222-3333-4444-8555-666666660098"
MODES = ("legacy", "pinned", "missing")
LINUX = "0fc63daf-8483-4772-8e79-3d69d8477de4"
SCRATCH = "434f5247-4f53-5343-5241-544348000001"
MARKER = b"INTERNAL_WRITE_OK"
DECOY = b"INTERNAL_WRONG_OK"
SECTOR = live.SECTOR
# CPU-only emulation at background priority can take over a minute per boot.
GUEST_TIMEOUT = 240


def write_gpt(f: BinaryIO, entries: bytearray) -> None:
    """Update both partition arrays and header CRCs on a make_gpt_disk fixture."""
    for header_lba in (1, f.seek(0, 2) // SECTOR - 1):
        f.seek(header_lba * SECTOR)
        header = bytearray(f.read(SECTOR))
        struct.pack_into("<I", header, 88, zlib.crc32(entries))
        struct.pack_into("<I", header, 16, 0)
        struct.pack_into("<I", header, 16, zlib.crc32(header[:92]))
        f.seek(header_lba * SECTOR)
        f.write(header)
        f.seek(struct.unpack_from("<Q", header, 72)[0] * SECTOR)
        f.write(entries)


def make_image(disk: Path, esp: Path, root: bytes, backend: str, mode: str) -> int:
    ini = (esp / CFG["boot_ini"]).read_bytes()
    pinned = mode != "legacy"
    if pinned:
        selector = ROOT_GUID if mode == "pinned" else MISSING_GUID
        ini = f"root_part_guid = {selector}\n".encode() + ini
    files = {
        "EFI/BOOT/BOOTX64.EFI": (esp / "efi/boot" / CFG["boot_efi"]).read_bytes(),
        "corgos": (esp / "corgos").read_bytes(),
        CFG["boot_ini"]: ini,
    }
    size_mib = live.ESP_MIB + 2 + (2 * len(root) >> 20)
    live.make_gpt_disk(disk, size_mib, live.ESP_MIB, esp_files=files)
    decoy_lba = live.ESP_LBA + live.ESP_MIB * 2048
    root_lba = decoy_lba + len(root) // SECTOR

    # Both ext2 volumes can boot. When a PARTUUID is configured, the first
    # volume deliberately matches the old label and partition type instead.
    legacy_type = SCRATCH if backend == "ahci" else LINUX
    with disk.open("r+b") as f:
        f.seek(decoy_lba * SECTOR)
        f.write(root.replace(MARKER, DECOY))
        f.write(root)
        f.seek(2 * SECTOR)
        entries = bytearray(f.read(128 * 128))
        for slot, first, guid, legacy in (
            (2, decoy_lba, "22222222-3333-4444-8555-666666660002", pinned),
            (97, root_lba, ROOT_GUID, not pinned),
        ):
            # Slot 97 is beyond both old fixed-length GPT reads.
            name = "CorgOS-Scratch" if legacy else "CorgOS-Root" if slot == 2 else "Existing"
            struct.pack_into(
                "<16s16sQQQ72s", entries, (slot - 1) * 128,
                uuid.UUID(legacy_type if legacy else LINUX).bytes_le, uuid.UUID(guid).bytes_le,
                first, first + len(root) // SECTOR - 1, 0, name.encode("utf-16le"),
            )
        write_gpt(f, entries)
    return root_lba * SECTOR


def outside_root(disk: Path, offset: int, length: int) -> bytes:
    """Cover both GPT copies, the ESP, the decoy and every unallocated sector."""
    with disk.open("rb") as f:
        digest = hashlib.sha256(f.read(offset))
        f.seek(offset + length)
        digest.update(f.read())
        return digest.digest()


def check_missing(cmd: list[str], disk: Path, before: str, backend: str) -> None:
    # No persistent root means no /etc/rc.sh to power off the guest.
    refusal = (b"[ahcid] No unique root partition, refusing disk I/O" if backend == "ahci"
               else b"[nvmed] No matching root partition, namespace read-only")
    with subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT) as proc:
        for _ in range(GUEST_TIMEOUT):
            try:
                log, _ = proc.communicate(timeout=1)
                break
            except subprocess.TimeoutExpired as exc:
                if b"[e2fsck] status=unavailable" in (exc.stdout or b""):
                    break
        if proc.poll() is None:
            proc.terminate()
        try:
            log, _ = proc.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            log, _ = proc.communicate()
    if (refusal not in log or b"[vfsd] Configured CorgOS root partition is unavailable" not in log
            or b"[e2fsck] status=unavailable" not in log or live.sha256_file(disk) != before):
        sys.stderr.write(log.decode(errors="replace"))
        raise SystemExit(f"[storage] FAIL: {backend} missing GUID refusal or disk mismatch")
    print(f"[storage] PASS: {backend} refused a missing GUID and preserved the whole disk.", flush=True)


def check(work: Path, esp: Path, ovmf: Path, root: bytes, backend: str, mode: str,
          runs: int, use_kvm: bool = False) -> None:
    case = f"{backend} {mode}"
    disk = work / "internal.img"
    offset = make_image(disk, esp, root, backend, mode)
    store = work / "vars.fd"
    shutil.copyfile(ovmf / CFG["ovmf_vars"].name, store)
    device = "ide-hd,bus=ide.0" if backend == "ahci" else "nvme,serial=corgos-test"
    if backend == "nvme" and mode == "legacy":
        # A 32-entry maximum permits the original queue but excludes a
        # 64-entry shared CQ. OVMF itself needs two I/O pairs to boot.
        device += ",mqes=31"
    cmd = [
        "qemu-system-x86_64", "-machine", "q35,accel=kvm" if use_kvm else "q35",
        "-cpu", "host" if use_kvm else CFG["cpu"], "-m", "512M",
        "-smp", "2", "-display", "none", "-no-reboot", "-monitor", "none",
        "-serial", "stdio", "-nic", "none", "-device", "virtio-rng-pci",
        "-drive", f"if=pflash,format=raw,readonly=on,file={ovmf / CFG['ovmf_code'].name}",
        "-drive", f"if=pflash,format=raw,file={store}",
        "-drive", f"if=none,format=raw,id=testdisk,file={disk}",
        "-device", f"{device},drive=testdisk,bootindex=1", *CFG["semihosting"],
    ]
    print(f"[storage] Booting {case}...", flush=True)
    if mode == "missing":
        check_missing(cmd, disk, live.sha256_file(disk), backend)
        return
    # The QEMU log backend writes textual events to stderr. Keep it separate
    # from guest serial output, including when tracing or startup fails.
    events = ("ide_bus_exec_cmd",) if backend == "ahci" else ("pci_nvme_write", "pci_nvme_flush_ns")
    traced = cmd.copy()
    for event in events:
        traced.extend(["-trace", f"enable={event}"])
    before = outside_root(disk, offset, len(root))
    try:
        proc = subprocess.run(
            traced, stdin=subprocess.DEVNULL, capture_output=True, timeout=GUEST_TIMEOUT,
        )
    except subprocess.TimeoutExpired as exc:
        sys.stderr.write((exc.stdout or b"").decode(errors="replace"))
        sys.stderr.write((exc.stderr or b"")[-1200:].decode(errors="replace"))
        raise SystemExit(f"[storage] FAIL: {case} timed out") from exc
    log = proc.stdout.decode(errors="replace")
    dev = "sda" if backend == "ahci" else "nvme0n1"
    with disk.open("rb") as f:
        f.seek(offset)
        written = f.read(len(root))
    if outside_root(disk, offset, len(root)) != before:
        raise SystemExit(f"[storage] FAIL: {case} modified data outside the selected partition")
    # An orderly emulator exit can hide a missing media flush. Require
    # a real command after a guest write on the emulated bus.
    # Ignore diagnostics quoting an unknown event name. Some builds prefix
    # real events with "pid@timestamp:".
    commands = b"\n".join(re.findall(
        rb"^(?:\d+@\S+:)?(?:ide_bus_exec_cmd|pci_nvme_write|pci_nvme_flush_ns) .+$",
        proc.stderr.lower(), re.M,
    ))
    missing = [event for event in events if event.encode() not in commands]
    if missing:
        sys.stderr.write(log[-1200:])
        sys.stderr.write(proc.stderr[-1200:].decode(errors="replace"))
        raise SystemExit(f"[storage] FAIL: {case} no {', '.join(missing)} trace (QEMU exit {proc.returncode}). "
                         "Check the QEMU log backend and qemu-system-x86_64 -trace help.")
    if backend == "ahci":
        write = commands.rfind(b"cmd 0x35")
        flush = max(commands.rfind(b"cmd 0xe7"), commands.rfind(b"cmd 0xea"))
    else:
        write = commands.rfind(b"pci_nvme_write")
        flush = commands.rfind(b"pci_nvme_flush_ns")
        queues = 1 if mode == "legacy" else 2
        scatter = [int(v) for v in re.findall(r"\[SCATTER PASS\] writes=64 pages=64 elapsed_us=(\d+)", log)]
        waves = [int(v) for v in re.findall(r"io_waves: (\d+)", log)]
        dual = [int(v) for v in re.findall(r"io_dual_waves: (\d+)", log)]
        if (len(scatter) != runs or len(waves) != 2 or len(dual) != 2
                or f"io_submission_queues: {queues}" not in log
                or f"io_peak_commands: {16 * queues}" not in log
                or "io_peak_batch_runs: 32" not in log
                or (queues == 1 and dual[-1]) or (queues == 2 and dual[-1] <= dual[0])):
            sys.stderr.write(log)
            raise SystemExit(f"[storage] FAIL: {case} unexpected NVMe queue usage")
        print(f"[storage] {case} scatter: {queues} SQ, {waves[1] - waves[0]} waves, "
              f"{dual[1] - dual[0]} dual, median {statistics.median(scatter)} us, runs {scatter}", flush=True)
    if write < 0 or flush <= write:
        sys.stderr.write(proc.stderr[-1200:].decode(errors="replace"))
        raise SystemExit(f"[storage] FAIL: {case} no cache flush after write (QEMU exit {proc.returncode})")
    if (f"/dev/{dev} / ext2 rw" not in log or DECOY.decode() in log
            or "[DISK16 PASS]" not in log or "USER PANIC" in log
            or MARKER.decode() not in log.splitlines() or "System is going down for poweroff" not in log
            or MARKER + b"\n" not in written):
        sys.stderr.write(log)
        raise SystemExit(f"[storage] FAIL: {case} wrong root or write missing (exit {proc.returncode})")

    # Re-open the disk with a cold block cache. Check both interleaved
    # files before any new writes, including the one-SQ fallback.
    if mode == "pinned" or backend == "nvme":
        later = subprocess.run(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                               stderr=subprocess.STDOUT, timeout=GUEST_TIMEOUT).stdout.decode(errors="replace")
        build = re.search(r"CorgOS \([^)]+\) v([\w.\-]+), git (\w+)", log)
        if (not build or f"version={build[1]} git={build[2]}" not in later
                or "[previous] reason=poweroff_requested" not in later
                or not re.search(r"\[e2fsck\] status=(clean|warnings) errors=0 ", later)
                or MARKER.decode() not in later.splitlines() or "[DISK16" in later
                or (backend == "nvme" and "[SCATTER CHECK PASS] files=2 pages=64" not in later)
                or "USER PANIC" in later
                or "System is going down for poweroff" not in later
                or outside_root(disk, offset, len(root)) != before):
            sys.stderr.write(later)
            raise SystemExit(f"[storage] FAIL: {case} integrity check on remount")
    print(f"[storage] PASS: {case} persisted a write and preserved every other sector.", flush=True)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--backend", choices=("ahci", "nvme"))
    parser.add_argument("--mode", choices=MODES)
    parser.add_argument("--kvm", action="store_true", help="Use KVM and the host CPU on Linux")
    parser.add_argument("--scatter-runs", type=int, default=1, choices=range(1, 10),
                        help="Repeat the fragmented NVMe overwrite and report its median")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="corgos-storage-") as tmp:
        work = Path(tmp)
        for backend in ([args.backend] if args.backend else ["ahci", "nvme"]):
            scatter = ""
            remount = ""
            if backend == "nvme":
                scatter = ("cat /proc/nvme\n" + "stresstest --scatter\n" * (args.scatter_runs - 1)
                           + "stresstest --scatter keep\ncat /proc/nvme\n")
                remount = "cat /probe && stresstest --scatter check\n"
            esp, ovmf, image = run.assemble_images(
                "x86_64", True, False, output_dir=work, console_log=True, disk_mib=64,
                rc_cmd=f"{remount}cat /probe && poweroff && sleep 10\ncat /proc/mounts\necho INTERNAL_WRITE_OK > /probe\n"
                       f"cat /probe\nstresstest --disk16 768\n{scatter}sync\npoweroff",
            )
            root = image.read_bytes()
            if root.count(MARKER) != 1 or MARKER + b"\n" in root or len(DECOY) != len(MARKER):
                raise SystemExit("[storage] Invalid test marker")
            for mode in ([args.mode] if args.mode else MODES):
                check(work, esp, ovmf, root, backend, mode, args.scatter_runs, args.kvm)


if __name__ == "__main__":
    main()
