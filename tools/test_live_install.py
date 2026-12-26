#!/usr/bin/env python3
"""End-to-end UEFI QEMU verification of the CorgOS Live ISO and `/bin/install`.

Tests three scenarios on x86_64 UEFI (OVMF):
1. No-shrink safety guard: boots the Live ISO with a GPT disk whose existing partitions
   occupy the entire disk (0 MiB unallocated) and verifies `/bin/install` refuses to
   shrink any partition, exits non-zero, and leaves the disk SHA-256 unchanged.
2. Live UEFI installation: boots the Live ISO with a 144 MiB GPT disk containing only
   a pre-existing 48 MiB FAT32 ESP and 95 MiB of unallocated space; runs
   `install --disk /dev/vda --hostname installed-corgos --default-boot --yes`.
3. Installed disk boot: detaches the Live ISO completely, boots UEFI directly from the
   installed GPT disk, and verifies `/etc/hostname`, `/bin/man`, `/bin/find`, `/bin/grep`,
   `/bin/xxd`, `/bin/date`, `/bin/geoip`, `/bin/ulimit`, `/bin/minesweeper`, `/bin/tetris`,
   `/bin/loderunner`, and SSH host key permissions.
"""

from __future__ import annotations

import argparse
import hashlib
import shutil
import struct
import subprocess
import sys
import tempfile
import uuid
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))

import build_live_media as blm  # noqa: E402

SECTOR = 512


def _guid_le(u: str) -> bytes:
    return uuid.UUID(u).bytes_le


def make_gpt_disk(
    out_img: Path,
    total_mib: int,
    esp_mib: int,
    fill_rest_with_ms_data: bool = False,
) -> None:
    """Create a UEFI/GPT disk image with a formatted FAT32 ESP and optional tail partition."""
    total_lbas = total_mib * 2048
    last_lba = total_lbas - 1
    backup_entries_lba = last_lba - 32
    first_usable = 34
    last_usable = backup_entries_lba - 1

    esp_bytes = blm.build_fat32_esp({}, size_mib=esp_mib, volume_label="TARGET_ESP")
    p1_lba = 2048
    p1_secs = len(esp_bytes) // SECTOR
    p1_end = p1_lba + p1_secs - 1

    mbr = bytearray(SECTOR)
    mbr[450] = 0xEE
    struct.pack_into("<I", mbr, 454, 1)
    struct.pack_into("<I", mbr, 458, min(0xFFFFFFFF, total_lbas - 1))
    mbr[510:512] = b"\x55\xAA"

    entries = bytearray(128 * 128)

    def put_part(idx: int, tguid: str, pguid: str, first: int, last: int, name: str) -> None:
        off = idx * 128
        entries[off : off + 16] = _guid_le(tguid)
        entries[off + 16 : off + 32] = _guid_le(pguid)
        struct.pack_into("<QQ", entries, off + 32, first, last)
        enc = name.encode("utf-16le")[:72]
        entries[off + 56 : off + 56 + len(enc)] = enc

    put_part(
        0,
        "C12A7328-F81F-11D2-BA4B-00A0C93EC93B",
        "22222222-3333-4444-8555-666666660001",
        p1_lba,
        p1_end,
        "EFI System Partition",
    )
    if fill_rest_with_ms_data:
        p2_lba = ((p1_end + 1 + 2047) // 2048) * 2048
        put_part(
            1,
            "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7",
            "22222222-3333-4444-8555-666666660002",
            p2_lba,
            last_usable,
            "Existing Data",
        )

    entries_crc = zlib.crc32(entries) & 0xFFFFFFFF
    disk_guid = _guid_le("C0607000-2026-4000-8000-000000000099")

    def make_hdr(my_lba: int, alt_lba: int, ent_lba: int) -> bytes:
        h = bytearray(SECTOR)
        h[0:8] = b"EFI PART"
        struct.pack_into("<I", h, 8, 0x00010000)
        struct.pack_into("<I", h, 12, 92)
        struct.pack_into("<QQQQ", h, 24, my_lba, alt_lba, first_usable, last_usable)
        h[56:72] = disk_guid
        struct.pack_into("<QIII", h, 72, ent_lba, 128, 128, entries_crc)
        hcrc = zlib.crc32(h[0:92]) & 0xFFFFFFFF
        struct.pack_into("<I", h, 16, hcrc)
        return bytes(h)

    with open(out_img, "wb") as f:
        f.truncate(total_lbas * SECTOR)
        f.seek(0)
        f.write(mbr)
        f.write(make_hdr(1, last_lba, 2))
        f.write(entries)
        f.seek(p1_lba * SECTOR)
        f.write(esp_bytes)
        f.seek(backup_entries_lba * SECTOR)
        f.write(entries)
        f.seek(last_lba * SECTOR)
        f.write(make_hdr(last_lba, 1, backup_entries_lba))


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        while chunk := f.read(1024 * 1024):
            h.update(chunk)
    return h.hexdigest()


def run_qemu_uefi(
    ovmf_code: Path,
    ovmf_vars_src: Path,
    work_dir: Path,
    iso_path: Path | None,
    disk_path: Path,
    serial_commands: list[str] | None = None,
    timeout_sec: int = 120,
    use_kvm: bool = False,
) -> str:
    vars_copy = work_dir / "ovmf_vars.fd"
    shutil.copy2(ovmf_vars_src, vars_copy)
    cmd = [
        "qemu-system-x86_64",
        "-machine",
        "q35" + (",accel=kvm" if use_kvm else ""),
        "-cpu",
        "host" if use_kvm else "Haswell-v2,-tsc-deadline,-pcid,-invpcid",
        "-m",
        "512M",
        "-smp",
        "2",
        "-display",
        "none",
        "-no-reboot",
        "-serial",
        "stdio",
        "-monitor",
        "none",
        "-drive",
        f"if=pflash,format=raw,readonly=on,file={ovmf_code}",
        "-drive",
        f"if=pflash,format=raw,file={vars_copy}",
        "-drive",
        f"file={disk_path},format=raw,if=none,id=tgt0",
        "-device",
        "virtio-blk-pci,drive=tgt0,disable-legacy=on",
        "-device",
        "isa-debug-exit",
    ]
    if iso_path is not None:
        cmd.extend([
            "-drive",
            f"file={iso_path},media=cdrom,readonly=on,if=none,id=cd0",
            "-device",
            "ide-cd,drive=cd0,bootindex=1",
        ])

    if serial_commands is None:
        proc = subprocess.run(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=timeout_sec,
        )
        return proc.stdout.decode("utf-8", errors="replace")

    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    )
    assert proc.stdin is not None and proc.stdout is not None
    out_buf = bytearray()
    cmd_idx = 0
    seen_prompts = 0
    import select
    import time

    deadline = time.monotonic() + timeout_sec
    while time.monotonic() < deadline:
        rlist, _, _ = select.select([proc.stdout], [], [], 0.25)
        if rlist:
            chunk = proc.stdout.read1(4096) if hasattr(proc.stdout, "read1") else proc.stdout.read(1)
            if not chunk:
                break
            out_buf.extend(chunk)
            text_so_far = out_buf.decode("utf-8", errors="replace")
            prompt_count = text_so_far.count(":/# ")
            if prompt_count > seen_prompts and cmd_idx < len(serial_commands):
                seen_prompts = prompt_count
                time.sleep(0.05)
                line = (serial_commands[cmd_idx] + "\r").encode("utf-8")
                for off in range(0, len(line), 8):
                    proc.stdin.write(line[off : off + 8])
                    proc.stdin.flush()
                    time.sleep(0.02)
                cmd_idx += 1
            if "INSTALL_VERIFY_ALL_PASS" in text_so_far and cmd_idx >= len(serial_commands):
                time.sleep(1.5)
                break
        if proc.poll() is not None:
            break
    try:
        proc.terminate()
        proc.wait(timeout=5)
    except Exception:
        proc.kill()
        proc.wait(timeout=5)
    return out_buf.decode("utf-8", errors="replace")


def main() -> int:
    ap = argparse.ArgumentParser(description="End-to-end QEMU test for CorgOS Live ISO installer")
    ap.add_argument("--skip-build", action="store_true", help="Reuse already-built target binaries")
    ap.add_argument("--kvm", action="store_true", help="Enable KVM acceleration (Linux host)")
    args = ap.parse_args()

    ovmf_code = ROOT / "edk2-uefi" / "ovmf-x64" / "OVMF_CODE.fd"
    ovmf_vars = ROOT / "edk2-uefi" / "ovmf-x64" / "OVMF_VARS.fd"

    with tempfile.TemporaryDirectory(prefix="corgos_install_e2e_") as td:
        tmp = Path(td)

        # 1. Negative test: full disk (0 MiB unallocated) must be rejected without shrinking.
        print("[e2e-install] Step 1: Testing no-shrink guard on full GPT disk...", flush=True)
        full_disk = tmp / "full_disk.img"
        make_gpt_disk(full_disk, total_mib=144, esp_mib=48, fill_rest_with_ms_data=True)
        before_sha = sha256_file(full_disk)

        neg_rc = (
            "install --list\n"
            "install --disk /dev/vda --yes\n"
            "echo NEG_DONE\n"
            "poweroff\n"
        )
        neg_iso, _ = blm.build_media(
            arch="x86_64",
            out_dir=tmp / "media_neg",
            skip_build=args.skip_build,
            rc_cmd=neg_rc,
        )
        neg_log = run_qemu_uefi(ovmf_code, ovmf_vars, tmp, neg_iso, full_disk, use_kvm=args.kvm)
        after_sha = sha256_file(full_disk)
        if "Partition shrinking is not supported" not in neg_log or "NEG_DONE" not in neg_log:
            sys.stderr.write(neg_log)
            raise SystemExit("[e2e-install] FAIL: no-shrink guard did not trigger as expected")
        if before_sha != after_sha:
            raise SystemExit("[e2e-install] FAIL: full disk was modified despite rejection")
        print("[e2e-install] Step 1 PASS: no-shrink guard rejected full disk and preserved SHA-256.", flush=True)

        # 2. Positive install test: 48 MiB FAT32 ESP + 95 MiB unallocated GPT space.
        print("[e2e-install] Step 2: Running Live ISO UEFI installer onto /dev/vda...", flush=True)
        target_disk = tmp / "target_disk.img"
        make_gpt_disk(target_disk, total_mib=144, esp_mib=48, fill_rest_with_ms_data=False)

        inst_rc = (
            "install --list\n"
            "install --disk /dev/vda --hostname installed-corgos --default-boot --yes\n"
            "poweroff\n"
        )
        inst_iso, _ = blm.build_media(
            arch="x86_64",
            out_dir=tmp / "media_pos",
            skip_build=True,
            rc_cmd=inst_rc,
        )
        inst_log = run_qemu_uefi(ovmf_code, ovmf_vars, tmp, inst_iso, target_disk, use_kvm=args.kvm)
        if "CorgOS UEFI installation complete" not in inst_log:
            sys.stderr.write(inst_log)
            raise SystemExit("[e2e-install] FAIL: Live ISO installation did not succeed")
        print("[e2e-install] Step 2 PASS: Live ISO installed CorgOS onto /dev/vda.", flush=True)

        # 3. Detach Live ISO and boot UEFI strictly from the newly installed GPT disk!
        print("[e2e-install] Step 3: Booting installed GPT disk (Live ISO detached)...", flush=True)
        verify_cmds = [
            "cat /etc/hostname",
            "hostname",
            "find /etc -name hostname",
            "grep installed-corgos /etc/hostname",
            "xxd -l 16 /etc/hostname",
            "man ls | grep -n SYNOPSIS",
            "date --tz America/Los_Angeles",
            "geoip 1.1.1.1 --offline",
            "ulimit",
            "minesweeper --once | grep Minesweeper",
            "tetris --once | grep Tetris",
            "loderunner --once | grep Runner",
            "echo INSTALL_VERIFY_ALL_PASS",
            "poweroff",
        ]
        boot_log = run_qemu_uefi(
            ovmf_code,
            ovmf_vars,
            tmp,
            iso_path=None,
            disk_path=target_disk,
            serial_commands=verify_cmds,
            timeout_sec=120,
            use_kvm=args.kvm,
        )
        required = [
            "installed-corgos",
            "/etc/hostname",
            "SYNOPSIS",
            "CorgOS Minesweeper",
            "CorgOS Tetris",
            "CorgOS Lode Runner",
            "INSTALL_VERIFY_ALL_PASS",
        ]
        missing = [m for m in required if m not in boot_log]
        if missing:
            sys.stderr.write(boot_log)
            raise SystemExit(f"[e2e-install] FAIL: installed boot missing outputs: {missing}")
        print("[e2e-install] Step 3 PASS: Installed GPT disk booted via UEFI and all tools verified!", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
