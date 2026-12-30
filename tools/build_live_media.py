#!/usr/bin/env python3
"""Build UEFI-bootable CorgOS Live ISO and GPT USB Flash images using stdlib Python.

Output defaults to `target/media/`. Lab builds with `--test-ssh-media` use
`target/media-test-ssh/`. Override either location with `--out-dir`.
1. `corgos-live-<arch>.iso` (+ `.sha256`): ISO 9660 + Rock Ridge + El Torito UEFI (`0xEF`)
   image carrying a FAT32 ESP with `BOOTX64.EFI`/`BOOTAA64.EFI`, the upper-half kernel,
   and a gzip-compressed external `initrd.tar.gz` (with an embedded read/write ext2
   `live_rootfs.img` RAM disk so the Live ISO boots on diskless UEFI machines without
   touching host disks).
2. `corgos-live-<arch>.img` (+ `.sha256`): Bootable GPT USB flash disk image containing:
   - Partition 1 (`CorgOS-ESP`, FAT32 EFI System Partition; boots from the kernel's
     linked compressed `.initrd` section)
   - Partition 2 (`CorgOS-Root`, persistent read/write ext2 root filesystem mounted
     directly over USB SCSI by `xhcid` + `vfsd`).

3. With --ram-usb, an additional GPT USB image under ram/ with a single ESP,
   a RAM root and an optional one-boot B slot. No boot-order changes.

No external host tools (`xorriso`, `mtools`, `mkfs.vfat`, `parted`) are required.

Limitations: generates UEFI-only media (no legacy BIOS MBR/isohybrid boot code);
FAT32 builder supports two directory levels below `/EFI` (`/EFI/Microsoft/Boot/...`) and
filenames up to 39 UTF-16 characters.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import os
import re
import struct
import sys
import tarfile
import tempfile
import uuid
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))

import wifi_firmware  # noqa: E402
import mkext2  # noqa: E402
import run as corgos_run  # noqa: E402

SECTOR = 512
ISO_SECTOR = 2048
DEFAULT_ROOTFS_MIB = 52
USB_ROOT_GUID = "11111111-2222-4333-8444-555555550002"


def _lfn_checksum(short11: bytes) -> int:
    chk = 0
    for b in short11:
        chk = (((chk & 1) << 7) + (chk >> 1) + b) & 0xFF
    return chk


def _make_short_name(name: str, seq: int) -> bytes:
    upper = name.upper()
    if "." in upper:
        stem, ext = upper.rsplit(".", 1)
    else:
        stem, ext = upper, ""
    clean = lambda s: "".join(c for c in s if c.isalnum() or c in "_-$!#%&()-@^`{}")
    c_stem = clean(stem)
    c_ext = clean(ext)[:3]
    if len(c_stem) <= 8 and c_stem == stem and len(ext) <= 3 and c_ext == ext and " " not in name:
        return c_stem.ljust(8).encode("ascii") + c_ext.ljust(3).encode("ascii")
    suffix = f"~{seq}"
    s8 = (c_stem[: 8 - len(suffix)] + suffix).ljust(8)
    return s8.encode("ascii") + c_ext.ljust(3).encode("ascii")


def _make_dir_entries(name: str, attr: int, first_cluster: int, size: int, seq: int) -> bytes:
    short11 = _make_short_name(name, seq)
    needs_lfn = short11.decode("ascii").replace(" ", "") != name.upper().replace(".", "") or (
        name != name.upper() and len(name) > 12
    )
    # Emit LFN entries whenever the name is not strict 8.3 uppercase.
    dot_short = short11[:8].rstrip(b" ").decode("ascii")
    ext_short = short11[8:11].rstrip(b" ").decode("ascii")
    canon_short = f"{dot_short}.{ext_short}" if ext_short else dot_short
    if canon_short != name.upper():
        needs_lfn = True

    out = bytearray()
    if needs_lfn:
        chk = _lfn_checksum(short11)
        u16 = [ord(c) for c in name] + [0x0000]
        while len(u16) % 13 != 0:
            u16.append(0xFFFF)
        chunks = [u16[i : i + 13] for i in range(0, len(u16), 13)]
        total = len(chunks)
        for rev_idx in range(total - 1, -1, -1):
            ord_byte = (rev_idx + 1) | (0x40 if rev_idx == total - 1 else 0)
            c = chunks[rev_idx]
            ent = bytearray(32)
            ent[0] = ord_byte
            ent[1:11] = struct.pack("<5H", *c[0:5])
            ent[11] = 0x0F
            ent[12] = 0
            ent[13] = chk
            ent[14:26] = struct.pack("<6H", *c[5:11])
            ent[26:28] = b"\x00\x00"
            ent[28:32] = struct.pack("<2H", *c[11:13])
            out.extend(ent)

    ent = bytearray(32)
    ent[0:11] = short11
    ent[11] = attr
    struct.pack_into("<H", ent, 20, (first_cluster >> 16) & 0xFFFF)
    struct.pack_into("<H", ent, 26, first_cluster & 0xFFFF)
    struct.pack_into("<I", ent, 28, size)
    out.extend(ent)
    return bytes(out)


def _dot_entry(label: bytes, cluster: int) -> bytes:
    ent = bytearray(32)
    ent[0:11] = label.ljust(11, b" ")
    ent[11] = 0x10
    struct.pack_into("<H", ent, 20, (cluster >> 16) & 0xFFFF)
    struct.pack_into("<H", ent, 26, cluster & 0xFFFF)
    return bytes(ent)


def build_fat32_esp(files: dict[str, bytes], size_mib: int, volume_label: str = "CORGOS_ESP") -> bytearray:
    """Build a spec-compliant FAT32 ESP image (`sectors_per_cluster = 1`, > 65,525 clusters)."""
    min_mib = max(size_mib, 36)
    total_sectors = min_mib * 2048
    reserved = 32
    num_fats = 2
    spc = 1  # 512-byte clusters ensure >= 65,525 clusters for true FAT32 in OVMF FatDxe.
    fat_sectors = (total_sectors * 4 + SECTOR - 1) // SECTOR
    data_start = reserved + num_fats * fat_sectors
    total_clusters = (total_sectors - data_start) // spc
    assert total_clusters >= 65525, f"FAT32 requires >= 65525 clusters, got {total_clusters}"

    img = bytearray(total_sectors * SECTOR)
    fat = [0] * (total_clusters + 2)
    fat[0] = 0x0FFFFFF8
    fat[1] = 0x0FFFFFFF
    next_cluster = 2

    def alloc_chain(byte_len: int) -> list[int]:
        nonlocal next_cluster
        n = max(1, (byte_len + SECTOR * spc - 1) // (SECTOR * spc))
        chain = list(range(next_cluster, next_cluster + n))
        next_cluster += n
        if next_cluster >= total_clusters + 2:
            raise RuntimeError(f"FAT32 ESP ({min_mib} MiB) out of space")
        for i in range(n - 1):
            fat[chain[i]] = chain[i + 1]
        fat[chain[-1]] = 0x0FFFFFFF
        return chain

    def write_chain(chain: list[int], data: bytes) -> None:
        csize = SECTOR * spc
        for idx, clus in enumerate(chain):
            off = (data_start + (clus - 2) * spc) * SECTOR
            chunk = data[idx * csize : (idx + 1) * csize]
            img[off : off + len(chunk)] = chunk

    # Reserve the root chain and /EFI. Keep /EFI/BOOT first for boot media.
    root_clus = alloc_chain(4096)[0]
    efi_clus = alloc_chain(512)[0]

    root_dir = bytearray()
    # Volume label entry
    vol = bytearray(32)
    vol[0:11] = volume_label.upper()[:11].ljust(11).encode("ascii")
    vol[11] = 0x08
    root_dir.extend(vol)
    root_dir.extend(_make_dir_entries("EFI", 0x10, efi_clus, 0, 1))

    efi_dir = bytearray()
    efi_dir.extend(_dot_entry(b".", efi_clus))
    efi_dir.extend(_dot_entry(b"..", 0))
    subdirs: dict[tuple[int, str], tuple[int, bytearray]] = {}

    def efi_subdir(*parts: str) -> bytearray:
        parent, entries = efi_clus, efi_dir
        for part in parts:
            name = part.upper()
            key = (parent, name)
            if key not in subdirs:
                cluster = alloc_chain(SECTOR)[0]
                entries.extend(_make_dir_entries(name, 0x10, cluster, 0, len(subdirs) + 1))
                child = bytearray(_dot_entry(b".", cluster) + _dot_entry(b"..", parent))
                subdirs[key] = cluster, child
            parent, entries = subdirs[key]
        return entries

    efi_subdir("BOOT")
    seq = 1
    for rel_path, content in sorted(files.items()):
        parts = [p for p in rel_path.strip("/").split("/") if p]
        chain = alloc_chain(len(content))
        write_chain(chain, content)
        first = chain[0]
        if len(parts) == 1:
            root_dir.extend(_make_dir_entries(parts[0], 0x20, first, len(content), seq))
        elif len(parts) in (3, 4) and parts[0].upper() == "EFI":
            directory = efi_subdir(*parts[1:-1])
            directory.extend(_make_dir_entries(parts[-1], 0x20, first, len(content), seq))
        else:
            raise ValueError(f"Unsupported ESP directory depth: {rel_path}")
        seq += 1

    # Write root directory (multi-cluster if > 512 B, allocated starting at cluster 2).
    root_chain = [root_clus]
    cur = root_clus
    while fat[cur] != 0x0FFFFFFF:
        cur = fat[cur]
        root_chain.append(cur)
    write_chain(root_chain, bytes(root_dir))
    for cluster, entries in [(efi_clus, efi_dir), *subdirs.values()]:
        if len(entries) > SECTOR:
            raise ValueError("Too many entries in EFI directory")
        write_chain([cluster], bytes(entries))

    # Write FAT32 Boot Sector (sector 0) and Backup Boot Sector (sector 6).
    bpb = bytearray(SECTOR)
    bpb[0:3] = b"\xEB\x58\x90"
    bpb[3:11] = b"CORGOS  "
    struct.pack_into("<H", bpb, 11, SECTOR)
    bpb[13] = spc
    struct.pack_into("<H", bpb, 14, reserved)
    bpb[16] = num_fats
    struct.pack_into("<H", bpb, 17, 0)
    struct.pack_into("<H", bpb, 19, 0)
    bpb[21] = 0xF8
    struct.pack_into("<H", bpb, 22, 0)
    struct.pack_into("<H", bpb, 24, 63)
    struct.pack_into("<H", bpb, 26, 255)
    struct.pack_into("<I", bpb, 28, 0)
    struct.pack_into("<I", bpb, 32, total_sectors)
    struct.pack_into("<I", bpb, 36, fat_sectors)
    struct.pack_into("<H", bpb, 40, 0)
    struct.pack_into("<H", bpb, 42, 0)
    struct.pack_into("<I", bpb, 44, root_clus)
    struct.pack_into("<H", bpb, 48, 1)  # FSInfo sector
    struct.pack_into("<H", bpb, 50, 6)  # Backup boot sector
    bpb[64] = 0x80
    bpb[66] = 0x29
    struct.pack_into("<I", bpb, 67, 0xC060_2026)
    bpb[71:82] = volume_label.upper()[:11].ljust(11).encode("ascii")
    bpb[82:90] = b"FAT32   "
    bpb[510:512] = b"\x55\xAA"
    img[0:SECTOR] = bpb
    img[6 * SECTOR : 7 * SECTOR] = bpb

    # FSInfo sector (sector 1)
    fsi = bytearray(SECTOR)
    struct.pack_into("<I", fsi, 0, 0x41615252)
    struct.pack_into("<I", fsi, 484, 0x61417272)
    struct.pack_into("<I", fsi, 488, total_clusters - (next_cluster - 2))
    struct.pack_into("<I", fsi, 492, next_cluster)
    fsi[510:512] = b"\x55\xAA"
    img[SECTOR : 2 * SECTOR] = fsi
    img[7 * SECTOR : 8 * SECTOR] = fsi

    # Write both FAT copies
    fat_bytes = struct.pack(f"<{len(fat)}I", *fat)
    for copy_i in range(num_fats):
        off = (reserved + copy_i * fat_sectors) * SECTOR
        img[off : off + len(fat_bytes)] = fat_bytes

    return img


def _iso_both_u16(v: int) -> bytes:
    return struct.pack("<H", v) + struct.pack(">H", v)


def _iso_both_u32(v: int) -> bytes:
    return struct.pack("<I", v) + struct.pack(">I", v)


def _iso_dir_rec(name: bytes, lba: int, size: int, is_dir: bool, rr_name: str | None = None) -> bytes:
    su = bytearray()
    if rr_name is not None:
        nb = rr_name.encode("ascii")
        su.extend(b"NM")
        su.append(5 + len(nb))
        su.append(1)
        su.append(0)
        su.extend(nb)
    pad = 1 if (len(name) % 2 == 0) else 0
    rec_len = 33 + len(name) + pad + len(su)
    if rec_len % 2 == 1:
        su.append(0)
        rec_len += 1
    rec = bytearray(rec_len)
    rec[0] = rec_len
    rec[2:10] = _iso_both_u32(lba)
    rec[10:18] = _iso_both_u32(size)
    rec[18:25] = bytes([126, 12, 24, 12, 0, 0, 0])
    rec[25] = 0x02 if is_dir else 0x00
    rec[28:32] = _iso_both_u16(1)
    rec[32] = len(name)
    rec[33 : 33 + len(name)] = name
    rec[33 + len(name) + pad : 33 + len(name) + pad + len(su)] = su
    return bytes(rec)


def build_live_iso(esp_bytes: bytes, readme_bytes: bytes, out_iso: Path, label: str = "CORGOS_LIVE") -> None:
    """Build an ISO 9660 + Rock Ridge + El Torito UEFI (`0xEF`) bootable Live ISO."""
    l_path_lba = 19
    m_path_lba = 20
    root_dir_lba = 21
    catalog_lba = 22
    esp_lba = 23
    esp_secs = (len(esp_bytes) + ISO_SECTOR - 1) // ISO_SECTOR
    readme_lba = esp_lba + esp_secs
    readme_secs = max(1, (len(readme_bytes) + ISO_SECTOR - 1) // ISO_SECTOR)
    total_secs = readme_lba + readme_secs + 16  # trailing padding for optical/QEMU readers

    root_dir = bytearray()
    root_dir.extend(_iso_dir_rec(b"\x00", root_dir_lba, ISO_SECTOR, True))
    root_dir.extend(_iso_dir_rec(b"\x01", root_dir_lba, ISO_SECTOR, True))
    root_dir.extend(_iso_dir_rec(b"EFIBOOT.IMG;1", esp_lba, len(esp_bytes), False, "efiboot.img"))
    root_dir.extend(_iso_dir_rec(b"README.TXT;1", readme_lba, len(readme_bytes), False, "readme.txt"))
    assert len(root_dir) <= ISO_SECTOR

    # Primary Volume Descriptor (sector 16)
    pvd = bytearray(ISO_SECTOR)
    pvd[0] = 1
    pvd[1:6] = b"CD001"
    pvd[6] = 1
    pvd[8:40] = b"CORGOS".ljust(32, b" ")
    pvd[40:72] = label.upper()[:32].ljust(32).encode("ascii")
    pvd[80:88] = _iso_both_u32(total_secs)
    pvd[120:124] = _iso_both_u16(1)
    pvd[124:128] = _iso_both_u16(1)
    pvd[128:132] = _iso_both_u16(ISO_SECTOR)
    pvd[132:140] = _iso_both_u32(10)
    struct.pack_into("<I", pvd, 140, l_path_lba)
    struct.pack_into(">I", pvd, 148, m_path_lba)
    root_rec = _iso_dir_rec(b"\x00", root_dir_lba, ISO_SECTOR, True)
    pvd[156 : 156 + len(root_rec)] = root_rec
    pvd[881] = 1

    # El Torito Boot Record Volume Descriptor (sector 17)
    brvd = bytearray(ISO_SECTOR)
    brvd[0] = 0
    brvd[1:6] = b"CD001"
    brvd[6] = 1
    brvd[7:39] = b"EL TORITO SPECIFICATION".ljust(32, b"\x00")
    struct.pack_into("<I", brvd, 71, catalog_lba)

    # Volume Descriptor Set Terminator (sector 18)
    term = bytearray(ISO_SECTOR)
    term[0] = 255
    term[1:6] = b"CD001"
    term[6] = 1

    # Path tables (L and M)
    l_pt = bytearray(ISO_SECTOR)
    l_pt[0] = 1
    struct.pack_into("<I", l_pt, 2, root_dir_lba)
    struct.pack_into("<H", l_pt, 6, 1)
    m_pt = bytearray(ISO_SECTOR)
    m_pt[0] = 1
    struct.pack_into(">I", m_pt, 2, root_dir_lba)
    struct.pack_into(">H", m_pt, 6, 1)

    # El Torito Boot Catalog (sector 22): UEFI platform_id = 0xEF, No Emulation, sector_count = 0 (whole ESP)
    cat = bytearray(ISO_SECTOR)
    cat[0] = 0x01  # Header ID
    cat[1] = 0xEF  # Platform ID: UEFI
    cat[4:28] = b"CorgOS".ljust(24, b"\x00")
    cat[30] = 0x55
    cat[31] = 0xAA
    words = struct.unpack("<16H", cat[0:32])
    chk = (-sum(words)) & 0xFFFF
    struct.pack_into("<H", cat, 28, chk)
    # Initial/Default Boot Entry (bytes 32..64)
    cat[32] = 0x88  # Bootable
    cat[33] = 0x00  # No emulation
    struct.pack_into("<H", cat, 38, 0)  # UEFI spec: 0 loads entire FAT ESP image
    struct.pack_into("<I", cat, 40, esp_lba)

    out_iso.parent.mkdir(parents=True, exist_ok=True)
    with open(out_iso, "wb") as f:
        f.write(b"\x00" * (16 * ISO_SECTOR))
        f.write(pvd)
        f.write(brvd)
        f.write(term)
        f.write(l_pt)
        f.write(m_pt)
        f.write(root_dir.ljust(ISO_SECTOR, b"\x00"))
        f.write(cat)
        f.write(esp_bytes.ljust(esp_secs * ISO_SECTOR, b"\x00"))
        f.write(readme_bytes.ljust(readme_secs * ISO_SECTOR, b"\x00"))
        f.write(b"\x00" * (16 * ISO_SECTOR))


def _gpt_guid_bytes(u: str) -> bytes:
    return uuid.UUID(u).bytes_le


def build_usb_flash_img(esp_bytes: bytes, rootfs_bytes: bytes | None, out_img: Path) -> None:
    """Build a UEFI GPT disk with a FAT32 ESP and an optional persistent ext2 partition."""
    p1_lba = 2048  # 1 MiB aligned
    p1_secs = (len(esp_bytes) + SECTOR - 1) // SECTOR
    p1_end = p1_lba + p1_secs - 1
    # Align Partition 2 to 1 MiB boundary
    p2_lba = ((p1_end + 1 + 2047) // 2048) * 2048
    p2_secs = 0 if rootfs_bytes is None else (len(rootfs_bytes) + SECTOR - 1) // SECTOR
    p2_end = p2_lba + p2_secs - 1
    # Reserve 1 MiB tail for backup GPT table + header
    total_lbas = ((p2_end + 64 + 2047) // 2048) * 2048
    last_lba = total_lbas - 1
    backup_entries_lba = last_lba - 32

    # Protective MBR (LBA 0)
    mbr = bytearray(SECTOR)
    mbr[446] = 0x00
    mbr[447:450] = b"\x00\x02\x00"
    mbr[450] = 0xEE  # GPT Protective
    mbr[451:454] = b"\xFF\xFF\xFF"
    struct.pack_into("<I", mbr, 454, 1)
    struct.pack_into("<I", mbr, 458, min(0xFFFFFFFF, total_lbas - 1))
    mbr[510:512] = b"\x55\xAA"

    # GPT Partition Entries (128 entries x 128 B = 16 KiB = 32 sectors)
    entries = bytearray(128 * 128)

    def put_part(idx: int, type_guid: str, part_guid: str, first: int, last: int, name: str) -> None:
        off = idx * 128
        entries[off : off + 16] = _gpt_guid_bytes(type_guid)
        entries[off + 16 : off + 32] = _gpt_guid_bytes(part_guid)
        struct.pack_into("<QQ", entries, off + 32, first, last)
        struct.pack_into("<Q", entries, off + 48, 0)
        enc = name.encode("utf-16le")[:72]
        entries[off + 56 : off + 56 + len(enc)] = enc

    put_part(
        0,
        "C12A7328-F81F-11D2-BA4B-00A0C93EC93B",
        "11111111-2222-4333-8444-555555550001",
        p1_lba,
        p1_end,
        "CorgOS-ESP",
    )
    if rootfs_bytes is not None:
        put_part(
            1,
            "0FC63DAF-8483-4772-8E79-3D69D8477DE4",
            USB_ROOT_GUID,
            p2_lba,
            p2_end,
            "CorgOS-Root",
        )
    entries_crc = zlib.crc32(entries) & 0xFFFFFFFF
    disk_guid = _gpt_guid_bytes("C0605000-2026-4000-8000-000000000001")

    def make_gpt_hdr(my_lba: int, alt_lba: int, ent_lba: int) -> bytes:
        h = bytearray(SECTOR)
        h[0:8] = b"EFI PART"
        struct.pack_into("<I", h, 8, 0x00010000)
        struct.pack_into("<I", h, 12, 92)
        struct.pack_into("<QQQQ", h, 24, my_lba, alt_lba, 34, backup_entries_lba - 1)
        h[56:72] = disk_guid
        struct.pack_into("<QIII", h, 72, ent_lba, 128, 128, entries_crc)
        hcrc = zlib.crc32(h[0:92]) & 0xFFFFFFFF
        struct.pack_into("<I", h, 16, hcrc)
        return bytes(h)

    primary_hdr = make_gpt_hdr(1, last_lba, 2)
    backup_hdr = make_gpt_hdr(last_lba, 1, backup_entries_lba)

    out_img.parent.mkdir(parents=True, exist_ok=True)
    with open(out_img, "wb") as f:
        f.truncate(total_lbas * SECTOR)
        f.seek(0)
        f.write(mbr)
        f.write(primary_hdr)
        f.write(entries)
        f.seek(p1_lba * SECTOR)
        f.write(esp_bytes)
        if rootfs_bytes is not None:
            f.seek(p2_lba * SECTOR)
            f.write(rootfs_bytes)
        f.seek(backup_entries_lba * SECTOR)
        f.write(entries)
        f.seek(last_lba * SECTOR)
        f.write(backup_hdr)


def write_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(1024 * 1024):
            h.update(chunk)
    digest = h.hexdigest()
    path.with_suffix(path.suffix + ".sha256").write_text(f"{digest}  {path.name}\n", encoding="utf-8")
    return digest


def check_release(arch: str, x86_v2: bool, rev: str, test_ssh_media: bool = False) -> None:
    manifest, content = corgos_run.release_manifest(arch, x86_v2, rev, test_ssh_media)
    if not manifest.is_file() or manifest.read_text(encoding="ascii") != content:
        raise ValueError("Live inputs are stale or mixed. Rebuild without --skip-build.")


def slot_manifest(target: str, rev: str, kernel: bytes, initrd: bytes) -> dict:
    if not re.fullmatch(r"[a-fA-F0-9]{4,12}|dev", rev):
        raise ValueError("Invalid RAM USB slot revision")
    boot = (ROOT / "corgos/abi/src/boot.rs").read_text(encoding="utf-8")
    abi = re.search(r"pub const BOOT_INFO_VERSION: u32 = (\d+);", boot)
    if abi is None or not kernel.startswith(b"\x7fELF") or not initrd.startswith(b"\x1f\x8b\x08"):
        raise ValueError("Invalid RAM USB slot payload")
    return {
        "target": target, "revision": rev, "boot_info_version": int(abi[1]),
        "kernel_sha256": hashlib.sha256(kernel).hexdigest(),
        "initrd_sha256": hashlib.sha256(initrd).hexdigest(),
    }


def read_slot(directory: Path, target: str, *, test_ssh_media: bool = False) -> tuple[str, bytes, bytes]:
    manifest = json.loads((directory / "slot.json").read_text(encoding="ascii"))
    rev = manifest["revision"]
    kernel = (directory / "corgos").read_bytes()
    initrd = (directory / "initrd.tar.gz").read_bytes()
    if manifest != slot_manifest(target, rev, kernel, initrd):
        raise ValueError("RAM USB recovery payload, CPU target or boot ABI mismatch")
    with tarfile.open(fileobj=io.BytesIO(initrd), mode="r:gz") as archive:
        for name in ("init", "live_rootfs.img", "posixd"):
            entries = [entry for entry in archive if entry.name == name]
            if len(entries) != 1 or not entries[0].isfile() or not entries[0].size:
                raise ValueError(f"Invalid RAM USB recovery archive member {name}")
            if name == "posixd":
                with archive.extractfile(entries[0]) as server:
                    corgos_run.check_ssh_media(server.read(), test_ssh_media)
    return rev, kernel, initrd


def iwl8265_ini(
    target: str, include_wifi: bool, recovery_slot: Path | None, probe: bool, station: bool,
) -> tuple[bytes, bytes]:
    """Return the normal boot setting (also slot A) and the trial B override."""
    enabled = include_wifi and target in ("x86_64", "x86_64-v2")
    if probe and station:
        raise ValueError("Choose either --iwl8265-probe or --iwl8265-station")
    if probe and (recovery_slot is None or not enabled):
        raise ValueError("An 8265 probe needs --recovery-slot and x86-64 Wi-Fi firmware")
    if station and not enabled:
        raise ValueError("--iwl8265-station requires x86-64 Wi-Fi firmware")
    normal = b"iwl8265_station = true\n" if enabled else b""
    return normal, b"iwl8265_probe = true\n" if probe else normal


def build_ram_usb(
    out: Path, target: str, efi_dst: str, loader: bytes, rev: str, kernel: bytes,
    initrd: bytes, esp_mib: int, recovery_slot: Path | None, log_device: str = "fb",
    *, include_wifi: bool = True, iwl8265_probe: bool = False, iwl8265_station: bool = False,
    test_ssh_media: bool = False,
) -> Path:
    """Default to A unless the operator presses B or requests this specific trial once."""
    normal_wifi, trial_wifi = iwl8265_ini(
        target, include_wifi, recovery_slot, iwl8265_probe, iwl8265_station,
    )
    if "LIVE.USB".encode("utf-16le") not in loader:
        raise ValueError("Rebuild with a RAM USB capable loader")
    files = {efi_dst: loader, "LIVE.USB": b"CorgOS RAM USB\n"}
    trial = (rev, kernel, initrd)
    manifest = slot_manifest(target, rev, kernel, initrd)
    slots = [trial]
    if recovery_slot is not None:
        # Recovery A must remain a standard build even when testing a lab B.
        slots.insert(0, read_slot(recovery_slot, target))
    for label, (version, elf, archive) in zip("AB", slots):
        base = f"EFI/CORGOS/{label}"
        files[f"{base}/corgos"] = elf
        files[f"{base}/initrd.tar.gz"] = archive
        ini = (
            f'log_device = {log_device}\nwatchdog_sec = 30\nlog_level = info\nrevision = "{version}"\n'
        ).encode("ascii")
        ini += trial_wifi if label == "B" else normal_wifi
        checksum = zlib.crc32(archive, zlib.crc32(elf, zlib.crc32(ini)))
        files[f"{base}/live.ini"] = f"crc32 = {checksum:08x}\n".encode("ascii") + ini
    mib = 1 << 20
    size = max(esp_mib, (sum(map(len, files.values())) + mib - 1) // mib + 4)
    esp = build_fat32_esp(files, size, "CORGOS_RAM")
    # Keep the source payload for a later trial, separate from the bootable image.
    meta = json.dumps(manifest, indent=2) + "\n"
    digest = hashlib.sha256(meta.encode("ascii")).hexdigest()[:12]
    directory = out / f"{target}-{rev}-{digest}"
    out.mkdir(parents=True, exist_ok=True)
    if directory.exists():
        if read_slot(directory, target, test_ssh_media=test_ssh_media) != trial:
            raise ValueError("Refusing to overwrite a different RAM USB payload")
    else:
        with tempfile.TemporaryDirectory(dir=out) as tmp:
            stage = Path(tmp) / "slot"
            stage.mkdir()
            (stage / "corgos").write_bytes(kernel)
            (stage / "initrd.tar.gz").write_bytes(initrd)
            (stage / "slot.json").write_text(meta, encoding="ascii")
            stage.rename(directory)
    print(f"[media] RAM USB payload: {directory}", flush=True)
    stem = "ab" if recovery_slot is not None else "ram"
    image = out / f"corgos-{stem}-{target}.img"
    partition = image.with_suffix(".esp")
    partition.write_bytes(esp)
    write_sha256(partition)
    build_usb_flash_img(esp, None, image)
    digest = write_sha256(image)
    print(f"[media] Built RAM USB: {image} ({size} MiB ESP) sha256={digest[:16]}...", flush=True)
    if recovery_slot is not None:
        print(f"[media] Optional one-boot B request from CorgOS: efivar set CorgosLiveTrial --hex {checksum:08x}")
    return image


def build_media(
    arch: str,
    out_dir: Path,
    x86_v2: bool = False,
    skip_build: bool = False,
    rootfs_mib: int = DEFAULT_ROOTFS_MIB,
    esp_mib: int = 48,
    rc_cmd: str | None = None,
    ram_usb: bool = False,
    recovery_slot: Path | None = None,
    include_wifi: bool = True,
    iwl8265_probe: bool = False,
    iwl8265_station: bool = False,
    test_ssh_media: bool = False,
) -> tuple[Path, Path]:
    with_wifi = arch == "x86_64" and include_wifi
    normal_wifi, _ = iwl8265_ini(
        arch, include_wifi, recovery_slot, iwl8265_probe, iwl8265_station,
    )
    if not skip_build:
        corgos_run.build_arch(
            arch, release=True, debug_pt_protect=False, x86_v2=x86_v2, test_ssh_media=test_ssh_media,
        )

    rev = corgos_run.get_git_rev()
    check_release(arch, x86_v2, rev, test_ssh_media)

    cfg = corgos_run.ARCH_CONFIG[arch]
    user_dir = ROOT / "target" / cfg["user_target"] / "release"
    kernel_path = ROOT / "target" / cfg["kernel_target"] / "release" / "kernel_start"
    boot_efi_path = ROOT / "target" / f"{arch}-unknown-uefi" / "release" / "boot_loader.efi"

    with tempfile.TemporaryDirectory(prefix="corgos_live_") as td:
        tmp = Path(td)
        rootfs_dir = tmp / "rootfs"
        (rootfs_dir / "bin").mkdir(parents=True)
        corgos_run.stage_symbols(rootfs_dir, kernel_path, user_dir, rev)
        corgos_run.stage_license(rootfs_dir, arch)
        linux_jail = corgos_run.make_linux_jail(rootfs_dir)

        for app in corgos_run.APPS:
            raw = bytearray((user_dir / app).read_bytes())
            if app == "linux_elf_probe" and len(raw) >= 16:
                raw[7] = 3
                dst = linux_jail / "bin" / app
            else:
                dst = rootfs_dir / "bin" / app
            dst.write_bytes(raw)
            os.chmod(dst, 0o700 if app in corgos_run.ROOT_ONLY_APPS else 0o755)

        for priv_dir in (rootfs_dir / "root", rootfs_dir / "etc" / "ssh", rootfs_dir / "var" / "cores"):
            priv_dir.mkdir(parents=True, exist_ok=True)
            os.chmod(priv_dir, 0o700)
        for pub_dir in (rootfs_dir / "home", rootfs_dir / "var" / "run"):
            pub_dir.mkdir(parents=True, exist_ok=True)
            os.chmod(pub_dir, 0o755)

        isa = "x86-64-v2" if (arch == "x86_64" and x86_v2) else ("x86-64-v3" if arch == "x86_64" else "ARMv8.4-A")
        version = corgos_run.get_version()
        corgos_run.stage_motds(rootfs_dir, arch, version)
        corgos_run.stage_live_account(rootfs_dir)
        corgos_run.stage_hwdata(rootfs_dir)
        corgos_run.stage_manpages(rootfs_dir)
        corgos_run.stage_music(rootfs_dir, live=True)
        if with_wifi:
            wifi_firmware.stage(rootfs_dir)
            print("[media] Verified Ethernet, Wi-Fi and Bluetooth firmware and notices", flush=True)

        boot_ini_bytes = (
            f'log_device = {cfg["log_device"]}\n'
            f"log_level = info\n"
            f'revision = "{rev}"\n'
        ).encode("utf-8") + normal_wifi
        kernel_bytes = kernel_path.read_bytes()
        boot_efi_bytes = boot_efi_path.read_bytes()
        efi_name = cfg["boot_efi"].upper()
        efi_dst = f"EFI/BOOT/{efi_name}"

        # Stage UEFI boot payload on Live rootfs so `/bin/install` can install onto target ESPs.
        boot_payload_dir = rootfs_dir / "usr" / "share" / "corgos-boot"
        boot_payload_dir.mkdir(parents=True, exist_ok=True)
        (boot_payload_dir / efi_name).write_bytes(boot_efi_bytes)
        (boot_payload_dir / "corgos").write_bytes(kernel_bytes)
        (boot_payload_dir / cfg["boot_ini"]).write_bytes(boot_ini_bytes)

        if rc_cmd is not None:
            (rootfs_dir / "etc" / "rc.sh").write_text(rc_cmd + "\n", encoding="utf-8")

        corgos_run.set_rootfs_modes(rootfs_dir)
        rootfs_img = tmp / "live_rootfs.img"
        mkext2.build_ext2_image(rootfs_dir, rootfs_img, size_mib=rootfs_mib)
        rootfs_bytes = rootfs_img.read_bytes()

        # 1. USB flash ESP boots directly from the kernel's linked compressed `.initrd`
        #    (persistent ext2 rootfs sits in GPT Partition 2).
        # 2. Live ISO ESP carries a gzip-compressed external `initrd.tar.gz` override
        #    bundling `live_rootfs.img` for diskless RAM-disk boot.
        iso_initrd = tmp / "iso-initrd.tar"
        with tarfile.open(iso_initrd, "w", format=tarfile.USTAR_FORMAT) as tf:
            for srv in corgos_run.SERVERS:
                tf.add(user_dir / srv, arcname=srv)
            tf.add(rootfs_img, arcname="live_rootfs.img")
        iso_initrd_gz = gzip.compress(iso_initrd.read_bytes(), compresslevel=9, mtime=0)

        # Ensure FAT32 ESP has headroom for kernel + optional external initrd + metadata.
        usb_esp_mib = max(esp_mib, len(kernel_bytes) // (1024 * 1024) + 12)
        iso_esp_mib = max(esp_mib, (len(kernel_bytes) + len(iso_initrd_gz)) // (1024 * 1024) + 12)

        usb_esp = build_fat32_esp(
            {
                efi_dst: boot_efi_bytes,
                "corgos": kernel_bytes,
                cfg["boot_ini"]: f"root_part_guid = {USB_ROOT_GUID}\n".encode() + boot_ini_bytes,
            },
            size_mib=usb_esp_mib,
        )
        iso_esp = build_fat32_esp(
            {
                efi_dst: boot_efi_bytes,
                "corgos": kernel_bytes,
                cfg["boot_ini"]: boot_ini_bytes,
                "initrd.tar.gz": iso_initrd_gz,
            },
            size_mib=iso_esp_mib,
        )

        suffix = f"{arch}-v2" if (arch == "x86_64" and x86_v2) else arch
        out_iso = out_dir / f"corgos-live-{suffix}.iso"
        out_usb = out_dir / f"corgos-live-{suffix}.img"

        readme = (
            f"CorgOS Live Media v{version} ({arch}, {isa})\n"
            f"Boot via UEFI (x86_64: EFI/BOOT/BOOTX64.EFI, aarch64: EFI/BOOT/BOOTAA64.EFI).\n"
            f"USB image layout: GPT Partition 1 = FAT32 ESP, Partition 2 = ext2 rootfs.\n"
        ).encode("utf-8")
        build_live_iso(bytes(iso_esp), readme, out_iso)
        build_usb_flash_img(bytes(usb_esp), rootfs_bytes, out_usb)

        iso_sha = write_sha256(out_iso)
        usb_sha = write_sha256(out_usb)
        print(
            f"[media] Built Live ISO: {out_iso} ({out_iso.stat().st_size >> 20} MiB) sha256={iso_sha[:16]}...",
            flush=True,
        )
        print(
            f"[media] Built Live USB: {out_usb} ({out_usb.stat().st_size >> 20} MiB) sha256={usb_sha[:16]}...",
            flush=True,
        )
        if ram_usb or recovery_slot is not None:
            build_ram_usb(
                out_dir / "ram", suffix, efi_dst, boot_efi_bytes, rev, kernel_bytes,
                iso_initrd_gz, esp_mib, recovery_slot, cfg["log_device"] if rc_cmd is not None else "fb",
                include_wifi=include_wifi, iwl8265_probe=iwl8265_probe, iwl8265_station=iwl8265_station,
                test_ssh_media=test_ssh_media,
            )
        return out_iso, out_usb


def main() -> int:
    ap = argparse.ArgumentParser(description="Build UEFI-bootable CorgOS Live ISO and USB flash image")
    ap.add_argument("-a", "--arch", choices=["x86_64", "aarch64"], default="x86_64")
    ap.add_argument("--x86-v2", action="store_true", help="Build x86-64-v2 variant (no AVX/AVX2)")
    ap.add_argument("--out-dir", type=Path, help="Defaults to target/media or target/media-test-ssh for lab builds")
    ap.add_argument("--test-ssh-media", action="store_true", help=corgos_run.TEST_SSH_MEDIA_HELP)
    ap.add_argument("--no-network-firmware", "--no-wifi-firmware", dest="no_wifi_firmware",
                    action="store_true", help="Omit /lib/firmware. Embedded x86-64 Bluetooth firmware and notices remain.")
    ap.add_argument("--iwl8265-probe", action="store_true", help="Use the 8265 probe instead of station mode in RAM trial B only")
    ap.add_argument("--iwl8265-station", action="store_true", help="Enable 8265 station mode (already the default on x86-64 with firmware)")
    ap.add_argument("--rootfs-mib", type=int, default=DEFAULT_ROOTFS_MIB, help="Root ext2 filesystem size in MiB")
    ap.add_argument("--esp-mib", type=int, default=48, help="Minimum FAT32 ESP size in MiB")
    ap.add_argument("--rc-cmd", type=str, default=None, help="Optional /etc/rc.sh command for automated boot testing")
    ap.add_argument("--skip-build", action="store_true", help="Skip cargo builds and reuse existing target binaries")
    ap.add_argument("--ram-usb", action="store_true", help="Also build a USB with an in-memory root")
    ap.add_argument("--recovery-slot", type=Path, help="Prior RAM USB payload directory for default A, current build becomes trial B")
    args = ap.parse_args()

    build_media(
        arch=args.arch,
        out_dir=args.out_dir or ROOT / "target" / ("media-test-ssh" if args.test_ssh_media else "media"),
        x86_v2=args.x86_v2,
        skip_build=args.skip_build,
        rootfs_mib=args.rootfs_mib,
        esp_mib=args.esp_mib,
        rc_cmd=args.rc_cmd,
        ram_usb=args.ram_usb,
        recovery_slot=args.recovery_slot,
        include_wifi=not args.no_wifi_firmware,
        iwl8265_probe=args.iwl8265_probe,
        iwl8265_station=args.iwl8265_station,
        test_ssh_media=args.test_ssh_media,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
