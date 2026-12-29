#!/usr/bin/env python3
"""Exercise the Live installer on disposable Q35 AHCI and NVMe disks.

Use an ordinary x86_64 Live ISO with interactive login. No host disk, network,
or persistent firmware store is attached. Example after build_live_media.py:

    python3 tools/test_internal_install.py --kvm
"""

from __future__ import annotations

import argparse
import hashlib
import re
import struct
import tempfile
import uuid
import zlib
from pathlib import Path

import test_internal_storage as storage
import test_live_install as live

DEVICES = {"ahci": "/dev/sda", "nvme": "/dev/nvme0n1"}
MODES = ("negative", "partition", "gap")
MIB = 1 << 20
SECTOR = live.SECTOR
DISK_MIB = 256
ESP_START = live.ESP_LBA * SECTOR
ESP_END = ESP_START + live.ESP_MIB * MIB
ROOT_START = ESP_END + 8 * MIB
ROOT_END = ROOT_START + 80 * MIB
MS_DATA = "ebd0a0a2-b9e5-4433-87c0-68b6b72699c7"
ENTRY = struct.Struct("<16s16sQQQ72s")
KEEP = {
    # Deliberately unbootable. The only way back in is the installed vendor loader.
    "EFI/BOOT/BOOTX64.EFI": b"Existing fallback" * 65,
    "EFI/Microsoft/Boot/bootmgfw.efi": b"Existing Windows Boot Manager" * 45,
    "EFI/fedora/grubx64.efi": b"Existing GRUB" * 67,
}
PASSWORD = "temporary-internal-test"
PROMPT = ":/home/corgi$"
COMPLETE = "CorgOS UEFI installation complete"


def require(condition: bool, message: str, log: str = "") -> None:
    if not condition:
        tail = log.replace(PASSWORD, "<redacted>")[-1800:]
        raise SystemExit(f"[internal-install] FAIL: {message}\n{tail}")


def make_disk(disk: Path, gap: bool) -> bytes:
    """Slot order differs from LBA order. Gap 1 is smaller than the final gap."""
    live.make_gpt_disk(disk, DISK_MIB, live.ESP_MIB, esp_files=KEEP)
    folder = disk.parent / "decoy"
    (folder / "bin").mkdir(parents=True)
    (folder / "bin/sh").write_bytes(b"wrong root")
    decoy = disk.parent / "decoy.img"
    live.blm.mkext2.build_ext2_image(folder, decoy, size_mib=8)
    with disk.open("r+b") as f:
        f.seek(2 * SECTOR)
        entries = bytearray(f.read(128 * ENTRY.size))

        def put(slot: int, kind: str, name: str, start: int, end: int) -> None:
            guid = uuid.UUID(f"22222222-3333-4444-8555-66666666{slot:04d}")
            ENTRY.pack_into(entries, ENTRY.size * (slot - 1), uuid.UUID(kind).bytes_le, guid.bytes_le,
                            start // SECTOR, end // SECTOR - 1, 0, name.encode("utf-16le"))

        if not gap:
            put(2, storage.LINUX, "Existing", ROOT_START, ROOT_END)
        put(3, storage.SCRATCH, "CorgOS-Scratch", ESP_END, ROOT_START)
        put(4, MS_DATA, "Existing data", ROOT_END, ROOT_END + 8 * MIB)
        storage.write_gpt(f, entries)
        f.seek(ESP_END)
        f.write(decoy.read_bytes())
        f.seek(ROOT_END)
        f.write(b"\x91\x62" * (4 * MIB))
        f.write(b"Unselected free space" * 100)
    return bytes(entries)


def protected_bytes(disk: Path) -> bytes:
    """Cover the MBR, header metadata, padding, neighbors and unused space."""
    digest = hashlib.sha256()
    with disk.open("rb") as f:
        for offset in (SECTOR, DISK_MIB * MIB - SECTOR):
            f.seek(offset)
            header = f.read(SECTOR)
            # Only the two checksums may change when adding a partition.
            digest.update(header[:16] + header[20:88] + header[92:])
        for start, end in ((0, SECTOR), (34 * SECTOR, ESP_START), (ESP_END, ROOT_START),
                           (ROOT_END, DISK_MIB * MIB - 33 * SECTOR)):
            f.seek(start)
            while start < end:
                chunk = f.read(min(MIB, end - start))
                require(bool(chunk), "truncated disk")
                digest.update(chunk)
                start += len(chunk)
    return digest.digest()


def verify_gpt(disk: Path, original: bytes, gap: bool) -> uuid.UUID:
    """Both CRCs and both copies must agree. Only slot 2 can change."""
    last = DISK_MIB * MIB // SECTOR - 1
    require(disk.stat().st_size == DISK_MIB * MIB, "disk size changed")
    expected = bytearray(original)
    with disk.open("rb") as f:
        for lba, other, table in ((1, last, 2), (last, 1, last - 32)):
            f.seek(lba * SECTOR)
            header = bytearray(f.read(SECTOR))
            crc = struct.unpack_from("<I", header, 16)[0]
            struct.pack_into("<I", header, 16, 0)
            require(header[:8] == b"EFI PART" and zlib.crc32(header[:92]) == crc
                    and struct.unpack_from("<QQQQ", header, 24) == (lba, other, 34, last - 33)
                    and struct.unpack_from("<QII", header, 72) == (table, 128, ENTRY.size),
                    f"bad GPT header at LBA {lba}")
            f.seek(table * SECTOR)
            entries = f.read(len(original))
            require(zlib.crc32(entries) == struct.unpack_from("<I", header, 88)[0], "bad GPT array CRC")
            if lba == 1 and gap:
                generated = ENTRY.unpack_from(entries, ENTRY.size)[1]
                require(generated != bytes(16), "empty GUID on newly created partition")
                ENTRY.pack_into(expected, ENTRY.size, uuid.UUID(storage.LINUX).bytes_le, generated,
                                ROOT_START // SECTOR, ROOT_END // SECTOR - 1, 0, "CorgOS-Root".encode("utf-16le"))
            require(entries == expected, "unexpected GPT edit or wrong root extent")
    return uuid.UUID(bytes_le=ENTRY.unpack_from(expected, ENTRY.size)[1])


def boot_option(entries: bytes) -> str:
    """EFI_LOAD_OPTION with an HD()/File() path in the guest's private OVMF store."""
    _, guid, start, end, _, _ = ENTRY.unpack_from(entries)
    hd = struct.pack("<BBHIQQ16sBB", 4, 1, 42, 1, start, end - start + 1, guid, 2, 2)
    name = "\\EFI\\CORGOS\\BOOTX64.EFI\0".encode("utf-16le")
    path = hd + struct.pack("<BBH", 4, 4, len(name) + 4) + name + b"\x7f\xff\x04\x00"
    option = struct.pack("<IH", 1, len(path)) + "Test\0".encode("utf-16le") + path
    return f"sudo efivar set BootC097 -g global --hex {option.hex()}"


def confirm(dev: str, selector: str, reply: str | None = None) -> list[tuple[str, str]]:
    typed = f"INSTALL {dev} {selector}"
    return [*live.password_dialogue(PASSWORD), (f"Type {typed} to continue:", typed if reply is None else reply)]


def run_case(work: Path, args: argparse.Namespace, backend: str, mode: str) -> None:
    dev = DEVICES[backend]
    gap = mode == "gap"
    disk = work / "target.img"
    original = make_disk(disk, gap)
    print(f"[internal-install] {backend} {mode}", flush=True)

    def boot(dialogue: list[tuple[str, str]], installed: bool = False) -> str:
        try:
            log = live.run_qemu_uefi(
                args.ovmf_dir / "OVMF_CODE.fd", args.ovmf_dir / "OVMF_VARS.fd",
                work, None if installed else args.iso, disk, dialogue=dialogue, timeout_sec=180,
                use_kvm=args.kvm, internal=backend, reuse_vars=installed,
            )
        except SystemExit as exc:
            raise SystemExit(str(exc).replace(PASSWORD, "<redacted>")) from None
        require(PASSWORD not in log, "password echoed")
        require("System is going down for poweroff" in log and "USER PANIC" not in log, "guest shutdown", log)
        return log

    start = [("login:", "corgi"), ("Password:", ""), (PROMPT, "cat /proc/mounts"), (PROMPT, "sudo install --list")]
    install = f"sudo install --disk {dev} --yes"
    if mode == "negative":
        before = live.sha256_file(disk)
        refusals = {
            "": f"{dev} requires --root-part N or --gap N",
            " --root-part 1": "does not exist or overlaps the ESP",
            " --root-part 4": "is not a Linux/CorgOS filesystem partition",
            " --root-part 3": "below required 64 MiB",
            " --gap 9": "gap 9 does not exist",
            " --gap 1 --root-part 2": "choose exactly one --root-part or --gap",
        }
        log = boot([
            *start, *((PROMPT, install + flags) for flags in refusals),
            (PROMPT, install + " --root-part 2"), *confirm(dev, "p2", "YES"),
            (PROMPT, install + " --root-part 2"), *confirm(dev, "p2", "INSTALL /dev/vda p2"),
            (PROMPT, install + " --gap 1"), *confirm(dev, "g1", f"INSTALL {dev} g2"),
            (PROMPT, "sudo poweroff"),
        ])
        require(live.sha256_file(disk) == before, "a rejected install changed the disk")
        for message in refusals.values():
            require(message in log, f"missing refusal: {message}", log)
        require(log.count("aborted without modifying disk") == 3 and COMPLETE not in log,
                "incorrect confirmation was accepted", log)
        return

    before = protected_bytes(disk)
    hostname = f"installed-{backend}-{mode}"
    target, token = ("--gap 1", "g1") if gap else ("--root-part 2", "p2")
    log = boot([
        *start, (PROMPT, f"{install} {target} --hostname {hostname}"), *confirm(dev, token),
        (PROMPT, boot_option(original)), (PROMPT, "sudo efivar bootnext C097"), (PROMPT, "sudo poweroff"),
    ])
    require("/dev/ram0 / ext2" in log and COMPLETE in log, "Live install failed", log)
    if gap:
        require(re.search(r"gap 1:\s+unallocated\s+80 MiB", log) is not None
                and "gap 2:" in log and f"Selected gap: 1 on {dev}" in log,
                "missing or inconsistent gap selection", log)
    require("Set UEFI BootNext = C097" in log, "could not select the installed vendor loader", log)
    require(protected_bytes(disk) == before, "unselected sectors changed during installation")
    guid = verify_gpt(disk, original, gap)
    live.check_esp_loaders(disk, KEEP)
    ini = "EFI/CORGOS/corgos-boot-x86_64.ini"
    config = live.read_esp_files(disk, [ini])[ini][1]
    require(re.findall(rb"(?m)^root_part_guid\s*=\s*(\S+)", config) == [str(guid).encode()],
            "boot selector differs from the selected GPT partition")

    # Cold boot with the ISO detached. The fallback remains untouched and cannot boot.
    marker = "INTERNAL_DISK_WRITE_OK"
    installed_log = boot([
        ("login:", "root"), ("Password:", PASSWORD), (":/#", "cat /etc/hostname"),
        (":/#", "cat /proc/mounts"), (":/#", f"echo {marker} > /probe"), (":/#", "cat /probe"),
        (":/#", "sync"), (":/#", "poweroff"),
    ], installed=True)
    require(hostname in installed_log.splitlines() and f"{dev} / ext2 rw" in installed_log
            and marker in installed_log.splitlines(), "wrong installed root or login", installed_log)
    with disk.open("rb") as f:
        f.seek(ROOT_START)
        require((marker + "\n").encode() in f.read(ROOT_END - ROOT_START), "write missing on selected root")
    require(protected_bytes(disk) == before, "reboot wrote outside the selected partitions")
    require(verify_gpt(disk, original, gap) == guid, "root GUID changed during reboot")
    live.check_esp_loaders(disk, KEEP)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--iso", type=Path, default=live.ROOT / "target/media/corgos-live-x86_64.iso")
    parser.add_argument("--ovmf-dir", type=Path, default=live.ROOT / "edk2-uefi/ovmf-x64")
    parser.add_argument("--backend", choices=DEVICES)
    parser.add_argument("--mode", choices=MODES)
    parser.add_argument("--kvm", action="store_true")
    args = parser.parse_args()
    for path in (args.iso, args.ovmf_dir / "OVMF_CODE.fd", args.ovmf_dir / "OVMF_VARS.fd"):
        if not path.is_file() or "," in str(path):
            parser.error(f"expected a regular image file without commas: {path}")
    for backend in ([args.backend] if args.backend else DEVICES):
        for mode in ([args.mode] if args.mode else MODES):
            with tempfile.TemporaryDirectory(prefix="corgos-internal-") as tmp:
                run_case(Path(tmp), args, backend, mode)
            print(f"[internal-install] PASS: {backend} {mode}", flush=True)


if __name__ == "__main__":
    main()
