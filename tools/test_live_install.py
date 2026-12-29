#!/usr/bin/env python3
"""End-to-end UEFI QEMU verification of the CorgOS Live ISO and `/bin/install`.

Tests on x86_64 UEFI (OVMF):
1. No-shrink safety guard: boots the Live ISO with a GPT disk whose existing partitions
   occupy the entire disk (0 MiB unallocated) and verifies `/bin/install` refuses to
   shrink any partition and leaves the disk SHA-256 unchanged. Repeats the check on
   a disk with free unpartitioned space but a full ESP and a stale FSInfo hint.
   Also rejects unselected internal partitions, a Live USB marker on the ESP,
   malformed boot settings and a duplicate root selector before writing.
2. Live UEFI installation: boots the Live ISO with a 144 MiB GPT disk containing only
   a pre-existing 48 MiB FAT32 ESP and 95 MiB of unallocated space; runs
   `sudo install` from the Live corgi account. Checks failed and cancelled account
   setup before installing with independent root and administrator passwords.
3. Installed disk boot: detaches the Live ISO completely, boots UEFI directly from the
   installed GPT disk, and verifies both logins, sudo, `/etc/hostname`, `/bin/man`, `/bin/find`, `/bin/grep`,
   `/bin/xxd`, `/bin/date`, `/bin/geoip`, `/bin/ulimit`, `/bin/minesweeper`, `/bin/tetris`,
   and `/bin/loderunner`.
4. Pre-created root: installs into slot 33 behind another CorgOS filesystem,
   replaces only the x64 fallback without a flag, boots the selected volume
   and archives only its pending crash record. A separate shared ESP install
   must preserve the existing fallback, Windows and GRUB loaders.
5. Boot the generated USB image via xHCI with another possible root on VirtIO.
6. Try RAM USB slot B once by firmware request and once by key, verifying A
   after each reboot. Retry with a damaged B archive.
"""

from __future__ import annotations

import argparse
import hashlib
import mmap
import re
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
import wifi_firmware  # noqa: E402

SECTOR = 512
ESP_LBA = 2048
ESP_MIB = 48
BOOT_DIR = "/usr/share/corgos-boot"
MUSIC_DIR = "/usr/share/music"
LICENSE_PATH = "/usr/share/licenses/corgos/LICENSE"
MUSIC_PATHS = [f"{MUSIC_DIR}/{name}" for name in sorted(blm.corgos_run.LIVE_MUSIC_SHA256)]
PAYLOAD_MODES = {
    BOOT_DIR: 0o40700,
    f"{BOOT_DIR}/corgos": 0o100600,
    f"{BOOT_DIR}/BOOTX64.EFI": 0o100600,
    f"{BOOT_DIR}/corgos-boot-x86_64.ini": 0o100600,
    MUSIC_DIR: 0o40755,
    LICENSE_PATH: 0o100644,
    **dict.fromkeys(MUSIC_PATHS, 0o100644),
}


def check_payload(log: str) -> None:
    # Check the initial audit as well as the modes after posixd migration.
    if not re.search(r"status=\w+ errors=\d+ warnings=\d+", log) or f"permissions {BOOT_DIR}" in log:
        raise SystemExit("[e2e-install] FAIL: boot payload failed startup permission audit")
    for path, mode in PAYLOAD_MODES.items():
        if not re.search(rf"path={re.escape(path)} ino=\d+ mode={mode:#o} uid=0 gid=0 ", log):
            raise SystemExit(f"[e2e-install] FAIL: missing or insecure payload {path}")
    if f"{sha256_file(ROOT / 'LICENSE')}  {LICENSE_PATH} " not in log:
        raise SystemExit("[e2e-install] FAIL: missing or altered MIT notice")
    # Match Bark's numbered playlist, excluding echoed stat commands and file metadata.
    listed = re.findall(r"\b\d+\. [^\r\n]*\) (/usr/share/music/[^\r\n]+\.mp3)", log)
    if listed != MUSIC_PATHS:
        raise SystemExit(f"[e2e-install] FAIL: unexpected Bark playlist {listed!r}")


def _guid_le(u: str) -> bytes:
    return uuid.UUID(u).bytes_le


def crash_record(message: bytes) -> bytes:
    """Pending v1 DiskCrashRecord. The consumed flag and checksum are excluded from CRC32."""
    record = bytearray(1024)
    struct.pack_into("<QIIQ", record, 0, 0x43524744534B4352, 1, 4, 17)
    struct.pack_into("<I", record, 64, len(message))
    record[104:104 + len(message)] = message
    crc = zlib.crc32(record[:24] + record[28:68] + record[72:104 + len(message)])
    struct.pack_into("<I", record, 68, crc)
    return bytes(record)


def make_gpt_disk(
    out_img: Path,
    total_mib: int,
    esp_mib: int,
    fill_rest_with_ms_data: bool = False,
    full_esp: bool = False,
    decoy: bytes | None = None,
    esp_files: dict[str, bytes] | None = None,
) -> None:
    """Create a UEFI/GPT disk image with a formatted FAT32 ESP and optional tail partition."""
    total_lbas = total_mib * 2048
    last_lba = total_lbas - 1
    backup_entries_lba = last_lba - 32
    first_usable = 34
    last_usable = backup_entries_lba - 1

    files = dict(esp_files or {})
    if full_esp:
        files["PAD.BIN"] = bytes((esp_mib - 2) << 20)
    if decoy is not None:
        files["initrd.tar.gz"] = b"stale override from old media"
    esp_bytes = blm.build_fat32_esp(files, size_mib=esp_mib, volume_label="TARGET_ESP")
    if full_esp:
        for sector in (1, 7):
            struct.pack_into("<I", esp_bytes, sector * SECTOR + 488, 90_000)
    p1_lba = ESP_LBA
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
    elif decoy is not None:
        linux = "0FC63DAF-8483-4772-8E79-3D69D8477DE4"
        root_lba = p1_end + 1 + len(decoy) // SECTOR
        put_part(1, linux, "22222222-3333-4444-8555-666666660002", p1_end + 1, root_lba - 1, "CorgOS-Root")
        put_part(32, linux, "22222222-3333-4444-8555-666666660033", root_lba, last_usable, "Existing")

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
        if decoy is not None:
            f.write(decoy)
        f.seek(backup_entries_lba * SECTOR)
        f.write(entries)
        f.seek(last_lba * SECTOR)
        f.write(make_hdr(last_lba, 1, backup_entries_lba))


def read_esp_files(disk: Path, paths: list[str]) -> dict[str, tuple[int, bytes]]:
    """Read FAT chains in the test ESP and return each file's disk offset and contents."""
    with disk.open("rb") as f:
        f.seek(ESP_LBA * SECTOR)
        boot = f.read(SECTOR)
        sectors = struct.unpack_from("<I", boot, 32)[0]
        if boot[13] != 1 or sectors < 2 or (ESP_LBA + sectors) * SECTOR > disk.stat().st_size:
            raise SystemExit("[e2e-install] FAIL: invalid FAT32 test ESP geometry")
        esp = boot + f.read((sectors - 1) * SECTOR)
    fat = struct.unpack_from("<H", esp, 14)[0] * SECTOR
    data = fat + esp[16] * struct.unpack_from("<I", esp, 36)[0] * SECTOR
    root = struct.unpack_from("<I", esp, 44)[0]

    def chain(cluster: int) -> bytearray:
        result = bytearray()
        seen = set()
        while cluster < 0x0FFFFFF8:
            offset = data + (cluster - 2) * SECTOR
            if cluster < 2 or offset + SECTOR > len(esp) or cluster in seen:
                raise SystemExit(f"[e2e-install] FAIL: invalid ESP cluster {cluster}")
            seen.add(cluster)
            result.extend(esp[offset:offset + SECTOR])
            cluster = struct.unpack_from("<I", esp, fat + 4 * cluster)[0] & 0x0FFFFFFF
        return result

    def lookup(parent: int, name: str) -> tuple[int, int]:
        directory = chain(parent)
        short = blm._make_short_name(name, 1)
        long_name = b""
        checksum = None
        for i in range(0, len(directory), 32):
            entry = directory[i:i + 32]
            if entry[0] == 0:
                break
            if entry[0] == 0xE5:
                long_name = b""
                continue
            if entry[11] == 0x0F:
                # FAT stores long name fragments in reverse order before the short entry.
                checksum = entry[13]
                long_name = entry[1:11] + entry[14:26] + entry[28:32] + long_name
                continue
            matches = entry[:11] == short
            if long_name:
                matches = (
                    checksum == blm._lfn_checksum(entry[:11])
                    and long_name.decode("utf-16le").split("\0", 1)[0].upper() == name.upper()
                )
                long_name = b""
            if matches and not entry[11] & 0x08:
                high, low, size = struct.unpack_from("<H4xHI", entry, 20)
                return (high << 16) | low, size
        raise SystemExit(f"[e2e-install] FAIL: missing ESP entry {name}")

    files = {}
    for path in paths:
        cluster = root
        for name in path.split("/"):
            cluster, size = lookup(cluster, name)
        payload = bytes(chain(cluster)[:size])
        if len(payload) != size:
            raise SystemExit(f"[e2e-install] FAIL: short ESP file {path}")
        files[path] = ESP_LBA * SECTOR + data + (cluster - 2) * SECTOR, payload
    return files


def check_esp_loaders(disk: Path, expected: dict[str, bytes]) -> dict[str, int]:
    offsets = {}
    for path, (offset, payload) in read_esp_files(disk, list(expected)).items():
        if payload != expected[path]:
            raise SystemExit(f"[e2e-install] FAIL: incorrect ESP loader {path}")
        offsets[path] = offset
    return offsets


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        while chunk := f.read(1024 * 1024):
            h.update(chunk)
    return h.hexdigest()


def password_dialogue(password: str, confirm: str | None = None) -> list[tuple[str, str]]:
    """Respond only to the installer's two no-echo terminal prompts."""
    return [("New password:", password), ("Retype new password:", password if confirm is None else confirm)]


def run_qemu_uefi(
    ovmf_code: Path,
    ovmf_vars_src: Path,
    work_dir: Path,
    iso_path: Path | None,
    disk_path: Path,
    dialogue: list[tuple[str, str]] | None = None,
    timeout_sec: int = 120,
    use_kvm: bool = False,
    usb_boot: Path | None = None,
    test_identity: bool = False,
    reuse_vars: bool = False,
    try_b: bool = False,
    *,
    internal: str | None = None,
) -> str:
    vars_copy = work_dir / "ovmf_vars.fd"
    if not reuse_vars:
        shutil.copy2(ovmf_vars_src, vars_copy)
    bootindex = 2 if iso_path is not None else 1
    target = {
        None: "virtio-blk-pci,drive=tgt0,disable-legacy=on",
        "ahci": f"ide-hd,bus=ide.0,drive=tgt0,bootindex={bootindex}",
        "nvme": f"nvme,serial=corgos-test,drive=tgt0,bootindex={bootindex}",
    }[internal]
    cmd = [
        "qemu-system-x86_64",
        "-device", "virtio-rng-pci",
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
        "-nic",
        "none",
        "-drive",
        f"if=pflash,format=raw,readonly=on,file={ovmf_code}",
        "-drive",
        f"if=pflash,format=raw,file={vars_copy}",
        "-drive",
        f"file={disk_path},format=raw,if=none,id=tgt0",
        "-device",
        target,
        "-device",
        "isa-debug-exit",
    ]
    if test_identity:
        nvme = work_dir / "identity.img"
        with nvme.open("wb") as volume:
            volume.truncate(512 * 1024 * 1024)
        cmd.extend([
            "-smbios", "type=1,manufacturer=LENOVO,product=20KHCTO1WW,version=ThinkPad X1 Carbon 6th,serial=PRIVATE-DMI",
            "-drive", f"if=none,id=identity,format=raw,file={nvme}",
            "-device", "nvme,drive=identity,serial=PRIVATE-SSD",
        ])
    if iso_path is not None:
        cmd.extend([
            "-drive",
            f"file={iso_path},media=cdrom,readonly=on,if=none,id=cd0",
            "-device",
            "ide-cd,bus=ide.1,drive=cd0,bootindex=1" if internal == "ahci" else "ide-cd,drive=cd0,bootindex=1",
        ])
    if usb_boot is not None:
        cmd.extend([
            "-device", "qemu-xhci,id=xhci",
            "-drive", f"file={usb_boot},format=raw,if=none,id=flash",
            "-device", "usb-storage,drive=flash,bus=xhci.0,bootindex=1",
        ])

    if not dialogue and not try_b:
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
    last_response = 0
    sent_b = False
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
            if try_b and not sent_b and b"Press B to try" in out_buf:
                proc.stdin.write(b"b")
                proc.stdin.flush()
                sent_b = True
            # Match only output since the previous input. A delayed password
            # prompt cannot cause a response to land in a shell command.
            if dialogue and cmd_idx < len(dialogue):
                prompt, response = dialogue[cmd_idx]
                if not out_buf[last_response:].rstrip().endswith(prompt.encode()):
                    continue
                last_response = len(out_buf)
                # Ctrl-D interrupts raw password entry without a trailing
                # carriage return that could reach the parent shell.
                line = b"\x04" if response == "\x04" else (response + "\r").encode()
                for off in range(0, len(line), 8):
                    proc.stdin.write(line[off : off + 8])
                    proc.stdin.flush()
                    time.sleep(0.02)
                cmd_idx += 1
        if proc.poll() is not None:
            break
    try:
        proc.terminate()
        proc.wait(timeout=5)
    except Exception:
        proc.kill()
        proc.wait(timeout=5)
    if dialogue and cmd_idx != len(dialogue):
        tail = out_buf[-450:]
        for prompt, response in dialogue:
            if prompt.lower().endswith("password:") and response:
                tail = tail.replace(response.encode(), b"<redacted>")
        raise SystemExit(f"[e2e-install] FAIL: expected {dialogue[cmd_idx][0]!r}, tail {tail!r}")
    return out_buf.decode("utf-8", errors="replace")


def check_cancelled_install(ovmf_code: Path, ovmf_vars: Path, tmp: Path, inst_iso: Path,
                            target_disk: Path, kvm: bool) -> None:
    root_password = uuid.uuid4().hex
    password = uuid.uuid4().hex
    local = ":/home/corgi$"
    # Every failure below has a valid disk and boot payload. Even --yes
    # must stop before the GPT, root partition or ESP can be touched.
    before_sha = sha256_file(target_disk)
    rejected = run_qemu_uefi(
        ovmf_code, ovmf_vars, tmp, inst_iso, target_disk, use_kvm=kvm,
        dialogue=[
            ("login:", "corgi"), ("Password:", ""),
            (local, "sudo install --disk /dev/vda --user corgi --group root --yes"),
            (local, "sudo install --disk /dev/vda --yes"),
            *password_dialogue(""),
            (local, "sudo install --disk /dev/vda --yes"),
            *password_dialogue(root_password, "\x04"),
            (local, "sudo install --disk /dev/vda --yes"),
            *password_dialogue(root_password, password),
            (local, "sudo install --disk /dev/vda --user corgi --group staff --yes"),
            *password_dialogue(root_password), *password_dialogue(password, root_password),
            (local, "sudo install --disk /dev/vda"),
            ("New administrator username (empty for root only):", ""),
            *password_dialogue(root_password),
            ("Type YES to continue:", "NO"),
            (local, "sudo poweroff"),
        ],
    )
    if (sha256_file(target_disk) != before_sha or "[1/4]" in rejected
            or "invalid or reserved primary group" not in rejected
            or "password must contain" not in rejected
            or "password entry cancelled" not in rejected
            or rejected.count("passwords must match") != 2
            or "aborted without modifying disk" not in rejected
            or root_password in rejected or password in rejected):
        raise SystemExit("[e2e-install] FAIL: rejected account setup or cancelled install")
    print("[e2e-install] PASS: invalid passwords and cancellation preserved the disk.", flush=True)

def main() -> int:
    ap = argparse.ArgumentParser(description="End-to-end QEMU test for CorgOS Live ISO installer")
    ap.add_argument("--skip-build", action="store_true", help="Reuse already-built target binaries")
    ap.add_argument("--kvm", action="store_true", help="Enable KVM acceleration (Linux host)")
    args = ap.parse_args()
    firmware = wifi_firmware.files()
    inspect_wifi = []
    for name in firmware:
        inspect_wifi.extend([f"stat /lib/firmware/{name}", f"pkgget --sha256-file /lib/firmware/{name}"])

    def check_wifi(log: str) -> None:
        for name, (_, digest) in firmware.items():
            path = f"/lib/firmware/{name}"
            if f"{digest}  {path} " not in log or not re.search(
                rf"path={re.escape(path)} ino=\d+ mode=0o100644 uid=0 gid=0 ", log
            ):
                raise SystemExit(f"[e2e-install] FAIL: missing, insecure or altered {path} on guest root")

    ovmf_code = ROOT / "edk2-uefi" / "ovmf-x64" / "OVMF_CODE.fd"
    ovmf_vars = ROOT / "edk2-uefi" / "ovmf-x64" / "OVMF_VARS.fd"

    with tempfile.TemporaryDirectory(prefix="corgos_install_e2e_") as td:
        tmp = Path(td)

        # 1. Negative test: full disk (0 MiB unallocated) must be rejected without shrinking.
        print("[e2e-install] Step 1: Testing no-shrink guard on full GPT disk...", flush=True)
        full_disk = tmp / "full_disk.img"
        make_gpt_disk(full_disk, total_mib=144, esp_mib=ESP_MIB, fill_rest_with_ms_data=True)
        before_sha = sha256_file(full_disk)

        inspect_payload = [
            "cat /proc/e2fsck", *(f"stat {path}" for path in PAYLOAD_MODES),
            f"pkgget --sha256-file {LICENSE_PATH}", "bark --list",
        ]
        neg_rc = "\n".join(inspect_payload) + "\n" + (
            "cat /proc/mounts\n"
            "snout --list && echo SNOUT_LIST_OK\n"
            "echo RECOVERY_LOG_BEGIN\n"
            "dmesg | grep 'Trial read'\n"
            "echo RECOVERY_LOG_END\n"
            "install --list\n"
            "install --disk /dev/sda --yes\n"
            "install --disk /dev/nvme0n1 --yes\n"
            "install --disk /dev/vda --root-part invalid --yes\n"
            "install --disk /dev/vda --yes\n"
            "echo broken >> /usr/share/corgos-boot/corgos-boot-x86_64.ini\n"
            "install --disk /dev/vda --yes\n"
            "echo log_level = info root_part_guid = 00000000-0000-0000-0000-000000000001 "
            "> /usr/share/corgos-boot/corgos-boot-x86_64.ini\n"
            "install --disk /dev/vda --yes\n"
            "echo log_level = info > /usr/share/corgos-boot/corgos-boot-x86_64.ini\n"
            "dd if=/bin/sh of=/usr/share/corgos-boot/corgos bs=4 count=1 status=none\n"
            "install --disk /dev/vda --yes\n"
            "echo MZ > /usr/share/corgos-boot/BOOTX64.EFI\n"
            "install --disk /dev/vda --yes\n"
            "echo NEG_DONE\n"
            "poweroff\n"
        )
        neg_iso, flash = blm.build_media(
            arch="x86_64",
            out_dir=tmp / "media_neg",
            skip_build=args.skip_build,
            rc_cmd=neg_rc,
            ram_usb=True,
        )
        for v2, revision in ((True, blm.corgos_run.get_git_rev()), (False, "stale")):
            try:
                blm.check_release("x86_64", v2, revision)
            except ValueError:
                continue
            raise AssertionError("mixed revision or ISA accepted for Live media")
        print("[e2e-install] PASS: rejected stale and wrong-ISA Live inputs")
        neg_log = run_qemu_uefi(ovmf_code, ovmf_vars, tmp, neg_iso, full_disk, use_kvm=args.kvm)
        after_sha = sha256_file(full_disk)
        for dev in ("/dev/sda", "/dev/nvme0n1"):
            if f"install: {dev} requires --root-part N or --gap N" not in neg_log:
                sys.stderr.write(neg_log)
                raise SystemExit(f"[e2e-install] FAIL: missing internal disk refusal for {dev}")
        if "invalid partition number" not in neg_log:
            sys.stderr.write(neg_log)
            raise SystemExit("[e2e-install] FAIL: malformed partition selection was ignored")
        if "Partition shrinking is not supported" not in neg_log or "NEG_DONE" not in neg_log:
            sys.stderr.write(neg_log)
            raise SystemExit("[e2e-install] FAIL: no-shrink guard did not trigger as expected")
        if before_sha != after_sha:
            raise SystemExit("[e2e-install] FAIL: full disk was modified despite rejection")
        print("[e2e-install] Step 1 PASS: no-shrink guard rejected full disk and preserved SHA-256.", flush=True)

        make_gpt_disk(full_disk, total_mib=144, esp_mib=ESP_MIB, full_esp=True)
        before_sha = sha256_file(full_disk)
        neg_log = run_qemu_uefi(ovmf_code, ovmf_vars, tmp, neg_iso, full_disk, use_kvm=args.kvm)
        if "target ESP has" not in neg_log or "NEG_DONE" not in neg_log or sha256_file(full_disk) != before_sha:
            sys.stderr.write(neg_log)
            raise SystemExit("[e2e-install] FAIL: insufficient ESP capacity must preserve the whole disk")
        if "invalid live boot INI template" not in neg_log or "duplicate root_part_guid" not in neg_log:
            sys.stderr.write(neg_log)
            raise SystemExit("[e2e-install] FAIL: malformed or duplicate boot settings passed preflight")
        if "invalid kernel ELF image" not in neg_log or "invalid EFI loader image" not in neg_log:
            sys.stderr.write(neg_log)
            raise SystemExit("[e2e-install] FAIL: truncated boot images passed preflight")
        print("[e2e-install] Step 1b PASS: full ESP with stale FSInfo rejected before GPT update.", flush=True)

        # The loader looks for LIVE.USB before reading a persistent PARTUUID.
        # A former RAM USB ESP must be refused, leaving the marker and disk intact.
        make_gpt_disk(full_disk, total_mib=144, esp_mib=ESP_MIB, esp_files={"LIVE.USB": b"CorgOS RAM USB\n"})
        before_sha = sha256_file(full_disk)
        neg_log = run_qemu_uefi(ovmf_code, ovmf_vars, tmp, neg_iso, full_disk, use_kvm=args.kvm)
        if (not re.search(r"install: [^\r\n]*LIVE\.USB[^\r\n]*Disk unchanged\.", neg_log)
                or "NEG_DONE" not in neg_log or "[1/4]" in neg_log or sha256_file(full_disk) != before_sha):
            sys.stderr.write(neg_log)
            raise SystemExit("[e2e-install] FAIL: installer did not preserve the Live USB ESP and disk")
        print("[e2e-install] Step 1c PASS: rejected a target with a Live USB marker.", flush=True)

        # 2. Positive install test: 48 MiB FAT32 ESP + 95 MiB unallocated GPT space.
        print("[e2e-install] Step 2: Running Live ISO UEFI installer onto /dev/vda...", flush=True)
        target_disk = tmp / "target_disk.img"
        make_gpt_disk(target_disk, total_mib=144, esp_mib=ESP_MIB, fill_rest_with_ms_data=False)

        inst_rc = "\n".join(inspect_payload + inspect_wifi) + "\n" + (
            "echo test-only > /etc/wifi.conf\n"
            "chmod 600 /etc/wifi.conf\n"
            "stat /etc/wifi.conf\n"
            "echo test-only > /etc/ssh/authorized_keys\n"
            "chmod 600 /etc/ssh/authorized_keys\n"
            "stat /etc/ssh/authorized_keys\n"
            "echo test-only > /etc/.account-init-live-test\n"
            "stat /etc/.account-init-live-test\n"
            "install --list\n"
            "stat /etc/corgi-live\n"
        )
        inst_iso, _ = blm.build_media(
            arch="x86_64",
            out_dir=tmp / "media_pos",
            skip_build=True,
            rc_cmd=inst_rc,
        )
        root_password = uuid.uuid4().hex
        password = uuid.uuid4().hex
        local = ":/home/corgi$"
        live_login = [("login:", "corgi"), ("Password:", "")]

        check_cancelled_install(ovmf_code, ovmf_vars, tmp, inst_iso, target_disk, args.kvm)
        inst_log = run_qemu_uefi(
            ovmf_code, ovmf_vars, tmp, inst_iso, target_disk, use_kvm=args.kvm,
            dialogue=[
                *live_login,
                (local, "id"), (local, "echo local > live-only"), (local, "stat live-only"),
                (local, "sudo install"),
                ("Target UEFI/GPT disk (e.g. /dev/vda, empty to abort):", "/dev/vda"),
                ("Root target (pN for partition, gN for gap, empty for largest gap):", "g1"),
                ("Hostname [corgos]:", "installed-corgos"),
                ("New administrator username (empty for root only):", "corgi"),
                ("Primary group [corgi]:", "staff"),
                *password_dialogue(root_password), *password_dialogue(password),
                ("Type YES to continue:", "YES"), (local, "sudo poweroff"),
            ],
        )
        if root_password in inst_log or password in inst_log or "uid=1000(corgi) gid=1000(corgi)" not in inst_log:
            raise SystemExit("[e2e-install] FAIL: invalid Live account or password echoed")
        if ("Set the password for root" not in inst_log or "Set the password for corgi" not in inst_log
                or "path=live-only ino=" not in inst_log
                or "path=/etc/.account-init-live-test ino=" not in inst_log
                or "path=/etc/ssh/authorized_keys ino=" not in inst_log):
            raise SystemExit("[e2e-install] FAIL: account preflight or Live fixtures")
        check_payload(inst_log)
        check_wifi(inst_log)
        if not re.search(r"path=/etc/wifi\.conf ino=\d+ mode=0o100600 uid=0 gid=0 ", inst_log):
            raise SystemExit("[e2e-install] FAIL: Live test did not create the Wi-Fi configuration")
        if "CorgOS UEFI installation complete" not in inst_log:
            sys.stderr.write(inst_log)
            raise SystemExit("[e2e-install] FAIL: Live ISO installation did not succeed")
        with target_disk.open("rb") as disk, mmap.mmap(disk.fileno(), 0, access=mmap.ACCESS_READ) as image:
            if any(image.find(secret.encode()) != -1 for secret in (root_password, password)):
                raise SystemExit("[e2e-install] FAIL: installer wrote plaintext credentials")
        print("[e2e-install] Step 2 PASS: Live ISO installed CorgOS onto /dev/vda.", flush=True)

        # 3. Detach Live ISO and boot UEFI strictly from the newly installed GPT disk!
        print("[e2e-install] Step 3: Booting installed GPT disk (Live ISO detached)...", flush=True)
        verify_cmds = [
            *inspect_payload,
            *inspect_wifi,
            "stat /etc/wifi.conf",
            "stat /etc/ssh/authorized_keys",
            "stat /etc/.account-init-live-test",
            "stat /etc/corgi-live",
            "stat /home/corgi/live-only",
            "stat /home/corgi",
            "stat /etc/passwd",
            "stat /etc/group",
            "stat /etc/shadow",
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
            dialogue=[
                ("login:", "root"), ("Password:", "corgos"),
                ("login:", "corgi"), ("Password:", ""),
                ("login:", "corgi"), ("Password:", password),
                (local, "id"),
                (local, "sudo whoami"), ("Password:", ""),
                (local, "sudo sh"), ("Password:", password),
                ("#", "cd /"), *((":/#", cmd) for cmd in verify_cmds),
            ],
            timeout_sec=120,
            use_kvm=args.kvm,
        )
        check_payload(boot_log)
        check_wifi(boot_log)
        for name in (
            "/etc/wifi.conf", "/etc/ssh/authorized_keys", "/etc/.account-init-live-test",
            "/etc/corgi-live", "/home/corgi/live-only",
        ):
            if f"cannot stat '{name}' (err=-2)" not in boot_log:
                raise SystemExit(f"[e2e-install] FAIL: Live file survived installation: {name}")
        if (root_password in boot_log or password in boot_log or boot_log.count("Login incorrect") < 2
                or "sudo: permission denied" not in boot_log
                or not re.search(r"path=/home/corgi ino=\d+ mode=0o40700 uid=1000 gid=1000 ", boot_log)
                or not re.search(r"path=/etc/passwd ino=\d+ mode=0o100644 uid=0 gid=0 ", boot_log)
                or not re.search(r"path=/etc/group ino=\d+ mode=0o100644 uid=0 gid=0 ", boot_log)
                or not re.search(r"path=/etc/shadow ino=\d+ mode=0o100600 uid=0 gid=0 ", boot_log)):
            raise SystemExit("[e2e-install] FAIL: installed account policy or ownership")
        required = [
            "uid=1000(corgi) gid=1000(staff)",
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
        root_log = run_qemu_uefi(
            ovmf_code, ovmf_vars, tmp, None, target_disk, use_kvm=args.kvm,
            dialogue=[
                ("login:", "root"), ("Password:", root_password),
                ("installed-corgos:/#", "id"), ("installed-corgos:/#", "poweroff"),
            ],
        )
        if "uid=0(root) gid=0(root)" not in root_log or root_password in root_log:
            raise SystemExit("[e2e-install] FAIL: installed root login")
        print("[e2e-install] Step 3 PASS: Installed GPT disk booted via UEFI and all tools verified!", flush=True)

        print("[e2e-install] Step 4: Selecting pre-created partition 33 behind an ext2 disk...", flush=True)
        decoy_dir = tmp / "decoy"
        (decoy_dir / "bin").mkdir(parents=True)
        (decoy_dir / "bin" / "sh").write_bytes(b"wrong root")
        blm.mkext2.build_ext2_image(decoy_dir, tmp / "decoy.img", size_mib=8)
        decoy = crash_record(b"wrong-volume") + (tmp / "decoy.img").read_bytes()[1024:]
        loader = (ROOT / "target/x86_64-unknown-uefi/release/boot_loader.efi").read_bytes()
        fallback = "EFI/BOOT/BOOTX64.EFI"
        keep = {
            "EFI/BOOT/BOOTAA64.EFI": b"alternate architecture" * 47,
            "EFI/VENDOR/SHIMX64.EFI": b"vendor loader" * 61,
        }
        # The existing fallback is too long, so a write without truncation also fails.
        old = {fallback: b"X" * (len(loader) + 513), **keep}
        make_gpt_disk(target_disk, total_mib=144, esp_mib=ESP_MIB, decoy=decoy, esp_files=old)
        check_esp_loaders(target_disk, old)
        pinned_iso, _ = blm.build_media(
            arch="x86_64",
            out_dir=tmp / "media_pinned",
            skip_build=True,
            rc_cmd="install --disk /dev/vda --root-part 33 --hostname pinned-root --yes\npoweroff\n",
        )
        pinned_log = run_qemu_uefi(
            ovmf_code, ovmf_vars, tmp, pinned_iso, target_disk, use_kvm=args.kvm,
            dialogue=password_dialogue(root_password),
        )
        if root_password in pinned_log or "New administrator username" in pinned_log:
            raise SystemExit("[e2e-install] FAIL: --yes root password prompt")
        if "CorgOS UEFI installation complete" not in pinned_log:
            sys.stderr.write(pinned_log)
            raise SystemExit("[e2e-install] FAIL: pre-created partition installation failed")
        check_esp_loaders(target_disk, {fallback: loader, "EFI/CORGOS/BOOTX64.EFI": loader, **keep})
        decoy_offset = ESP_LBA * SECTOR + (ESP_MIB << 20)
        with target_disk.open("r+b") as f:
            f.seek(decoy_offset + len(decoy))
            f.write(crash_record(b"selected-volume"))
        boot_log = run_qemu_uefi(
            ovmf_code, ovmf_vars, tmp, None, target_disk,
            dialogue=[
                ("login:", "root"), ("Password:", root_password),
                (":/#", "cat /etc/hostname"), (":/#", "cat /var/log/corgos-crash.log"),
                (":/#", "stat /home/corgi"), (":/#", "stat /etc/corgi-live"),
                (":/#", "echo INSTALL_VERIFY_ALL_PASS"), (":/#", "poweroff"),
            ],
            use_kvm=args.kvm,
        )
        for path in ("/home/corgi", "/etc/corgi-live"):
            if f"cannot stat '{path}' (err=-2)" not in boot_log:
                raise SystemExit(f"[e2e-install] FAIL: unexpected Live file {path} in root-only install")
        if root_password in boot_log or "wrong-volume" in boot_log or any(
            text not in boot_log for text in ("pinned-root", "selected-volume", "INSTALL_VERIFY_ALL_PASS")
        ):
            sys.stderr.write(boot_log)
            raise SystemExit("[e2e-install] FAIL: incorrect root or crash archive after boot")
        with target_disk.open("rb") as f:
            f.seek(decoy_offset)
            if f.read(len(decoy)) != decoy:
                raise SystemExit("[e2e-install] FAIL: earlier Linux partition changed")
            if struct.unpack_from("<I", f.read(1024), 24)[0] != 1:
                raise SystemExit("[e2e-install] FAIL: selected crash record was not marked consumed")
        print("[e2e-install] Step 4 PASS: replaced x64 fallback, preserved other loaders and booted partition 33.", flush=True)

        # Build Step 6's image now so this separate ISO boot can arm the trial.
        # Only the ISO and RAM USB use the private OVMF variable store in ab.
        (recovery,) = (tmp / "media_neg" / "ram").glob("x86_64-*/slot.json")
        ab = tmp / "media_ab"
        blm.build_media(
            arch="x86_64",
            out_dir=ab,
            skip_build=True,
            rc_cmd=(
                "cat /proc/mounts\n"
                "efivar get CorgosLiveTrial -g corgos --hex\n"
                "echo RAM_TRIAL_B_DONE\npoweroff\n"
            ),
            recovery_slot=recovery.parent,
        )
        image = ab / "ram" / "corgos-ab-x86_64.img"
        ini_path = "EFI/CORGOS/B/live.ini"
        _, ini = read_esp_files(image, [ini_path])[ini_path]
        _, base_ini = read_esp_files(image, ["EFI/CORGOS/A/live.ini"])["EFI/CORGOS/A/live.ini"]
        for slot in (base_ini, ini):
            if slot.count(b"iwl8265_station = true\n") != 1 or b"iwl8265_probe" in slot:
                raise SystemExit("[e2e-install] FAIL: expected Intel 8265 station in both RAM slots")
        match = re.match(rb"crc32 = ([0-9a-fA-F]{8})\n", ini)
        if not match:
            raise SystemExit("[e2e-install] FAIL: missing trial CRC in B/live.ini")
        trial_crc = match[1].decode("ascii")

        print("[e2e-install] Step 4b: Installing alongside Windows and GRUB on a shared ESP...", flush=True)
        shared = {
            **old,
            "EFI/Microsoft/Boot/bootmgfw.efi": b"Windows Boot Manager" * 53,
            "EFI/fedora/grubx64.efi": b"Fedora GRUB" * 67,
        }
        make_gpt_disk(target_disk, total_mib=144, esp_mib=ESP_MIB, esp_files=shared)
        check_esp_loaders(target_disk, shared)
        shared_iso, _ = blm.build_media(
            arch="x86_64",
            out_dir=tmp / "media_shared",
            skip_build=True,
            rc_cmd=(
                "install --list\n"
                "install --disk /dev/vda --shared-esp --default-boot --yes\n"
                "install --disk /dev/vda --shared-esp --yes\n"
                f"efivar set CorgosLiveTrial --hex {trial_crc}\n"
                "efivar get CorgosLiveTrial -g corgos --hex\npoweroff\n"
            ),
        )
        shared_log = run_qemu_uefi(
            ovmf_code, ovmf_vars, ab, shared_iso, target_disk, use_kvm=args.kvm,
            dialogue=password_dialogue(root_password),
        )
        if root_password in shared_log:
            raise SystemExit("[e2e-install] FAIL: shared ESP install echoed root password")
        before, separator, after = shared_log.partition("--shared-esp and --default-boot cannot be used together")
        if not separator or "CorgOS UEFI installation complete" in before:
            raise SystemExit("[e2e-install] FAIL: conflicting boot modes were not rejected")
        for message in ("Windows Boot Manager found", "GRUB found"):
            if message not in before or message not in after:
                sys.stderr.write(shared_log)
                raise SystemExit(f"[e2e-install] FAIL: shared ESP list or install missing {message!r}")
        if "CorgOS UEFI installation complete" not in after:
            raise SystemExit("[e2e-install] FAIL: shared ESP installation did not complete")
        if (
            "Set CorgosLiveTrial (CORGOS, attrs=0x7, 4 bytes)" not in after
            or f"0000: {bytes.fromhex(trial_crc).hex(' ')} " not in after
        ):
            sys.stderr.write(shared_log)
            raise SystemExit("[e2e-install] FAIL: ISO did not arm the requested RAM USB trial")
        check_esp_loaders(target_disk, {**shared, "EFI/CORGOS/BOOTX64.EFI": loader})
        print("[e2e-install] Step 4b PASS: preserved fallback, Windows and GRUB loaders.", flush=True)

        primary = tmp / "decoy.img"
        primary.write_bytes(decoy)
        usb_log = run_qemu_uefi(
            ovmf_code, ovmf_vars, tmp, None, primary, use_kvm=args.kvm, usb_boot=flash, test_identity=True,
        )
        check_payload(usb_log)
        # xHCI and a working mass-storage device, but no USB camera.
        # Check complete output lines to exclude the echoed shell command.
        lines = usb_log.splitlines()
        if "snout: no USB video inputs reported" not in lines or "SNOUT_LIST_OK" not in lines:
            sys.stderr.write(usb_log)
            raise SystemExit("[e2e-install] FAIL: Snout could not read the empty camera inventory")
        for marker in (
            "[system] LENOVO 20KHCTO1WW ThinkPad X1 Carbon 6th", "[cpu] ", "CPUID=", "microcode=",
            "[init] Daemon nvmed signaled ready", "[init] Daemon xhcid signaled ready",
        ):
            if marker not in usb_log:
                raise SystemExit(f"[e2e-install] FAIL: missing boot milestone {marker!r}")
        if any(secret in usb_log for secret in ("PRIVATE-DMI", "PRIVATE-SSD", "[nvmed] Online")):
            raise SystemExit("[e2e-install] FAIL: private device diagnostics on default console")
        if "/dev/usb0 / ext2" not in usb_log or "NEG_DONE" not in usb_log or primary.read_bytes() != decoy:
            sys.stderr.write(usb_log)
            raise SystemExit("[e2e-install] FAIL: USB boot selected or modified the wrong disk")
        print("[e2e-install] Step 5 PASS: booted the USB root and left the VirtIO disk unchanged.", flush=True)

        print("[e2e-install] Step 6: Testing one-boot RAM USB trial and recovery...", flush=True)

        def ram_boot(label: str, *, press_b: bool, expect_b: bool, reuse_vars: bool) -> None:
            log = run_qemu_uefi(
                ovmf_code, ovmf_vars, ab, None, primary, use_kvm=args.kvm,
                usb_boot=image, reuse_vars=reuse_vars, try_b=press_b,
            )
            if primary.read_bytes() != decoy:
                raise SystemExit(f"[e2e-install] FAIL: {label} modified the VirtIO disk")
            expected, unexpected = ("RAM_TRIAL_B_DONE", "NEG_DONE") if expect_b else ("NEG_DONE", "RAM_TRIAL_B_DONE")
            warning = "Trial read or checksum failed. Booting A."
            # The loader prints the warning once on serial. Only an explicit
            # dmesg read should repeat it, including on the fallback RAM root.
            recovered = press_b and not expect_b
            replay = log.partition("RECOVERY_LOG_BEGIN")[2].partition("RECOVERY_LOG_END")[0]
            automatic = expect_b and not press_b
            if (
                "/dev/ram0 / ext2" not in log
                or expected not in log or unexpected in log
                or log.count(warning) != (2 if recovered else 0)
                or replay.count(warning) != int(recovered)
                or (expect_b and "efivar get: CorgosLiveTrial (CORGOS) failed: EFI_NOT_FOUND" not in log)
                or (automatic and "Press B to try" in log)
                or (not automatic and "Default A in 5 seconds" not in log)
            ):
                sys.stderr.write(log)
                raise SystemExit(f"[e2e-install] FAIL: {label} did not select the expected RAM root")

        # Both use DEVNULL for stdin. Keep the same variable store through
        # the second boot so a persistent request would select B again.
        ram_boot("automatic B trial", press_b=False, expect_b=True, reuse_vars=True)
        ram_boot("reboot after automatic B", press_b=False, expect_b=False, reuse_vars=True)
        ram_boot("B trial", press_b=True, expect_b=True, reuse_vars=False)
        ram_boot("unattended reboot", press_b=False, expect_b=False, reuse_vars=True)

        # Flip a byte in B's first data cluster, leaving the gzip header and A
        # intact. This exercises payload validation after selecting the trial.
        (trial,) = (ab / "ram").glob("x86_64-*/slot.json")
        trial_archive = (trial.parent / "initrd.tar.gz").read_bytes()
        path = "EFI/CORGOS/B/initrd.tar.gz"
        offset = check_esp_loaders(image, {path: trial_archive})[path]
        with image.open("r+b") as f:
            f.seek(offset + 128)
            f.write(bytes([trial_archive[128] ^ 1]))
        ram_boot("damaged B", press_b=True, expect_b=False, reuse_vars=True)
        print("[e2e-install] Step 6 PASS: one-shot firmware and keyboard trials, default and recovery A.", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
