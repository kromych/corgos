#!/usr/bin/env python3
"""Offline checks for the complete, unmodified network firmware distribution."""
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest.mock import patch
import zlib

import build_live_media as media
import wifi_firmware as wifi

STATION = b"iwl8265_station = true\n"
PROBE = b"iwl8265_probe = true\n"


class FirmwareTest(unittest.TestCase):
    def test_station_defaults_to_x86_with_firmware_and_needs_no_recovery(self):
        for target in ("x86_64", "x86_64-v2"):
            for explicit in (False, True):
                settings = media.iwl8265_ini(target, True, None, False, explicit)
                self.assertEqual(settings, (STATION, STATION))
            self.assertEqual(media.iwl8265_ini(target, False, None, False, False), (b"", b""))
        self.assertEqual(media.iwl8265_ini("aarch64", True, None, False, False), (b"", b""))
        with self.assertRaisesRegex(ValueError, "firmware"):
            media.build_media("x86_64", Path("."), iwl8265_station=True, include_wifi=False)
        with self.assertRaisesRegex(ValueError, "x86-64"):
            media.build_media("aarch64", Path("."), iwl8265_station=True, recovery_slot=Path("."))
        with self.assertRaisesRegex(ValueError, "Choose either"):
            media.build_media("x86_64", Path("."), recovery_slot=Path("."),
                              iwl8265_station=True, iwl8265_probe=True)

    def test_probe_requires_8265_and_recovery(self):
        for kwargs in ({}, {"recovery_slot": Path("."), "include_wifi": False}):
            with self.assertRaisesRegex(ValueError, "--recovery-slot"):
                media.build_media("x86_64", Path("."), iwl8265_probe=True, **kwargs)
        with self.assertRaisesRegex(ValueError, "x86-64"):
            media.build_media("aarch64", Path("."), iwl8265_probe=True, recovery_slot=Path("."))

    def test_ram_slot_ini_and_crc_cover_the_selected_mode(self):
        # Capture the files before FAT serialization. Use distinct payloads so
        # accidentally checksumming the trial bytes for A cannot pass.
        loader = "LIVE.USB".encode("utf-16le")
        recovery = ("aaaa", b"\x7fELF-A", b"\x1f\x8b\x08-A")
        trial = ("bbbb", b"\x7fELF-B", b"\x1f\x8b\x08-B")
        for target, firmware, probe, expected in [
            ("x86_64", True, False, (STATION, STATION)),
            ("x86_64-v2", True, True, (STATION, PROBE)),
            ("x86_64", False, False, (b"", b"")),
            ("aarch64", True, False, (b"", b"")),
        ]:
            with (
                self.subTest(target=target, firmware=firmware, probe=probe),
                tempfile.TemporaryDirectory() as out,
                patch.object(media, "read_slot", return_value=recovery),
                patch.object(media, "build_fat32_esp", return_value=b"") as build_esp,
                patch.object(media, "build_usb_flash_img"),
                patch.object(media, "write_sha256", return_value="unused"),
                redirect_stdout(StringIO()),
            ):
                media.build_ram_usb(Path(out), target, "EFI/BOOT/loader.efi", loader,
                                    *trial, 48, Path("recovery"),
                                    include_wifi=firmware, iwl8265_probe=probe)
                files = build_esp.call_args.args[0]
                for label, (rev, kernel, archive), mode in zip("AB", (recovery, trial), expected):
                    ini = (f'log_device = fb\nwatchdog_sec = 30\nlog_level = info\nrevision = "{rev}"\n'
                           .encode("ascii") + mode)
                    checksum = zlib.crc32(ini + kernel + archive)
                    self.assertEqual(files[f"EFI/CORGOS/{label}/live.ini"],
                                     f"crc32 = {checksum:08x}\n".encode("ascii") + ini)

    def test_bluetooth_bundle(self):
        files = wifi.load()
        expected = {f"intel/ibt-{revision}.{ext}" for revision in ("11-5", "12-16") for ext in ("sfi", "ddc")}
        expected.update(f"qca/{kind}_usb_{rom:08x}.bin"
                        for rom in (0x200, 0x201, 0x300, 0x302) for kind in ("nvm", "rampatch"))
        expected.add("qca/NOTICE.txt")
        expected.update(("rtl_bt/rtl8761bu_fw.bin", "rtl_bt/rtl8761bu_config.bin"))
        self.assertEqual(expected, {name for name in files if name.startswith(("intel/", "qca/", "rtl_bt/"))})
        self.assertTrue({*wifi.BLUETOOTH_NOTICES, "bluetooth.json"} <= files.keys())

    def test_embedded_notices_without_network_bundle(self):
        files = wifi.load()
        for arch in ("x86_64", "aarch64"):
            with self.subTest(arch=arch), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                media.corgos_run.stage_license(root, arch)
                self.assertFalse((root / "lib/firmware").exists())
                for name in wifi.BLUETOOTH_NOTICES:
                    path = root / "usr/share/licenses/corgos" / name.replace("/", "-")
                    if arch == "x86_64":
                        self.assertEqual(path.read_bytes(), files[name])
                        self.assertEqual(path.stat().st_mode & 0o777, 0o644)
                    else:
                        self.assertFalse(path.exists())

    def test_modified_missing_and_linked_inputs_are_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp).resolve() / "input"
            shutil.copytree(wifi.SOURCE, source)
            for name in ("bluetooth.json", "LICENCE.ibt_firmware", "LICENSE.QualcommAtheros_ath10k",
                         "qca/NOTICE.txt", "intel/ibt-12-16.sfi", "qca/nvm_usb_00000302.bin",
                         "LICENCE.rtlwifi_firmware.txt", "rtl_bt/rtl8761bu_config.bin", "rtl_bt/rtl8761bu_fw.bin",
                         "LICENSE.r8169", f"{wifi.QCA}/notice_ath10k_firmware-6.txt",
                         f"{wifi.QCA9377}/notice_ath10k_firmware-6.txt"):
                with self.subTest(name=name):
                    notice = source / name
                    original = notice.read_bytes()
                    notice.write_bytes(bytes(len(original)))
                    with self.assertRaisesRegex(ValueError, "SHA-256"):
                        wifi.load(source)
                    if name == wifi.BLUETOOTH or name in wifi.bluetooth_files():
                        with self.assertRaisesRegex(ValueError, "SHA-256"):
                            wifi.embedded_notices(source)
                    notice.unlink()
                    with self.assertRaisesRegex(ValueError, "regular file"):
                        wifi.load(source)
                    notice.symlink_to(wifi.SOURCE / name)
                    with self.assertRaisesRegex(ValueError, "regular file"):
                        wifi.load(source)
                    notice.unlink()
                    notice.write_bytes(original)

    def test_stage_only_pinned_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            wifi.stage(root)
            dest = root / "lib/firmware"
            found = {}
            for p in dest.rglob("*"):
                if p.is_file():
                    found[str(p.relative_to(dest))] = p.read_bytes()
                self.assertEqual(p.stat().st_mode & 0o777, 0o755 if p.is_dir() else 0o644)
            self.assertEqual(found, wifi.load())


if __name__ == "__main__":
    unittest.main()
