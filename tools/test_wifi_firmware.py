#!/usr/bin/env python3
"""Offline checks for the complete, unmodified network firmware distribution."""
from pathlib import Path
import shutil
import tempfile
import unittest

import build_live_media as media
import wifi_firmware as wifi


class FirmwareTest(unittest.TestCase):
    def test_station_is_explicit_and_never_implied_by_the_probe(self):
        self.assertEqual(media.trial_wifi_ini(False, False), b"")
        self.assertEqual(media.trial_wifi_ini(True, False), b"iwl8265_probe = true\n")
        self.assertEqual(media.trial_wifi_ini(False, True), b"iwl8265_station = true\n")
        for kwargs in ({}, {"recovery_slot": Path("."), "include_wifi": False},
                       {"recovery_slot": Path("."), "iwl8265_probe": True}):
            with self.assertRaises(ValueError):
                media.build_media("x86_64", Path("."), iwl8265_station=True, **kwargs)
        with self.assertRaisesRegex(ValueError, "x86-64"):
            media.build_media("aarch64", Path("."), iwl8265_station=True, recovery_slot=Path("."))

    def test_probe_requires_8265_and_recovery(self):
        for kwargs in ({}, {"recovery_slot": Path("."), "include_wifi": False}):
            with self.assertRaisesRegex(ValueError, "--recovery-slot"):
                media.build_media("x86_64", Path("."), iwl8265_probe=True, **kwargs)
        with self.assertRaisesRegex(ValueError, "x86-64"):
            media.build_media("aarch64", Path("."), iwl8265_probe=True, recovery_slot=Path("."))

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
