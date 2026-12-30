#!/usr/bin/env python3
"""Check the shared QEMU and Live filesystem layout with different build umasks."""

import os
from pathlib import Path
import stat
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import run  # noqa: E402


class RootModes(unittest.TestCase):
    def test_generated_modes(self):
        for mask in (0o077, 0o002):
            with self.subTest(umask=oct(mask)), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                old = os.umask(mask)
                try:
                    (root / "etc").mkdir()
                    run.make_linux_jail(root)
                    run.stage_motds(root, "x86_64", "test")
                    run.stage_live_account(root)
                    run.stage_hwdata(root)
                    # Reproduce a checkout made under the same mask as the build.
                    with patch.object(run, "ROOT", root / "checkout"):
                        page = run.ROOT / "data/man/man1/bark.1"
                        page.parent.mkdir(parents=True)
                        page.write_text("Bark\n")
                        run.stage_manpages(root)
                    run.set_rootfs_modes(root)
                finally:
                    os.umask(old)
                for name in (
                    "linux", "linux/bin", "linux/etc", "usr/share/hwdata", "usr/share/man", "usr/share/man/man1"
                ):
                    self.assertEqual(stat.S_IMODE((root / name).stat().st_mode), 0o755, name)
                for name in ("linux/etc/motd", "usr/share/hwdata/pci.ids.gz", "usr/share/man/man1/bark.1"):
                    self.assertEqual(stat.S_IMODE((root / name).stat().st_mode), 0o644, name)
                self.assertEqual(stat.S_IMODE((root / "etc/corgi-live").stat().st_mode), 0o600)

    def test_imported_jail_modes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "etc").mkdir()
            jail = run.make_linux_jail(root)
            (jail / "etc").chmod(0o750)
            motd = jail / "etc/motd"
            motd.touch()
            motd.chmod(0o640)
            run.stage_motds(root, "x86_64", "test")
            run.set_rootfs_modes(root)
            self.assertEqual(stat.S_IMODE(motd.parent.stat().st_mode), 0o750)
            self.assertEqual(stat.S_IMODE(motd.stat().st_mode), 0o640)


if __name__ == "__main__":
    unittest.main()
