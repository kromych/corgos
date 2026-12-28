#!/usr/bin/env python3
"""Offline checks for cached sysroots and scripted guest console I/O."""

from contextlib import redirect_stdout
from io import BytesIO, StringIO
import os
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import run
import build_sysroot


class BuildTools(unittest.TestCase):
    def test_partial_sysroot_rebuilds_dependents(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "target/sysroot-src/alloc").mkdir(parents=True)
            target = "aarch64-unknown-uefi"
            lib = root / "lib/rustlib" / target / "lib"
            lib.mkdir(parents=True)
            core, builtins, alloc = [lib / f"lib{name}.rlib" for name in ("core", "compiler_builtins", "alloc")]
            for path in (core, builtins, alloc):
                path.write_bytes(b"cached")
            outputs = []

            def compile_rlib(cmd, **_):
                outputs.append(Path(cmd[-1]))
                outputs[-1].write_bytes(b"rebuilt")

            with patch.object(build_sysroot, "ROOT", root), patch.object(
                build_sysroot.subprocess, "run", compile_rlib
            ), redirect_stdout(StringIO()):
                build_sysroot.build_target(root, root, target, [])
                self.assertEqual(outputs, [])
                builtins.write_bytes(b"")
                build_sysroot.build_target(root, root, target, [])
                self.assertEqual(outputs, [builtins, alloc])
                outputs.clear()
                core.unlink()
                build_sysroot.build_target(root, root, target, [])
                self.assertEqual(outputs, [core, builtins, alloc])

    def drive(self, script, commands="abc", timeout=3, virtio=True):
        cmd = [sys.executable, "-u", "-c", "import os,sys,time; " + script]
        with redirect_stdout(SimpleNamespace(buffer=BytesIO())):
            return run.drive_console(cmd, commands, timeout, virtio, reuse_disk=True)

    def test_short_writes_keep_every_byte(self):
        script = 'print("corgos:/$ ",end=""); sys.exit(0 if input()=="abcdefghijkl" else 2)'
        write = os.write
        for virtio in (False, True):
            with patch.object(os, "write", lambda fd, data: write(fd, data[:3])):
                self.assertEqual(self.drive(script, "abcdefghijkl", virtio=virtio), 0)

    def test_early_exit_and_deadline_after_output_eof(self):
        with self.assertLogs(run.logger, level="ERROR"):
            self.assertEqual(self.drive("sys.exit(0)"), 1)
        self.assertEqual(self.drive("os.close(1); os.close(2); time.sleep(3)", timeout=0.3), 124)

    def test_deadline_while_waiting_for_input_space(self):
        script = 'print("corgos:/$ ",end=""); time.sleep(3)'
        self.assertEqual(self.drive(script, "x" * (2 << 20), timeout=0.3), 124)


if __name__ == "__main__":
    unittest.main()
