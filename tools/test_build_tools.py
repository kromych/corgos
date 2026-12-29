#!/usr/bin/env python3
"""Offline checks for cached sysroots and scripted guest console I/O."""

from contextlib import redirect_stdout
from io import BytesIO, StringIO
import os
from pathlib import Path
import re
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import run
import build_sysroot
import test_linux_kernel as linux


class BuildTools(unittest.TestCase):
    def test_linux_sorttable_signed_relative_addresses_and_truncation(self):
        start = 0xffffffff8122d9c0
        # Relative -16 and -24 are in order once the second entry's
        # twelve-byte displacement is included.
        dump = (f" {start:x} f0ffffff 00000000 01000000 e8ffffff  ................\n"
                f" {start + 16:x} 00000000 02000000                    ........\n")
        self.assertEqual(linux.sorted_entries(dump, start, start + 24), 2)
        for bad in ("", dump.splitlines()[0], dump.replace("e8ffffff", "c0ffffff"),
                    dump.replace(f"{start + 16:x}", f"{start + 32:x}")):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                linux.sorted_entries(bad, start, start + 24)

    def test_linux_sorttable_checks_across_console_reads(self):
        start = 0xffffffff81001000
        end = start + 12 * 344
        table = bytearray(end - start)

        def guest(command, pattern=None):
            if "nm -n" in command:
                return (f"{start:x} R __start___ex_table\n{end:x} R __stop___ex_table\n"
                        "ffffffff814b38f0 D main_extable_sort_needed\n")
            if "__ex_table" not in command:
                self.assertRegex(" ffffffff814b38f0 00000000  ....", pattern)
                return ""
            first, last = (int(addr, 16) for addr in re.findall(r"address=(0x[0-9a-f]+)", command))
            rows = [f" {p:x} {table[p-start:p-start+16].hex(' ', 4)}  ................"
                    for p in range(first, last, 16)]
            output = "\n".join(rows)
            self.assertLess(len(output), 32768)
            return output

        with redirect_stdout(StringIO()):
            linux.check_sorttable(guest)
        # The previous record straddles the 4096-byte boundary.
        table[4104:4108] = (-16).to_bytes(4, "little", signed=True)
        with self.assertRaisesRegex(ValueError, "unsorted"):
            linux.check_sorttable(guest)

    def test_linux_diffutils_pins_and_legacy_fixture(self):
        pins = linux.PINS.copy()
        manifest = {"revision": linux.REVISION, "apks": pins}
        self.assertTrue(linux.check_manifest(manifest))
        pins[linux.DIFFUTILS] = "0" * 64
        with self.assertRaises(ValueError):
            linux.check_manifest(manifest)
        del pins[linux.DIFFUTILS]
        self.assertFalse(linux.check_manifest(manifest))
        pins.popitem()
        with self.assertRaises(ValueError):
            linux.check_manifest(manifest)

    def test_linux_qemu_uses_live_inspections_for_long_builds(self):
        now = 0
        commands = []

        def sleep(seconds):
            nonlocal now
            self.assertGreater(seconds, 0)
            self.assertLessEqual(seconds, 30)
            now += seconds

        def guest(command):
            commands.append(command)
            if command == "jail inspect kb":
                return f"  procs: {int(now < 630)} / 0\n  cpu: 100ms\n  mem: 0\n  disk: 17\n"
            if "/bin/busybox cat" in command:
                return "MAKE_EXIT_0\r\nLINUX_STEP_OK\r\n"
            return "LINUX_STEP_OK\n"

        with patch.object(linux.time, "monotonic", lambda: now), patch.object(
                linux.time, "sleep", sleep), redirect_stdout(StringIO()):
            linux.make_target(guest, "kb", "init/main.o", "/tmp/fresh", 900)
        self.assertIn("echo MAKE_EXIT_$? >/tmp/fresh/init_main.o.status", commands[0])
        self.assertTrue(commands[0].endswith("' &"))
        self.assertGreater(commands.count("jail inspect kb"), 20)
        self.assertIn("tail -n 32 /tmp/fresh/init_main.o.log", commands[-2])
        self.assertIn("cat /tmp/fresh/init_main.o.status", commands[-1])

    def test_linux_exit_status_is_required_separately_from_log(self):
        idle = "  procs: 0\n  cpu: 0ms\n  mem: 0\n  disk: 0\n"
        for status in ("", "MAKE_EXIT_2", "MAKE_EXIT_0\nMAKE_EXIT_1"):
            replies = iter(["", idle, "MAKE_EXIT_0\nLINUX_STEP_OK", status + "\nLINUX_STEP_OK"])
            with self.subTest(status=status), patch.object(linux.time, "sleep"), redirect_stdout(StringIO()):
                with self.assertRaisesRegex(ValueError, "exit status"):
                    linux.make_target(lambda _: next(replies), "kb", "vmlinux", "/tmp/fresh", 10)

    def test_linux_timeout_and_foreground_adapter(self):
        replies = iter([0, 0, 10, 10])
        busy = "  procs: 1\n  cpu: 1ms\n  mem: 2\n  disk: 3\n"
        with patch.object(linux.time, "sleep"), patch.object(linux.time, "monotonic",
                lambda: next(replies)), redirect_stdout(StringIO()):
            with self.assertRaisesRegex(TimeoutError, "tinyconfig"):
                linux.make_target(lambda _: busy, "kb", "tinyconfig", "/tmp/fresh", 10)
        sent = []
        with redirect_stdout(StringIO()):
            linux.make_target(lambda cmd: sent.append(cmd) or "LINUX_STEP_OK\n",
                              "kb", "tinyconfig", "/tmp/fresh", None)
        self.assertEqual(sent, ["jail exec kb /usr/bin/make -C /src ARCH=x86_64 -j1 tinyconfig "
                                "&& echo LINUX_STEP_OK"])

    def test_linux_kernel_requires_a_linked_x86_image(self):
        def verify(header):
            def send(command):
                output = header if "readelf" in command else "1" * 64 + "  /src/vmlinux"
                return output + "\r\nLINUX_STEP_OK\r\n"
            with redirect_stdout(StringIO()):
                linux.artifact(lambda cmd, pat: linux.step(send, "kb", cmd, pat), "/src/vmlinux", "EXEC|DYN")

        valid = "  Class: ELF64\n  Type: EXEC (Executable file)\n  Machine: Advanced Micro Devices X86-64"
        verify(valid)
        for source, wrong in (("ELF64", "ELF32"), ("EXEC", "REL"), ("X86-64", "AArch64")):
            with self.subTest(wrong=wrong), self.assertRaises(ValueError):
                verify(valid.replace(source, wrong))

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
