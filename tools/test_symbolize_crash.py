#!/usr/bin/env python3
"""Exercise crash recovery across kernel upgrades without needing a reboot."""

import tempfile
import unittest
from pathlib import Path

if __package__:
    from .symbolize_crash import load_map, symbolize
else:
    from symbolize_crash import load_map, symbolize


class CrashSymbols(unittest.TestCase):
    def test_match_previous_kernel_by_isa_build_and_revision(self):
        old = "x-v2-" + "ab" * 20
        new = "x-v3-" + "cd" * 20
        event = (
            "=== CORGOS CRASH EVENT seq=7 kind=kernel_exception unix=0 uptime_ms=1 "
            "cpu=0 arch=3 exit=14 version=1.2.3 git=deadc0de ===\n"
            f"daemon: kernel\nkernel_id={old}\nfault_pc_rva=0x20\n"
            "return_rvas: 0x20 out-of-image\nreason: failure\nfault_pc_rva=0x123\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "kernel.syms"
            maps = {}
            for identity, label in ((old, "old"), (new, "new")):
                path.write_text(f"# corgos deadc0de 62 kernel 0 {identity}\n0 entry\n20 {label}\n")
                maps.update([load_map(path)])
        result = list(symbolize(event.splitlines(), maps))
        self.assertEqual(result[1:], [
            "  fault 0x20 kernel!old+0x0",
            "  return #00 0x20 kernel!entry+0x20",
            "  return #01 out-of-image",
        ])
        for wrong in (
            event.replace("arch=3", "arch=1"), event.replace("deadc0de", "1234567"),
            event.replace(old, new), event.replace(old, "x-v2-" + "cd" * 20),
        ):
            result = list(symbolize(wrong.splitlines(), maps))
            self.assertIn("[no matching kernel map]", result[0])
            self.assertIn("[unresolved]", result[1])
        malformed = event.replace("0x20", "0xffffffff80000020")
        self.assertNotIn("ffff", "".join(symbolize(malformed.splitlines(), maps)))


if __name__ == "__main__":
    unittest.main()
