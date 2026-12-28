#!/usr/bin/env python3
"""Exercise a closed-by-default virtual HDA microphone using only synthetic silence."""

import argparse
from pathlib import Path
import re
import socket
import tempfile

from test_snout import Guest, ROOT, build, run


def exercise(arch: str, program: Path):
    left, right = socket.socketpair()
    with left, right, tempfile.TemporaryDirectory(dir=ROOT / "target", prefix="mic-") as work:
        guest = Guest(arch, Path(work), program, left, 1, synthetic_input=True)

        def closed():
            guest.send("sudo cat /proc/audio")
            info = guest.expect(guest.prompt)
            if b"microphone: closed" not in info:
                raise RuntimeError(f"microphone not closed: {info[-650:]!r}")

        try:
            guest.login()
            closed()
            for mode in ["deny", "cancel", "idle", "exit", "switch"]:
                guest.send(f"miccheck {mode}")
                challenge = guest.expect(b"any other key to deny: ", 8)
                digits = re.search(rb"Type ([0-9]{4}) then Enter", challenge)
                if not digits or b"[MIC ON]" in challenge:
                    raise RuntimeError(f"bad microphone prompt: {challenge[-450:]!r}")
                guest.send({"deny": "N", "cancel": "q"}.get(mode, digits[1].decode()))
                if mode == "switch":
                    first = guest.expect(b"miccheck five synthetic blocks", 5)
                    if b"[MIC ON]" not in first:
                        raise RuntimeError("missing console microphone indicator")
                    guest.proc.stdin.write(b"\x1b2")
                    guest.proc.stdin.flush()
                    guest.expect(b"tty2 login: ", 5)
                    guest.proc.stdin.write(b"\x1b1")
                    guest.proc.stdin.flush()
                    # VirtIO consoles replay the previous VT history,
                    # including several old shell prompts, on return.
                    guest.expect(b"miccheck five synthetic blocks", 5)
                output = guest.expect(guest.prompt, 8)
                if b"miccheck passed" not in output or (mode != "switch" and
                        (b"[MIC ON]" in output) != (mode not in ("deny", "cancel"))):
                    raise RuntimeError(f"miccheck {mode}: {output[-650:]!r}")
                closed()
                print(f"miccheck {mode} passed", flush=True)
        finally:
            guest.stop()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("-a", "--arch", choices=run.ARCH_CONFIG, default="x86_64")
    args = parser.parse_args()
    exercise(args.arch, build(args.arch, "miccheck"))
