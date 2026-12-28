#!/usr/bin/env python3
"""Check ordinary-user Opus playback on the virtual sink of a disposable guest."""

import argparse
from pathlib import Path
import socket
import tempfile

from test_snout import Guest, ROOT, build, run


def exercise(arch: str, program: Path):
    left, right = socket.socketpair()
    with left, right, tempfile.TemporaryDirectory(dir=ROOT / "target", prefix="audio-") as work:
        guest = Guest(arch, Path(work), program, left, 1)
        try:
            guest.login()
            # The first process exits without closing its stream. The
            # second must immediately acquire it with clean counters.
            for _ in range(2):
                guest.send("audiocheck")
                output = guest.expect(guest.prompt)
                if b"audiocheck passed" not in output:
                    raise RuntimeError(f"audio test failed: {output[-750:]!r}")
                print(output.decode(errors="replace").strip(), flush=True)
        finally:
            guest.stop()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("-a", "--arch", choices=run.ARCH_CONFIG, default="x86_64")
    args = parser.parse_args()
    exercise(args.arch, build(args.arch, "audiocheck"))
