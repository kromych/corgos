#!/usr/bin/env python3
"""Check local mixer access and leased Opus playback in a disposable guest."""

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
            for command, expected in (
                ("volume", b"Audio: driver=virtual"),
                ("volume 9", b"volume: set to 9%"),
                ("volume +1", b"volume: 10%"),
                ("volume mute", b"volume: 10% (muted)"),
                ("volume unmute", b"volume: 10%"),
                ("volume 20 > denied; cat denied", b"session not authorized"),
                ("volume", b"volume=10% running="),
                ("bark --play-sec 1", b"[bark] Done:"),
            ):
                guest.send(command)
                result = guest.expect(guest.prompt)
                if expected not in result:
                    raise RuntimeError(f"{command} failed: {result[-450:]!r}")
            print("ordinary local mixer controls and Bark passed", flush=True)
            # Allow the player's last queued samples to drain before the
            # exclusive voice stream opens.
            guest.send("sleep 1")
            guest.expect(guest.prompt)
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
