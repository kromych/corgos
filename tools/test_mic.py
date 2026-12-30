#!/usr/bin/env python3
"""Exercise a closed-by-default virtual HDA microphone using only synthetic silence."""

import argparse
from pathlib import Path
import re
import socket
import tempfile
import time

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
            for args, expected in [
                ("--seconds 0 note.wav", b"Usage: howl"),
                ("--seconds 60 note.mp3", b"Usage: howl"),
                ("note.txt", b"use .wav or .mp3"),
            ]:
                guest.send(f"howl {args}")
                output = guest.expect(guest.prompt)
                if expected not in output or b"requesting" in output or b"[MIC ON]" in output:
                    raise RuntimeError(f"howl {args}: {output[-500:]!r}")
            closed()
            for command, filename, seconds, size in [
                ("record", "denied.wav", 1, None),
                ("howl", "note.wav", 1, 96044),
                ("snout --record", "note.mp3", 4, 168 * 576),
            ]:
                guest.send(f"{command} --seconds {seconds} {filename}")
                challenge = guest.expect(b"any other key to deny: ", 8)
                digits = re.search(rb"Type ([0-9]{4}) then Enter", challenge)
                if not digits or b"[MIC ON]" in challenge:
                    raise RuntimeError(f"bad recorder challenge: {challenge[-450:]!r}")
                guest.send(digits[1].decode() if size else "N")
                output = guest.expect(guest.prompt, 15)
                if (b"[MIC ON]" in output) != bool(size) or (b"howl: saved" in output) != bool(size):
                    raise RuntimeError(f"recording {filename}: {output[-500:]!r}")
                closed()
                guest.send(f"stat {filename}")
                info = guest.expect(guest.prompt)
                if size is None:
                    if b"err=-2" not in info:
                        raise RuntimeError("denied recording left a file")
                elif b"mode=0o100600" not in info or f"size={size} ".encode() not in info:
                    raise RuntimeError(f"bad recording: {info[-500:]!r}")
                else:
                    guest.send(f"record {filename}")
                    if b"already exists" not in guest.expect(guest.prompt):
                        raise RuntimeError("did not reject existing file before prompt")
                print(f"{command} {filename} passed", flush=True)
            guest.send("bark --list note.mp3")
            if b"kbps) note.mp3" not in guest.expect(guest.prompt):
                raise RuntimeError("unprivileged Bark track listing failed")
            guest.send("bark --play-sec 1 note.mp3")
            playback = guest.expect(guest.prompt, 10)
            if not re.search(rb"\[bark\] Done: .*played_frames=[1-9]\d*", playback):
                raise RuntimeError(f"local account could not play its own MP3: {playback[-350:]!r}")
            time.sleep(0.5)
            closed()
            print("ordinary login played Howl MP3 with the microphone closed", flush=True)
            # Two actual Bark processes decode the synthetic recording into
            # separate queues. The host mixer tests also check non-zero sums.
            for _ in range(2):
                guest.send("bark --play-sec 3 note.mp3 &")
                guest.expect(guest.prompt)
            time.sleep(0.15)
            guest.send("sudo cat /proc/audio")
            queues = guest.expect(guest.prompt)
            if b"active_inputs: 2" not in queues:
                raise RuntimeError(f"Bark inputs did not overlap: {queues[-750:]!r}")
            print("two concurrent Bark inputs passed", flush=True)
            time.sleep(3.3)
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
                output = guest.expect(guest.prompt, 15)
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
