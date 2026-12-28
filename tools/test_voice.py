#!/usr/bin/env python3
"""Test two-way voice between pinned QEMU peers with null HDA inputs."""

import argparse
from contextlib import ExitStack
from pathlib import Path
import re
import socket
import tempfile
import time

from test_snout import Guest, ROOT, run


def key(guest, value):
    guest.proc.stdin.write(value)
    guest.proc.stdin.flush()


def identity(guest):
    guest.login()
    guest.send("snout --identity /tmp/voice.key")
    result = guest.expect(guest.prompt)
    pin = re.search(rb"(?m)^([0-9a-f]{64})\r?$", result)
    if not pin:
        raise RuntimeError("no temporary voice identity")
    return pin[1].decode()


def prompt(guest):
    key(guest, b"m")
    output = guest.expect(b"any other key to deny: ", 8)
    digits = re.search(rb"Type ([0-9]{4}) then Enter", output)
    if not digits or b"[MIC ON]" in output:
        raise RuntimeError("missing consent challenge")
    return digits[1]


def exercise(arch, listen_only):
    with ExitStack() as stack:
        root = stack.enter_context(tempfile.TemporaryDirectory(dir=ROOT / "target", prefix="voice-"))
        left, right = socket.socketpair()
        with left, right:
            server = Guest(arch, Path(root) / "answer", None, left, 1, synthetic_input=not listen_only)
            stack.callback(server.stop)
            client = Guest(arch, Path(root) / "call", None, right, 2, synthetic_input=True)
            stack.callback(client.stop)
        answer_pin, caller_pin = identity(server), identity(client)
        server.send(f"snout --voice-answer 4407 /tmp/voice.key {caller_pin}")
        server.expect(b"[Q] Cancel")
        key(server, b"y")
        server.expect(b"Listening for one sender")
        client.send(f"snout --voice-call 192.168.100.1:4407 /tmp/voice.key {answer_pin}")
        client.expect(b"[Q] Cancel")
        key(client, b"y")
        for guest in [server, client]:
            if b"[MIC ON]" in guest.expect(b"Mic muted. [M] Speak or mute"):
                raise RuntimeError("capture before local consent")
        print("Verified both peers, microphones initially muted", flush=True)
        prompt(client)
        client.send("n")
        if b"[MIC ON]" in client.expect(b"Mic muted. [M] Request microphone"):
            raise RuntimeError("capture after denial")
        for guest in [server, client]:
            key(guest, prompt(guest) + b"\n")
            if listen_only and guest is server:
                guest.expect(b"Microphone unavailable. Mic muted.")
            else:
                guest.expect(b"[MIC ON]")
        time.sleep(1)
        # A trailing Enter may arrive in the same read. It must not swallow mute.
        key(client, b"m\r")
        client.expect(b"[MIC OFF]")
        client.expect(b"Mic muted.")
        key(server, b"q")
        for guest in [server, client]:
            output = guest.expect(guest.prompt, 10)
            # The summary must remain visible after restoring the console.
            _, cleared, summary = output.rpartition(b"\x1b[2J")
            counts = re.search(rb"Voice blocks sent=(\d+) received=(\d+) simultaneous=(\d+) audio_frames=(\d+)", summary)
            if not cleared or not counts:
                raise RuntimeError(f"missing voice summary: {output[-550:]!r}")
            print(counts[0].decode(), flush=True)
            sent, received, both, frames = map(int, counts.groups())
            if listen_only:
                if guest is server:
                    if sent or both or received < 3 or frames < 3 * 960:
                        raise RuntimeError("listen-only peer did not receive without transmitting")
                elif received or both or frames or sent < 3:
                    raise RuntimeError("unexpected media from listen-only peer")
            elif min(sent, received, both) < 3 or frames < 3 * 960:
                raise RuntimeError("missing duplex audio")
            guest.send("sudo cat /proc/audio")
            state = b"unavailable" if listen_only and guest is server else b"closed"
            if b"microphone: " + state not in guest.expect(guest.prompt):
                raise RuntimeError("microphone was not released")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("-a", "--arch", choices=run.ARCH_CONFIG, default="x86_64")
    parser.add_argument("--listen-only", action="store_true", help="answer without a microphone")
    args = parser.parse_args()
    exercise(args.arch, args.listen_only)
