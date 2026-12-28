#!/usr/bin/env python3
"""Two-way VP8 and Opus through Element's pinned LiveKit worker and CorgOS.

Requires Node with Web Crypto and the Element assets from element_call/README.md.
The only guest Ethernet link terminates at an unconnected socket pair.
"""
import argparse
import base64
import json
from pathlib import Path
import re
import secrets
import socket
import subprocess
import tempfile
import time

from test_snout import ROOT, Guest, build, run

ASSETS = ROOT / "target/element-fixture/element-v1.12.38/widgets/element-call/assets"
WORKER = ASSETS / "livekit-client.e2ee.worker-DvT-EaAv.js.map"
HARNESS = ROOT / "corgos/rtc/src/protected/element_worker.mjs"


def b64(data):
    return base64.b64encode(data).rstrip(b"=")


def send(guest, data):
    for start in range(0, len(data), 96):
        guest.proc.stdin.write(data[start : start + 96])
        guest.proc.stdin.flush()
        time.sleep(0.01)
    guest.proc.stdin.write(b"\n")
    guest.proc.stdin.flush()


def round_trip(guest):
    guest.login()
    guest.send("framecheck")
    guest.expect(b"WAIT")
    # Test-only binary, after echo is off. No test key on disk or on argv.
    key = secrets.token_bytes(32)
    send(guest, b64(key) + b"," + b64(secrets.token_bytes(32)))
    result = guest.expect(b"WAIT")
    assert b64(key) not in result
    records = re.findall(rb"FRAME (opus|key|delta) ([A-Za-z0-9+/=]+) ([A-Za-z0-9+/=]+)", result)
    assert [kind for kind, _, _ in records] == [b"opus", b"key", b"delta"]

    def frames(field):
        return [{"data": list(base64.b64decode(row[field], validate=True)),
                 "type": None if row[0] == b"opus" else row[0].decode()} for row in records]

    plain = frames(1)
    sealed = frames(2)
    assert all(len(b["data"]) == len(a["data"]) + 30 for a, b in zip(plain, sealed))
    fixture = {"key": list(key), "index": 255, "raw": plain, "sealed": sealed}
    result = subprocess.run(["node", HARNESS, WORKER], check=True,
                            input=json.dumps(fixture).encode(), stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, timeout=15)
    output = json.loads(result.stdout)
    assert output["decoded"] == [p["data"] for p in plain]
    assert len(output["encoded"]) == 3
    for i, frame in enumerate(output["encoded"]):
        if i:
            guest.expect(b"WAIT")
        send(guest, base64.b64encode(bytes(frame)))
    assert b"framecheck passed" in guest.expect(guest.prompt)
    print("Guest and Element verified Opus and both VP8 frame types. Replay and revocation checks passed.")


def exercise(arch):
    assert WORKER.is_file()
    binary = build(arch, "framecheck")
    left, right = socket.socketpair()
    with left, right, tempfile.TemporaryDirectory(dir=ROOT / "target", prefix="framecheck-") as tmp:
        guest = Guest(arch, Path(tmp), binary, left, 1)
        try:
            round_trip(guest)
        finally:
            guest.stop()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("-a", "--arch", choices=run.ARCH_CONFIG, default="x86_64")
    exercise(parser.parse_args().arch)
