#!/usr/bin/env python3
"""Replay a software Bluetooth controller on both architectures in disposable guests."""

import argparse
from pathlib import Path
import socket
import tempfile

from test_snout import Guest, ROOT, run


def check_daemon(guest: Guest):
    missing = b"no matching adapter or Bluetooth service (-19)"
    denied = b"requires the active local console in the foreground (-1)"
    for command, expected in (
        ("lsbth --bad", b"Usage: lsbth"),
        ("lsbth", b"no USB Bluetooth devices"),
        ("lsbth -v", b"no compatible USB Bluetooth controllers"),
        ("sudo lsbth -v", b"no compatible USB Bluetooth controllers"),
        ("btctl controllers", b"no compatible USB Bluetooth controllers"),
        ("btctl status", b"Detached"),
        ("btctl status > bt.out; cat bt.out", denied),
        ("btctl status & wait", denied),
        ("lsbth < bt.out", b"no USB Bluetooth devices"),
        ("lsbth -v < bt.out", denied),
        ("btctl -a 3 pair", missing),
        ("btctl -a 4 status", b"Usage: btctl"),
        ("btctl confirm 123", b"Usage: btctl"),
        ("btctl input on", b"Usage: btctl"),
        ("btctl input on 01:02:03:04:05:06 other", b"Usage: btctl"),
        ("btctl input on 01:02:03:04:05:06 public < bt.out", b"input requires the active local console"),
        # A failed local enable must release the pending grant for the next attempt.
        ("btctl input on 01:02:03:04:05:06 public", missing),
        ("sudo btctl input on 01:02:03:04:05:06 public", missing),
        ("btctl input off", missing),
        ("sudo btctl -a 2 status", b"Detached"),
        ("sudo btctl -a 3 stats", b"max_turn_ms=0"),
        ("sudo btctl -a 3 advertise 1", missing),
        ("btctl daemon-selftest", b"bluetoothd selftest passed (software controller)"),
        ("sudo btctl status", b"Detached"),
        ("sudo btctl controllers", b"no compatible USB Bluetooth controllers"),
        ("btctl probe 1234 abcd 0", b"Usage: btctl"),
        ("btctl initialize 1234 abcd", b"Usage: btctl"),
        ("btctl probe 1234 abcd 42", missing),
        ("sudo btctl -a 2 probe 1234 abcd 42", missing),
        ("sudo btctl -a 3 initialize 1234 abcd 42", missing),
        ("btctl attach 1234 abcd 0", b"Usage: btctl"),
        ("btctl attach 1234 abcd 123", missing),
        ("sudo btctl attach 1234 abcd 123", missing),
        ("sudo btctl daemon-selftest", b"bluetoothd selftest passed (software controller)"),
        ("sudo btctl attach 8087 0a2b", missing),
        ("sudo btctl scan 1", missing),
        ("sudo btctl status", b"Detached"),
    ):
        guest.send(command)
        output = guest.expect(guest.prompt)
        if expected not in output or (expected == b"Detached" and b"last event" in output):
            raise RuntimeError(f"{command} failed, tail {output[-700:]!r}")
        print(output.decode(errors="replace").strip(), flush=True)


def exercise(arch: str, daemon: bool):
    # The shared guest harness uses an isolated socket pair as its only NIC.
    # It has no Bluetooth adapter, USB passthrough or external network.
    left, right = socket.socketpair()
    with left, right, tempfile.TemporaryDirectory(dir=ROOT / "target", prefix="bt-") as work:
        guest = Guest(arch, Path(work), None, left, 1)
        try:
            guest.login()
            guest.send("btctl selftest")
            output = guest.expect(guest.prompt)
            for message in (b"btctl selftest passed (software controller)",
                            b"100 connect/disconnect cycles", b"ACL credits",
                            b"Battery Level 86%, then 85% by notification"):
                if message not in output:
                    raise RuntimeError(f"{arch} Bluetooth replay failed, tail {output[-700:]!r}")
            print(arch, output.decode(errors="replace").strip(), flush=True)
            if daemon:
                check_daemon(guest)
        finally:
            guest.stop()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("-a", "--arch", choices=run.ARCH_CONFIG)
    parser.add_argument("--uefi", type=Path, help="Use another local edk2-uefi checkout")
    parser.add_argument("--daemon", action="store_true", help="Verify foreground console access and absent hardware")
    args = parser.parse_args()
    for target in ([args.arch] if args.arch else run.ARCH_CONFIG):
        if args.uefi:
            cfg = run.ARCH_CONFIG[target]
            for key in ("ovmf_code", "ovmf_vars"):
                cfg[key] = args.uefi / cfg[key].relative_to(ROOT / "edk2-uefi")
        run.build_arch(target, True)
        exercise(target, args.daemon)
