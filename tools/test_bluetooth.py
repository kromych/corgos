#!/usr/bin/env python3
"""Replay a software Bluetooth controller on both architectures in disposable guests."""

import argparse
from pathlib import Path
import socket
import tempfile

from test_snout import Guest, ROOT, run


def exercise(arch: str):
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
        finally:
            guest.stop()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("-a", "--arch", choices=run.ARCH_CONFIG)
    parser.add_argument("--uefi", type=Path, help="Use another local edk2-uefi checkout")
    args = parser.parse_args()
    for target in ([args.arch] if args.arch else run.ARCH_CONFIG):
        if args.uefi:
            cfg = run.ARCH_CONFIG[target]
            for key in ("ovmf_code", "ovmf_vars"):
                cfg[key] = args.uefi / cfg[key].relative_to(ROOT / "edk2-uefi")
        run.build_arch(target, True)
        exercise(target)
