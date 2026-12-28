#!/usr/bin/env python3
"""Exercise the UDP API over two isolated NICs with identical IPv4 addresses."""

import argparse
from contextlib import ExitStack
from pathlib import Path
import socket
import tempfile

from test_snout import Guest, ROOT, build, run


def check(guest: Guest):
    output = guest.expect(guest.prompt)
    if b"udpcheck passed" not in output:
        raise RuntimeError(f"UDP test failed: {output[-750:]!r}")
    print(output.decode(errors="replace").strip(), flush=True)


def exercise(arch: str, program: Path):
    with ExitStack() as stack:
        work = Path(stack.enter_context(tempfile.TemporaryDirectory(dir=ROOT / "target", prefix="udp-")))
        s0, c0 = socket.socketpair()
        s1, c1 = socket.socketpair()
        with s0, c0, s1, c1:
            server = Guest(arch, work / "server", program, s0, 1, s1)
            stack.callback(server.stop)
            client = Guest(arch, work / "client", program, c0, 2, c1)
            stack.callback(client.stop)
        server.login()
        client.login()
        client.send("udpcheck timeouts")
        check(client)
        for guest, last in [(client, 2), (server, 1)]:
            guest.send(f"sudo ip addr add eth1 192.168.100.{last}/25")
            guest.expect(guest.prompt)
            guest.send("ip addr")
            info = guest.expect(guest.prompt)
            if info.count(f"inet 192.168.100.{last}/".encode()) != 2:
                raise RuntimeError(f"missing a test interface: {info!r}")
        server.send("udpcheck serve")
        server.expect(b"udpcheck listening")
        client.send("udpcheck client")
        check(client)
        check(server)
        client.send("sudo udpcheck readdress")
        check(client)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("-a", "--arch", choices=run.ARCH_CONFIG, default="x86_64")
    args = parser.parse_args()
    exercise(args.arch, build(args.arch, "udpcheck"))
