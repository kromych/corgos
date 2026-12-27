#!/usr/bin/env python3
"""Exercise concurrent uploads and downloads to CorgOS over pinned OpenSSH connections."""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
import filecmp
import os
from pathlib import Path
import re
import secrets
import signal
import subprocess
import sys
import tempfile
import threading
import time


@dataclass(frozen=True)
class Target:
    host: str
    kib: int


def target(text: str) -> Target:
    match = re.fullmatch(r"((?:[a-zA-Z0-9_][\w.-]*@)?[a-zA-Z0-9_][\w.-]*)=([1-9]\d{0,4})", text, re.ASCII)
    if not match:
        raise argparse.ArgumentTypeError("expected [user@]host=KiB or an SSH config alias with =KiB")
    return Target(match[1], int(match[2]))


def parse_args(argv):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("targets", nargs="+", type=target, metavar="[USER@]HOST=KiB")
    parser.add_argument("--known-hosts", required=True, type=Path, help="already verified host keys")
    parser.add_argument("-F", "--config", type=Path, help="OpenSSH config with per-interface aliases")
    parser.add_argument("--streams", type=int, default=3, help="pairs per target (default 3, max 7 total)")
    parser.add_argument("--timeout", type=int, default=60, help="seconds per SSH/SCP command (default 60)")
    args = parser.parse_args(argv)
    if len({t.host.casefold() for t in args.targets}) != len(args.targets):
        parser.error("specify each target once")
    # Several aliases can be NICs of one guest. Reserve two of sshd's 16
    # sessions and 8 MiB of tmpfs. Each marker, seed and upload costs whole 16 KiB chunks.
    if not 1 <= len(args.targets) * args.streams <= 7:
        parser.error("use 1 to 7 upload/download pairs across all targets")
    charge = sum(16 + ((t.kib + 15) // 16) * 16 * (args.streams + 1) for t in args.targets)
    if charge > 24 * 1024:
        parser.error(f"would use {charge} KiB across targets, exceeding the 24 MiB tmpfs budget")
    if not 1 <= args.timeout <= 600:
        parser.error("timeout must be 1 to 600 seconds")
    args.known_hosts = args.known_hosts.expanduser().resolve()
    if (not args.known_hosts.is_file() or not args.known_hosts.stat().st_size
            or any(c in str(args.known_hosts) for c in '"\\\n\r%$')):
        parser.error("supply a nonempty known_hosts file without SSH expansion characters in its path")
    if args.config:
        args.config = args.config.expanduser().resolve()
        if not args.config.is_file():
            parser.error("SSH config must be an existing file")
    return args


class Client:
    def __init__(self, args):
        self.timeout = args.timeout
        self.env = os.environ.copy()
        askpass = bool(self.env.get("SSH_ASKPASS"))
        if askpass:
            self.env["SSH_ASKPASS_REQUIRE"] = "force"
        self.options = ["-F", str(args.config)] if args.config else []
        for option in (
            "StrictHostKeyChecking=yes", f'UserKnownHostsFile="{args.known_hosts}"',
            f"GlobalKnownHostsFile={os.devnull}", "UpdateHostKeys=no", "VerifyHostKeyDNS=no",
            "KnownHostsCommand=none", "ControlPath=none", "ControlMaster=no",
            "ClearAllForwardings=yes", "ForwardAgent=no", "Compression=no",
            "ConnectTimeout=10", "ConnectionAttempts=1", "NumberOfPasswordPrompts=1",
            "BatchMode=no" if askpass else "BatchMode=yes",
        ):
            self.options.extend(["-o", option])

    def run(self, *cmd):
        # scp spawns ssh. Stop both on timeout before removing any files.
        proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                start_new_session=True, env=self.env)
        try:
            status = proc.wait(timeout=self.timeout)
        except BaseException:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            proc.wait()
            raise
        if status:
            raise subprocess.CalledProcessError(status, cmd)

    def shell(self, host, command):
        self.run("ssh", "-T", *self.options, host, command)

    def copy(self, source, destination):
        self.run("scp", "-O", "-q", *self.options, str(source), str(destination))


@dataclass
class Batch:
    target: Target
    local: Path
    pairs: int
    remote: str
    marker: str
    prepared: bool = False

    def prepare(self, client):
        self.local.mkdir()
        # mkdir on CorgOS does not support -m. Write an ownership marker
        # before chmod in case SSH disconnects during this first command.
        client.shell(self.target.host,
                     f"mkdir {self.remote} && echo 1 > {self.marker} && chmod 700 {self.remote}")
        self.prepared = True
        for name in ["seed", *self.uploads()]:
            path = self.local / name
            path.write_bytes(os.urandom(self.target.kib * 1024))
        client.copy(self.local / "seed", f"{self.target.host}:{self.remote}/seed")

    def uploads(self):
        return [f"up{i}" for i in range(self.pairs)]

    def clean(self, client):
        files = " ".join(f"{self.remote}/{name}" for name in ["seed", *self.uploads()])
        # No directory glob or recursive deletion. If mkdir did not report
        # success, require this invocation's independent marker before removal.
        guard = "" if self.prepared else f"cat {self.marker} && "
        command = f"{guard}rm -f {files} {self.marker} && rm -df {self.remote}"
        client.shell(self.target.host, command)


def exercise(client, batches):
    jobs = [(b, i, upload) for b in batches for i in range(b.pairs) for upload in (True, False)]
    start = 0.0

    def release():
        nonlocal start
        start = time.monotonic()

    barrier = threading.Barrier(len(jobs), action=release, timeout=10)

    def transfer(job):
        b, i, upload = job
        source = b.local / f"up{i}" if upload else f"{b.target.host}:{b.remote}/seed"
        destination = f"{b.target.host}:{b.remote}/up{i}" if upload else b.local / f"down{i}"
        barrier.wait()
        client.copy(source, destination)
        return time.monotonic() - start

    def verify(job):
        b, i, upload = job
        if upload:
            expected, received = b.local / f"up{i}", b.local / f"check{i}"
            client.copy(f"{b.target.host}:{b.remote}/up{i}", received)
        else:
            expected, received = b.local / "seed", b.local / f"down{i}"
        if not filecmp.cmp(expected, received, shallow=False):
            raise RuntimeError(f"{b.target.host} {received.name} byte mismatch")

    with ThreadPoolExecutor(max_workers=len(jobs)) as pool:
        elapsed = list(pool.map(transfer, jobs))
        # All measured copies finish before even the first verification fetch.
        list(pool.map(verify, jobs))

    def report(label, kib, seconds):
        mib = kib / 1024
        print(f"{label}  {mib:.3f} MiB verified in {seconds:.3f} s  "
              f"{mib / seconds:.2f} MiB/s  {kib * 8192 / seconds / 1e6:.2f} Mbps")

    for b in batches:
        duration = max(t for job, t in zip(jobs, elapsed) if job[0] is b)
        report(f"{b.target.host}  {b.pairs} up + {b.pairs} down x {b.target.kib} KiB",
               b.target.kib * 2 * b.pairs, duration)
    report("All targets", sum(b.target.kib * 2 * b.pairs for b in batches), max(elapsed))


def main(argv=None):
    args = parse_args(argv)
    client = Client(args)
    batches = []
    failed = False
    with tempfile.TemporaryDirectory(prefix="corgos-scp-") as tmp:
        try:
            for i, t in enumerate(args.targets):
                remote = f"/tmp/scp-{secrets.token_hex(12)}"
                b = Batch(t, Path(tmp).resolve() / str(i), args.streams, remote,
                          f"{remote}/owner-{secrets.token_hex(12)}")
                batches.append(b)
                b.prepare(client)
            exercise(client, batches)
        except (OSError, RuntimeError, subprocess.SubprocessError) as e:
            print(f"SCP run failed: {e}", file=sys.stderr)
            failed = True
        finally:
            for b in batches:
                try:
                    b.clean(client)
                except (OSError, subprocess.SubprocessError) as e:
                    print(f"Cleanup unconfirmed for {b.target.host}:{b.remote} ({e})", file=sys.stderr)
                    failed = True
    return int(failed)


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
