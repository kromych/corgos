#!/usr/bin/env python3
"""Check same-subnet consent and exchange synthetic MJPEG over TLS in isolated guests."""

import argparse
from contextlib import ExitStack
import os
from pathlib import Path
import re
import select
import shutil
import socket
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import run  # noqa: E402


def build(arch: str, example: str = "snoutbench") -> Path:
    target = run.ARCH_CONFIG[arch]["user_target"]
    if arch == "x86_64":
        flags = f'--sysroot {run.USER_X64_SYSROOT} -C target-cpu=x86-64-v3 --cfg chacha20_backend="avx2"'
    else:
        flags = f"--sysroot {run.USER_ARM_SYSROOT} -C target-cpu=neoverse-v1 -C target-feature=-sve"
    flags += ' --cfg getrandom_backend="custom"'
    flags += (" -C force-frame-pointers=yes -C relocation-model=pic -C link-arg=-pie"
              f" -C link-arg=--no-dynamic-linker -C link-arg=-T{ROOT / 'build/user.lds'}")
    run.run_cargo(["--release", "--target", target, "-p", "corgos_apps", "--example", example], flags)
    path = ROOT / "target" / target / "release/examples" / example
    run.check_user_elf(path, arch)
    return path


class Guest:
    prompt = b"corgos:/home/corgi$ "

    def __init__(self, arch: str, work: Path, program: Path | None, link: socket.socket, number: int,
                 second: socket.socket | None = None, *, synthetic_input: bool = False):
        cfg = run.ARCH_CONFIG[arch]
        addr = f"192.168.100.{number}/{24 if number == 1 else 25}"
        esp, ovmf, disk = run.assemble_images(
            arch, True, True, output_dir=work, rc_cmd=f"ip addr add eth0 {addr}",
        )
        if program is not None:
            root = work / "target" / f"rootfs-{arch}"
            # Match the installed user commands even when Cargo ran under
            # umask 077. Only change the disposable guest's copy.
            helper = root / "bin" / program.name
            shutil.copyfile(program, helper)
            helper.chmod(0o755)
            run.mkext2.build_ext2_image(root, disk, size_mib=64)
        fd = link.fileno()
        cmd = [
            f"qemu-system-{arch}", "-nodefaults", "-machine", cfg["machine"], "-cpu", cfg["cpu"],
            "-m", "512M", "-smp", "2", *cfg["semihosting"],
            "-chardev", "stdio,id=con0", "-device", "virtio-serial-pci,disable-legacy=on",
            "-device", "virtconsole,chardev=con0", "-serial", f"file:{work / 'uart.log'}",
            "-drive", f"format=raw,file=fat:rw:{esp}",
            "-drive", f"if=pflash,format=raw,file={ovmf / cfg['ovmf_code'].name},readonly=on",
            "-drive", f"if=pflash,format=raw,file={ovmf / cfg['ovmf_vars'].name}",
            "-drive", f"id=disk0,file={disk},format=raw,if=none",
            "-device", "virtio-blk-pci,drive=disk0,disable-legacy=on",
            "-netdev", f"socket,id=net0,fd={fd}",
            "-device", f"virtio-net-pci,netdev=net0,disable-legacy=on,mac=52:54:00:12:34:0{number}",
        ]
        fds = [fd]
        if second is not None:
            # With four PCI INTx lines on Arm virt, keep the second NIC
            # ahead of RNG so it does not share the console's interrupt.
            fds.append(second.fileno())
            cmd.extend(["-netdev", f"socket,id=net1,fd={second.fileno()}",
                        "-device", f"virtio-net-pci,netdev=net1,disable-legacy=on,mac=52:54:00:12:35:0{number}"])
        if synthetic_input:
            # The built-in null backend cannot access host audio devices.
            cmd.extend(["-audiodev", "none,id=quiet", "-device", "intel-hda",
                        "-device", "hda-micro,audiodev=quiet"])
        cmd.extend(["-device", "virtio-rng-pci", "-nographic"])
        self.pending = b""
        self.proc = subprocess.Popen(cmd, cwd=ROOT, pass_fds=fds, stdin=subprocess.PIPE,
                                     stdout=subprocess.PIPE, stderr=subprocess.STDOUT)

    def stop(self):
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()

    def expect(self, marker: bytes, timeout: int = 40) -> bytes:
        deadline = time.monotonic() + timeout
        while marker not in self.pending:
            if time.monotonic() >= deadline or self.proc.poll() is not None:
                raise RuntimeError(f"no {marker!r}, tail {self.pending[-350:]!r}")
            if select.select([self.proc.stdout], [], [], 0.2)[0]:
                self.pending = (self.pending + os.read(self.proc.stdout.fileno(), 8192))[-32768:]
        output, _, self.pending = self.pending.partition(marker)
        return output

    def send(self, command: str):
        self.proc.stdin.write(command.encode() + b"\n")
        self.proc.stdin.flush()

    def login(self):
        self.expect(b"tty1 login: ", 120)
        self.send("corgi")
        self.expect(b"Password: ")
        self.send("")
        self.expect(self.prompt)

    def identity(self) -> str:
        self.login()
        self.send("snoutbench --identity /tmp/test.key")
        result = self.expect(self.prompt)
        pin = re.search(rb"(?m)^([0-9a-f]{64})\r?$", result)
        if not pin:
            raise RuntimeError(f"no temporary benchmark identity: {result[-240:]!r}")
        return pin[1].decode()

    def result(self, width: int, count: int) -> int:
        out = self.expect(self.prompt, 80)
        summary = re.search(
            rf"snoutbench: {width}x{width * 3 // 4} {count} pairs in \d+ ms, \d+\.\d fps, "
            r"([1-9]\d*) JPEG bytes received, ([1-9]\d*) bytes rendered to memory",
            out.decode(errors="replace"),
        )
        if not summary:
            raise RuntimeError(f"no benchmark result: {out[-350:]!r}")
        print(summary[0], flush=True)
        # With an odd frame count each peer renders a different last pattern.
        # Color codes differ in length. The JPEG payloads are equally sized.
        return int(summary[1])


def exercise(arch: str, program: Path, count: int):
    # The only Ethernet link is this local socket pair. No host forwarding.
    with ExitStack() as stack:
        work = stack.enter_context(tempfile.TemporaryDirectory(dir=ROOT / "target", prefix="snout-"))
        left, right = socket.socketpair()
        with left, right:
            server = Guest(arch, Path(work) / "answer", program, left, 1)
            stack.callback(server.stop)
            client = Guest(arch, Path(work) / "call", program, right, 2)
            stack.callback(client.stop)
        answer_pin, caller_pin = server.identity(), client.identity()
        # A /25 boundary inside the same /24 must be enforced before dialing.
        def check_address(guest, cidr):
            guest.send("ip addr")
            output = guest.expect(guest.prompt)
            assert f"inet {cidr} ".encode() in output, output

        check_address(client, "192.168.100.2/25")
        check_address(server, "192.168.100.1/24")
        client.send("snout --lan-call 192.168.100.200:4401")
        client.expect(b"same IPv4 subnet")
        client.expect(client.prompt)
        for mismatch in (True, False):
            if not mismatch:
                server.send("sudo ip addr add eth0 192.168.100.1/25")
                server.expect(server.prompt)
                check_address(server, "192.168.100.1/25")
            port = 4401 if mismatch else 4402
            for guest, role, peer in ((server, "answer", 2), (client, "call", 1)):
                guest.send(f"snout --lan-{role} 192.168.100.{peer}:{port}")
                guest.expect(b"UNENCRYPTED LAN VIDEO")
                guest.expect(b"[Q] Cancel")
                guest.proc.stdin.write(b"y")
                guest.proc.stdin.flush()
                if role == "answer":
                    guest.expect(b"Listening for one sender")
            for guest in (server, client):
                output = guest.expect(guest.prompt)
                if mismatch:
                    assert b"same subnet" in output and b"Camera sharing" not in output, output
                else:
                    # No camera is present. Only a successful protocol agreement
                    # should advance to the camera request on both consoles.
                    assert b"Camera sharing ON" in output and b"UNENCRYPTED" in output, output
        print("Verified opt-in LAN calls and mismatched CIDR rejection on both consoles", flush=True)
        for width in (320, 640):
            port = 4400 + width
            server.send(f"snoutbench --answer {port} /tmp/test.key {caller_pin} {width} {count}")
            server.expect(b"snoutbench: listening")
            client.send(f"snoutbench --call 192.168.100.1:{port} /tmp/test.key {answer_pin} {width} {count}")
            if client.result(width, count) != server.result(width, count):
                raise RuntimeError("synthetic frame totals differ")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("-a", "--arch", choices=run.ARCH_CONFIG, default="x86_64")
    parser.add_argument("--build-only", action="store_true")
    parser.add_argument("--frames", type=int, default=30)
    args = parser.parse_args()
    if not 1 <= args.frames <= 900:
        parser.error("--frames must be between 1 and 900")
    binary = build(args.arch)
    print(binary, flush=True)
    if not args.build_only:
        exercise(args.arch, binary, args.frames)
