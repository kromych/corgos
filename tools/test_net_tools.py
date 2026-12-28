#!/usr/bin/env python3
"""Check ping, DNS, package downloads and iperf3 in QEMU with local test peers."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import socket
import subprocess
import tempfile
import time

from test_snout import Guest, ROOT, run


class NetGuest(Guest):
    def __init__(self, arch: str, work: Path, port: int):
        cfg = run.ARCH_CONFIG[arch]
        esp, ovmf, disk = run.assemble_images(arch, True, False, output_dir=work, disk_mib=64)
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
            "-netdev", f"user,id=n0,hostfwd=tcp:127.0.0.1:{port}-:5201",
            "-device", "virtio-net-pci,netdev=n0,disable-legacy=on",
            "-device", "virtio-rng-pci", "-nographic",
        ]
        self.pending = b""
        self.proc = subprocess.Popen(cmd, cwd=ROOT, stdin=subprocess.PIPE,
                                     stdout=subprocess.PIPE, stderr=subprocess.STDOUT)


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def dns(guest):
    with socket.socket(type=socket.SOCK_DGRAM) as udp, socket.socket() as tcp:
        tcp.bind(("127.0.0.1", 0))
        tcp.listen(1)
        udp.bind(tcp.getsockname())
        for s in [udp, tcp]:
            s.settimeout(10)
        for command, question, answer, expected, truncated in [
            ("nslookup fixture.test", b"\x07fixture\x04test\0\0\x01", b"\xc0\0\x02\x01",
             b"fixture.test\tA\t192.0.2.1", False),
            ("nslookup 192.0.2.1", b"\x011\x012\x010\x03192\x07in-addr\x04arpa\0\0\x0c",
             b"\x07fixture\x04test\0", b"1.2.0.192.in-addr.arpa\tPTR\tfixture.test", True),
            ("nslokkup -type=MX fixture.test", b"\x07fixture\x04test\0\0\x0f", b"\0\0\0",
             b"fixture.test\tMX\t0 .", False),
        ]:
            guest.send(f"{command} 10.0.2.2:{udp.getsockname()[1]}")
            query, addr = udp.recvfrom(512)
            if query[12:] != question + b"\0\x01":
                raise RuntimeError("wrong question")
            response = (query[:2] + b"\x81\x80\0\x01\0\x01\0\0\0\0" + query[12:]
                        + b"\xc0\x0c" + query[-4:] + b"\0\0\0\x3c"
                        + len(answer).to_bytes(2, "big") + answer)
            if truncated:
                udp.sendto(query[:2] + b"\x83\x80" + query[4:], addr)
                with tcp.accept()[0] as c:
                    c.settimeout(5)
                    with c.makefile("rb") as f:
                        if f.read(len(query) + 2) != len(query).to_bytes(2, "big") + query:
                            raise RuntimeError("wrong TCP question")
                        c.sendall(len(response).to_bytes(2, "big") + response)
            else:
                udp.sendto(response, addr)
            out = guest.expect(guest.prompt)
            if expected.split() not in [line.split() for line in out.splitlines()]:
                raise RuntimeError(out)
            print(command, "TCP fallback passed" if truncated else "UDP passed", flush=True)


def downloads(guest):
    # Interrupt the first response after a prefix longer than the replacement.
    original = b"old file with a longer prefix\n"
    updated = b"updated\n"
    prefix = 16
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(15)
        url = f"http://10.0.2.2:{listener.getsockname()[1]}/note"

        def reply(data, *, cut=False, partial=False, ignore_range=False, etag=None, if_range=None):
            with listener.accept()[0] as conn:
                conn.settimeout(5)
                request = b""
                while b"\r\n\r\n" not in request:
                    part = conn.recv(4096)
                    if not part or len(request) > 8192:
                        raise RuntimeError("incomplete download request")
                    request += part
                headers = [line.partition(b":") for line in request.split(b"\r\n")[1:]]
                offset = f"bytes={prefix}-" if partial or ignore_range else None
                for key, expected in [(b"range", offset), (b"if-range", if_range)]:
                    values = [v.strip() for k, _, v in headers if k.lower() == key]
                    if values != ([expected.encode()] if expected else []):
                        raise RuntimeError(f"expected {key!r} = {expected!r}, got {request!r}")
                status = "200 OK"
                if partial:
                    status = f"206 Partial Content\r\nContent-Range: bytes {prefix}-{len(data)-1}/{len(data)}"
                    data = data[prefix:]
                tag = f"ETag: {etag}\r\n" if etag else ""
                header = f"HTTP/1.1 {status}\r\n{tag}Content-Length: {len(data)}\r\nConnection: close\r\n\r\n"
                conn.sendall(header.encode() + (data[:prefix] if cut else data))

        guest.send(f"pkgget --fetch {url} -o note.txt --sha256")
        if b"--sha256 requires one value" not in guest.expect(guest.prompt):
            raise RuntimeError("a missing digest must fail before connecting")
        for mode, expected, pinned in [
            ("resume", original, True), ("restart", updated, True), ("bad digest", updated, True),
            ("missing ETag", updated, False), ("same ETag", original, False), ("changed ETag", updated, False),
        ]:
            digest = hashlib.sha256(expected).hexdigest()
            option = f" --sha256 {digest}" if pinned else ""
            guest.send(f"pkgget --fetch {url} -o note.txt{option}")
            if mode == "bad digest":
                reply(original)
                marker = b"ERROR SHA-256 mismatch"
            else:
                tag = '"Version-A"' if mode in ("same ETag", "changed ETag") else None
                reply(original, cut=True, etag=tag)
                if mode == "restart":
                    reply(updated, ignore_range=True)
                elif mode == "missing ETag":
                    reply(updated)
                elif mode == "changed ETag":
                    reply(original.upper(), partial=True, if_range=tag, etag='"Version-B"')
                    reply(updated)
                else:
                    reply(original, partial=True, if_range=tag, etag=tag)
                marker = b"[pkgget] Saved"
            out = guest.expect(guest.prompt, 15)
            if marker not in out:
                raise RuntimeError(f"{mode}: {out[-800:]!r}")
            guest.send("pkgget --sha256-file note.txt")
            if f"{digest}  note.txt ({len(expected)} bytes,".encode() not in guest.expect(guest.prompt):
                raise RuntimeError(f"{mode}: published incorrect bytes")
            print(f"pkgget {mode} passed", flush=True)


def report(out, peer):
    print(out.decode(errors="replace").strip(), flush=True)
    end = json.loads(peer).get("end", {})
    if not all(re.search(role + rb" +[1-9]\d* bytes in .* Mbits/sec", out)
               for role in [b"sender", b"receiver"]) or not end.get("streams"):
        raise RuntimeError(f"bad results: {out[-500:]!r}, peer {peer[-650:]!r}")
    if not any(int(end.get(key, {}).get("bytes", 0)) > 0 and
               f"{end[key]['bytes']} bytes in".encode() in out for key in ["sum_sent", "sum_received"]):
        raise RuntimeError(f"bad results: {out[-500:]!r}, peer {peer[-650:]!r}")


def exercise(guest, iperf, port):
    guest.login()
    guest.send("ip addr")
    print(guest.expect(guest.prompt).decode().strip(), flush=True)
    # The private QEMU link has a gateway at .2 and no guest at .246.
    # A lost reply must finish and leave the next ping usable.
    for addr, received in [("10.0.2.246", 0), ("10.0.2.2", 1)]:
        guest.send(f"ping -c 1 {addr}")
        result = guest.expect(guest.prompt, 15)
        if f"1 packets transmitted, {received} received".encode() not in result:
            raise RuntimeError(f"unexpected echo result: {result[-600:]!r}")
        print(f"ping {addr} received {received}", flush=True)
    dns(guest)
    downloads(guest)
    for reverse in ([], ["-R"]):
        external = free_port()
        with subprocess.Popen([iperf, "-J", "-s", "-1", "-B", "127.0.0.1", "-p", str(external)],
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as proc:
            try:
                time.sleep(0.3)
                guest.send(f"iperf3 -c 10.0.2.2 -p {external} -t 2 {' '.join(reverse)}")
                out = guest.expect(guest.prompt, 30)
                if b"receiver" not in out:
                    proc.terminate()
                report(out, proc.communicate(timeout=10)[0])
            finally:
                if proc.poll() is None:
                    proc.kill()
        guest.send("ipperf -s" if reverse else "iperf -s -1")
        listening = b"server listening on TCP port 5201"
        guest.expect(listening)
        args = [iperf, "-J", "-c", "127.0.0.1", "-t", "2", "-p", str(port)]
        if reverse:
            # A persistent server must still be usable after refusing a
            # parallel test. Only the one-shot server exits to the prompt.
            subprocess.run([*args, "-P", "2"], capture_output=True, timeout=15)
            if b"only timed single-stream TCP tests" not in guest.expect(listening, 15):
                raise RuntimeError("missing unsupported mode diagnostic")
        client = subprocess.run([*args, *reverse],
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=30)
        report(guest.expect(listening if reverse else guest.prompt), client.stdout)
        client.check_returncode()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("-a", "--arch", choices=run.ARCH_CONFIG, default="x86_64")
    parser.add_argument("--iperf3", default="iperf3")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(dir=ROOT / "target", prefix="net-tools-") as work:
        port = free_port()
        guest = NetGuest(args.arch, Path(work), port)
        try:
            exercise(guest, args.iperf3, port)
        finally:
            guest.stop()
