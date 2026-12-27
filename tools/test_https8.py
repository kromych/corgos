#!/usr/bin/env python3
"""Check parallel HTTPS traffic on two isolated QEMU NICs against a loopback TLS peer."""

import argparse
import collections
import http.server
import os
from pathlib import Path
import select
import ssl
import subprocess
import sys
import tempfile
import threading
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import run  # noqa: E402

PAYLOAD = 64 * 1024


def certificates(work: Path, *, loopback: bool = False) -> ssl.SSLContext:
    # Only the temporary CA certificate enters the guest.
    def openssl(*args):
        subprocess.run(["openssl", *args], check=True, cwd=work, stdout=subprocess.DEVNULL)

    address = "127.0.0.1" if loopback else "10.0.2.2"
    options = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-new"]
    openssl("req", *options, "-x509", "-days", "2", "-subj", "/CN=CorgOS test CA",
            "-addext", "basicConstraints=critical,CA:TRUE", "-keyout", "ca.key", "-out", "ca.pem")
    openssl("req", *options, "-subj", f"/CN={address}", "-keyout", "server.key", "-out", "server.csr")
    (work / "extensions").write_text(f"subjectAltName=IP:{address}\nbasicConstraints=CA:FALSE\n")
    openssl("x509", "-req", "-in", "server.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
            "-CAcreateserial", "-days", "2", "-extfile", "extensions", "-out", "server.pem")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.load_cert_chain(work / "server.pem", work / "server.key")
    return context


class Peer(http.server.ThreadingHTTPServer):
    request_queue_size = 64

    def begin(self, nics: int):
        self.counts = collections.Counter()
        self.barrier = threading.Barrier(16 * nics, timeout=40)
        self.lock = threading.Lock()


class Handler(http.server.BaseHTTPRequestHandler):
    timeout = 50

    def log_message(self, *_):
        pass

    def respond(self, payload):
        with self.server.lock:
            path = self.path.removeprefix("/bad")
            self.server.counts[path] += 1
            # One incorrect count in one group must fail the whole run.
            # A prefix-only comparison would accept this extra digit.
            if self.path == "/bad/ul/0" and self.server.counts[path] == 1:
                payload += b"0"
        # No worker may finish until all 8+8 per NIC have reached the peer.
        self.server.barrier.wait()
        self.send_response(200)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self):
        length = int(self.path.split("?bytes=")[1])
        assert length in (PAYLOAD, PAYLOAD * 2)
        self.respond(b"D" * length)

    def do_POST(self):
        length = int(self.headers["Content-Length"])
        assert length in (PAYLOAD, PAYLOAD * 2) and len(self.rfile.read(length)) == length
        self.respond(f"OK {length}".encode())


def guest(arch, accel, work, usb_net=False):
    cfg = run.ARCH_CONFIG[arch]
    esp, ovmf, disk = run.assemble_images(arch, True, False, output_dir=work, console_log=True,
                                          rc_cmd=None if usb_net else "ip addr add eth1 10.0.2.15/24")
    root = work / "target" / f"rootfs-{arch}"
    (root / "etc/ssl").mkdir(exist_ok=True)
    (root / "etc/ssl/local-roots.pem").write_bytes((work / "ca.pem").read_bytes())
    run.mkext2.build_ext2_image(root, disk, size_mib=32)
    acceleration = ["-accel", "hvf" if sys.platform == "darwin" else "kvm"] if accel else []
    semihosting = [] if accel and arch == "aarch64" else cfg["semihosting"]
    controller = ["-device", "qemu-xhci,id=xhci"] if usb_net else []
    nic = "usb-net,bus=xhci.0" if usb_net else "virtio-net-pci,disable-legacy=on"
    return [
        f"qemu-system-{arch}", "-nodefaults", "-machine", cfg["machine"], *acceleration,
        "-cpu", "host" if accel else cfg["cpu"], "-m", "1024M", "-smp", "4", *semihosting,
        "-chardev", "stdio,id=con0", "-device", "virtio-serial-pci,disable-legacy=on",
        "-device", "virtconsole,chardev=con0", "-serial", f"file:{work / 'uart.log'}",
        "-drive", f"format=raw,file=fat:rw:{esp}",
        "-drive", f"if=pflash,format=raw,file={ovmf / cfg['ovmf_code'].name},readonly=on",
        "-drive", f"if=pflash,format=raw,file={ovmf / cfg['ovmf_vars'].name}",
        "-drive", f"id=disk0,file={disk},format=raw,if=none",
        "-device", "virtio-blk-pci,drive=disk0,disable-legacy=on",
        *controller,
        "-netdev", "user,id=n0", "-device", f"{nic},netdev=n0",
        "-netdev", "user,id=n1", "-device", f"{nic},netdev=n1",
        "-device", "virtio-rng-pci", "-nographic",
    ]


def exercise(proc, server, usb_net=False):
    pending = b""

    def expect(marker):
        nonlocal pending
        deadline = time.monotonic() + 90
        while marker not in pending:
            if proc.poll() is not None or time.monotonic() >= deadline:
                raise RuntimeError(f"missing {marker!r}, console tail {pending[-1100:]!r}")
            if select.select([proc.stdout], [], [], 0.2)[0]:
                pending = (pending + os.read(proc.stdout.fileno(), 8192))[-65536:]
        before, _, pending = pending.partition(marker)
        return before

    def send(line):
        proc.stdin.write(line.encode() + b"\n")
        proc.stdin.flush()

    expect(b"tty1 login: ")
    send("root")
    expect(b"Password: ")
    send("corgos")
    prompt = b"corgos:/# "
    expect(prompt)
    first, second = ("usb0", "usb1") if usb_net else ("eth0", "eth1")
    # USB enumeration and both independent DHCP leases may outlast login.
    deadline = time.monotonic() + 20
    while True:
        send("ip addr")
        interfaces = expect(prompt)
        if interfaces.count(b"inet 10.0.2.15/24") == 2 or not usb_net or time.monotonic() >= deadline:
            break
        time.sleep(0.25)
    assert interfaces.count(b"inet 10.0.2.15/24") == 2, interfaces
    url = f"https://10.0.2.2:{server.server_port}"
    server.begin(1)
    send(f"su corgi -c 'stresstest --https8 {url} 64 --nic all'")
    output = expect(prompt)
    assert b"stresstest: host root performance counters required" in output, output
    for selection in ("--nic absent", "--nic lo", f"--nic {second} --nic {second}"):
        send(f"stresstest --https8 {url} 64 {selection} && echo WRONG")
        output = expect(prompt)
        assert b"[HTTPS8 FAIL]" in output and b"WRONG" not in output.splitlines(), output
    assert not server.counts, server.counts
    for selection, names, path in [
        (f"--nic {second}", [second], ""),
        ("--nic all", [first, second], ""),
        (f"--nic {second}=128 --nic {first}", [second, first], ""),
        (f"--nic {first} --nic {second}", [first, second], "/bad"),
        (f"--nic {second}", [second], ""),
    ]:
        server.begin(len(names))
        send(f"stresstest --https8 {url}{path} 64 {selection} && echo OKAY || echo FAILED")
        output = expect(prompt)
        print(output.decode(errors="replace").strip())
        sizes = {name: PAYLOAD * 2 if f"{name}=128" in selection else PAYLOAD for name in names}
        if path:
            assert b"[HTTPS8 PASS]" not in output and b"FAILED" in output.splitlines()
            assert b"[HTTPS8 FAIL]" in output and b"BadResponse" in output
        else:
            assert b"OKAY" in output.splitlines() and output.count(b"[HTTPS8 PASS]") == len(names)
            for name, size in sizes.items():
                assert (f"[HTTPS8 PASS] nic={name} source=10.0.2.15 8DL+8UL "
                        f"rx_bytes={8 * size} tx_bytes={8 * size}").encode() in output
            assert output.count(b" Mbps rx_ms=") == len(names)
            assert b"[HTTPS8 sampled changes] perf: delta_cpus=" in output and b"busy/span" in output
        expected = collections.Counter(f"/dl/{i}?bytes={size}" for size in sizes.values() for i in range(8))
        expected.update({f"/ul/{i}": len(names) for i in range(8)})
        assert server.counts == expected, server.counts
    # Preserve the original 16+16 test and its route selection.
    server.begin(2)
    send(f"stresstest --https16 {url} 64 && echo OKAY || echo FAILED")
    output = expect(prompt)
    assert b"[HTTPS16 PASS]" in output and b"OKAY" in output.splitlines(), output
    assert len(server.counts) == 32 and all(n == 1 for n in server.counts.values())
    print("Legacy HTTPS16 also passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("-a", "--arch", choices=("x86_64", "aarch64"), default="x86_64")
    parser.add_argument("--accel", action="store_true")
    parser.add_argument("--usb-net", action="store_true", help="Use two CDC-ECM adapters through xhcid and netd")
    parser.add_argument("--skip-build", action="store_true", help="Test existing release binaries")
    args = parser.parse_args()
    # assemble_images packages existing binaries. Build before starting the
    # TLS peer so an old guest cannot silently test a previous revision.
    if not args.skip_build:
        subprocess.run(
            [sys.executable, "-Bu", "run.py", "--build-only", "-r", "-a", args.arch],
            cwd=ROOT, check=True,
        )
    with tempfile.TemporaryDirectory(prefix="corgos-https8-") as tmp, Peer(("127.0.0.1", 0), Handler) as server:
        work = Path(tmp)
        context = certificates(work)
        server.socket = context.wrap_socket(server.socket, server_side=True, do_handshake_on_connect=False)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        with subprocess.Popen(guest(args.arch, args.accel, work, args.usb_net), stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE) as proc:
            try:
                exercise(proc, server, args.usb_net)
            except Exception:
                sys.stderr.write((work / "uart.log").read_bytes()[-1200:].decode(errors="replace"))
                raise
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                server.shutdown()
                thread.join()


if __name__ == "__main__":
    main()
