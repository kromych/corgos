#!/usr/bin/env python3
"""Exercise real CorgOS PawPost against disposable TLS servers on loopback."""
import argparse
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
import os
from pathlib import Path
import select
import socket
import subprocess
import tempfile
import time

from mail_fixture import MailFixture
from test_https8 import ROOT, guest, run
from usb_hotplug_stress import QmpClient

BINARY = bytes(range(256)) * 41 + b"\x00\xff\r\n.\r\n\x80"
PROMPT = b"corgos:/home/corgi$ "
PATH = "/home/corgi/roundtrip.bin"
SERVER = "10.0.2.2"


def seed(server):
    message = EmailMessage(policy=policy.SMTP)
    message["From"] = "Alice <alice@example.test>"
    message["Reply-To"] = "reply@example.test"
    message["To"] = server.user
    message["Subject"] = "Blue envelope"
    message.set_content("Fixture body\n.No remote images")
    message.add_attachment(BINARY, maintype="application", subtype="octet-stream",
                           filename="sample.bin")
    server.deliver(message.as_bytes())


class Console:
    def __init__(self, proc, server):
        self.proc = proc
        self.server = server
        self.pending = b""
        self.tail = b""

    def send(self, values):
        data = values.encode() if isinstance(values, str) else values
        self.proc.stdin.write(data)
        self.proc.stdin.flush()

    def expect(self, marker, timeout=150):
        deadline = time.monotonic() + timeout
        while marker not in self.pending:
            if self.proc.poll() is not None or time.monotonic() >= deadline:
                raise RuntimeError(f"missing {marker!r}, console tail {self.pending[-650:]!r}")
            if select.select([self.proc.stdout], [], [], .3)[0]:
                data = os.read(self.proc.stdout.fileno(), 8192)
                if not data:
                    raise RuntimeError("mail guest console stopped")
                self.tail = self.tail + data
                if self.server.password.encode() in self.tail:
                    raise RuntimeError("mail credential appeared on guest console")
                self.tail = self.tail[-128:]
                self.pending = (self.pending + data)[-65536:]
        before, _, self.pending = self.pending.partition(marker)
        return before

    def sign_in(self, upgrade):
        s = self.server
        port = s.starttls_port if upgrade else s.smtp_port
        security = "\x15STARTTLS" if upgrade else ""
        self.send(f"{s.user}\t{SERVER}:{s.imap_port}\t{SERVER}:{port}\t{security}\t\t\t{s.password}\r")
        self.expect(b"CorgOS PawPost   Inbox")

    def attach(self):
        self.send(b"\x01")
        self.expect(b"CorgOS PawPost   Attach file")
        self.send("\x15" + PATH + "\r")
        self.expect(b"File attached")

    def confirm(self):
        before = len(self.server.messages)
        self.send(b"\x13")
        self.expect(b"CorgOS PawPost   Review message")
        self.expect(b"roundtrip.bin")
        assert len(self.server.messages) == before
        self.send("y")

    def save(self):
        self.send("s")
        self.expect(b"CorgOS PawPost   Save attachment")
        self.send("\x15" + PATH + "\r")

    def exercise(self, graphics):
        s = self.server
        self.expect(b"tty1 login: ")
        self.send("corgi\n")
        self.expect(b"Password: ")
        self.send("\n")
        self.expect(PROMPT)
        self.send("mail --help\n")
        self.expect(b"Usage: pawpost")
        self.expect(PROMPT)
        self.send("pawpost tui\n")
        self.expect(b"CorgOS PawPost   Sign in")
        self.sign_in(False)
        self.expect(b"Blue envelope")
        self.send("\r")
        self.expect(b"CorgOS PawPost   Read message")
        self.expect(b"sample.bin")
        self.expect(b"Fixture body")
        self.save()
        self.expect(b"Saved " + PATH.encode())
        self.save()
        self.expect(b"File already exists")
        self.send(b"\x1b")
        self.expect(b"CorgOS PawPost   Read message")
        self.send("r")
        self.expect(b"reply@example.test")
        self.send("Answer")
        self.attach()
        # A pasted confirmation cannot approve a review the user has yet to see.
        self.send(b"\x13y")
        self.expect(b"CorgOS PawPost   Review message")
        self.expect(b"roundtrip.bin")
        self.send("n")
        self.expect(b"CorgOS PawPost   Compose")
        assert len(s.messages) == 1
        self.confirm()
        self.expect(b"Message accepted for delivery")
        assert len(s.messages) == 2
        reply = BytesParser(policy=policy.default).parsebytes(s.messages[-1])
        assert str(reply["To"]) == "reply@example.test"
        assert str(reply["Subject"]) == "Re: Blue envelope"
        assert "Answer" in reply.get_body().get_content()
        attached, = reply.iter_attachments()
        assert attached.get_filename() == "roundtrip.bin"
        assert attached.get_payload(decode=True) == BINARY
        assert PATH.encode() not in s.messages[-1]
        print("PASS implicit TLS, read-only inbox, save, no replacement, reply and binary round trip", flush=True)

        self.send("r")
        self.expect(b"Re: Blue envelope")
        self.send("l")
        self.expect(b"CorgOS PawPost   Sign in")
        self.sign_in(True)
        self.send("c")
        self.expect(b"CorgOS PawPost   Compose")
        self.send("other@example.test\tSecond message\t.Body")
        self.attach()
        s.reject = True
        self.confirm()
        self.expect(b"Server rejected")
        assert len(s.messages) == 2
        s.reject = False
        s.lose_reply = True
        self.confirm()
        self.expect(b"Delivery unknown")
        assert len(s.messages) == 3 and "STARTTLS" in s.commands
        second = BytesParser(policy=policy.default).parsebytes(s.messages[-1])
        assert second.get_body().get_content().strip() == ".Body"
        assert next(second.iter_attachments()).get_payload(decode=True) == BINARY
        self.send(b"\x1b")
        self.expect(b"CorgOS PawPost   Discard draft?")
        self.send("y")
        self.expect(b"CorgOS PawPost   Inbox")
        s.lose_reply = False
        s.slow_seconds = 20
        self.send("r")
        self.expect(b"Checking inbox")
        self.send(b"\x1b")
        self.expect(b"Cancelled", timeout=10)
        self.send("q")
        self.expect(PROMPT)
        assert len(s.messages) == 3 and not s.errors, s.errors
        print("PASS required STARTTLS, rejection, uncertain delivery, no automatic retry, cancellation", flush=True)
        if graphics:
            mail = b"[desktop-smoke] PawPost sign-in ready"
            bluetooth = b"[desktop-smoke] Bluetooth tab open"
            bark = b"[desktop-smoke] Bark PCM submitted"
            for flags, expected in (
                ("--mail", (mail,)),
                ("--bark-demo", (bark,)),
                ("--bluetooth", (bluetooth,)),
                ("--bluetooth --pawpost", (bluetooth, mail)),
            ):
                self.send(f"desktop {flags} --smoke --frames 2\n")
                result = self.expect(PROMPT)
                assert b"[desktop-smoke] PASS" in result, (flags, result[-350:])
                for marker in (bluetooth, mail, bark):
                    assert (marker in result) == (marker in expected), (flags, marker, result[-350:])
                print(f"PASS desktop {flags} and compositor", flush=True)


def desktop_round_trip(console, qmp, screenshots, work):
    """Drive the ordinary PawPost window with a virtual USB keyboard."""
    server = console.server
    server.slow_seconds = 0
    before = len(server.messages)
    logouts = server.commands.count("LOGOUT")
    symbols = {"@": ("shift", "2"), ":": ("shift", "semicolon"),
               "/": ("slash",), "-": ("minus",), ".": ("dot",), "\t": ("tab",)}

    def capture(name):
        if screenshots:
            screenshots.mkdir(parents=True, exist_ok=True)
            result = qmp.cmd("screendump", {
                "filename": str((screenshots / (name + ".png")).resolve()),
                "format": "png",
            })
            if "error" in result:
                raise RuntimeError("QEMU failed to capture the PawPost window")

    def toolbar():
        # Compare the first command on this fixed 1280x800 guest with the
        # same guest's previous frame. Never depend on glyph or theme hashes.
        frame = work / "toolbar.ppm"
        result = qmp.cmd("screendump", {"filename": str(frame), "format": "ppm"})
        if "error" in result:
            raise RuntimeError("QEMU failed to sample the desktop toolbar")
        magic, width, height, depth, pixels = frame.read_bytes().split(None, 4)
        assert (magic, width, height, depth) == (b"P6", b"1280", b"800", b"255")
        stride = 1280 * 3
        return b"".join(pixels[y * stride + 84:y * stride + 288] for y in range(85, 111))

    def key(*codes):
        result = qmp.cmd("send-key", {
            "keys": [{"type": "qcode", "data": code} for code in codes], "hold-time": 60,
        })
        if "error" in result:
            raise RuntimeError("QEMU keyboard event failed")
        time.sleep(.23)

    def type_text(text):
        for c in text:
            key(*symbols.get(c, (c,)))

    def until(predicate, operation):
        deadline = time.monotonic() + 120
        while not predicate():
            if console.proc.poll() is not None or time.monotonic() > deadline:
                raise RuntimeError(f"desktop {operation} failed, operations {server.commands[-15:]}")
            time.sleep(.2)
        time.sleep(2.5)

    console.send("desktop --pawpost\n")
    time.sleep(4)
    type_text(f"{server.user}\t{SERVER}:{server.imap_port}\t{SERVER}:{server.smtp_port}\t\t\t\t")
    type_text(server.password)
    key("ret")
    until(lambda: server.commands.count("LOGOUT") > logouts, "sign-in")
    capture("inbox")
    # Open the oldest fixture message. Saving its suggested basename
    # creates sample.bin, distinct from the TUI's roundtrip.bin.
    logouts = server.commands.count("LOGOUT")
    key("end")
    key("ret")
    until(lambda: server.commands.count("LOGOUT") > logouts, "read")
    reader = toolbar()
    capture("reader")
    logouts = server.commands.count("LOGOUT")
    key("s")
    time.sleep(1)
    until(lambda: toolbar() != reader, "save dialog")
    capture("save")
    key("ret")
    until(lambda: server.commands.count("LOGOUT") > logouts, "download")
    until(lambda: toolbar() == reader, "return to reader")
    capture("saved")
    key("c")
    until(lambda: toolbar() != reader, "compose")
    compose = toolbar()
    type_text("gui@example.test\twindow\tgreetings")
    time.sleep(.5)
    capture("compose")
    key("f2")
    until(lambda: toolbar() != compose, "file picker")
    capture("picker")
    type_text("sample.bin")
    key("ret")
    until(lambda: toolbar() == compose, "attachment verified")
    capture("attached")
    key("f5")
    until(lambda: toolbar() != compose, "review")
    capture("review")
    assert len(server.messages) == before
    key("y")
    until(lambda: len(server.messages) > before, "submission")
    capture("result")
    assert len(server.messages) == before + 1
    message = BytesParser(policy=policy.default).parsebytes(server.messages[-1])
    assert str(message["To"]) == "gui@example.test"
    assert str(message["Subject"]) == "window"
    assert message.get_body().get_content().strip() == "greetings"
    attachment, = message.iter_attachments()
    assert attachment.get_filename() == "sample.bin"
    assert attachment.get_payload(decode=True) == BINARY
    assert not server.errors, server.errors
    print("PASS graphical PawPost sign-in, save, attach, review and send via USB keyboard", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("-a", "--arch", choices=run.ARCH_CONFIG)
    parser.add_argument("--uefi", type=Path)
    parser.add_argument("--screenshots", type=Path, help="Capture the synthetic desktop workflow")
    parser.add_argument("--skip-build", action="store_true")
    parser.add_argument("--accel", action="store_true")
    args = parser.parse_args()
    for arch in ([args.arch] if args.arch else run.ARCH_CONFIG):
        cfg = run.ARCH_CONFIG[arch]
        if args.uefi:
            for key in ("ovmf_code", "ovmf_vars"):
                cfg[key] = args.uefi / cfg[key].relative_to(ROOT / "edk2-uefi")
        if not args.skip_build:
            run.build_arch(arch, True)
        with tempfile.TemporaryDirectory(prefix="corgos-mail-") as tmp:
            work = Path(tmp)
            with MailFixture(work) as fixture:
                seed(fixture)
                (work / "ca.pem").write_bytes(fixture.ca_path.read_bytes())
                cmd = guest(arch, args.accel, work)
                graphics = arch == "x86_64"
                if graphics:
                    cmd.remove("-nographic")
                    cmd.extend(["-display", "none", "-device", "VGA,xres=1280,yres=800"])
                    cmd.extend(["-device", "qemu-xhci,id=xhci", "-device", "usb-kbd,bus=xhci.0"])
                control, peer = socket.socketpair()
                cmd.extend(["-chardev", f"socket,id=qmp,fd={peer.fileno()}", "-mon", "chardev=qmp,mode=control"])
                with control, peer, subprocess.Popen(
                    cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, pass_fds=(peer.fileno(),)
                ) as proc:
                    peer.close()
                    try:
                        qmp = QmpClient(control)
                        console = Console(proc, fixture)
                        console.exercise(graphics)
                        if graphics:
                            desktop_round_trip(console, qmp, args.screenshots, work)
                    finally:
                        proc.kill()
            print(f"PASS {arch} PawPost", flush=True)


if __name__ == "__main__":
    main()
