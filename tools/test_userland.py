#!/usr/bin/env python3
"""Exercise terminal apps and the real Wayland compositor on an offline disposable guest."""
from __future__ import annotations

import argparse
from datetime import datetime
import os
from pathlib import Path
import re
import select
import shutil
import socket
import subprocess
import sys
import tarfile
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import run  # noqa: E402
from tools.usb_hotplug_stress import QmpClient  # noqa: E402

SMOKE = "desktop --smoke --frames 1"
COMMANDS = """sleep 1
clear
uname -a
tmux new -d -s work
tmux ls
cal 2 2024
feeds /fixtures/news.rss
feeds /fixtures/atom.xml
feeds --opml /fixtures/subscriptions.opml
feeds /fixtures/x.json
matrix --file /fixtures/matrix.json
screenshot --vram /terminal.png
matrix --file /fixtures/matrixrtc.json calls '!lab:example.org'
snout --matrix-calls --file /fixtures/matrixrtc.json '!lab:example.org'
tmux kill-session -t work
irc --help
mail --help
view --info /sample.png
view /sample.png
view --sixel /sample.png > /tmp/band.six && xxd -p -l 4 /tmp/band.six
geoip --offline --set-tz 1.1.1.1
date -I
desktop --theme nord --calendar --view /sample.png --smoke --frames 1 --screenshot /desktop.png
date -I
view --info /desktop.png
sync"""


def file_fixtures(fixtures: Path) -> None:
    note = tarfile.TarInfo("note.txt")
    note.mode = 0o600
    body = b"original archive payload\n"
    note.size = len(body)
    header = note.tobuf(format=tarfile.USTAR_FORMAT)
    (fixtures / "good.tar").write_bytes(header + body.ljust(512, b"\0") + bytes(1024))
    (fixtures / "cut.tar").write_bytes(header + b"partial")
    link = tarfile.TarInfo("bin")
    link.type, link.linkname = tarfile.SYMTYPE, "usr/bin"
    note.name = "usr/bin/note"
    (fixtures / "merged.tar").write_bytes(link.tobuf() + note.tobuf() + body.ljust(512, b"\0") + bytes(1024))
    (fixtures / "input.sh").write_text("# first line\necho café-pipe\nfalse", encoding="utf-8")
    tree = fixtures / "tree"
    tree.mkdir()
    for i in range(25):
        (tree / f"member-{i:02}").write_text(f"member contents {i}\n")
    (tree / ("a" * 70)).write_text("long ISO name survives\n")


def check_files(send, expect, prompt: bytes) -> None:
    def check(command: str, *lines: str) -> None:
        send(command)
        out = expect(prompt).decode(errors="replace").splitlines()
        if any(line not in out for line in lines):
            raise RuntimeError(f"{command}: expected {lines!r}, got {out[-8:]!r}")

    check("pkgget --untar /fixtures/good.tar -C /fixtures/out --strip bad || echo INVALID_STRIP", "INVALID_STRIP")
    check("pkgget --sha256-file /fixtures/good.tar --expect || echo MISSING_DIGEST", "MISSING_DIGEST")
    check("cd /fixtures && pkgget --untar good.tar -C out ; cd /")
    check("pkgget --untar /fixtures/cut.tar -C /fixtures/out || echo CUT_REJECTED", "CUT_REJECTED")
    check("cat /fixtures/out/note.txt", "original archive payload")
    check("jail create merged /fixtures/merged.tar && echo JAIL_CREATED", "JAIL_CREATED")
    check("cat /jails/merged/bin/note", "original archive payload")
    check("echo test | dd bs=2 count=2 | xxd -p", "74657374")
    check("echo test | dd of=/fixtures/out/note.txt seek=bad || echo INVALID_SEEK", "INVALID_SEEK")
    check("cat /fixtures/out/note.txt", "original archive payload")
    check("echo false | sh || echo PIPE_STATUS", "PIPE_STATUS")
    check("sh < /fixtures/input.sh || echo SCRIPT_STATUS", "café-pipe", "SCRIPT_STATUS")
    check("grep original /fixtures/out/note.txt /missing || echo GREP_ERROR",
          "GREP_ERROR")
    check("iso pack /fixtures/tree /tmp/pack.iso && iso unpack /tmp/pack.iso /unpacked && echo ISO_OK", "ISO_OK")
    check("cat /unpacked/" + "a" * 70, "long ISO name survives")
    check("cat /unpacked/member-24", "member contents 24")
    print("Archive, jail, dd, xxd, shell, grep and ISO checks passed")


def run_console(cmd: list[str], log: Path, keyboard: str) -> int:
    """Drive tty1 over VirtIO or the UART, saving its full transcript."""
    control, guest = socket.socketpair()
    cmd.extend(["-chardev", f"socket,id=qmp,fd={guest.fileno()}", "-mon", "chardev=qmp,mode=control"])
    with control, guest, log.open("wb") as out, subprocess.Popen(
        cmd, pass_fds=(guest.fileno(),), stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
    ) as proc:
        guest.close()
        assert proc.stdin and proc.stdout
        deadline = time.monotonic() + 240
        pending = bytearray()

        def expect(marker: bytes, timeout: int = 45) -> bytes:
            until = min(deadline, time.monotonic() + timeout)
            while marker not in pending:
                left = until - time.monotonic()
                if left <= 0 or not select.select([proc.stdout], [], [], left)[0]:
                    raise TimeoutError(f"waiting for {marker!r}: {pending[-300:]!r}")
                chunk = os.read(proc.stdout.fileno(), 16384)
                if not chunk:
                    raise RuntimeError(f"console EOF waiting for {marker!r}: {pending[-300:]!r}")
                out.write(chunk)
                pending.extend(chunk)
            end = pending.index(marker) + len(marker)
            result = bytes(pending[:end])
            del pending[:end]
            return result

        def send(line: str) -> None:
            proc.stdin.write(line.encode() + b"\n")
            proc.stdin.flush()

        def check_denial(output: bytes, phase: str) -> None:
            if b"requires the active local console" not in output or b"[desktop-smoke] PASS" in output:
                raise RuntimeError(f"expected desktop refusal {phase}: {output[-400:]!r}")

        def scanout(acquired: bytes) -> int:
            marker = b"acquired: " + acquired
            data = expect(marker, 15)
            sample = re.search(rb"surfaces: 1 frames_composited: (\d+) vram_px: \d+\r?\n" + marker + rb"$", data)
            if not sample:
                raise RuntimeError(f"expected one retained desktop surface: {data[-400:]!r}")
            return int(sample[1])

        def alt_two() -> None:
            result = qmp.cmd("send-key", {"keys": [
                {"type": "qcode", "data": "alt"}, {"type": "qcode", "data": "2"},
            ]})
            if "error" in result:
                raise RuntimeError(f"{keyboard} input failed: {result!r}")

        try:
            qmp = QmpClient(control)
            check_denial(expect(b"tty1 login: ", 120), "before login")
            send("corgi")
            expect(b"Password: ")
            send("")
            user = b"corgos:/home/corgi$ "
            expect(user)
            send(SMOKE + " & wait %+")
            check_denial(expect(user), "as a background user job")
            send(SMOKE)
            frame = expect(user)
            if b"[desktop-smoke] PASS" not in frame or b"clipboard=ok file_copy_paste=ok" not in frame:
                raise RuntimeError(f"ordinary desktop launch failed: {frame[-400:]!r}")
            send(SMOKE + " --snout")
            frame = expect(user)
            if b"[desktop-smoke] Snout camera off" not in frame or b"[desktop-smoke] PASS" not in frame:
                raise RuntimeError(f"Snout must launch as corgi with camera off: {frame[-400:]!r}")
            for flag in ("--screenshot", "--vram-shot"):
                send(f"{SMOKE} {flag} /home/corgi/capture.png")
                denied = expect(user)
                if b"screen capture requires root" not in denied or b"[desktop-smoke] PASS" in denied:
                    raise RuntimeError(f"expected capture refusal for {flag}: {denied[-400:]!r}")
            send("stat /home/corgi/capture.png")
            if b"err=-2" not in expect(user):
                raise RuntimeError("ordinary desktop left a capture on disk")
            send("id")
            if b"uid=1000(corgi) gid=1000(corgi)" not in expect(user):
                raise RuntimeError("desktop did not return to corgi")
            send("exit")
            expect(b"tty1 login: ")
            print("Local corgi desktop, private clipboard, capture restrictions and logout passed")
            send("root")
            expect(b"Password: ")
            send("corgos")
            prompt = b"corgos:/# "
            expect(prompt)
            # Wait for this job without bringing it into the foreground.
            send(SMOKE + " & wait %+")
            check_denial(expect(prompt), "in the background")
            print("Desktop refused pre-login and background launches on tty1")
            send("sysctl -w hw.console.lock_sec=5")
            expect(b"hw.console.lock_sec = 5")
            expect(prompt)
            # The probe keeps writing behind the private VT. Its locked sample
            # must stay hidden until seriald replays tty1 after authentication.
            send("clear; sh /fixtures/seat.sh & desktop; sysctl -w hw.console.lock_sec=600; wait; echo SEAT_RELEASED")
            before = scanout(b"yes")
            expect(b"Console locked. Login password: ", 15)
            alt_two()
            time.sleep(1.5)  # Allow a full sampling interval while locked.
            send("invalid")
            denied = expect(b"Console locked. Try again. Login password: ", 10)
            if any(leak in denied for leak in (b"invalid", b"tty2 login:", b"acquired:", prompt)):
                raise RuntimeError(f"locked desktop exposed tty input or output: {denied[-400:]!r}")
            send("corgos")
            held = scanout(b"no")
            restored = scanout(b"yes")
            if not before <= held < restored:
                raise RuntimeError(f"expected a desktop repaint after unlock: {before}, {held}, {restored}")
            print(f"{keyboard} VT switch blocked while locked, desktop retained and repainted after unlock")
            # Use real HID reports for the handoff and the serial shortcut to return.
            alt_two()
            expect(b"tty2 login: ", 15)
            proc.stdin.write(b"\x1b1")
            proc.stdin.flush()
            expect(b"hw.console.lock_sec = 600", 15)
            expect(b"\nSEAT_RELEASED", 15)
            expect(prompt)
            send("cat /proc/gfx")
            expect(b"acquired: no")
            expect(prompt)
            print(f"{keyboard} Alt+2 released the desktop and the serial shortcut restored tty1")
            check_files(send, expect, prompt)
            for command in COMMANDS.splitlines():
                send(command)
                expect(prompt)
            send("poweroff")
            tail, _ = proc.communicate(timeout=deadline - time.monotonic())
            out.write(tail)
            return proc.returncode
        finally:
            if proc.poll() is None:
                proc.kill()


def exercise(work: Path, ps2: bool) -> None:
    cfg = run.ARCH_CONFIG["x86_64"]
    esp, ovmf, disk = run.assemble_images(
        "x86_64", True, False, output_dir=work, disk_mib=64,
        rc_cmd=SMOKE, console_log=True,
    )
    root = work / "target" / "rootfs-x86_64"
    shutil.copytree(ROOT / "corgos/net/tests/fixtures/social", root / "fixtures")
    file_fixtures(root / "fixtures")
    (root / "fixtures/seat.sh").write_text("sleep 1\ncat /proc/gfx\n" * 12)
    shutil.copyfile(ROOT / "docs/screenshots/screensaver.png", root / "sample.png")
    run.mkext2.build_ext2_image(root, disk, size_mib=64)
    cmd = [
        "qemu-system-x86_64", "-nodefaults", "-machine", cfg["machine"],
        "-cpu", cfg["cpu"], "-m", "768M", "-smp", "4", *cfg["semihosting"],
        "-display", "none", "-device", "VGA,xres=1280,yres=800", "-nic", "none",
        "-drive", f"format=raw,file=fat:rw:{esp}",
        "-drive", f"if=pflash,format=raw,file={ovmf / cfg['ovmf_code'].name},readonly=on",
        "-drive", f"if=pflash,format=raw,file={ovmf / cfg['ovmf_vars'].name}",
        "-drive", f"id=disk0,file={disk},format=raw,if=none",
        "-device", "virtio-blk-pci,drive=disk0,disable-legacy=on", "-device", "virtio-rng-pci",
        "-no-reboot",
    ]
    if ps2:
        # Match the sideband i8042 keyboard on systems with a debug UART and GOP.
        cmd.extend(["-serial", "stdio"])
    else:
        cmd.extend([
            "-chardev", "stdio,id=con0", "-device", "virtio-serial-pci,disable-legacy=on",
            "-device", "virtconsole,chardev=con0", "-serial", f"file:{work / 'uart.log'}",
            "-device", "qemu-xhci,id=xhci", "-device", "usb-kbd,bus=xhci.0",
        ])
    returncode = run_console(cmd, work / "console.log", "PS/2" if ps2 else "USB")
    text = (work / "console.log").read_text(errors="replace")
    checks = [
        "work: detached", "Saved /terminal.png", "February 2024", "CorgOS news", "Atom post", "Local news", "X sample", "Matrix sample",
        "usage: irc", "Usage: pawpost", "1920x1080", "▀", "[desktop-smoke] PASS",
    ]
    missing = [tag for tag in checks if tag not in text]
    if text.count("@ada:example.org (1)") != 2 or "  @bob:example.org (" in text:
        missing.append("offline MatrixRTC call discovery through Matrix and Snout")
    if "1b507122" not in text.splitlines():
        missing.append("SIXEL control sequence")
    # geoip's offline fixture selects Los Angeles without making a network request.
    _, updated, local = text.rpartition("updated /etc/timezone -> America/Los_Angeles")
    dates = re.findall(r"(?m)^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d-0[78]:00)\r?$", local)
    clock = re.search(r"\[desktop-smoke\] PASS .* clock=(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d) (P[SD]T)", local)
    if not updated or len(dates) != 2 or not clock:
        missing.append("desktop and console timestamps after geoip --set-tz")
    else:
        stamp = datetime.fromisoformat(clock[1] + ("-07:00" if clock[2] == "PDT" else "-08:00"))
        if not datetime.fromisoformat(dates[0]) <= stamp <= datetime.fromisoformat(dates[1]):
            missing.append("desktop timestamp between console readings")
        else:
            print("Desktop clock matched the console after geoip --set-tz", stamp)
    shot = re.search(r"Captured compositor PNG /desktop.png \((\d+x\d+),", text)
    if not shot or shot[1] not in text.splitlines():
        missing.append("displayed size of saved desktop image")
    uart = "" if ps2 else (work / "uart.log").read_text(errors="replace")
    if returncode not in (0, 15) or missing or "PANIC" in text or "PANIC" in uart:
        print("\n".join(line[:160] for line in text.splitlines()[-60:]))
        print(uart[-850:])
        raise SystemExit(f"Guest returned {returncode}, missing {missing}")
    print("Offline feeds, Matrix, IRC/PawPost help, calendar, image viewer and desktop passed")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, help="keep guest files in a new directory")
    parser.add_argument("--ps2", action="store_true", help="test a PS/2 keyboard and sideband UART instead of USB and VirtIO")
    args = parser.parse_args()
    if args.output:
        args.output.mkdir(mode=0o700, parents=True)
        exercise(args.output.resolve(), args.ps2)
    else:
        with tempfile.TemporaryDirectory(prefix="corgos-apps-") as tmp:
            exercise(Path(tmp), args.ps2)


if __name__ == "__main__":
    main()
