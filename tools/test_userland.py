#!/usr/bin/env python3
"""Exercise terminal apps and the real Wayland compositor on an offline disposable guest."""
from __future__ import annotations

import argparse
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
tmux kill-session -t work
irc --help
mail --help
view --info /sample.png
view /sample.png
view --sixel /sample.png > /tmp/band.six && xxd -p -l 4 /tmp/band.six
desktop --theme nord --calendar --view /sample.png --smoke --frames 1 --screenshot /desktop.png
view --info /desktop.png
sync"""


def run_console(cmd: list[str], log: Path) -> int:
    """Drive tty1 over the primary virtconsole, saving its full transcript."""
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

        try:
            qmp = QmpClient(control)
            check_denial(expect(b"tty1 login: ", 120), "before login")
            send("root")
            expect(b"Password: ")
            send("corgos")
            prompt = b"corgos:/# "
            expect(prompt)
            # Wait for this job without bringing it into the foreground.
            send(SMOKE + " & wait %+")
            check_denial(expect(prompt), "in the background")
            print("Desktop refused pre-login and background launches on tty1")
            # Observe real scanout acquisition via a separate terminal job.
            # Switch away while desktop is alive, then verify the old shell
            # regained control and the next graphics client can acquire it.
            probe = "; ".join(["sleep 1; cat /proc/gfx"] * 5)
            send(f"sh -c '{probe}' & desktop; wait; echo SEAT_RELEASED")
            expect(b"acquired: yes", 15)
            # Use real HID reports for the handoff and the serial shortcut to return.
            result = qmp.cmd("send-key", {"keys": [
                {"type": "qcode", "data": "alt"}, {"type": "qcode", "data": "2"},
            ]})
            if "error" in result:
                raise RuntimeError(f"USB keyboard input failed: {result!r}")
            expect(b"tty2 login: ", 15)
            proc.stdin.write(b"\x1b1")
            proc.stdin.flush()
            expect(b"\nSEAT_RELEASED", 15)
            expect(prompt)
            send("cat /proc/gfx")
            expect(b"acquired: no")
            expect(prompt)
            print("USB Alt+2 released the desktop and the serial shortcut restored tty1")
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


def exercise(work: Path) -> None:
    cfg = run.ARCH_CONFIG["x86_64"]
    esp, ovmf, disk = run.assemble_images(
        "x86_64", True, False, output_dir=work, disk_mib=64,
        rc_cmd=SMOKE, console_log=True,
    )
    root = work / "target" / "rootfs-x86_64"
    shutil.copytree(ROOT / "corgos/net/tests/fixtures/social", root / "fixtures")
    shutil.copyfile(ROOT / "docs/screenshots/screensaver.png", root / "sample.png")
    run.mkext2.build_ext2_image(root, disk, size_mib=64)
    cmd = [
        "qemu-system-x86_64", "-nodefaults", "-machine", cfg["machine"],
        "-cpu", cfg["cpu"], "-m", "768M", "-smp", "4", *cfg["semihosting"],
        "-display", "none", "-device", "VGA,xres=1280,yres=800", "-nic", "none",
        "-chardev", "stdio,id=con0", "-device", "virtio-serial-pci,disable-legacy=on",
        "-device", "virtconsole,chardev=con0", "-serial", f"file:{work / 'uart.log'}",
        "-drive", f"format=raw,file=fat:rw:{esp}",
        "-drive", f"if=pflash,format=raw,file={ovmf / cfg['ovmf_code'].name},readonly=on",
        "-drive", f"if=pflash,format=raw,file={ovmf / cfg['ovmf_vars'].name}",
        "-drive", f"id=disk0,file={disk},format=raw,if=none",
        "-device", "virtio-blk-pci,drive=disk0,disable-legacy=on", "-device", "virtio-rng-pci",
        "-device", "qemu-xhci,id=xhci", "-device", "usb-kbd,bus=xhci.0",
        "-no-reboot",
    ]
    returncode = run_console(cmd, work / "console.log")
    text = (work / "console.log").read_text(errors="replace")
    checks = [
        "work: detached", "Saved /terminal.png", "February 2024", "CorgOS news", "Atom post", "Local news", "X sample", "Matrix sample",
        "usage: irc", "Usage: mail", "1920x1080", "▀", "[desktop-smoke] PASS",
    ]
    missing = [tag for tag in checks if tag not in text]
    if "1b507122" not in text.splitlines():
        missing.append("SIXEL control sequence")
    shot = re.search(r"Captured compositor PNG /desktop.png \((\d+x\d+),", text)
    if not shot or shot[1] not in text.splitlines():
        missing.append("displayed size of saved desktop image")
    uart = (work / "uart.log").read_text(errors="replace")
    if returncode not in (0, 15) or missing or "PANIC" in text or "PANIC" in uart:
        print("\n".join(line[:160] for line in text.splitlines()[-60:]))
        print(uart[-850:])
        raise SystemExit(f"Guest returned {returncode}, missing {missing}")
    print("Offline feeds, Matrix, IRC/mail help, calendar, image viewer and desktop passed")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, help="keep guest files in a new directory")
    args = parser.parse_args()
    if args.output:
        args.output.mkdir(mode=0o700, parents=True)
        exercise(args.output.resolve())
    else:
        with tempfile.TemporaryDirectory(prefix="corgos-apps-") as tmp:
            exercise(Path(tmp))


if __name__ == "__main__":
    main()
