#!/usr/bin/env python3
"""Exercise terminal apps and the real Wayland compositor on an offline disposable guest."""
from __future__ import annotations

import argparse
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import run  # noqa: E402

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
sync
poweroff"""


def exercise(work: Path) -> None:
    cfg = run.ARCH_CONFIG["x86_64"]
    esp, ovmf, disk = run.assemble_images(
        "x86_64", True, False, output_dir=work, disk_mib=64,
        rc_cmd=COMMANDS, console_log=True,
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
        "-no-reboot", "-monitor", "none",
    ]
    with (work / "console.log").open("wb") as out:
        result = subprocess.run(cmd, stdin=subprocess.DEVNULL, stdout=out,
                                stderr=subprocess.STDOUT, timeout=240)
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
    if result.returncode not in (0, 15) or missing or "PANIC" in text or "PANIC" in uart:
        print("\n".join(line[:160] for line in text.splitlines()[-60:]))
        print(uart[-850:])
        raise SystemExit(f"Guest returned {result.returncode}, missing {missing}")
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
