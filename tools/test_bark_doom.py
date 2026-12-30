#!/usr/bin/env python3
"""Mix Bark on tty1 with a second Bark player, then DOOM effects on tty2.

Use --mix-only to test two local user logins, or supply a local Freedoom
IWAD containing DEMO1 for the additional game check. Requires FFmpeg.
The VM has no NIC or host audio device. Temporary audio is discarded.
"""

import argparse
import array
import math
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time

from test_snout import Guest, ROOT, run

RATE = 48000
FREQUENCY = 1000
SECOND = 600


class MixerGuest(Guest):
    prompt = b":/home/corgi$ "

    def __init__(self, arch, work, wad):
        cfg = run.ARCH_CONFIG[arch]
        esp, ovmf, disk = run.assemble_images(
            arch, True, False, output_dir=work, disk_mib=128, doom_wad=wad,
        )
        root = work / "target" / f"rootfs-{arch}"
        self.wav = work / "output.wav"
        for hz, seconds, name in [(FREQUENCY, 55, "tone.mp3"), (SECOND, 5, "other.mp3")]:
            subprocess.run([
                "ffmpeg", "-nostdin", "-loglevel", "error", "-f", "lavfi", "-i",
                f"sine=frequency={hz}:sample_rate={RATE}:duration={seconds}",
                "-af", "volume=3", "-b:a", "192k", root / name,
            ], check=True)
            (root / name).chmod(0o644)
        run.mkext2.build_ext2_image(root, disk, size_mib=128)
        cmd = [
            f"qemu-system-{arch}", "-nodefaults", "-no-reboot", "-machine", cfg["machine"],
            "-cpu", cfg["cpu"], "-m", "1024M", "-smp", "4", *cfg["semihosting"],
            "-display", "none", "-device", "VGA,xres=1024,yres=768", "-nic", "none",
            "-chardev", "stdio,id=con0", "-device", "virtio-serial-pci,disable-legacy=on",
            "-device", "virtconsole,chardev=con0", "-serial", f"file:{work / 'uart.log'}",
            "-drive", f"format=raw,file=fat:rw:{esp}",
            "-drive", f"if=pflash,format=raw,file={ovmf / cfg['ovmf_code'].name},readonly=on",
            "-drive", f"if=pflash,format=raw,file={ovmf / cfg['ovmf_vars'].name}",
            "-drive", f"id=disk0,file={disk},format=raw,if=none",
            "-device", "virtio-blk-pci,drive=disk0,disable-legacy=on",
            "-device", "virtio-rng-pci",
            "-audiodev", f"wav,id=out,path={self.wav},out.frequency={RATE},out.channels=2",
            "-device", "intel-hda", "-device", "hda-output,audiodev=out",
        ]
        self.pending = b""
        self.proc = subprocess.Popen(cmd, cwd=ROOT, stdin=subprocess.PIPE,
                                     stdout=subprocess.PIPE, stderr=subprocess.STDOUT)

    def login_vt(self, number):
        if number == 2:
            self.proc.stdin.write(b"\x1b2")
            self.proc.stdin.flush()
        self.expect(f"tty{number} login: ".encode(), 100)
        self.send("corgi")
        self.expect(b"Password: ")
        self.send("")
        self.expect(self.prompt)
        self.send("id")
        if b"uid=1000(corgi)" not in self.expect(self.prompt):
            raise RuntimeError(f"tty{number} not logged in as corgi")

    def audio(self):
        self.send("sudo cat /proc/audio")
        output = self.expect(self.prompt)
        print(output.decode(errors="replace").strip(), flush=True)
        if b"driver: intel_hda" not in output:
            raise RuntimeError("missing HDA")
        return {k: int(v) for k, v in re.findall(rb"([a-z_]+): (\d+)", output)}


def exercise(guest, name, frames):
    guest.login_vt(1)
    if guest.audio()[b"active_inputs"] != 0:
        raise RuntimeError("expected an idle mixer before Bark")
    guest.send("bark --play-sec 55 /tone.mp3")
    guest.expect(b"[bark] Playing")
    print("tty1 running Bark", flush=True)
    time.sleep(0.8)
    guest.login_vt(2)
    before = guest.audio()
    if before[b"active_inputs"] != 1 or before[b"mixed_frames"] != 0:
        raise RuntimeError("expected Bark alone at the start")
    guest.send("bark --play-sec 3 /other.mp3")
    if b"[bark] Done:" not in guest.expect(guest.prompt):
        raise RuntimeError("second Bark player failed")
    time.sleep(0.8)  # drain the second player's remaining queued samples
    pair = guest.audio()
    if pair[b"active_inputs"] != 1 or pair[b"mixed_frames"] < RATE:
        raise RuntimeError("expected two Bark inputs followed by Bark alone")
    print(f"Bark + Bark: {pair[b'mixed_frames'] / RATE:.3f} s", flush=True)
    if pair[b"underruns"] != before[b"underruns"]:
        raise RuntimeError("playback drained during the second track")
    if name is None:
        return None
    game_start = guest.wav.stat().st_size
    guest.send(f"sudo aynid --bench {frames} -classic -nomusic -iwad /usr/share/doom/{name} -playdemo demo1")
    output = guest.expect(guest.prompt, 80)
    print(output[-670:].decode(errors="replace"), flush=True)
    if b"[aynid] bench complete" not in output or not re.search(rb"audio: chunks=[1-9]\d* hw=true", output):
        raise RuntimeError("game did not submit audio")
    time.sleep(0.5)
    after = guest.audio()
    mixed = after[b"mixed_frames"] - pair[b"mixed_frames"]
    if after[b"active_inputs"] != 1 or mixed < RATE // 10:
        raise RuntimeError("insufficient overlap or missing Bark after the game")
    print(f"Bark + DOOM: {mixed / RATE:.3f} s", flush=True)
    if after[b"underruns"] != before[b"underruns"]:
        raise RuntimeError("playback drained during the test")
    return game_start


def analyze(path, game_start):
    # Each 20 ms window covers 20 and 12 complete cycles. Project onto
    # each tone and its quadrature to distinguish overlap from alternation.
    n = RATE // 50

    def basis(hz):
        phase = [2 * math.pi * hz * i / RATE for i in range(n)]
        return list(map(math.cos, phase)), list(map(math.sin, phase))

    def power(mono, waves):
        i, q = (sum(x * y for x, y in zip(mono, wave)) for wave in waves)
        return 2 * (i * i + q * q) / (n * n)

    first, second = basis(FREQUENCY), basis(SECOND)
    rows = []
    raw = path.read_bytes()
    # QEMU may leave length fields unset when a disposable VM stops.
    # Read the fixed PCM header, then use only complete sample windows.
    if (raw[:4] != b"RIFF" or raw[8:16] != b"WAVEfmt " or raw[20:24] != b"\x01\0\x02\0"
            or int.from_bytes(raw[24:28], "little") != RATE or raw[34:40] != b"\x10\0data"):
        raise RuntimeError("unexpected HDA format")
    for offset in range(44, len(raw) - n * 4 + 1, n * 4):
        pcm = array.array("h", raw[offset:offset + n * 4])
        if sys.byteorder != "little":
            pcm.byteswap()
        mono = pcm[::2]
        signal = power(mono, first)
        residual = sum(x * x for x in mono) / n - signal
        other = power(mono, second) if game_start is None or offset < game_start else None
        rows.append((math.sqrt(signal), math.sqrt(max(0, residual)), other))
    steady = sorted(x for x, y, _ in rows if x > 2 and y < 0.05 * x)
    if not steady:
        raise RuntimeError("no isolated Bark signal")
    level = steady[len(steady) // 2]
    with_bark = [other for x, _, other in rows if 0.6 * level < x < 1.4 * level]
    pair = sum(other is not None and 0.6 * level < math.sqrt(other) < 1.4 * level
               for other in with_bark)
    print(f"HDA output: tone RMS {level:.2f}, {pair} windows with both Bark tones", flush=True)
    if pair < 50:
        raise RuntimeError("expected at least a second of both Bark tones together")
    if game_start is None:
        return
    # A few edge windows can have transient energy when playback starts.
    overlap = sum(0.6 * level < x < 1.4 * level and y > 0.15 * level
                  for x, y, other in rows if other is None)
    print(f"HDA output: {overlap} windows with tone and effects", flush=True)
    if overlap < 5:
        raise RuntimeError("expected game effects alongside the Bark tone")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--wad", type=Path)
    mode.add_argument("--mix-only", action="store_true")
    parser.add_argument("-a", "--arch", choices=run.ARCH_CONFIG, default="x86_64")
    parser.add_argument("--frames", type=int, default=450)
    args = parser.parse_args()
    if args.wad and (not args.wad.is_file() or not re.fullmatch(r"[A-Za-z0-9_-]+\.[wW][aA][dD]", args.wad.name)):
        parser.error("provide a local IWAD with a simple filename")
    with tempfile.TemporaryDirectory(dir=ROOT / "target", prefix="bark-doom-") as folder:
        guest = MixerGuest(args.arch, Path(folder), args.wad)
        try:
            game_start = exercise(guest, args.wad.name if args.wad else None, args.frames)
        finally:
            guest.stop()
        analyze(guest.wav, game_start)
