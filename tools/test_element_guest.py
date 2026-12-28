#!/usr/bin/env python3
"""Join a real Element Web call as corgi in a disposable CorgOS guest."""

import argparse
import asyncio
from contextlib import asynccontextmanager
from pathlib import Path
import re
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from playwright.async_api import expect
from element_call.browser import browser, join
from element_call.peer import Peer
from element_call.report import LAB, LIVEKIT, execute, report
from element_call.render import numbers
from element_call.stack import backend, check
from test_https8 import ROOT, guest, run

PROMPT = b"corgos:/home/corgi$ "
INTRO = b"Join as a viewer? [y/N] "
VIDEO = b"Snout  Matrix  VP8"


class Console:
    def __init__(self, proc):
        self.proc = proc
        self.pending = b""
        self.cells = bytearray()

    async def expect(self, marker, timeout=35):
        async with asyncio.timeout(timeout):
            while marker not in self.pending:
                if marker != PROMPT and PROMPT in self.pending:
                    raise RuntimeError("guest command failed")
                data = await self.proc.stdout.read(32768)
                check(data, "guest disconnected")
                if marker == b"Left Matrix call" and len(self.cells) < (512 << 10):
                    self.cells.extend(data)
                self.pending = (self.pending + data)[-65536:]
        result, _, self.pending = self.pending.partition(marker)
        return result

    def send(self, keys):
        self.proc.stdin.write(keys)

    async def boot(self):
        await self.expect(b"tty1 login: ", 120)
        self.send(b"corgi\n")
        await self.expect(b"Password: ")
        self.send(b"\n")
        await self.expect(PROMPT)
        self.send(b"sudo chown corgi /etc/matrix.token && echo READY\n")
        check(b"READY" in (await self.expect(PROMPT)).splitlines(), "token provisioning failed")

    async def confirm(self, lab, peer):
        check(re.fullmatch(r"![A-Za-z0-9._:+/=-]+", peer.room), "unexpected room ID")
        self.send(f"snout --matrix-join {lab.name} --token /etc/matrix.token '{peer.room}'\n".encode())
        output = await self.expect(INTRO)
        for text in [
            b"Camera off",
            b"Mic muted",
            b"Media server can access",
            peer.element.encode(),
            lab.livekit.encode(),
        ]:
            check(text in output, "missing confirmation detail")
        check(len(lab.grants) == 1, "guest requested authorization before consent")
        lab.mark("Guest asked to join as a viewer")
        self.send(b"y")
        await self.expect(b"Joining Matrix room call...")
        await self.expect(b"Requesting LiveKit grant...")
        await self.expect(b"Matrix video   Camera off   Mic muted   [Q] Hang up")
        peer.verify(1, peer.user, peer.device)
        lab.mark("Verified the guest grant and room")
        await self.expect(VIDEO)
        self.cells.extend(self.pending)
        check(lab.guest.candidates >= 1, "no guest ICE candidate")
        lab.mark("Snout rendered VP8 on the guest console")


@asynccontextmanager
async def boot(lab, peer, args):
    # Bootstrap an owner-only file on the temporary disk. Keep credentials out
    # of argv, the shell history, console, QEMU command line and build trees.
    cmd = guest(args.arch, args.accel, lab.root)
    fs = lab.root / "target" / f"rootfs-{args.arch}"
    token = fs / "etc/matrix.token"
    token.write_text(peer.token + "\n")
    token.chmod(0o600)
    run.mkext2.build_ext2_image(fs, lab.root / f"disk-{args.arch}.img", size_mib=64)
    token.unlink()
    proc = await asyncio.create_subprocess_exec(
        *cmd, cwd=ROOT, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL
    )
    console = Console(proc)
    try:
        await console.boot()
        lab.mark("CorgOS console ready as corgi")
        yield console
    finally:
        if proc.returncode is None:
            proc.kill()
        await proc.communicate()


async def renew(peer):
    old = await peer.matrix("GET", peer.key)
    check(old["membershipID"] == peer.member, "wrong observer state")
    async with asyncio.timeout(45):
        while True:
            await asyncio.sleep(1)
            new = await peer.matrix("GET", peer.key)
            if new != old:
                duration = new["expires"] - old["expires"]
                check(
                    15000 < duration < 45000 and new == dict(old, expires=new["expires"]), "unexpected renewal"
                )
                return


async def chart(frame, console, lab):
    # The synthetic Element camera has only grey bars. A moving red, green,
    # blue sequence must have travelled from the other side of the call.
    console.send(b"t")
    videos = frame.locator("video")
    phase = 0
    async with asyncio.timeout(16):
        while phase < 3:
            await asyncio.sleep(0.08)
            matches = await videos.evaluate_all("""(videos, phase) => {
                const ctx = document.createElement("canvas").getContext("2d");
                return videos.some(v => {
                    if (v.readyState < 2 || v.paused || !v.videoWidth) return false;
                    ctx.drawImage(v, 0, 0, 4, 4);
                    const c = ctx.getImageData(1, 1, 1, 1).data;
                    return c[phase] > 175 && c[(phase+1)%3] < 60 && c[(phase+2)%3] < 60;
                });
            }""", phase)
            if matches:
                phase += 1
    lab.mark("Element rendered the guest RGB chart")
    console.send(b"t")


async def exercise(args):
    async with backend(LAB, LIVEKIT, guest=True) as lab:
        peer = Peer(lab)
        element = await peer.prepare()
        async with boot(lab, peer, args) as console, browser(lab) as page:
            frame = await join(page, lab, *element, peer.room)
            await peer.membership()
            await console.confirm(lab, peer)
            observer = frame.get_by_text("Observer", exact=True)
            await expect(observer).to_be_visible(timeout=10000)
            lab.mark("Element displays corgi's observer")
            drain = asyncio.create_task(console.expect(b"Left Matrix call", 60))
            try:
                if args.chart:
                    await asyncio.gather(renew(peer), chart(frame, console, lab))
                else:
                    await renew(peer)
                lab.mark("Guest renewed membership")
                console.send(b"q")
                output = await drain
                stats = re.search(
                    rb"Matrix call ended  decoded=(\d+) displayed=(\d+) dropped=(\d+) duplicates=(\d+)", output
                )
                check(stats and int(stats[1]) >= int(stats[2]) >= 10, "insufficient video decoded")
                ids = numbers(console.cells)
                media = {"codec": "video/VP8", "frame_ids": ids, "ice_candidates": lab.guest.candidates}
                media["returned_chart"] = args.chart
                media.update(zip(["decoded", "displayed", "dropped", "duplicates"], map(int, stats.groups())))
                await console.expect(PROMPT)
            finally:
                drain.cancel()
                await asyncio.gather(drain, return_exceptions=True)
            await expect(observer).to_have_count(0, timeout=10000)
            lab.mark("Element removed the guest after Q")
            await frame.get_by_test_id("incall_leave").click()
            async with asyncio.timeout(15):
                while await peer.left() != {peer.user, peer.element}:
                    await asyncio.sleep(0.25)
            lab.mark("Host confirmed both leaves")
            return report(lab, media, args.arch)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("-a", "--arch", choices=("x86_64", "aarch64"), default="x86_64")
    parser.add_argument("--accel", action="store_true")
    parser.add_argument("--skip-build", action="store_true")
    parser.add_argument("--chart", action="store_true", help="verify returning guest video in Element")
    args = parser.parse_args()
    if not args.skip_build:
        subprocess.run(
            [sys.executable, "-Bu", "run.py", "--build-only", "-r", "-a", args.arch], cwd=ROOT, check=True
        )
    execute(exercise, args)
