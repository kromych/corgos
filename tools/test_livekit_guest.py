#!/usr/bin/env python3
"""Run Snout as corgi on an isolated QEMU network with a real LiveKit server.

The publisher sends synthetic RGB frames and optional Opus. A disposable local Matrix
fixture issues a subscribe-only grant over HTTPS by default. With --chart
verify both directions and mute/resume with no camera or microphone.
"""
import argparse
from array import array
import asyncio
import base64
from datetime import timedelta
import hashlib
import http.server
import json
import logging
import math
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import tempfile
import threading
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_livekit as lk
import test_matrix as matrix
from element_call.guest_proxy import guest_proxy
from fixture_tls import certificates
from run import X86_V2_CPU


def mapping(first, second):
    source = json.dumps([first, second], separators=(",", ":")).encode()
    return base64.b64encode(hashlib.sha256(source).digest()).decode().rstrip("=")


ROOM = mapping(matrix.ROOM, "m.call#room")
SENDER = mapping("@ada:example.org", "@ada:example.org:CAM")
VIEWER = mapping("@bob:example.org", "@bob:example.org:VIEW")


class Handler(matrix.Handler):
    def respond(self, data, code=200):
        body = data if isinstance(data, bytes) else json.dumps(data).encode()
        super().respond(body.replace(b"wss://sfu.example.org", self.server.sfu.encode()), code)

    def joined(self, query):
        if self.server.syncs < 3:
            return super().joined(query)
        self.server.syncs += 1
        self.respond({"next_batch": f"state-{self.server.syncs}",
                      "rooms": {"join": {matrix.ROOM: {"timeline": {"events": []}}}}})

    def do_POST(self):
        assert self.path == matrix.TOKEN_PATH
        assert self.headers.get("Authorization") == "Bearer fixture-only"
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        assert body["member_id"] == "@bob:example.org:VIEW" and body["room_id"] == matrix.ROOM
        assert body["url"] == self.server.sfu and body["slot_id"] == "m.call#ROOM"
        self.server.writes.append("grant")
        self.respond({"url": self.server.sfu, "jwt": self.server.grant()})


def login(proc):
    console = matrix.Console(proc)
    console.expect(b"tty1 login: ", 110)
    console.command("corgi", b"Password: ")
    console.command("")
    console.command("echo fixture-only > matrix.token && chmod 600 matrix.token")
    return console


def idle_resources(console, cycle):
    # Only collect totals on the disposable fixture. Do not put arbitrary
    # process command lines, environment variables or paths in the report.
    rows = [line.split() for line in console.command("ps", timeout=10)]
    rows = [row for row in rows if len(row) >= 8 and row[0].isdigit()]
    assert rows and all(row[-1].split(b"/")[-1] not in (b"matrix", b"snout") for row in rows)
    fds = sum(int(row[5]) for row in rows)
    report = b"\n".join(console.command("sudo free -v", timeout=10))
    free = re.search(rb"FreeTotal:\s+(\d+)", report)
    objects = re.search(rb"aspaces=(\d+) threads=(\d+)", report)
    assert free and objects, "missing guest memory counters"
    assert b"conservation_delta=0 category_delta=0" in report, "inconsistent guest page totals"
    categories = re.findall(rb"(FrameCaps|DmaCaps|UserAnon|PageTables|Kernel\w+):\s+(\d+)", report)
    pages = " ".join(f"{kind.decode()}={int(n)}" for kind, n in categories)
    print(f"Idle after {cycle} calls, procs={len(rows)} fds={fds} aspaces={int(objects[1])} "
          f"threads={int(objects[2])} free={int(free[1])} {pages}", flush=True)
    return len(rows), fds


def trial(console, server, joined):
    server.syncs = 0
    server.writes = []
    host = f"10.0.2.2:{server.server_port}"
    cmd = f"snout --matrix-join {host} --token matrix.token '{matrix.ROOM}'"
    console.command(cmd, b"Join as a viewer? [y/N] ", 30)
    start = time.monotonic()

    def key(data):
        console.proc.stdin.write(data)
        console.proc.stdin.flush()

    key(b"y")
    title = b"Snout  Matrix  Opus" if server.audio_only else b"Snout  Matrix  VP8"
    before = b"\n".join(console.expect(title, 35))
    first = time.monotonic() - start
    assert b"Camera off" in before and b"Mic muted" in before and b"Media server can access" in before
    # xterm's 6x6x6 color cube. Require a full cycle in sequence at the
    # guest renderer, regardless of the phase at which the guest joined.
    header = b''.join(console.expect(b'[Q] Hang up', 5))
    if server.audio_only:
        # Stay connected past the normal video stall threshold.
        time.sleep(6)
    else:
        for color in (160, 40, 20):
            console.expect(f";5;{color};48;5;{color}m".encode(), 10)
    # The publisher receives roster updates in batches. Keep a short call
    # open until the observer has actually seen this particular join.
    assert joined.wait(6), 'publisher did not see viewer join'
    if server.chart:
        assert b"[T]" in header and not server.published.is_set()

        def wait(event):
            deadline = time.monotonic() + 12
            while not event.is_set():
                assert time.monotonic() < deadline, "guest publication did not progress"
                console.expect(b"\x1b[38;5;", 6)

        key(b"t")
        console.expect(b"[T] Pause", 5)
        wait(server.colors)
        key(b"t")
        console.expect(b"[T] Send", 5)
        wait(server.muted)
        server.colors.clear()
        key(b"t")
        console.expect(b"[T] Pause", 5)
        wait(server.resumed)
        wait(server.colors)
        print("Peer decoded guest RGB, mute and resume passed", flush=True)
    else:
        assert b"[T]" not in header
    if server.mute_video:
        server.loop.call_soon_threadsafe(server.track.mute)
        console.expect(b"Snout  Matrix  Opus", 6)
        time.sleep(6)
        server.loop.call_soon_threadsafe(server.track.unmute)
        console.expect(b"Snout  Matrix  VP8", 10)
        for color in (160, 40, 20):
            console.expect(f";5;{color};48;5;{color}m".encode(), 10)
        print("Incoming video mute, sustained Opus and resumed RGB passed", flush=True)
    stop = time.monotonic()
    key(b"q")
    console.expect(b"\x1b[0m\x1b[H\x1b[2J", 8)
    stopped = time.monotonic() - stop
    result = b"\n".join(console.expect(matrix.PROMPT, 15))
    assert server.writes == ["join", "grant", "leave"] and not server.active, server.writes
    assert b"fixture-only" not in result and b"eyJ" not in result
    match = re.search(rb"decoded=(\d+) displayed=(\d+) dropped=(\d+) duplicates=(\d+) audio_frames=(\d+) underruns=(\d+) dtx=(\d+) drains=(\d+)", result)
    assert match, result[-300:]
    if server.audio_only:
        assert int(match[1]) == int(match[2]) == 0 and int(match[5]) >= 48000, match[0]
    else:
        assert int(match[2]) >= 3, match[0]
    if server.mute_video:
        assert int(match[5]) >= 5 * 48000, match[0]
    assert int(match[6]) <= int(match[8])
    assert int(match[5]) >= 4800 if server.audio else int(match[5]) == 0, match[0]
    media = "Opus alone" if server.audio_only else "VP8 RGB sequence"
    print(f"{media} passed, first {first:.3f}s, cleared {stopped:.3f}s, return to shell {time.monotonic()-stop:.3f}s,"
          f" {match[0].decode()}", flush=True)


async def exercise(args, server, command, key, secret, url, stun, bindings):
    from livekit import api, rtc

    def token(publish):
        grant = api.VideoGrants(room_join=True, room=ROOM, can_publish=publish or args.chart,
                                can_subscribe=not publish or args.chart, can_publish_data=False,
                                can_publish_sources=["camera", "microphone"] if publish else
                                ["camera"] if args.chart else None)
        return (api.AccessToken(key, secret).with_identity(SENDER if publish else VIEWER)
                .with_grants(grant).with_ttl(timedelta(seconds=120)).to_jwt())

    server.grant = lambda: token(False)
    sender = rtc.Room()
    left, joined = asyncio.Event(), threading.Event()
    server.chart = args.chart
    async def decode(track, event):
        stream = rtc.VideoStream(track, capacity=1, format=rtc.VideoBufferType.RGBA)
        try:
            phase = 0
            async for item in stream:
                frame = item.frame
                assert (frame.width, frame.height) == (320, 240)
                rgb = frame.data[:3]
                if rgb[phase] > 180 and sum(rgb) - rgb[phase] < 60:
                    phase = (phase + 1) % 3
                    if phase == 0:
                        event.set()
        finally:
            await stream.aclose()

    @sender.on("track_subscribed")
    def subscribed(track, publication, participant):
        if participant.identity == VIEWER:
            server.published.set()
            if publication.source == rtc.TrackSource.SOURCE_CAMERA:
                tasks.append(asyncio.create_task(decode(track, server.colors)))

    @sender.on("track_muted")
    def muted(participant, publication):
        if participant.identity == VIEWER:
            server.muted.set()

    @sender.on("track_unmuted")
    def resumed(participant, publication):
        if participant.identity == VIEWER:
            server.resumed.set()

    @sender.on("participant_disconnected")
    def on_leave(participant):
        if participant.identity == VIEWER:
            left.set()

    @sender.on("participant_connected")
    def on_join(participant):
        if participant.identity == VIEWER:
            joined.set()

    source = rtc.VideoSource(320, 240)
    audio = rtc.AudioSource(48000, 1, queue_size_ms=40) if args.audio else None
    frames = [rtc.VideoFrame(320, 240, rtc.VideoBufferType.RGBA, bytes((*rgb, 255)) * 76800)
              for rgb in ((215, 0, 0), (0, 215, 0), (0, 0, 215))]

    async def send():
        n = 0
        while True:
            source.capture_frame(frames[(n // 10) % 3])
            n += 1
            await asyncio.sleep(1 / 25)

    async def tone():
        samples = array("h", (round(2200 * math.sin(math.tau * 500 * i / 48000)) for i in range(960)))
        frame = rtc.AudioFrame(samples.tobytes(), 48000, 1, 960)
        while True:
            await audio.capture_frame(frame)
            await asyncio.sleep(0.019)

    with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as proc:
        tasks = []
        try:
            console = await asyncio.to_thread(login, proc)
            if args.warmup:
                # Exercise the bounded stack-slot arena before sampling.
                # Page tables allocated on first touch are shared by later
                # launches, even when the call itself never opened a socket.
                for _ in range(512):
                    await asyncio.to_thread(console.command, "ps", timeout=10)
            baseline = await asyncio.to_thread(idle_resources, console, 0) if args.cycles > 1 else None
            options = rtc.RoomOptions(auto_subscribe=args.chart, connect_timeout=5, rtc_config=rtc.RtcConfiguration(
                ice_servers=[rtc.IceServer(urls=["stun:" + stun])]))
            await sender.connect(url, token(True), options)
            if not args.audio_only:
                track = rtc.LocalVideoTrack.create_video_track("pattern", source)
                server.track = track
                server.loop = asyncio.get_running_loop()
                await sender.local_participant.publish_track(track, rtc.TrackPublishOptions(
                    source=rtc.TrackSource.SOURCE_CAMERA, video_codec=rtc.VideoCodec.VP8, simulcast=False))
                tasks.append(asyncio.create_task(send()))
            if audio:
                sound = rtc.LocalAudioTrack.create_audio_track("tone", audio)
                await sender.local_participant.publish_track(sound, rtc.TrackPublishOptions(
                    source=rtc.TrackSource.SOURCE_MICROPHONE, dtx=False, red=False))
                tasks.append(asyncio.create_task(tone()))
            for cycle in range(1, args.cycles + 1):
                server.published = threading.Event()
                server.colors = threading.Event()
                server.muted = threading.Event()
                server.resumed = threading.Event()
                joined.clear()
                left.clear()
                await asyncio.to_thread(trial, console, server, joined)
                await asyncio.wait_for(left.wait(), 5)
                assert VIEWER not in sender.remote_participants
                lk.check_bindings(*bindings)
                if baseline is not None:
                    current = await asyncio.to_thread(idle_resources, console, cycle)
                    assert current == baseline, f"guest process or descriptor totals changed {baseline} -> {current}"
        finally:
            proc.kill()
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            await sender.disconnect()
            await source.aclose()
            if audio:
                await audio.aclose()


async def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("-a", "--arch", default="x86_64", choices=("x86_64", "aarch64"))
    parser.add_argument("--accel", action="store_true")
    parser.add_argument("--x86-v2", action="store_true", help="build for v2 and emulate a CPU without AVX")
    parser.add_argument("--skip-build", action="store_true")
    parser.add_argument("--server", required=True, type=Path)
    parser.add_argument("--audio", action="store_true", help="add synthetic Opus and verify guest playback")
    parser.add_argument("--audio-only", action="store_true", help="send Opus without offering a camera track")
    parser.add_argument("--mute-video", action="store_true", help="mute the source camera for six seconds while playing Opus")
    parser.add_argument("--chart", action="store_true", help="verify a guest test chart on the reference peer")
    parser.add_argument("--cycles", type=int, default=1)
    parser.add_argument("--warmup", action="store_true", help="warm guest page tables with 512 ps launches before measuring")
    args = parser.parse_args()
    if args.x86_v2 and (args.arch != "x86_64" or args.accel):
        parser.error("--x86-v2 needs an emulated x86_64 guest")
    if args.audio_only:
        if args.chart or args.mute_video:
            parser.error("--chart and --mute-video require incoming video")
        args.audio = True
    if args.mute_video:
        args.audio = True
    assert 1 <= args.cycles <= 100
    for name in list(os.environ):
        if name.upper().startswith(("LIVEKIT_", "LK_")) or name.upper().endswith("_PROXY"):
            del os.environ[name]
    logging.getLogger("livekit").setLevel(logging.CRITICAL)
    if not args.skip_build:
        flags = ["--x86-v2"] if args.x86_v2 else []
        subprocess.run([sys.executable, "-B", "run.py", "--build-only", "-r", "-a", args.arch, *flags],
                       cwd=matrix.ROOT, check=True)
    key, secret = "key" + secrets.token_hex(12), secrets.token_hex(32)
    with tempfile.TemporaryDirectory(prefix="corgos-sfu-") as tmp, \
            http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        work = Path(tmp)
        server.paths = []
        server.audio = args.audio
        server.audio_only = args.audio_only
        server.mute_video = args.mute_video
        server.mode = "denied"  # same fixture profile, successful grant in Handler
        context = certificates(work)
        command = matrix.guest(args.arch, args.accel, work)
        if args.x86_v2:
            command[command.index("-cpu") + 1] = X86_V2_CPU
        server.socket = context.wrap_socket(server.socket, server_side=True, do_handshake_on_connect=False)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with lk.server(str(args.server.resolve()), key, secret) as peers:
                async with guest_proxy(peers[2][1], context) as proxy:
                    server.sfu = f"wss://10.0.2.2:{proxy.port}"
                    await exercise(args, server, command, key, secret, *peers)
                    assert proxy.candidates >= args.cycles
        finally:
            server.shutdown()
            thread.join()


if __name__ == "__main__":
    asyncio.run(main())
