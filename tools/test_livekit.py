#!/usr/bin/env python3
"""Optional host-only LiveKit SFU check with two disposable peers and synthetic video."""
import argparse
import asyncio
from contextlib import contextmanager
from datetime import timedelta
from importlib.metadata import version
import json
import logging
import os
from pathlib import Path
import secrets
import shutil
import socket
import subprocess
import tempfile
import time

HOST = "127.0.0.1"
WIDTH, HEIGHT = 320, 240
COLORS = [(230, 15, 15), (15, 230, 15), (15, 15, 230)]


def check(ok, message):
    if not ok:
        raise RuntimeError(message)


def port(sock_type):
    with socket.socket(socket.AF_INET, sock_type) as sock:
        sock.bind((HOST, 0))
        return sock.getsockname()[1]


def check_bindings(pid, signal_port, media_port):
    # Inspect just our own child. Require the configured TCP and UDP sockets,
    # including while video is flowing, and reject wildcard or extra listeners.
    fields = subprocess.check_output(
        ["lsof", "-nP", "-a", "-p", str(pid), "-i", "-FPn"], text=True, timeout=3
    )
    actual = set()
    protocol = None
    for field in fields.splitlines():
        if field.startswith("P"):
            protocol = field[1:]
        elif field.startswith("n"):
            local, _, remote = field[1:].partition("->")
            check(not remote or remote.startswith(HOST + ":"), "non-local peer")
            actual.add((protocol, local))
    expected = {("TCP", f"{HOST}:{signal_port}"), ("UDP", f"{HOST}:{media_port}")}
    check(actual == expected, "LiveKit did not bind exclusively to loopback")


@contextmanager
def server(binary, key, secret):
    with tempfile.TemporaryDirectory() as directory, socket.socket(
        socket.AF_INET, socket.SOCK_DGRAM
    ) as sink:
        # Empty stun_servers makes LiveKit send public STUN addresses to peers.
        # Supply an inert local endpoint instead. ICE lite uses host candidates.
        sink.bind((HOST, 0))
        stun = f"{HOST}:{sink.getsockname()[1]}"
        signal_port, media_port = port(socket.SOCK_STREAM), port(socket.SOCK_DGRAM)
        config = Path(directory) / "local.yaml"
        config.write_text(json.dumps({
            "bind_addresses": [HOST],
            "port": signal_port,
            "keys": {key: secret},
            "rtc": {
                "node_ip": HOST, "ips": {"includes": [HOST + "/32"]},
                "use_external_ip": False, "enable_loopback_candidate": True,
                "use_ice_lite": True, "stun_servers": [stun],
                "tcp_port": 0, "udp_port": media_port, "allow_tcp_fallback": False,
            },
            "turn": {"enabled": False},
        }))
        config.chmod(0o600)
        child = subprocess.Popen(
            [binary, "--config", config], cwd=directory, env={"HOME": directory},
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        try:
            deadline = time.monotonic() + 8
            while time.monotonic() < deadline:
                check(child.poll() is None, "LiveKit exited during startup")
                with socket.socket() as client:
                    client.settimeout(0.25)
                    if client.connect_ex((HOST, signal_port)) == 0:
                        break
                time.sleep(0.05)
            else:
                raise TimeoutError("LiveKit startup timed out")
            check_bindings(child.pid, signal_port, media_port)
            yield f"ws://{HOST}:{signal_port}", stun, (child.pid, signal_port, media_port)
        finally:
            child.terminate()
            try:
                child.wait(timeout=4)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait(timeout=3)


async def exercise(key, secret, url, stun, bindings):
    from livekit import api, rtc

    name = "test-" + secrets.token_hex(12)
    sender_id, viewer_id = "sender-" + name, "viewer-" + name
    sender, viewer = rtc.Room(), rtc.Room()
    subscribed = asyncio.get_running_loop().create_future()
    left = asyncio.Event()
    source = rtc.VideoSource(WIDTH, HEIGHT)
    stream = None

    @viewer.on("track_subscribed")
    def on_track(track, publication, participant):
        if not subscribed.done():
            subscribed.set_result((track, publication, participant.identity))

    @sender.on("participant_disconnected")
    def on_leave(participant):
        if participant.identity == viewer_id:
            left.set()

    async def connect(room, identity, publish):
        grants = api.VideoGrants(
            room_join=True, room=name, can_publish=publish, can_subscribe=not publish,
            can_publish_data=False, can_publish_sources=["camera"] if publish else None,
        )
        token = (api.AccessToken(key, secret).with_identity(identity)
                 .with_grants(grants).with_ttl(timedelta(seconds=60)).to_jwt())
        options = rtc.RoomOptions(
            auto_subscribe=not publish, connect_timeout=3,
            rtc_config=rtc.RtcConfiguration(ice_servers=[rtc.IceServer(urls=["stun:" + stun])]),
        )
        await room.connect(url, token, options)
        p = room.local_participant.permissions
        check(p.can_publish == publish and p.can_subscribe != publish and not p.can_publish_data,
              "unexpected participant permissions")
        allowed = [rtc.TrackSource.SOURCE_CAMERA] if publish else []
        check(list(p.can_publish_sources) == allowed, "unexpected publish sources")

    try:
        async with asyncio.timeout(25):
            # LiveKit batches updates for subscribers. Joining the viewer first
            # puts it in the sender's initial roster even on a very short call.
            await connect(viewer, viewer_id, False)
            await connect(sender, sender_id, True)
            check(viewer_id in sender.remote_participants, "viewer missing from roster")
            track = rtc.LocalVideoTrack.create_video_track("colors", source)
            publication = await sender.local_participant.publish_track(
                track, rtc.TrackPublishOptions(
                    source=rtc.TrackSource.SOURCE_CAMERA, video_codec=rtc.VideoCodec.VP8,
                    simulcast=False,
                ),
            )
            frames = [
                rtc.VideoFrame(WIDTH, HEIGHT, rtc.VideoBufferType.RGBA,
                               bytes((*color, 255)) * (WIDTH * HEIGHT))
                for color in COLORS
            ]
            phase = 0

            async def send():
                while phase < len(frames):
                    source.capture_frame(frames[phase])
                    await asyncio.sleep(0.1)

            async with asyncio.TaskGroup() as group:
                group.create_task(send())
                remote, received, identity = await subscribed
                check(identity == sender_id and received.sid == publication.sid
                      and received.mime_type.lower() == "video/vp8"
                      and received.source == rtc.TrackSource.SOURCE_CAMERA
                      and isinstance(remote, rtc.RemoteVideoTrack), "unexpected remote track")
                stream = rtc.VideoStream(remote, capacity=1, format=rtc.VideoBufferType.RGBA)
                async for event in stream:
                    frame = event.frame
                    check((frame.width, frame.height) == (WIDTH, HEIGHT), "unexpected video size")
                    offset = 4 * ((HEIGHT // 2) * WIDTH + WIDTH // 2)
                    rgb = frame.data[offset:offset + 3]
                    # Allow VP8 quantization and late frames from the previous color.
                    if all(abs(a - b) < 30 for a, b in zip(rgb, COLORS[phase], strict=True)):
                        phase += 1
                        if phase == len(COLORS):
                            break
                check(phase == len(COLORS), "remote track ended early")
                check_bindings(*bindings)
            check(not viewer.local_participant.track_publications, "viewer published a track")
            await stream.aclose()
            stream = None
            await viewer.disconnect()
            await left.wait()
            check(viewer_id not in sender.remote_participants, "viewer did not leave")
            await sender.disconnect()
            check(not viewer.isconnected() and not sender.isconnected(), "disconnect failed")
    finally:
        async with asyncio.timeout(5):
            if stream is not None:
                await stream.aclose()
            await asyncio.gather(viewer.disconnect(), sender.disconnect())
            await source.aclose()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--server", required=True, type=Path, help="absolute livekit-server path")
    binary = parser.parse_args().server
    check(binary.is_absolute() and shutil.which("lsof"), "need absolute server path and lsof")
    check(version("livekit") == "1.4.0" and version("livekit-api") == "2.1.0",
          "use livekit==1.4.0 and livekit-api==2.1.0")
    for key in list(os.environ):
        if key.upper().startswith(("LIVEKIT_", "LK_")) or key.upper().endswith("_PROXY"):
            del os.environ[key]
    result = subprocess.check_output([binary, "--version"], text=True, timeout=5)
    check(result.strip() == "livekit-server version 1.14.1", "need livekit-server v1.14.1")
    key, secret = "key" + secrets.token_hex(12), secrets.token_hex(32)
    logging.getLogger("livekit").setLevel(logging.ERROR)
    with server(binary, key, secret) as args:
        asyncio.run(exercise(key, secret, *args))
    print("LiveKit loopback passed. VP8 RGB sequence, subscribe-only viewer and leave verified.")


if __name__ == "__main__":
    main()
