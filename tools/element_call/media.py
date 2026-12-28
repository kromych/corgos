"""Observe only the verified participant's video in the synthetic call."""

import asyncio
import os

from .stack import HOST, check


def frame_number(frame):
    # Sender encodes one 6-bit little-endian number between white/black bars.
    # Sample at cell centers. Reject incomplete patterns and tolerate scaling.
    bits = []
    for i in range(8):
        x = (2 * i + 1) * frame.width // 16
        offset = 4 * ((frame.height // 2) * frame.width + x)
        value = sum(frame.data[offset : offset + 3]) // 3
        if 70 < value < 175:
            return None
        bits.append(int(value >= 175))
    if bits[0] != 1 or bits[-1] != 0:
        return None
    return sum(bit << i for i, bit in enumerate(bits[1:-1]))


async def receive(lab, peer):
    os.environ["SSL_CERT_FILE"] = str(lab.root / "ca.pem")
    from livekit import rtc

    room = rtc.Room()
    subscribed = asyncio.get_running_loop().create_future()
    stream = None

    def select(publication, participant):
        if participant.identity == peer.remote and publication.source == rtc.TrackSource.SOURCE_CAMERA:
            publication.set_subscribed(True)

    @room.on("track_published")
    def published(publication, participant):
        select(publication, participant)

    @room.on("track_subscribed")
    def subscribed_track(track, publication, participant):
        if not subscribed.done():
            subscribed.set_result((track, publication, participant.identity))

    options = rtc.RoomOptions(
        auto_subscribe=False,
        connect_timeout=5,
        rtc_config=rtc.RtcConfiguration(ice_servers=[rtc.IceServer(urls=[f"stun:{HOST}:{lab.stun}"])]),
    )
    try:
        async with asyncio.timeout(30):
            await room.connect(lab.livekit, peer.grant, options)
            check(room.local_participant.identity == peer.local, "wrong observer identity")
            for participant in room.remote_participants.values():
                for publication in participant.track_publications.values():
                    select(publication, participant)
            lab.mark("Observer connected to the SFU")
            track, pub, remote = await subscribed
            check(
                remote == peer.remote
                and isinstance(track, rtc.RemoteVideoTrack)
                and pub.source == rtc.TrackSource.SOURCE_CAMERA,
                "unexpected publication",
            )
            stream = rtc.VideoStream(track, capacity=1, format=rtc.VideoBufferType.RGBA)
            sequence = []
            async for event in stream:
                frame = event.frame
                number = frame_number(frame)
                if number is None or (sequence and sequence[-1] == number):
                    continue
                if sequence and (number - sequence[-1]) % 64 > 8:
                    sequence.clear()
                sequence.append(number)
                if len(sequence) == 10:
                    break
            check(len(sequence) == 10, "video ended before ten advancing numbers")
            check(not room.local_participant.track_publications, "observer published a track")
            lab.mark("Decoded ten numbered frames from the expected Element camera")
            return {"codec": pub.mime_type, "width": frame.width, "height": frame.height, "frame_ids": sequence}
    finally:
        async with asyncio.timeout(6):
            if stream is not None:
                await stream.aclose()
            await room.disconnect()
