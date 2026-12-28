"""Expose the loopback SFU to a slirp guest without changing the guest's TLS or ICE policy.

Only the private test WSS endpoint translates the SFU's loopback ICE address
to the host alias known by slirp. UDP including DTLS and SRTP flows directly
between QEMU and LiveKit. The browser and host SDK use the original address.
"""

import asyncio
from contextlib import asynccontextmanager
import json
import ssl

from aiohttp import ClientSession, ClientTimeout, WSMsgType, WSServerHandshakeError, web
from livekit.protocol.rtc import SignalResponse
from livekit.protocol.models import TrackType

HOST = "127.0.0.1"
GATEWAY = "10.0.2.2"


class GuestProxy:
    def __init__(self, sfu_port):
        self.upstream = f"ws://{HOST}:{sfu_port}/rtc"
        self.candidates = 0
        self.messages = 0
        self.received_encryption = set()
        self.offered_encryption = set()
        self.offered_audio = set()

    def candidate(self, line):
        if not line.startswith(("candidate:", "a=candidate:")):
            return line
        fields = line.split(" ", 5)
        if len(fields) != 6 or fields[4] != HOST or fields[2].lower() != "udp":
            raise ValueError("expected a loopback UDP candidate")
        fields[4] = GATEWAY
        self.candidates += 1
        return " ".join(fields)

    def translate(self, data):
        message = SignalResponse.FromString(data)
        self.messages += 1
        kind = message.WhichOneof("message")
        if kind in ("join", "update"):
            participants = message.join.other_participants if kind == "join" else message.update.participants
            for participant in participants:
                for track in participant.tracks:
                    if track.type == TrackType.VIDEO:
                        self.received_encryption.add(track.encryption)
        if kind == "track_published":
            track = message.track_published.track
            if track.type == TrackType.VIDEO:
                self.offered_encryption.add(track.encryption)
            elif track.type == TrackType.AUDIO:
                self.offered_audio.add(track.encryption)
        if kind == "trickle" and message.trickle.candidateInit:
            init = json.loads(message.trickle.candidateInit)
            if init.get("candidate"):
                init["candidate"] = self.candidate(init["candidate"])
                message.trickle.candidateInit = json.dumps(init, separators=(",", ":"))
                return message.SerializeToString()
        if kind in ("offer", "answer"):
            desc = getattr(message, kind)
            lines = desc.sdp.splitlines(keepends=True)
            desc.sdp = "".join(self.candidate(line) for line in lines)
            return message.SerializeToString()
        return data

    async def relay(self, src, dst, to_guest):
        async for msg in src:
            if msg.type != WSMsgType.BINARY:
                return
            await dst.send_bytes(self.translate(msg.data) if to_guest else msg.data)

    async def handle(self, request):
        guest = web.WebSocketResponse(compress=False, timeout=2)
        if not guest.can_prepare(request).ok:
            raise web.HTTPBadRequest()
        headers = {}
        if "Authorization" in request.headers:
            headers["Authorization"] = request.headers["Authorization"]
        try:
            async with self.client.ws_connect(self.upstream, params=request.query, headers=headers) as sfu:
                await guest.prepare(request)
                tasks = [
                    asyncio.create_task(self.relay(guest, sfu, False)),
                    asyncio.create_task(self.relay(sfu, guest, True)),
                ]
                try:
                    await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
                finally:
                    for task in tasks:
                        task.cancel()
                    await asyncio.gather(*tasks, return_exceptions=True)
                    await guest.close()
                return guest
        except WSServerHandshakeError as exc:
            return web.Response(status=exc.status)


@asynccontextmanager
async def guest_proxy(sfu_port: int, tls: ssl.SSLContext, *, port: int = 0):
    """Yield the bound port and counters for a single temporary WSS endpoint."""
    proxy = GuestProxy(sfu_port)
    app = web.Application()
    app.router.add_get("/rtc", proxy.handle)
    runner = web.AppRunner(app, access_log=None, shutdown_timeout=1)
    async with ClientSession(timeout=ClientTimeout(total=12)) as proxy.client:
        await runner.setup()
        try:
            await web.TCPSite(runner, HOST, port, ssl_context=tls).start()
            proxy.port = runner.addresses[0][1]
            yield proxy
        finally:
            await runner.cleanup()
