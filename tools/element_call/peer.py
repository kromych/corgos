"""Independent Matrix client and checks for the disposable room."""

import asyncio
import base64
import hashlib
import json
from urllib.parse import quote

from .stack import MEMBER, check

NAME = "Snout Lab"
SLOT = "m.call#ROOM"
GRANT = "/_matrix/client/v1/rtc/livekit/get_token"


def identity(*fields):
    data = json.dumps(fields, separators=(",", ":"), ensure_ascii=False).encode()
    return base64.b64encode(hashlib.sha256(data).digest()).decode().rstrip("=")


def state_key(user, device):
    return f"_{user}_{device}_m.call"


def membership(user, device, room, signal, service):
    return {
        "application": "m.call",
        "call_id": "",
        "scope": "m.room",
        "device_id": device,
        "membershipID": user + ":" + device,
        "expires": 14400000,
        "m.call.intent": "video",
        "focus_active": {"focus_selection": "multi_sfu", "type": "livekit"},
        "foci_preferred": [
            {"type": "livekit", "url": signal, "livekit_alias": room, "livekit_service_url": service}
        ],
    }


def grant(member, room, signal, server):
    return {"member_id": member, "slot_id": SLOT, "room_id": room, "url": signal, "server_name": server}


def vector():
    # Reconstruct only the asserted fields with fixed test values. Never
    # serialize a sync, captured request, actual identity or session URL.
    user, device, server = "@element:example.org", "ELEMENT", "example.org"
    room, signal = "!lab:example.org", "wss://sfu.example.org"
    content = membership(user, device, room, signal, "https://auth.example.org")
    member = content["membershipID"]
    return {
        "event": {"type": MEMBER, "sender": user, "state_key": state_key(user, device), "content": content},
        "leave_content": {},
        "endpoint": GRANT,
        "body": grant(member, room, signal, server),
        "participant": identity(user, member),
        "sfu_room": identity(room, "m.call#room"),
    }


class Peer:
    def __init__(self, lab):
        self.lab = lab
        self.api = lab.origin + "/_matrix/client/v3"
        self.token = None

    async def matrix(self, method, path, data=None):
        return await self.lab.request(method, self.api + path, self.token, data)

    async def prepare(self, encrypted=False, *, login=False):
        self.encrypted = encrypted
        self.guest_token = "observer/session" if login else "/etc/matrix.token"
        self.element, password = await self.lab.register("element")
        self.user, peer_pw = await self.lab.register("observer")
        self.login_password = peer_pw if login else None
        login = await self.matrix(
            "POST",
            "/login",
            {
                "type": "m.login.password",
                "identifier": {"type": "m.id.user", "user": "observer"},
                "password": peer_pw,
                "device_id": "OBSERVER",
            },
        )
        self.token = login["access_token"]
        self.device = login["device_id"]
        check(login["user_id"] == self.user, "wrong fixture identity")
        mxid = quote(self.user, safe="")
        await self.matrix("PUT", "/profile/" + mxid + "/displayname", {"displayname": "Observer"})
        self.room = (
            await self.matrix(
                "POST",
                "/createRoom",
                {
                    "name": NAME,
                    "initial_state": [
                        {
                            "type": "m.room.encryption",
                            "state_key": "",
                            "content": {"algorithm": "m.megolm.v1.aes-sha2"},
                        }
                    ]
                    if encrypted
                    else [],
                    "preset": "private_chat",
                    "invite": [self.element],
                    "creation_content": {"m.federate": False},
                    "power_level_content_override": {"events": {MEMBER: 0}},
                },
            )
        )["room_id"]
        self.state = "/rooms/" + quote(self.room, safe="") + "/state"
        creation = await self.matrix("GET", self.state + "/m.room.create/")
        check(
            creation["room_version"] == "12" and creation["m.federate"] is False,
            "unexpected room version or federation",
        )
        self.select_device(self.device)
        policy = "encrypted" if encrypted else "unencrypted"
        self.lab.mark(f"Disposable private {policy} room created")
        return "element", password, NAME

    def select_device(self, device):
        self.device = device
        self.key = self.state + "/" + MEMBER + "/" + quote(state_key(self.user, device), safe="")
        self.member = self.user + ":" + device
        self.local = identity(self.user, self.member)

    def verify(self, index, user, device):
        req, sub, room = self.lab.grants[index]
        expected = user + ":" + device
        check(req == grant(expected, self.room, self.lab.livekit, self.lab.name), "unexpected grant request")
        check(sub == identity(user, expected), "unexpected grant identity")
        check(room == identity(self.room, "m.call#room"), "unexpected grant room")
        return sub

    async def membership(self):
        async with asyncio.timeout(24):
            while True:
                events = await self.matrix("GET", self.state)
                policy = [e["content"]["algorithm"] for e in events if e["type"] == "m.room.encryption"]
                check(policy == (["m.megolm.v1.aes-sha2"] if self.encrypted else []), "wrong room policy")
                for event in events:
                    if (
                        event["type"] == MEMBER
                        and event["sender"] == self.element
                        and event["content"]
                        and self.lab.grants
                    ):
                        device = event["content"]["device_id"]
                        check(event["state_key"] == state_key(self.element, device), "unexpected state key")
                        check(
                            event["content"]
                            == membership(self.element, device, self.room, self.lab.livekit, self.lab.service),
                            "unexpected membership",
                        )
                        self.remote_device = device
                        self.remote = self.verify(0, self.element, device)
                        self.lab.mark("Matched Element room state to its signed participant and room")
                        return
                await asyncio.sleep(0.25)

    async def join(self):
        token = await self.lab.request(
            "POST",
            self.lab.origin + GRANT,
            self.token,
            grant(self.member, self.room, self.lab.livekit, self.lab.name),
        )
        self.grant = token["jwt"]
        self.verify(1, self.user, self.device)
        await self.matrix(
            "PUT", self.key, membership(self.user, self.device, self.room, self.lab.livekit, self.lab.service)
        )
        self.lab.mark("Observer published membership")

    async def left(self):
        events = await self.matrix("GET", self.state)
        return {e["sender"] for e in events if e["type"] == MEMBER and e["content"] == {}}

    async def leave(self):
        await self.matrix("PUT", self.key, {})
        self.lab.mark("Observer left")
