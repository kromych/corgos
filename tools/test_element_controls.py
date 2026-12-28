#!/usr/bin/env python3
"""Exercise outgoing and incoming Matrix call controls with stock Element and a disposable guest."""

import argparse
import asyncio
import json
from pathlib import Path
import re
import subprocess
import sys
from urllib.parse import quote, urlencode

sys.path.insert(0, str(Path(__file__).resolve().parent))
from playwright.async_api import expect
from element_call import protected
from element_call.browser import browser, dial, enter_room
from element_call.peer import Peer
from element_call.report import LAB, LIVEKIT, execute, report
from element_call.render import numbers
from element_call.stack import MEMBER, backend, check
from test_element_guest import PROMPT, ROOT, boot

CASES = ("answer", "decline", "start", "reject")
NOTICE = "org.matrix.msc4075.rtc.notification"
DECLINE = "org.matrix.msc4310.rtc.decline"
ENCRYPTED = "m.room.encrypted"
ANSWER = b"[A] Answer as viewer   [D] Decline   [Q] Cancel"


async def events(peer):
    filt = {"room": {"rooms": [peer.room], "timeline": {"limit": 100, "types": [MEMBER, NOTICE, DECLINE]}}}
    params = urlencode({"full_state": "true", "use_state_after": "true", "filter": json.dumps(filt)})
    data = await peer.matrix("GET", "/sync?" + params)
    return data["rooms"]["join"][peer.room]["timeline"]["events"]


def linked(event, target):
    return event["content"]["m.relates_to"] == {"rel_type": "m.reference", "event_id": target["event_id"]}


async def recent(peer):
    # Read fresh history. Repeating the initial /sync can return a cached
    # snapshot without the reply that the command just sent.
    path = "/rooms/" + quote(peer.room, safe="") + "/messages?dir=b&limit=30"
    return (await peer.matrix("GET", path))["chunk"]


def receipts(rows, peer, kind, sender):
    if not peer.encrypted:
        return [e for e in rows if e["type"] == kind and e["sender"] == sender]
    check(not any(e["type"] in (NOTICE, DECLINE) for e in rows), "unencrypted control event")
    matches = [
        e
        for e in rows
        if e["type"] == ENCRYPTED
        and e["sender"] == sender
        and e["content"].get("m.relates_to", {}).get("rel_type") == "m.reference"
    ]
    for e in matches:
        data = e["content"]
        check(data["algorithm"] == "m.megolm.v1.aes-sha2" and data["ciphertext"], "missing ciphertext")
        check(not {"notification_type", "slot_id", "lifetime"}.intersection(data), "leaked control event")
    return matches


async def notice(peer, caller):
    # Leave the dedicated device's sync cursor and to-device inbox to the guest.
    rows = await recent(peer) if peer.encrypted else await events(peer)
    choices = receipts(rows, peer, NOTICE, caller)
    check(len(choices) == 1, "missing or duplicate notice")
    ring = choices[0]
    membership = [e for e in rows if e["type"] == MEMBER and e["sender"] == caller and linked(ring, e)]
    check(len(membership) == 1, "notice has no active member")
    if not peer.encrypted:
        check(ring["content"]["slot_id"] == "m.call#ROOM", "unexpected notice slot")
    return ring


def command(lab, peer, action):
    check(re.fullmatch(r"![A-Za-z0-9._:+/=-]+", peer.room), "unexpected room ID")
    if peer.encrypted:
        return f"snout --matrix-{action}-secure {lab.name} --token /etc/matrix.token observer '{peer.room}'\n".encode()
    return f"snout --matrix-{action} {lab.name} --token /etc/matrix.token '{peer.room}'\n".encode()


def verify_prompt(output, lab, peer):
    for marker in (
        b"Camera off",
        b"Mic muted",
        b"Requires end-to-end protected media" if peer.encrypted else b"Media server can access",
        lab.livekit.encode(),
        peer.user.encode(),
        peer.room.encode(),
    ):
        check(marker in output, "guest confirmation incomplete")


async def outgoing(page, lab, peer, console, case):
    console.send(command(lab, peer, "start"))
    output = await console.expect(f"Ring {peer.element} as a viewer? [y/N] ".encode())
    verify_prompt(output, lab, peer)
    check(not lab.grants, "authorization before consent")
    console.send(b"y")
    await console.expect(b"[Q] Cancel")
    lab.mark("CorgOS rang Element as a viewer")
    ring = await notice(peer, peer.user)
    if not peer.encrypted:
        check(ring["content"]["notification_type"] == "ring", "missing ring")
    check(not lab.grants, "guest authorized before answer")
    decline = page.get_by_role("button", name="Decline", exact=True)
    await expect(decline).to_be_visible(timeout=12000)
    if case == "reject":
        await decline.click()
        await console.expect(b"Call declined")
        await console.expect(PROMPT)
        check(not lab.grants, "unexpected authorization route")
        rows = await recent(peer)
        replies = receipts(rows, peer, DECLINE, peer.element)
        check(len(replies) == 1 and linked(replies[0], ring), "wrong decline receipt")
        lab.mark("Element declined and CorgOS stopped ringing without a grant")
        return None
    await page.get_by_role("button", name="Join", exact=True).first.click()
    lab.mark("Element accepted the call")
    iframe = page.locator('iframe[title="Element Call"]')
    await iframe.wait_for()
    frame = iframe.content_frame
    join = frame.get_by_test_id("lobby_joinCall")
    await join.or_(frame.get_by_test_id("incall_leave")).first.wait_for()
    if await join.is_visible():
        await join.click()
    await peer.membership()
    return frame


async def incoming(page, lab, peer, console, case):
    console.send(command(lab, peer, "wait"))
    await console.expect(b"[Q] Cancel")
    check(not lab.grants, "unexpected authorization")
    frame = await dial(page, lab)
    await peer.membership()
    output = await console.expect(ANSWER)
    check(peer.element.encode() in output, "missing caller")
    verify_prompt(output, lab, peer)
    check(len(lab.grants) == 1, "guest authorized before consent")
    ring = await notice(peer, peer.element)
    lab.mark("CorgOS presented Element's active room notification")
    if case == "decline":
        console.send(b"d")
        await console.expect(b"Declined Matrix call")
        await console.expect(PROMPT)
        rows = await recent(peer)
        responses = receipts(rows, peer, DECLINE, peer.user)
        check(len(responses) == 1 and linked(responses[0], ring), "decline does not name the notification")
        check(not any(e["type"] == MEMBER and e["sender"] == peer.user for e in rows), "decliner joined")
        check(len(lab.grants) == 1, "unexpected guest authorization")
        lab.mark("CorgOS declined without joining or requesting a grant")
    else:
        console.send(b"a")
        await console.expect(
            b"Joining protected Matrix call..." if peer.encrypted else b"Joining Matrix room call..."
        )
    return frame


async def connected(frame, lab, peer, console):
    await console.expect(b"Verified Matrix media keys" if peer.encrypted else b"Requesting LiveKit grant...")
    await console.connected(lab, peer)
    observer = frame.get_by_text("Observer", exact=True)
    await expect(observer).to_be_visible(timeout=10000)
    drain = asyncio.create_task(console.expect(b"Left Matrix call", 40))
    try:
        async with asyncio.timeout(15):
            while True:
                try:
                    ids = numbers(console.cells)
                    break
                except RuntimeError:
                    await asyncio.sleep(0.25)
        console.send(b"q")
        output = await drain
        check(re.search(rb"Matrix call ended  decoded=\d+ displayed=\d+", output), "missing stats")
        await console.expect(PROMPT)
    finally:
        drain.cancel()
        await asyncio.gather(drain, return_exceptions=True)
    await expect(observer).to_have_count(0, timeout=10000)
    if peer.encrypted:
        protected.validate(lab, console.cells, False, False)
    lab.mark("Ten advancing frames and observer disappearance after Q")
    return ids


async def exercise(args, case):
    async with backend(LAB, LIVEKIT, guest=True) as lab:
        peer = Peer(lab)
        element = await peer.prepare(args.secure)
        async with boot(lab, peer, args) as console, browser(lab) as page:
            if args.secure:
                await protected.enroll(console, lab, peer, PROMPT)
                protected.watch(page, lab, peer)
            await enter_room(page, lab, *element, peer.room)
            if args.secure:
                async with asyncio.timeout(15):
                    while not hasattr(peer, "browser_device"):
                        await asyncio.sleep(0.1)
                peer.remote_device = peer.browser_device["device_id"]
                await protected.verify(console, lab, peer, PROMPT)
            if case in ("start", "reject"):
                frame = await outgoing(page, lab, peer, console, case)
            else:
                frame = await incoming(page, lab, peer, console, case)
            media = {"action": case}
            expected = {peer.element}
            if case in ("answer", "start"):
                media["frame_ids"] = await connected(frame, lab, peer, console)
                expected.add(peer.user)
            if frame is not None:
                await frame.get_by_test_id("incall_leave").click()
            else:
                expected = {peer.user}
            async with asyncio.timeout(15):
                while await peer.left() != expected:
                    await asyncio.sleep(0.25)
            lab.mark("Room has no active call memberships")
            viewer = args.arch + "-controls-" + case
            grants = {"decline": 1, "reject": 0}.get(case, 2)
            result = report(lab, media, viewer, grants=grants)
            if args.secure:
                result["room"] = "private encrypted v12, room-state membership, Megolm notifications"
                result["viewer"] += "-secure"
            return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("-a", "--arch", choices=("x86_64", "aarch64"), default="x86_64")
    parser.add_argument("--accel", action="store_true")
    parser.add_argument("--skip-build", action="store_true")
    parser.add_argument(
        "--secure", action="store_true", help="require encrypted notifications and protected media"
    )
    parser.add_argument("--case", choices=CASES, help="exercise one control path (default all four)")
    args = parser.parse_args()
    if not args.skip_build:
        subprocess.run(
            [sys.executable, "-Bu", "run.py", "--build-only", "-r", "-a", args.arch], cwd=ROOT, check=True
        )
    for case in [args.case] if args.case else CASES:
        execute(exercise, args, case)
