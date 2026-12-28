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
from element_call.browser import browser, dial, enter_room
from element_call.peer import Peer
from element_call.report import LAB, LIVEKIT, execute, report
from element_call.render import numbers
from element_call.stack import MEMBER, backend, check
from test_element_guest import PROMPT, ROOT, boot

CASES = ("answer", "decline", "start", "reject")
NOTICE = "org.matrix.msc4075.rtc.notification"
DECLINE = "org.matrix.msc4310.rtc.decline"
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


async def notice(peer, caller):
    rows = await events(peer)
    choices = [e for e in rows if e["type"] == NOTICE and e["sender"] == caller]
    check(len(choices) == 1, "missing or duplicate notice")
    ring = choices[0]
    membership = [e for e in rows if e["type"] == MEMBER and e["sender"] == caller and linked(ring, e)]
    check(len(membership) == 1, "notice has no active member")
    check(ring["content"]["slot_id"] == "m.call#ROOM", "unexpected notice slot")
    return ring


def command(lab, peer, action):
    check(re.fullmatch(r"![A-Za-z0-9._:+/=-]+", peer.room), "unexpected room ID")
    return f"snout --matrix-{action} {lab.name} --token /etc/matrix.token '{peer.room}'\n".encode()


def verify_prompt(output, lab, peer):
    for marker in (
        b"Camera off",
        b"Mic muted",
        b"Media server can access",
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
        replies = [e for e in rows if e["type"] == DECLINE and e["sender"] == peer.element]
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
        responses = [e for e in rows if e["type"] == DECLINE and e["sender"] == peer.user]
        check(len(responses) == 1 and linked(responses[0], ring), "decline does not name the notification")
        check(not any(e["type"] == MEMBER and e["sender"] == peer.user for e in rows), "decliner joined")
        check(len(lab.grants) == 1, "unexpected guest authorization")
        lab.mark("CorgOS declined without joining or requesting a grant")
    else:
        console.send(b"a")
        await console.expect(b"Joining Matrix room call...")
    return frame


async def connected(frame, lab, peer, console):
    await console.expect(b"Requesting LiveKit grant...")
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
    lab.mark("Ten advancing frames and observer disappearance after Q")
    return ids


async def exercise(args, case):
    async with backend(LAB, LIVEKIT, guest=True) as lab:
        peer = Peer(lab)
        element = await peer.prepare()
        async with boot(lab, peer, args) as console, browser(lab) as page:
            await enter_room(page, lab, *element, peer.room)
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
            return report(lab, media, viewer, grants=grants)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("-a", "--arch", choices=("x86_64", "aarch64"), default="x86_64")
    parser.add_argument("--accel", action="store_true")
    parser.add_argument("--skip-build", action="store_true")
    parser.add_argument("--case", choices=CASES, help="exercise one control path (default all four)")
    args = parser.parse_args()
    if not args.skip_build:
        subprocess.run(
            [sys.executable, "-Bu", "run.py", "--build-only", "-r", "-a", args.arch], cwd=ROOT, check=True
        )
    for case in [args.case] if args.case else CASES:
        execute(exercise, args, case)
