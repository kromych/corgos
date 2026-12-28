"""Synthetic HDA input, foreground consent and Element audio reception."""

import asyncio
import re

from .stack import WIDGET, check


async def received(page, lab):
    # Observe stock Chromium's existing connections. No injected replacement
    # PeerConnection or application hooks. Return counters only.
    cdp = await page.context.new_cdp_session(page)
    try:
        contexts = {}

        def collect(message):
            data = message["context"]["auxData"]
            if data["isDefault"]:
                contexts[data["frameId"]] = message["context"]["id"]

        cdp.on("Runtime.executionContextCreated", collect)
        await cdp.send("Runtime.enable")
        frames = (await cdp.send("Page.getFrameTree"))["frameTree"]["childFrames"]
        (widget,) = [f["frame"] for f in frames if f["frame"]["url"].startswith(lab.app + WIDGET)]
        response = await cdp.send(
            "Runtime.evaluate",
            {
                "expression": "RTCPeerConnection.prototype",
                "contextId": contexts[widget["id"]],
            },
        )
        connections = await cdp.send(
            "Runtime.queryObjects",
            {
                "prototypeObjectId": response["result"]["objectId"],
            },
        )
        response = await cdp.send(
            "Runtime.callFunctionOn",
            {
                "objectId": connections["objects"]["objectId"],
                "functionDeclaration": """async function () {
                let packets = 0, samples = 0;
                for (const peer of this) {
                    if (peer.connectionState !== "connected") continue;
                    for (const s of (await peer.getStats()).values()) {
                        if (s.type !== "inbound-rtp" || s.kind !== "audio") continue;
                        packets += s.packetsReceived || 0;
                        samples += s.totalSamplesReceived || 0;
                    }
                }
                return [packets, samples];
            }""",
                "awaitPromise": True,
                "returnByValue": True,
            },
        )
        return response["result"]["value"]
    finally:
        await cdp.detach()


async def controls(page, lab, console):
    async def press(keys, prompt):
        console.recent.clear()
        console.send(keys)
        async with asyncio.timeout(12):
            while prompt not in console.recent:
                await asyncio.sleep(0.01)
        return bytes(console.recent)

    await press(b"c", b"Share camera for 60 s?")
    answer = await press(b"n", b"Camera off")
    check(b"CAM ON" not in answer, "camera opened after denial")
    lab.mark("Guest cancelled camera sharing without a camera")
    for confirm in (False, True):
        output = await press(b"m", b"any other key to deny: ")
        digits = re.search(rb"Type ([0-9]{4}) then Enter", output)
        check(digits and b"[MIC ON]" not in output, "missing microphone prompt")
        if not confirm:
            # The console acknowledges denial even if it returns before
            # Snout has presented a new toolbar frame.
            result = await press(b"n", b"[MIC OFF]")
            check(b"MIC ON" not in result, "microphone opened after denial")
            lab.mark("Guest denied microphone access")
            continue
        await press(digits[1] + b"\n", b"[MIC ON]")
        lab.mark("Console granted the synthetic microphone")
    async with asyncio.timeout(10):
        while True:
            packets, samples = await received(page, lab)
            if packets >= 5 and samples:
                break
            await asyncio.sleep(0.5)
    # M is a stop request even when the camera prompt expects Y or N.
    await press(b"c", b"Share camera for 60 s?")
    result = await press(b"m", b"Mic muted")
    check(b"[MIC OFF]" in result, "missing microphone revocation")
    check(b"CAM ON" not in result, "mute approved the camera")
    lab.mark("Element received Opus and M muted input during camera confirmation")
    return packets, samples
