#!/usr/bin/env python3
"""Opt-in Element Call reference with synthetic accounts, camera and silent mic."""

import asyncio
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))

from playwright.async_api import expect
from element_call.browser import browser, join
from element_call.media import receive
from element_call.peer import Peer
from element_call.report import LAB, LIVEKIT, execute, report
from element_call.stack import backend


async def run():
    async with backend(LAB, LIVEKIT) as lab:
        peer = Peer(lab)
        user = await peer.prepare()
        async with browser(lab) as page:
            frame = await join(page, lab, *user, peer.room)
            await peer.membership()
            await peer.join()
            tiles = frame.get_by_test_id("videoTile")
            observer = frame.get_by_text("Observer", exact=True)
            try:
                media = await receive(lab, peer)
                await expect(tiles).to_have_count(2, timeout=10000)
                await expect(observer).to_be_visible()
                lab.mark("Element displays the host peer")
            finally:
                await peer.leave()
            await expect(tiles).to_have_count(1, timeout=10000)
            await expect(observer).to_have_count(0)
            lab.mark("Element removed the host peer")
            await frame.get_by_test_id("incall_leave").click()
            async with asyncio.timeout(15):
                while await peer.left() != {peer.user, peer.element}:
                    await asyncio.sleep(0.25)
            lab.mark("Host confirmed both leaves")
            return report(lab, media)


if __name__ == "__main__":
    execute(run)
