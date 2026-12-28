"""A stock Element Web participant with Chromium's file camera."""

from contextlib import asynccontextmanager
import os
import wave

from playwright.async_api import async_playwright

from .stack import check


def synthetic_inputs(root):
    camera = root / "camera.y4m"
    mic = root / "silence.wav"
    with wave.open(str(mic), "wb") as output:
        output.setparams((1, 2, 48000, 0, "NONE", "silence"))
        output.writeframes(bytes(96000))
    # Neutral chroma, 8 grayscale bars. Outer bars distinguish mirror images.
    width, height = 640, 480
    with camera.open("wb") as output:
        output.write(f"YUV4MPEG2 W{width} H{height} F30:1 Ip A1:1 C420jpeg\n".encode())
        for number in range(64):
            bits = [1, *[(number >> i) & 1 for i in range(6)], 0]
            row = b"".join(bytes([220 if bit else 24]) * (width // 8) for bit in bits)
            output.write(b"FRAME\n" + row * height + bytes([128]) * (width * height // 2))
    return camera, mic


@asynccontextmanager
async def browser(lab):
    camera, mic = synthetic_inputs(lab.root)
    os.environ["PLAYWRIGHT_BROWSERS_PATH"] = str(lab.assets / "browsers")
    async with async_playwright() as pw:
        engine = await pw.chromium.launch(
            args=[
                "--use-fake-device-for-media-stream",
                "--use-fake-ui-for-media-stream",
                "--use-file-for-fake-video-capture=" + str(camera),
                "--use-file-for-fake-audio-capture=" + str(mic),
                "--mute-audio",
                "--disable-background-networking",
                "--proxy-server=" + lab.tunnel if lab.tunnel else "--no-proxy-server",
                "--ignore-certificate-errors-spki-list=" + lab.pin,
                "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1",
            ],
            env={"HOME": str(lab.root), "TMPDIR": str(lab.root), "PATH": os.defpath},
        )
        try:
            lab.chromium = engine.version
            ctx = await engine.new_context(locale="en-GB", reduced_motion="reduce")

            async def restrict(route):
                if route.request.url.startswith(
                    tuple(site + "/" for site in [lab.origin, lab.app, lab.service])
                ):
                    await route.continue_()
                else:
                    await route.abort()

            await ctx.route("**/*", restrict)
            page = await ctx.new_page()
            page.set_default_timeout(12000)
            yield page
        finally:
            await engine.close()


async def enter_room(page, lab, username, password, name, room):
    await page.goto(lab.app + "/#/welcome")
    await page.get_by_role("link", name="Sign in").click()
    await page.get_by_role("textbox", name="Username").fill(username)
    await page.get_by_role("textbox", name="Password").fill(password)
    await page.get_by_role("button", name="Sign in").click()
    await page.get_by_role("heading", name="Welcome " + username).wait_for(timeout=40000)
    lab.mark("Element signed in")
    dismiss = page.get_by_role("button", name="Not now")
    if await dismiss.is_visible():
        await dismiss.click()
    await page.goto(lab.app + "/#/room/" + room)
    await page.get_by_role("button", name="Accept").click()
    await page.get_by_role("main").get_by_role("heading", name=name).wait_for()
    lab.mark("Element accepted the room invitation")


async def dial(page, lab):
    await page.get_by_role("button", name="Video call").click()
    await page.get_by_text("Element Call", exact=True).last.click()
    iframe = page.locator('iframe[title="Element Call"]')
    await iframe.wait_for()
    frame = iframe.content_frame
    await frame.get_by_test_id("lobby_joinCall").click()
    check(lab.widgets == {"0.30.2"}, "unexpected Element Call bundle")
    lab.mark("Element started the call")
    return frame


async def join(page, lab, username, password, name, room):
    await enter_room(page, lab, username, password, name, room)
    return await dial(page, lab)
