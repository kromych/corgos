"""Make the slirp address visible to local HTTPS clients without changing host routes."""

import asyncio

from .guest_proxy import HOST, GATEWAY, guest_proxy


async def expose(lab, stack, forward):
    # Chromium and the token service both use the same advertised WSS URL as
    # the guest. CONNECT routes their TLS streams to the unmodified host SFU.
    # Accept one literal authority only, with no name lookup or arbitrary dial.
    lab.guest = await stack.enter_async_context(guest_proxy(lab.sfu, lab.tls, port=lab.alias))

    async def connect(reader, writer):
        try:
            async with asyncio.timeout(4):
                headers = await reader.readuntil(b"\r\n\r\n")
            expected = f"CONNECT {GATEWAY}:{lab.alias} HTTP/1.1".encode()
            if headers.split(b"\r\n", 1)[0] != expected:
                writer.write(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
                await writer.drain()
                return
            writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            await writer.drain()
            await forward(reader, writer, lab.signal)
        except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, OSError):
            pass
        finally:
            writer.close()

    server = await stack.enter_async_context(await asyncio.start_server(connect, HOST, 0))
    lab.tunnel = f"http://{HOST}:{server.sockets[0].getsockname()[1]}"
