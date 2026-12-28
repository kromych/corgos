"""Local, single-run MatrixRTC backend. No accounts or keys survive teardown."""

import asyncio
import base64
from contextlib import AsyncExitStack, asynccontextmanager
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
from ipaddress import IPv4Address
import json
import os
from pathlib import Path
import secrets
import socket
import ssl
import subprocess
import sys
import tempfile
import time

import jwt
from aiohttp import ClientSession, ClientTimeout, TCPConnector, web
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

HOST = "127.0.0.1"
MEMBER = "org.matrix.msc3401.call.member"
WIDGET = "/widgets/element-call/"
EMPTY = subprocess.DEVNULL


def check(condition, message):
    if not condition:
        raise RuntimeError(message)


def private_ca(directory, *hosts):
    # This CA lives only in memory. Scope trust to the test subprocesses.
    now = datetime.now(timezone.utc)
    issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Snout temporary CA")])
    root = ec.generate_private_key(ec.SECP256R1())
    leaf = ec.generate_private_key(ec.SECP256R1())
    base = (
        x509.CertificateBuilder()
        .issuer_name(issuer)
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(hours=1))
    )
    ca = (
        base.serial_number(x509.random_serial_number())
        .subject_name(issuer)
        .public_key(root.public_key())
        .add_extension(x509.BasicConstraints(True, 0), critical=True)
        .sign(root, hashes.SHA256())
    )
    cert = (
        base.serial_number(x509.random_serial_number())
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, HOST)]))
        .public_key(leaf.public_key())
        .add_extension(
            x509.SubjectAlternativeName([x509.IPAddress(IPv4Address(ip)) for ip in (HOST, *hosts)]), False
        )
        .sign(root, hashes.SHA256())
    )
    pem = serialization.Encoding.PEM
    (directory / "ca.pem").write_bytes(ca.public_bytes(pem))
    (directory / "server.pem").write_bytes(
        cert.public_bytes(pem)
        + leaf.private_bytes(pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    )
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.load_cert_chain(directory / "server.pem")
    public = leaf.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return server, base64.b64encode(hashlib.sha256(public).digest()).decode()


def ports(count, transport):
    sockets = []
    try:
        for _ in range(count):
            s = socket.socket(socket.AF_INET, transport)
            sockets.append(s)
            s.bind((HOST, 0))
        return [s.getsockname()[1] for s in sockets]
    finally:
        for s in sockets:
            s.close()


async def serve(exit_stack, port, handler, tls):
    app = web.Application(client_max_size=4 << 20)
    app.router.add_route("*", "/{path:.*}", handler)
    runner = web.AppRunner(app, access_log=None, shutdown_timeout=1)
    await runner.setup()
    exit_stack.push_async_callback(runner.cleanup)
    await web.TCPSite(runner, HOST, port, ssl_context=tls).start()


async def stop(child):
    if child.returncode is None:
        child.terminate()
        try:
            await asyncio.wait_for(child.wait(), 5)
        except TimeoutError:
            child.kill()
            await child.wait()


async def start(exit_stack, root, name, args, port, **env):
    child = await asyncio.create_subprocess_exec(
        *args,
        cwd=root,
        env={"HOME": str(root), "TMPDIR": str(root), "PATH": os.defpath, **env},
        stdin=EMPTY,
        stdout=EMPTY,
        stderr=EMPTY,
    )
    exit_stack.push_async_callback(stop, child)
    async with asyncio.timeout(25):
        while True:
            check(child.returncode is None, f"{name} exited during startup")
            try:
                _, writer = await asyncio.open_connection(HOST, port)
                writer.close()
                await writer.wait_closed()
                return child
            except OSError:
                await asyncio.sleep(0.1)


async def tls_forward(reader, writer, port):
    """Terminate only the fixture TLS hop to LiveKit, preserving websocket frames."""

    async def copy(src, dst):
        try:
            while chunk := await src.read(65536):
                dst.write(chunk)
                await dst.drain()
        finally:
            dst.close()

    try:
        rx, tx = await asyncio.open_connection(HOST, port)
        await asyncio.gather(copy(reader, tx), copy(rx, writer))
    except (OSError, asyncio.CancelledError):
        writer.close()


class Lab:
    def __init__(self, root, assets, server, guest):
        self.root = root
        self.assets = assets
        self.server = server
        self.start_time = time.monotonic()
        self.trace = []
        self.hs, self.web, self.signal, self.auth, self.synapse, self.sfu, self.jwt, alias = ports(
            8, socket.SOCK_STREAM
        )
        self.udp, self.stun = ports(2, socket.SOCK_DGRAM)
        self.alias = alias if guest else None
        self.tunnel = None
        address = "10.0.2.2" if guest else HOST
        self.name = f"{address}:{self.hs}"
        self.origin = f"https://{HOST}:{self.hs}"
        self.app = f"https://{HOST}:{self.web}"
        self.livekit = f"wss://{address}:{self.alias or self.signal}"
        self.service = f"https://{address}:{self.auth}"
        self.reg = secrets.token_hex(32)
        self.tls, self.pin = private_ca(root, *(["10.0.2.2"] if guest else []))
        self.transports = [
            {"type": kind, "url": self.livekit, "livekit_service_url": self.service}
            for kind in ("m.livekit", "livekit")
        ]
        self.widgets = set()
        self.grants = []
        self.routes = []
        self.stable = False
        self.outgoing_deliveries = 0

    def mark(self, step):
        print(step, flush=True)
        self.trace.append({"step": step, "ms": round((time.monotonic() - self.start_time) * 1000)})

    def config(self, name, data):
        path = self.root / name
        path.write_text(json.dumps(data), encoding="utf-8")
        return str(path)

    def synapse_config(self):
        registration = self.config(
            "registration.yaml",
            {
                "id": "lk-jwt-service",
                "sender_localpart": "_lk_jwt_service",
                "as_token": secrets.token_hex(32),
                "hs_token": secrets.token_hex(32),
                "namespaces": {"users": [{"exclusive": False, "regex": ".*"}]},
                "url": None,
                "io.element.msc4502.scopes": ["urn:matrix:client:io.element.msc4502:rooms:is_joined"],
                "io.element.msc4512.proxy_prefix": "rtc/livekit",
                "io.element.msc4512.proxy_url": f"http://{HOST}:{self.jwt}",
            },
        )
        config = self.config(
            "homeserver.yaml",
            {
                "server_name": self.name,
                "public_baseurl": self.origin + "/",
                "report_stats": False,
                "enable_registration": False,
                "registration_shared_secret": self.reg,
                "federation_domain_whitelist": [],
                "trusted_key_servers": [],
                "suppress_key_server_warning": True,
                "listeners": [
                    {
                        "type": "http",
                        "port": self.synapse,
                        "tls": False,
                        "bind_addresses": [HOST],
                        "resources": [{"names": ["client", "openid"], "compress": False}],
                    }
                ],
                "database": {"name": "sqlite3", "args": {"database": str(self.root / "synapse.db")}},
                "media_store_path": str(self.root / "media"),
                "max_event_delay_duration": "24h",
                "experimental_features": {
                    k + "_enabled": True for k in ["msc4143", "msc4354", "msc4502", "msc4512"]
                },
                "app_service_config_files": [registration],
                "matrix_rtc": {"transports": self.transports, "advertise_msc4195_stable": True},
            },
        )
        return config, registration

    async def proxy(self, req):
        auth = req.transport.get_extra_info("sockname")[1] == self.auth
        if auth:
            if req.path not in ("/sfu/get", "/get_token", "/sfu/leave", "/sfu/refresh"):
                raise web.HTTPNotFound()
            if req.method == "POST":
                token = (await req.json()).get("openid_token", {})
                if token.get("matrix_server_name") != self.name:
                    raise web.HTTPForbidden()
        elif req.path == "/.well-known/matrix/client":
            return web.json_response(
                {
                    "m.homeserver": {"base_url": self.origin},
                    "org.matrix.msc4143.rtc_foci": [self.transports[1]],
                },
                headers={"Access-Control-Allow-Origin": "*"},
            )
        elif not req.path.startswith(("/_matrix/", "/_synapse/client/")):
            raise web.HTTPNotFound()
        port = self.jwt if auth else self.synapse
        headers = {
            k: v
            for k, v in req.headers.items()
            if k.lower()
            in {
                "authorization",
                "content-type",
                "origin",
                "access-control-request-method",
                "access-control-request-headers",
                "user-agent",
            }
        }
        async with self.client.request(
            req.method,
            f"http://{HOST}:{port}{req.raw_path}",
            headers=headers,
            data=await req.read(),
            allow_redirects=False,
        ) as resp:
            if req.method == "GET" and req.path == "/_matrix/client/v1/rtc/transports":
                self.stable = (await resp.json())["transports"] == self.transports
            if req.method == "POST" and req.path.startswith("/_matrix/client/v1/rtc/livekit/"):
                self.routes.append((req.path, resp.status))
                if req.path.endswith("/get_token") and resp.status == 200:
                    claims = jwt.decode(
                        (await resp.json())["jwt"], self.secret, algorithms=["HS256"], issuer=self.key
                    )
                    check(
                        claims["video"]["roomJoin"] and claims["video"].get("canSubscribe", True),
                        "unexpected SFU permissions",
                    )
                    self.grants.append((await req.json(), claims["sub"], claims["video"]["room"]))
            if req.method == "PUT" and "/sendToDevice/m.room.encrypted/" in req.path and resp.status == 200:
                to_element = (await req.json())["messages"].get("@element:" + self.name, {})
                if (
                    len(to_element) == 1
                    and next(iter(to_element.values())).get("algorithm") == "m.olm.v1.curve25519-aes-sha2"
                ):
                    self.outgoing_deliveries += 1
            if req.method == "POST" and auth:
                self.routes.append([req.path, resp.status])
            send = {
                k: v
                for k, v in resp.headers.items()
                if k.lower().startswith("access-control-") or k.lower() == "content-type"
            }
            return web.Response(status=resp.status, headers=send, body=await resp.read())

    async def ui(self, req):
        if req.path == "/config.json":
            return web.json_response(
                {
                    "default_server_config": {
                        "m.homeserver": {"base_url": self.origin, "server_name": self.name}
                    },
                    "disable_custom_urls": True,
                    "disable_guests": True,
                    "default_federate": False,
                    "brand": "Element",
                    "default_country_code": "GB",
                    "setting_defaults": {"language": "en-GB"},
                    "room_directory": {"servers": []},
                    "element_call": {"brand": "Element Call", "participant_limit": 8},
                }
            )
        base = self.assets / "element-v1.12.38"
        file = (base / req.path.lstrip("/")).resolve()
        if file.is_dir():
            file = (file / "index.html").resolve()
        if not file.is_relative_to(base) or not file.is_file():
            raise web.HTTPNotFound()
        if req.path.startswith(WIDGET) and file.suffix == ".js":
            if b"embedded-v0.30.2" in file.read_bytes():
                self.widgets.add("0.30.2")
        return web.FileResponse(file)

    async def start(self, stack):
        ca = str(self.root / "ca.pem")
        connector = TCPConnector(ssl=ssl.create_default_context(cafile=ca))
        self.client = await stack.enter_async_context(
            ClientSession(connector=connector, timeout=ClientTimeout(total=45))
        )
        await serve(stack, self.web, self.ui, self.tls)
        await serve(stack, self.hs, self.proxy, self.tls)
        await serve(stack, self.auth, self.proxy, self.tls)
        await stack.enter_async_context(
            await asyncio.start_server(
                lambda r, w: tls_forward(r, w, self.sfu), HOST, self.signal, ssl=self.tls
            )
        )
        if self.alias:
            from .nat import expose

            await expose(self, stack, tls_forward)
        sink = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        sink.bind((HOST, self.stun))
        key, secret = "key" + secrets.token_hex(8), secrets.token_hex(32)
        self.key, self.secret = key, secret
        config, registration = self.synapse_config()
        await start(
            stack,
            self.root,
            "Synapse",
            [sys.executable, "-IBm", "synapse.app.homeserver", "-c", config],
            self.synapse,
        )
        await start(
            stack,
            self.root,
            "lk-jwt-service",
            [str(self.assets / "build/debug/lk-jwt-service")],
            self.jwt,
            LIVEKIT_HS_SERVER_NAME=self.name,
            LIVEKIT_AS_REGISTRATION_FILE=registration,
            LIVEKIT_CS_API_URL_OVERRIDES=f"{self.name}=http://{HOST}:{self.synapse}",
            LIVEKIT_KEY=key,
            LIVEKIT_SECRET=secret,
            LIVEKIT_URL=self.livekit,
            LIVEKIT_JWT_BIND=f"{HOST}:{self.jwt}",
            SSL_CERT_FILE=ca,
            **({"HTTPS_PROXY": self.tunnel, "NO_PROXY": "127.0.0.1"} if self.tunnel else {}),
        )
        sfu_config = self.config(
            "livekit.yaml",
            {
                "bind_addresses": [HOST],
                "port": self.sfu,
                "keys": {key: secret},
                "room": {"auto_create": False},
                "webhook": {"api_key": key, "urls": [f"http://{HOST}:{self.jwt}/sfu_webhook"]},
                "rtc": {
                    "node_ip": HOST,
                    "ips": {"includes": [HOST + "/32"]},
                    "use_external_ip": False,
                    "enable_loopback_candidate": True,
                    "use_ice_lite": True,
                    "stun_servers": [f"{HOST}:{self.stun}"],
                    "tcp_port": 0,
                    "udp_port": self.udp,
                    "allow_tcp_fallback": False,
                },
                "turn": {"enabled": False},
            },
        )
        child = await start(stack, self.root, "LiveKit", [str(self.server), "--config", sfu_config], self.sfu)
        from test_livekit import check_bindings

        check_bindings(child.pid, self.sfu, self.udp)
        self.mark("Synapse, authorization service and LiveKit started")

    async def request(self, method, url, token=None, body=None):
        headers = {"Authorization": "Bearer " + token} if token else {}
        async with self.client.request(
            method, url, headers=headers, json=body, allow_redirects=False
        ) as response:
            check(response.status == 200, f"fixture request returned {response.status}")
            return await response.json()

    async def register(self, username):
        endpoint = f"http://{HOST}:{self.synapse}/_synapse/admin/v1/register"
        nonce = (await self.request("GET", endpoint))["nonce"]
        password = secrets.token_urlsafe(24)
        message = "\0".join([nonce, username, password, "notadmin"]).encode()
        mac = hmac.digest(self.reg.encode(), message, "sha1").hex()
        user = await self.request(
            "POST",
            endpoint,
            body={
                "nonce": nonce,
                "username": username,
                "password": password,
                "admin": False,
                "mac": mac,
                "inhibit_login": True,
            },
        )
        return user["user_id"], password


@asynccontextmanager
async def backend(assets, server, *, guest=False):
    with tempfile.TemporaryDirectory(prefix="snout-rtc-") as temp:
        async with AsyncExitStack() as stack:
            lab = Lab(Path(temp), assets, server, guest)
            await lab.start(stack)
            yield lab
