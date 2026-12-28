"""Pin the input, report only allowlisted observations and synthetic vectors."""

import asyncio
import hashlib
from importlib.metadata import version
import json
import logging
import os
from pathlib import Path
import subprocess
import sys
import traceback

from .peer import GRANT, vector
from .stack import check

FIXTURE = Path(__file__).resolve().parent
LAB = FIXTURE.parents[1] / "target/element-fixture"
LIVEKIT = LAB.parent / "rtc-local/bin/livekit-server"
PINS = json.loads((FIXTURE / "manifest.json").read_text())


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def verify():
    for key, value in PINS["python_packages"].items():
        if version(key) != value:
            sys.exit(f"Need {key}=={value}")
    expected = "livekit-server version " + PINS["livekit_server"]
    server = subprocess.check_output([LIVEKIT, "--version"], timeout=5, text=True).strip()
    if server != expected:
        sys.exit("Need " + expected)
    for name, key in [("element.tar.gz", "element_web"), ("lk-src.tgz", "lk_jwt_service")]:
        if sha(LAB / name) != PINS[key + "_tar_sha256"]:
            sys.exit("Unexpected archive " + name)
    base = LAB / ("element-v" + PINS["element_web"])
    digest = hashlib.sha256()
    for path in sorted(base.rglob("*")):
        if path.is_file():
            digest.update(path.relative_to(base).as_posix().encode() + b"\0")
            digest.update(hashlib.sha256(path.read_bytes()).digest())
    if digest.hexdigest() != PINS["element_web_extracted_sha256"]:
        sys.exit("Element Web runtime files differ from the pinned fixture")


def report(lab, media, viewer="host", *, grants=2):
    check(lab.chromium == PINS["chromium"], "unexpected Chromium build")
    if grants or lab.widgets:
        check(lab.widgets == {PINS["element_call"]}, "unexpected Element Call bundle")
    check(len(lab.grants) == grants, "unexpected number of grants")
    check(lab.stable, "missing stable RTC discovery")
    delegate = GRANT.replace("get_token", "delegate_delayed_leave")
    # Only the browser delegates its leave. A declined call authorizes
    # at most the browser, and no participant when Element declines.
    routes = [(GRANT, 200)] * grants + ([(delegate, 200)] if grants else [])
    check(sorted(lab.routes) == sorted(routes), "unexpected authorization exchanges")
    return {
        "manifest": PINS,
        "viewer": viewer,
        "service_digests": {"livekit": sha(LIVEKIT), "lk_jwt_service": sha(LAB / "build/debug/lk-jwt-service")},
        "configuration_sha256": sha(FIXTURE / "stack.py"),
        "profile": "Element default, room state, stable homeserver grant, participant hash",
        "room": "private unencrypted v12",
        "routes": lab.routes,
        "vector": vector(),
        "media": media,
        "trace": lab.trace,
    }


def execute(scenario, *args):
    os.umask(0o077)
    for key in list(os.environ):
        if key.startswith(("PWDEBUG", "DEBUG", "LIVEKIT_", "LK_", "RUST_LOG")) or key.lower().endswith(
            "_proxy"
        ):
            del os.environ[key]
    logging.disable(logging.CRITICAL)
    verify()
    try:
        result = asyncio.run(scenario(*args))
    except Exception as error:
        # Neither playwright exceptions nor networking errors are safe to print.
        frames = [
            (Path(k.filename).name, k.lineno)
            for k in traceback.extract_tb(error.__traceback__)
            if "element_" in k.filename
        ]
        print(type(error).__name__, frames, file=sys.stderr)
        raise SystemExit(1)
    destination = LAB / (result["viewer"] + ".json")
    destination.write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result["media"]), "saved", destination.name)
