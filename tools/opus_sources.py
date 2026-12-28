"""Offline source bundle and common flags for the portable Opus decoder."""
from hashlib import sha256
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
NAME = "opus-1.6.1"
DIGEST = "1202eea7fda48dcb690d06c4956b55f6bd1e8f2e0978653cbb35ed6c498a2cdd"


def verify():
    path = ROOT / "vendor/rtc" / (NAME + ".tar.xz")
    if sha256(path.read_bytes()).hexdigest() != DIGEST:
        raise ValueError(f"Bad RTC source bundle for {NAME}")
    return path


def flags(root):
    return [
        "-DOPUS_BUILD", "-DFIXED_POINT=1", "-DDISABLE_FLOAT_API", "-DVAR_ARRAYS",
        "-DOVERRIDE_OPUS_REALLOC", "-fwrapv", f"-I{root}/include", f"-I{root}/celt", f"-I{root}/silk",
        f"-I{root}/silk/fixed", f"-I{root}/src",
    ]
