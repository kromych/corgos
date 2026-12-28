"""Digests of the RTC source bundles used by the offline build and commit gate."""
from hashlib import sha256
from pathlib import Path

BUNDLES = {
    "mbedtls-3.6.8": "7b6f35ed49c5e325af6ed7f5cd5c1bca0a88747b8038fbf022d03e01c512325d",
    "libsrtp-2.8.3": "da9442e571295eae1881b515877f97b81d3cc9cf1a808796b005d85113af725f",
    "libvpx-1.17.0": "8231f9c9ba006d8cbda9bfd0b7ea46db957dce88bec8ee94f35557fe5d912c9c",
}
VENDOR = Path(__file__).resolve().parents[1] / "vendor/rtc"

def verify(name):
    path = VENDOR / (name + ".tar.xz")
    if sha256(path.read_bytes()).hexdigest() != BUNDLES[name]:
        raise ValueError(f"Bad RTC source bundle for {name}")
    return path
