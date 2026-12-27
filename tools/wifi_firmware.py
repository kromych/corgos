"""Verify and install the unmodified Wi-Fi files listed in vendor/Readme.md."""
from __future__ import annotations

import hashlib
from pathlib import Path

SOURCE = Path(__file__).resolve().parents[1] / "vendor/firmware"
QCA = "ath10k/QCA6174/hw3.0"
FILES = {
    "LICENCE.iwlwifi_firmware": (2046, "16d5040c7cf851fc693b7542e20870935b99802533ea1bfd231c377a2305e5c5"),
    "iwlwifi-7265D-29.ucode": (1036312, "c52bcaa0595f64d5fb32b7db3dd4b832ea7bf78f1037bcafc19d9c0f5c5c617e"),
    "iwlwifi-8265-36.ucode": (2432528, "1336afcd028ed094d1fe33893c84c273bb5711be52970040344a75a12f276d56"),
    "LICENSE.QualcommAtheros_ath10k": (2713, "337a55102138d7baa143ee4a4c6c91693e0113fece35d380b2a12109e8c23b3f"),
    f"{QCA}/firmware-6.bin": (706360, "04d3bad5efa3f9fbe3ba53fd3e25fa9b0585ed227eea8111303b4e08861f979d"),
    f"{QCA}/board-2.bin": (740076, "66e83dde1c9af535df1fcd17c72971a96a263357300e921b358d35a353227d60"),
    f"{QCA}/notice_ath10k_firmware-6.txt": (53425, "8ce5c6ea0542bf4aac31fc3ae16a39792ad22d0eae4543063fac56fb3380f021"),
}


def load(source: Path = SOURCE) -> dict[str, bytes]:
    """Read only the pinned inputs. A missing notice fails the entire build."""
    files = {}
    for name, (size, digest) in FILES.items():
        path = source / name
        if path.resolve() != path.absolute() or not path.is_file() or path.stat().st_size != size:
            raise ValueError(f"Expected a regular file of {size} bytes at {path}")
        with path.open("rb") as f:
            data = f.read(size + 1)
        if len(data) != size or hashlib.sha256(data).hexdigest() != digest:
            raise ValueError(f"Wi-Fi firmware SHA-256 mismatch for {name}")
        files[name] = data
    return files


def stage(root: Path) -> None:
    files = load()
    for name, data in files.items():
        target = root / "lib/firmware" / name
        target.parent.mkdir(parents=True, exist_ok=True)
        for parent in target.parents:
            if parent == root:
                break
            parent.chmod(0o755)
        target.write_bytes(data)
        target.chmod(0o644)
