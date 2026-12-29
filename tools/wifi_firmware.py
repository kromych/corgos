"""Verify and install the unmodified network firmware listed in vendor/Readme.md."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

SOURCE = Path(__file__).resolve().parents[1] / "vendor/firmware"
QCA = "ath10k/QCA6174/hw3.0"
QCA9377 = "ath10k/QCA9377/hw1.0"
ATH10K_NOTICE = (53425, "8ce5c6ea0542bf4aac31fc3ae16a39792ad22d0eae4543063fac56fb3380f021")
BLUETOOTH = "bluetooth.json"
BLUETOOTH_NOTICES = (
    "LICENCE.ibt_firmware", "LICENSE.QualcommAtheros_ath10k",
    "qca/NOTICE.txt", "LICENCE.rtlwifi_firmware.txt",
)
PINS = {
    BLUETOOTH: (2044, "62902ca01ed7a42fcaf02adb7f4d4a7ea32976739de61f6a185e9e3dfb37432c"),
    "LICENCE.iwlwifi_firmware": (2046, "16d5040c7cf851fc693b7542e20870935b99802533ea1bfd231c377a2305e5c5"),
    "iwlwifi-7265D-29.ucode": (1036312, "c52bcaa0595f64d5fb32b7db3dd4b832ea7bf78f1037bcafc19d9c0f5c5c617e"),
    "iwlwifi-8265-36.ucode": (2432528, "1336afcd028ed094d1fe33893c84c273bb5711be52970040344a75a12f276d56"),
    f"{QCA}/firmware-6.bin": (706360, "04d3bad5efa3f9fbe3ba53fd3e25fa9b0585ed227eea8111303b4e08861f979d"),
    f"{QCA}/board-2.bin": (740076, "66e83dde1c9af535df1fcd17c72971a96a263357300e921b358d35a353227d60"),
    f"{QCA}/notice_ath10k_firmware-6.txt": ATH10K_NOTICE,
    f"{QCA9377}/firmware-6.bin": (751436, "8f8b002fccfe81d42238f27dd1f56d189604f180bd4772c7c8e75ae1fef16f01"),
    f"{QCA9377}/board-2.bin": (304308, "0fdcc7838f478da81704de88f7b33e28862110c6d5decf7818543f8e37e6cd98"),
    f"{QCA9377}/notice_ath10k_firmware-6.txt": ATH10K_NOTICE,
    "LICENSE.r8169": (219, "f9689ba2640d61e7b4527ad84cbfa6a9f0ec11484e2c9f6b5500197e22c27ecd"),
    "rtl_nic/rtl8168f-1.fw": (3424, "ed3794c651d38b807168c7c49431bb8036922b16766588c520a20287f277615d"),
}


def _verified(path: Path, size: int, digest: str) -> bytes:
    if path.resolve() != path.absolute() or not path.is_file() or path.stat().st_size != size:
        raise ValueError(f"Expected a regular file of {size} bytes at {path}")
    with path.open("rb") as f:
        data = f.read(size + 1)
    if len(data) != size or hashlib.sha256(data).hexdigest() != digest:
        raise ValueError(f"Network firmware SHA-256 mismatch for {path}")
    return data


def bluetooth_files(source: Path = SOURCE) -> dict[str, tuple[int, str]]:
    """Verify the Bluetooth manifest before using its paths, sizes or hashes."""
    manifest = json.loads(_verified(source / BLUETOOTH, *PINS[BLUETOOTH]))
    return {name: (size, digest) for name, (size, digest) in manifest["files"].items()}


def embedded_notices(source: Path = SOURCE) -> dict[str, bytes]:
    """Check every Bluetooth input before compilation or packaging on x86."""
    notices = {}
    for name, pin in bluetooth_files(source).items():
        data = _verified(source / name, *pin)
        if name in BLUETOOTH_NOTICES:
            notices[name.replace("/", "-")] = data
    if len(notices) != len(BLUETOOTH_NOTICES):
        raise ValueError("Missing embedded Bluetooth firmware notice")
    return notices


def files(source: Path = SOURCE) -> dict[str, tuple[int, str]]:
    return {**PINS, **bluetooth_files(source)}


def load(source: Path = SOURCE) -> dict[str, bytes]:
    """Read only the pinned inputs. A missing notice fails the entire build."""
    return {name: _verified(source / name, *pin) for name, pin in files(source).items()}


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
