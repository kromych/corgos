"""Check every locked registry source, including targets not built on this host."""

import hashlib
import json
import subprocess
from pathlib import Path

import vendor_matrix

ROOT = Path(__file__).resolve().parent.parent
VENDOR = ROOT / "vendor" / "crates"


def check_crate(path: Path) -> None:
    if path.is_symlink() or not path.is_dir():
        raise SystemExit(f"Expected a vendored crate directory at {path}")
    checksum = path / ".cargo-checksum.json"
    if checksum.is_symlink() or not checksum.is_file():
        raise SystemExit(f"Missing Cargo checksum manifest for {path.name}")
    expected = json.loads(checksum.read_bytes())["files"]
    for source in path.rglob("*"):
        if source.is_symlink():
            raise SystemExit(f"Unexpected symlink in {source}")
        if source == checksum or source.is_dir():
            continue
        digest = expected.pop(source.relative_to(path).as_posix(), None)
        if digest != hashlib.sha256(source.read_bytes()).hexdigest():
            raise SystemExit(f"Unexpected or changed vendored file {source}")
    if expected:
        raise SystemExit(f"Missing vendored file {path / next(iter(expected))}")


def main() -> None:
    vendor_matrix.verify()
    for name, directories in vendor_matrix.FIXTURES.items():
        for path in (VENDOR / name).rglob("*"):
            if path.is_file() and path.relative_to(VENDOR / name).as_posix().startswith(directories):
                raise SystemExit("Run tools/vendor_crates.py to remove Matrix test fixtures")
    metadata = subprocess.check_output(
        ["cargo", "metadata", "--format-version", "1", "--frozen"], cwd=ROOT
    )
    packages = json.loads(metadata)["packages"]
    locked = {f"{p['name']}-{p['version']}" for p in packages if p["source"]}
    if any(VENDOR.glob("pem-rfc7468-*/tests/examples/ssh-id_ed25519.pem")):
        raise SystemExit("Run tools/vendor_crates.py to remove the SSH key fixture")
    actual = {p.name for p in VENDOR.iterdir()}
    if locked != actual:
        raise SystemExit(f"Vendor tree differs from Cargo.lock: {sorted(locked ^ actual)}")
    for crate in sorted(locked):
        check_crate(VENDOR / crate)
    print(f"Verified {len(locked)} vendored crates")


if __name__ == "__main__":
    main()
