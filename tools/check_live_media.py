#!/usr/bin/env python3
"""Check the complete CorgOS release inventory and the hashes of all images."""

import argparse
import hashlib
import json
from pathlib import Path

TARGETS = ("x86_64", "x86_64-v2", "aarch64")


def verify(directory: Path, targets: tuple[str, ...], release: Path | None = None) -> None:
    images = {f"corgos-live-{arch}.{ext}" for arch in targets for ext in ("iso", "img")}
    expected = images | {f"{name}.sha256" for name in images}
    actual = {path.name for path in directory.iterdir()}
    if actual != expected:
        raise SystemExit(f"Unexpected or missing installation files: {sorted(actual ^ expected)}")

    digests = {}
    for name in sorted(expected):
        path = directory / name
        if path.is_symlink() or not path.is_file() or path.stat().st_size == 0:
            raise SystemExit(f"Expected a nonempty file at {path}")
        digest = hashlib.sha256()
        with path.open("rb") as src:
            while chunk := src.read(1024 * 1024):
                digest.update(chunk)
        digests[name] = digest.hexdigest()
        if name in images:
            sidecar = directory / (name + ".sha256")
            if sidecar.read_bytes() != f"{digests[name]}  {name}\n".encode():
                raise SystemExit(f"Checksum or file name mismatch for {name}")

    if release is not None:
        data = json.loads(release.read_text(encoding="utf-8"))
        if data["draft"] or data["prerelease"]:
            raise SystemExit("Expected a published stable release")
        assets = {asset["name"]: asset for asset in data["assets"]}
        for name, digest in digests.items():
            asset = assets.get(name)
            if not asset or asset["state"] != "uploaded" or asset["size"] != (directory / name).stat().st_size:
                raise SystemExit(f"Missing or incomplete release asset {name}")
            if asset.get("digest") and asset["digest"] != f"sha256:{digest}":
                raise SystemExit(f"Published checksum mismatch for {name}")
        print(data["html_url"])
    print(f"Verified {len(images)} installation images and their SHA-256 files")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--target", choices=TARGETS, help="Check one architecture before upload")
    parser.add_argument("--release", type=Path, help="Also compare a GitHub release API response")
    args = parser.parse_args()
    verify(args.directory, (args.target,) if args.target else TARGETS, args.release)
