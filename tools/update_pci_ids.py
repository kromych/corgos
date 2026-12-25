#!/usr/bin/env python3
"""Fetch and chunk the upstream PCI IDs database into `data/hwdata/pci.ids.gz.*`.

Each chunk is capped at 180,000 bytes to satisfy the repository's 200 KiB per-file limit
(`tools/check_limits.py`). `run.py` and `tools/build_live_media.py` reassemble the chunks
into `/usr/share/hwdata/pci.ids.gz` inside CorgOS rootfs images.
"""

from __future__ import annotations

import argparse
import gzip
import urllib.request
from pathlib import Path

UPSTREAM_URL = "https://pci-ids.ucw.cz/v2.2/pci.ids"
CHUNK_BYTES = 180_000
ROOT = Path(__file__).resolve().parent.parent
OUT_DIR = ROOT / "data" / "hwdata"


def parse_stats(raw: bytes) -> tuple[str, str, int, int, int, int]:
    version = "unknown"
    date = "unknown"
    vendors = devices = subsystems = classes = 0
    in_classes = False
    for line in raw.decode("utf-8", errors="replace").splitlines():
        if line.startswith("#"):
            if "Version:" in line:
                version = line.split("Version:", 1)[1].strip()
            elif "Date:" in line:
                date = line.split("Date:", 1)[1].strip()
            continue
        if not line:
            continue
        if line.startswith("C "):
            in_classes = True
            classes += 1
        elif in_classes:
            continue
        elif line.startswith("\t\t"):
            subsystems += 1
        elif line.startswith("\t"):
            devices += 1
        else:
            vendors += 1
    return version, date, vendors, devices, subsystems, classes


def write_chunks(raw: bytes, out_dir: Path) -> list[Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    for old in out_dir.glob("pci.ids.gz.*"):
        old.unlink()
    gz = gzip.compress(raw, compresslevel=9, mtime=0)
    written: list[Path] = []
    idx = 0
    for off in range(0, len(gz), CHUNK_BYTES):
        part = out_dir / f"pci.ids.gz.{idx:02d}"
        part.write_bytes(gz[off : off + CHUNK_BYTES])
        written.append(part)
        idx += 1
    # Round-trip verify the reassembled stream before returning.
    joined = b"".join(p.read_bytes() for p in written)
    if gzip.decompress(joined) != raw:
        raise RuntimeError("chunk reassembly verification failed")
    return written


def main() -> int:
    ap = argparse.ArgumentParser(description="Refresh data/hwdata/pci.ids.gz.* from pci-ids.ucw.cz")
    ap.add_argument("--input", type=Path, default=None, help="Read a local pci.ids file instead of downloading")
    ap.add_argument("--url", default=UPSTREAM_URL, help="Upstream pci.ids URL")
    args = ap.parse_args()

    if args.input is not None:
        raw = args.input.read_bytes()
    else:
        with urllib.request.urlopen(args.url, timeout=30) as resp:
            raw = resp.read()

    version, date, vendors, devices, subsystems, classes = parse_stats(raw)
    if vendors < 1000 or devices < 10000 or classes < 15:
        raise SystemExit(f"Suspicious pci.ids payload: vendors={vendors} devices={devices} classes={classes}")

    parts = write_chunks(raw, OUT_DIR)
    total_gz = sum(p.stat().st_size for p in parts)
    print(
        f"Updated PCI IDs {version} ({date}): "
        f"{vendors} vendors, {devices} devices, {subsystems} subsystems, {classes} classes "
        f"({len(raw)} B raw -> {total_gz} B gzip-9 across {len(parts)} chunks)."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
