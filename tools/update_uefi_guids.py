#!/usr/bin/env python3
"""Regenerate support/uefi_guids/src/all_guids/chunk_*.irs from UEFITool guids.csv.

Merges upstream LongSoft/UEFITool `common/guids.csv` with UEFI 2.11 specification
configuration table GUIDs and CorgOS vendor GUIDs, sorts strictly in canonical
UUID field order `(u32, u16, u16, [u8; 8])`, and partitions into chunks <= 160 KiB
(strictly under the repository's 200 KiB per-file limit).
"""

import csv
import os
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
OUT_DIR = ROOT / "support" / "uefi_guids" / "src" / "all_guids"
MAX_CHUNK_BYTES = 160_000

GUID_RE = re.compile(
    r"^([0-9A-Fa-f]{8})-([0-9A-Fa-f]{4})-([0-9A-Fa-f]{4})-([0-9A-Fa-f]{4})-([0-9A-Fa-f]{12})$"
)

# Canonical UEFI 2.11 / EDK2 / CorgOS GUIDs guaranteed present (preserving clean spec names).
EXTRA_GUIDS = {
    "05AD34BA-6F02-4214-952E-4DA0398E2BB9": "EfiDxeServicesTableGuid",
    "060CC026-4C0D-4DDA-8F41-595FEF00A502": "MemoryStatusCodeRecordGuid",
    "36122546-F7E7-4C8F-BD9B-EB8525B50C0B": "EfiConformanceProfilesTableGuid",
    "49152E77-1ADA-4764-B7A2-7AFEFED95E8B": "EfiDebugImageInfoTableGuid",
    "4C19049F-4137-4DD3-9C10-8B97A83FFDFA": "EfiMemoryTypeInformationGuid",
    "7739F24C-93D7-11D4-9A3A-0090273FC14D": "EfiHobListGuid",
    "7D4A6C21-91F8-4E0C-B23E-5A8D1F4C9031": "CorgosVendorGuid",
    "8868E871-E4F1-11D3-BC22-0080C73C8881": "EfiAcpi20TableGuid",
    "8BE4DF61-93CA-11D2-AA0D-00E098032B8C": "EfiGlobalVariableGuid",
    "B122A263-3661-4F68-9929-78F8B0D62180": "EfiSystemResourceTableGuid",
    "B1B621D5-F19C-41A5-830B-D9152C69AAE0": "EfiDtbTableGuid",
    "B4B56C1D-3F6C-4C2B-B217-C5B05A8D65F1": "EfiRtPropertiesTableGuid",
    "D719B2CB-3D3A-4596-A3BC-DAD00E67656F": "EfiImageSecurityDatabaseGuid",
    "DCFA911D-26EB-469F-A220-38B7DC461220": "EfiMemoryAttributesTableGuid",
    "EB9D2D30-2D88-11D3-9A16-0090273FC14D": "EfiAcpi10TableGuid",
    "EB9D2D31-2D88-11D3-9A16-0090273FC14D": "EfiSmbiosTableGuid",
    "EE4E5898-3914-4259-9D6E-DC7BD79403CF": "LzmaCustomDecompressGuid",
    "F2FD1544-9794-4A2C-992E-E5BBCF20E394": "EfiSmbios3TableGuid",
    "FC1BCDB0-7D31-49AA-936A-A4600D9DD083": "EfiCrc32GuidedSectionExtractionGuid",
    "EB66918A-7EEF-402A-842E-931D21C38AE9": "EfiRtPropertiesTableGuid",
}


def guid_sort_key(g: str):
    m = GUID_RE.match(g)
    assert m is not None, f"bad guid {g}"
    p1 = int(m.group(1), 16)
    p2 = int(m.group(2), 16)
    p3 = int(m.group(3), 16)
    tail = bytes.fromhex(m.group(4) + m.group(5))
    return (p1, p2, p3, tail)


def sanitize_name(name: str) -> str:
    cleaned = name.strip().replace("\\", "\\\\").replace('"', '\\"')
    # Keep printable ASCII without shouting/exclamations.
    cleaned = "".join(ch if 0x20 <= ord(ch) <= 0x7E and ch != "!" else " " for ch in cleaned)
    return " ".join(cleaned.split())


def main() -> int:
    csv_path = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else pathlib.Path("/tmp/uefitool_guids.csv")
    entries: dict[str, str] = {}
    if csv_path.exists():
        with csv_path.open("r", encoding="utf-8", errors="replace", newline="") as f:
            reader = csv.reader(f)
            for row in reader:
                if len(row) < 2:
                    continue
                g = row[0].strip().upper()
                name = sanitize_name(row[1])
                if GUID_RE.match(g) and name:
                    entries.setdefault(g, name)

    # Ensure UEFI 2.11 spec table GUIDs and CorgOS vendor GUID exist (overriding only if absent,
    # except CorgosVendorGuid and standard UEFI 2.11 names).
    for g, name in EXTRA_GUIDS.items():
        if g == "B4B56C1D-3F6C-4C2B-B217-C5B05A8D65F1":
            # Canonical EFI_RT_PROPERTIES_TABLE_GUID is EB66918A-7EEF-402A-842E-931D21C38AE9.
            continue
        entries.setdefault(g, name)
    entries["7D4A6C21-91F8-4E0C-B23E-5A8D1F4C9031"] = "CorgosVendorGuid"
    entries["B1B621D5-F19C-41A5-830B-D9152C69AAE0"] = "EfiDtbTableGuid"

    sorted_items = sorted(entries.items(), key=lambda kv: guid_sort_key(kv[0]))

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    for old in OUT_DIR.glob("chunk_*.irs"):
        old.unlink()

    chunks: list[list[tuple[str, str]]] = []
    cur: list[tuple[str, str]] = []
    cur_bytes = 4
    for g, name in sorted_items:
        line = f'UefiTableGuidName {{ guid: guid!("{g}"), name: "{name}" }},\n'
        line_bytes = len(line.encode("utf-8"))
        if cur and cur_bytes + line_bytes + 4 > MAX_CHUNK_BYTES:
            chunks.append(cur)
            cur = []
            cur_bytes = 4
        cur.append((g, name))
        cur_bytes += line_bytes
    if cur:
        chunks.append(cur)

    for idx, ch in enumerate(chunks):
        out = OUT_DIR / f"chunk_{idx}.irs"
        with out.open("w", encoding="utf-8", newline="\n") as f:
            f.write("&[\n")
            for g, name in ch:
                f.write(f'UefiTableGuidName {{ guid: guid!("{g}"), name: "{name}" }},\n')
            f.write("]\n")
        sz = out.stat().st_size
        assert sz < 200_000, f"{out} exceeded 200 KiB ({sz} bytes)"

    print(f"Wrote {len(sorted_items)} GUIDs across {len(chunks)} chunks in {OUT_DIR}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
