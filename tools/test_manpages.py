#!/usr/bin/env python3
"""Verify every inbox CorgOS program has a valid manual page under data/man/."""

from __future__ import annotations

import re
import sys
from pathlib import Path

if __package__:
    from .gen_manpages import PAGES, render_page
else:
    from gen_manpages import PAGES, render_page

ROOT = Path(__file__).resolve().parent.parent
MAN_DIR = ROOT / "data" / "man"
SECTIONS = ("1", "5", "8")


def parse_run_py_apps() -> list[str]:
    text = (ROOT / "run.py").read_text(encoding="utf-8")
    m = re.search(r"APPS\s*=\s*\[(.*?)\]", text, re.S)
    if not m:
        raise RuntimeError("Could not locate APPS list in run.py")
    return re.findall(r'"([^"]+)"', m.group(1))


def parse_cargo_app_bins() -> list[str]:
    text = (ROOT / "corgos" / "user" / "apps" / "Cargo.toml").read_text(encoding="utf-8")
    explicit = set(re.findall(r'(?m)^\[\[bin\]\]\s*\nname\s*=\s*"([^"]+)"', text))
    src_bins = {p.stem for p in (ROOT / "corgos" / "user" / "apps" / "src" / "bin").glob("*.rs")}
    return sorted(explicit | src_bins)


def find_man_page(name: str) -> Path | None:
    for sec in SECTIONS:
        p = MAN_DIR / f"man{sec}" / f"{name}.{sec}"
        if p.is_file():
            return p
    return None


def main() -> int:
    apps = parse_run_py_apps()
    cargo_bins = parse_cargo_app_bins()
    errors: list[str] = []

    if not apps:
        errors.append("APPS list in run.py is empty")

    all_inbox = sorted(set(apps) | set(cargo_bins))
    for name in sorted(set(apps) - set(cargo_bins)):
        errors.append(f"run.py APPS entry `{name}` has no [[bin]] target in corgos/user/apps/Cargo.toml")

    for name in all_inbox:
        page = find_man_page(name)
        if page is None:
            errors.append(f"Inbox program `{name}` is missing a manual page under data/man/man{{1,5,8}}/")
            continue
        content = page.read_text(encoding="utf-8", errors="replace")
        for heading in ("NAME", "SYNOPSIS", "DESCRIPTION"):
            if f"\n{heading}\n" not in content:
                errors.append(f"{page.relative_to(ROOT)}: missing required `{heading}` section")
        if f"    {name} - " not in content:
            errors.append(f"{page.relative_to(ROOT)}: NAME line missing `    {name} - ...` summary")

    # Compare in memory. Running the generator here would hide stale installed pages.
    gen_names = set()
    for spec in PAGES:
        sec, name = spec[:2]
        gen_names.add(name)
        path = MAN_DIR / f"man{sec}" / f"{name}.{sec}"
        if not path.is_file() or path.read_text(encoding="utf-8") != render_page(*spec):
            errors.append(f"{path.relative_to(ROOT)} is missing or stale. Run python3 tools/gen_manpages.py")
    for name in all_inbox:
        if name not in gen_names:
            errors.append(f"Inbox program `{name}` missing from tools/gen_manpages.py PAGES")

    if errors:
        print("[FAIL] Manual page coverage check failed:", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    print(
        f"[PASS] Verified manual page coverage for all {len(all_inbox)}/{len(all_inbox)} "
        f"inbox programs (run.py APPS={len(apps)}, Cargo bins={len(cargo_bins)})."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
