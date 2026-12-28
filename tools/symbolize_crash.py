#!/usr/bin/env python3
"""Resolve CorgOS crash RVAs against private kernel maps saved at build time.

Usage: python3 tools/symbolize_crash.py crash.log path/to/kernel.syms [...]
"""

import argparse
import bisect
import re
from pathlib import Path


# ELF machine and BootInfo.arch for each target.
TARGETS = {"x-v3": ("62", "1"), "av84": ("183", "2"), "x-v2": ("62", "3")}
# Shared with image assembly. Keep in step with elf_posix::stack_symbols.
MAX_MAP_BYTES = 256 * 1024
MAX_MAP_ROWS = 4096


def load_map(path: Path):
    if path.stat().st_size > MAX_MAP_BYTES:
        raise ValueError(f"{path}: oversized map")
    header, *rows = path.read_text(encoding="ascii").splitlines()
    match = re.fullmatch(r"# corgos (\w+) (\d+) kernel 0 ((x-v[23]|av84)-[0-9a-f]{40})", header)
    if not match or not rows or len(rows) > MAX_MAP_ROWS:
        raise ValueError(f"{path}: invalid kernel map")
    git, machine, identity, target = match.groups()
    expected, arch = TARGETS[target]
    if machine != expected:
        raise ValueError(f"{path}: inconsistent CPU target")
    symbols = {}
    for line in rows:
        symbol = re.fullmatch(r"([0-9a-f]{1,8}) ([ -~]{1,64})", line)
        if not symbol:
            raise ValueError(f"{path}: malformed RVA or symbol")
        symbols.setdefault(int(symbol[1], 16), symbol[2])
    return (git, arch, identity), (sorted(symbols), symbols)


def resolve(table, pc: str, caller: bool) -> str:
    if not table:
        return "[unresolved]"
    rva = int(pc, 16)
    # Select the last byte of the call when it ended exactly at a boundary.
    probe = rva - int(caller and rva != 0)
    addresses, names = table
    index = bisect.bisect_right(addresses, probe) - 1
    if index < 0 or probe - addresses[index] > 64 * 1024:
        return "[unresolved]"
    start = addresses[index]
    return f"kernel!{names[start]}+{rva - start:#x}"


def symbolize(lines, maps):
    event = table = None
    for raw in lines:
        line = raw.strip()
        if line.startswith("=== CORGOS CRASH EVENT "):
            event = re.fullmatch(r"=== CORGOS CRASH EVENT seq=(\d+) .* arch=(\d+) .* git=(\w+) ===", line)
            table = None
        elif event and line.startswith("kernel_id="):
            seq, arch, git = event.groups()
            identity = line.removeprefix("kernel_id=")
            table = maps.get((git, arch, identity))
            yield f"seq={seq} " + (f"kernel_id={identity}" if table else "[no matching kernel map]")
        elif event and line.startswith(("fault_pc_rva=", "return_rvas: ")):
            caller = line.startswith("return_rvas:")
            for i, pc in enumerate(line.split(" " if caller else "=", 1)[1].split()[:16]):
                label = f"return #{i:02}" if caller else "fault"
                if pc == "out-of-image":
                    yield f"  {label} out-of-image"
                elif not re.fullmatch(r"0x[0-9a-f]{1,8}", pc):
                    yield f"  {label} [invalid RVA]"
                else:
                    yield f"  {label} {pc} {resolve(table, pc, caller)}"
        elif not line.startswith("daemon: "):
            # Do not treat arbitrary panic messages or console text as frames.
            event = table = None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("log", type=Path)
    parser.add_argument("maps", nargs="+", type=Path)
    args = parser.parse_args()
    try:
        maps = dict(load_map(path) for path in args.maps)
        with args.log.open(errors="replace") as report:
            for line in symbolize(report, maps):
                print(line)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
