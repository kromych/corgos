"""Check the actual linked PIEs, including the program headers used at runtime."""

import struct
from pathlib import Path


def check_user_elf(path: Path, arch: str) -> None:
    data = path.read_bytes()
    kind, machine, _, entry, phoff, shoff = struct.unpack_from("<HHIQQQ", data, 16)
    phsz, phn, shsz, shn, names = struct.unpack_from("<5H", data, 54)
    if data[:6] != b"\x7fELF\x02\x01" or kind != 3 or machine != {"x86_64": 62, "aarch64": 183}[arch]:
        raise ValueError(f"{path}: expected {arch} ELF64 PIE")
    loads = []
    rela = None
    for i in range(phn):
        typ, flags, off, va, _, size, mem, align = struct.unpack_from("<II6Q", data, phoff + i * phsz)
        if typ == 1:
            if (flags not in (4, 5, 6) or va % 4096 or off % 4096 or size > mem
                    or off + size > len(data) or align > 2**21 or va % align != off % align):
                raise ValueError(f"{path}: invalid load segment {i}")
            if loads and va < loads[-1][1]:
                raise ValueError(f"{path}: overlapping load segments")
            loads.append((va, va + mem, flags))
        elif typ == 0x6F434F52:
            rela = data[off:off + size]
        elif typ == 3:
            raise ValueError(f"{path}: native program requires a dynamic linker")

    def permissions(start: int, size: int) -> int:
        for lo, hi, flags in loads:
            if lo <= start and start + size <= hi:
                return flags
        raise ValueError(f"{path}: unmapped span at {start:#x}")

    if rela is None or permissions(entry, 1) != 5:
        raise ValueError(f"{path}: missing native header or entry outside text")
    for addr, info, addend in struct.iter_unpack("<QQq", rela):
        if (info != (8 if machine == 62 else 1027) or addr % 8 or permissions(addr, 8) == 5
                or not 0 <= addend < 2**30):
            raise ValueError(f"{path}: unsupported relocation at {addr:#x}")

    # LLD marks GOT and dynamic input sections writable for relocation.
    # Their final PT_LOAD must be R-- since the loader fixes up private copies.
    strings = struct.unpack_from("<Q", data, shoff + names * shsz + 24)[0]
    for i in range(shn):
        at, _, flags, va, _, size = struct.unpack_from("<II4Q", data, shoff + i * shsz)
        if not flags & 2 or not size:
            continue
        start = strings + at
        name = data[start:data.index(0, start)]
        expect = 5 if name == b".text" else 6 if name in (b".data", b".bss") else 4
        if permissions(va, size) != expect:
            raise ValueError(f"{path}: wrong load permissions for {name!r}")
