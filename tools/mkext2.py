#!/usr/bin/env python3
"""Multi-block-group sparse ext2 (4 KiB blocks, rev 1) disk image generator.

Supports disk sizes up to 64 GiB (512 block groups x 128 MiB/group, up to
4,194,304 inodes), direct, single-indirect, and double-indirect block pointers,
symlinks, and sparse output files.

Known limitations:
- Does not implement ext3/ext4 journaling, extents, triple-indirect blocks, or
  extended attributes.
"""

from __future__ import annotations

import os
import struct
import sys
from pathlib import Path

BLOCK_SIZE = 4096
INODE_SIZE = 128
EXT2_MAGIC = 0xEF53
EXT2_FEATURE_INCOMPAT_FILETYPE = 0x0002
EXT2_FEATURE_RO_COMPAT_SPARSE_SUPER = 0x0001
MAX_BLOCKS_PER_GROUP = 32768  # 4096 * 8 = 128 MiB per block group


def _group_has_super(g: int) -> bool:
    """Return True if block group `g` carries a superblock + GDT under SPARSE_SUPER."""
    if g <= 1:
        return True
    for base in (3, 5, 7):
        p = base
        while p < g:
            p *= base
        if p == g:
            return True
    return False


class Ext2Builder:
    def __init__(self, total_blocks: int = 8192, inodes_per_group: int = 4096) -> None:
        if not 0 < total_blocks <= 512 * MAX_BLOCKS_PER_GROUP:
            raise ValueError("ext2 image size must be positive and at most 64 GiB")
        self.total_blocks = total_blocks
        self.blocks_per_group = min(total_blocks, MAX_BLOCKS_PER_GROUP)
        self.num_groups = (total_blocks + self.blocks_per_group - 1) // self.blocks_per_group
        self.gdt_blocks = (self.num_groups * 32 + BLOCK_SIZE - 1) // BLOCK_SIZE
        self.inodes_per_group = min(inodes_per_group, BLOCK_SIZE * 8)
        self.total_inodes = self.num_groups * self.inodes_per_group
        self.inode_table_blocks = (self.inodes_per_group * INODE_SIZE + BLOCK_SIZE - 1) // BLOCK_SIZE

        # Sparse dirty-block map so only written blocks consume RAM and disk writes.
        self.blocks: dict[int, bytearray] = {}
        self.block_bms: list[bytearray] = [bytearray(BLOCK_SIZE) for _ in range(self.num_groups)]
        self.inode_bms: list[bytearray] = [bytearray(BLOCK_SIZE) for _ in range(self.num_groups)]
        self.g_meta: list[dict[str, int]] = []
        self.free_blocks = 0
        self.free_inodes = 0

        for g in range(self.num_groups):
            g_base = g * self.blocks_per_group
            g_len = min(self.blocks_per_group, total_blocks - g_base)
            # Groups carrying a superblock under SPARSE_SUPER (0, 1, 3^k, 5^k, 7^k)
            # reserve the superblock and every page of the descriptor table.
            meta_start = g_base + (1 + self.gdt_blocks if _group_has_super(g) else 0)
            bm_blk = meta_start
            im_blk = meta_start + 1
            it_blk = meta_start + 2
            first_data = it_blk + self.inode_table_blocks
            if first_data > g_base + g_len:
                raise RuntimeError(f"Block group {g} too small for inode table")

            info = {
                "base": g_base,
                "len": g_len,
                "block_bitmap": bm_blk,
                "inode_bitmap": im_blk,
                "inode_table": it_blk,
                "first_data": first_data,
                "next_free_blk": first_data,
                "next_free_ino": 11 if g == 0 else 1,
                "free_blocks": g_len,
                "free_inodes": self.inodes_per_group,
                "used_dirs": 0,
            }
            self.g_meta.append(info)
            self.free_blocks += g_len
            self.free_inodes += self.inodes_per_group

            for b in range(g_base, first_data):
                self._mark_block(g, b - g_base)
            # Mark trailing padding bits past g_len / inodes_per_group as 1 per ext2/ext4 spec.
            for bit in range(g_len, MAX_BLOCKS_PER_GROUP):
                self.block_bms[g][bit // 8] |= 1 << (bit % 8)
            for bit in range(self.inodes_per_group, BLOCK_SIZE * 8):
                self.inode_bms[g][bit // 8] |= 1 << (bit % 8)
            if g == 0:
                for ino in range(1, 11):
                    self._mark_inode(0, ino - 1)

        self.alloc_blk_group = 0
        self.alloc_ino_group = 0

    def _mark_block(self, g: int, local_bit: int) -> None:
        self.block_bms[g][local_bit // 8] |= 1 << (local_bit % 8)
        self.g_meta[g]["free_blocks"] -= 1
        self.free_blocks -= 1

    def _mark_inode(self, g: int, local_idx: int) -> None:
        self.inode_bms[g][local_idx // 8] |= 1 << (local_idx % 8)
        self.g_meta[g]["free_inodes"] -= 1
        self.free_inodes -= 1

    def alloc_block(self) -> int:
        while self.alloc_blk_group < self.num_groups:
            g = self.alloc_blk_group
            info = self.g_meta[g]
            if info["next_free_blk"] < info["base"] + info["len"]:
                b = info["next_free_blk"]
                info["next_free_blk"] += 1
                self._mark_block(g, b - info["base"])
                return b
            self.alloc_blk_group += 1
        raise RuntimeError("ext2 image out of data blocks")

    def alloc_inode(self) -> int:
        while self.alloc_ino_group < self.num_groups:
            g = self.alloc_ino_group
            info = self.g_meta[g]
            if info["next_free_ino"] <= self.inodes_per_group:
                local_1 = info["next_free_ino"]
                info["next_free_ino"] += 1
                self._mark_inode(g, local_1 - 1)
                return g * self.inodes_per_group + local_1
            self.alloc_ino_group += 1
        raise RuntimeError("ext2 image out of inodes")

    def _get_block(self, bno: int) -> bytearray:
        blk = self.blocks.get(bno)
        if blk is None:
            blk = bytearray(BLOCK_SIZE)
            self.blocks[bno] = blk
        return blk

    def write_block(self, bno: int, data: bytes | bytearray) -> None:
        assert len(data) <= BLOCK_SIZE
        blk = self._get_block(bno)
        blk[: len(data)] = data

    def write_inode(
        self,
        ino: int,
        mode: int,
        size: int,
        links: int,
        blocks_512: int,
        direct: list[int],
        indirect: int = 0,
        double_indirect: int = 0,
        inline_bytes: bytes | None = None,
    ) -> None:
        raw = bytearray(INODE_SIZE)
        struct.pack_into("<HHI", raw, 0, mode & 0xFFFF, 0, size & 0xFFFFFFFF)
        struct.pack_into("<HI", raw, 26, links & 0xFFFF, blocks_512)
        if inline_bytes is not None:
            raw[40 : 40 + len(inline_bytes)] = inline_bytes
        else:
            for i in range(12):
                blk = direct[i] if i < len(direct) else 0
                struct.pack_into("<I", raw, 40 + i * 4, blk)
            struct.pack_into("<II", raw, 88, indirect, double_indirect)

        idx = ino - 1
        g = idx // self.inodes_per_group
        local_idx = idx % self.inodes_per_group
        byte_off = local_idx * INODE_SIZE
        blk_no = self.g_meta[g]["inode_table"] + byte_off // BLOCK_SIZE
        in_blk = byte_off % BLOCK_SIZE
        blk = self._get_block(blk_no)
        blk[in_blk : in_blk + INODE_SIZE] = raw

    def write_file_data(self, data: bytes) -> tuple[list[int], int, int, int]:
        num_blks = (len(data) + BLOCK_SIZE - 1) // BLOCK_SIZE
        direct: list[int] = []
        indirect_blks: list[int] = []
        dind_blks: list[int] = []
        ptrs_per_blk = BLOCK_SIZE // 4

        for i in range(num_blks):
            chunk = data[i * BLOCK_SIZE : (i + 1) * BLOCK_SIZE]
            b = self.alloc_block()
            self.write_block(b, chunk)
            if i < 12:
                direct.append(b)
            elif i < 12 + ptrs_per_blk:
                indirect_blks.append(b)
            else:
                dind_blks.append(b)

        total_alloc_blks = num_blks
        indirect_bno = 0
        if indirect_blks:
            indirect_bno = self.alloc_block()
            total_alloc_blks += 1
            ind_buf = bytearray(BLOCK_SIZE)
            for idx, b in enumerate(indirect_blks):
                struct.pack_into("<I", ind_buf, idx * 4, b)
            self.write_block(indirect_bno, ind_buf)

        double_indirect_bno = 0
        if dind_blks:
            double_indirect_bno = self.alloc_block()
            total_alloc_blks += 1
            l1_buf = bytearray(BLOCK_SIZE)
            for l1_i in range(0, len(dind_blks), ptrs_per_blk):
                sub = dind_blks[l1_i : l1_i + ptrs_per_blk]
                l2_bno = self.alloc_block()
                total_alloc_blks += 1
                l2_buf = bytearray(BLOCK_SIZE)
                for l2_i, b in enumerate(sub):
                    struct.pack_into("<I", l2_buf, l2_i * 4, b)
                self.write_block(l2_bno, l2_buf)
                struct.pack_into("<I", l1_buf, (l1_i // ptrs_per_blk) * 4, l2_bno)
            self.write_block(double_indirect_bno, l1_buf)

        return direct, indirect_bno, double_indirect_bno, total_alloc_blks * (BLOCK_SIZE // 512)

    def write_dir_entries(
        self,
        ino: int,
        parent_ino: int,
        entries: list[tuple[int, int, str]],
        dir_mode: int = 0o755,
    ) -> None:
        all_entries = [(ino, 2, "."), (parent_ino, 2, "..")] + entries
        blocks: list[int] = []
        cur = bytearray(BLOCK_SIZE)
        off = 0
        last_off = -1

        for child_ino, ftype, name in all_entries:
            nb = name.encode("utf-8")
            rec_len = (8 + len(nb) + 3) & ~3
            if off + rec_len > BLOCK_SIZE:
                if last_off >= 0:
                    struct.pack_into("<H", cur, last_off + 4, BLOCK_SIZE - last_off)
                b = self.alloc_block()
                self.write_block(b, cur)
                blocks.append(b)
                cur = bytearray(BLOCK_SIZE)
                off = 0
                last_off = -1

            struct.pack_into("<IHBB", cur, off, child_ino, rec_len, len(nb), ftype)
            cur[off + 8 : off + 8 + len(nb)] = nb
            last_off = off
            off += rec_len

        if last_off >= 0:
            struct.pack_into("<H", cur, last_off + 4, BLOCK_SIZE - last_off)
            b = self.alloc_block()
            self.write_block(b, cur)
            blocks.append(b)

        g = (ino - 1) // self.inodes_per_group
        self.g_meta[g]["used_dirs"] += 1
        direct = blocks[:12]
        indirect_bno = 0
        extra_blks = 0
        if len(blocks) > 12:
            indirect_bno = self.alloc_block()
            extra_blks = 1
            ind_buf = bytearray(BLOCK_SIZE)
            for idx, b in enumerate(blocks[12:]):
                struct.pack_into("<I", ind_buf, idx * 4, b)
            self.write_block(indirect_bno, ind_buf)

        self.write_inode(
            ino=ino,
            mode=0o040000 | (dir_mode & 0o7777),
            size=len(blocks) * BLOCK_SIZE,
            links=2 + sum(1 for _, ft, _ in entries if ft == 2),
            blocks_512=(len(blocks) + extra_blks) * (BLOCK_SIZE // 512),
            direct=direct,
            indirect=indirect_bno,
        )

    def populate_dir(self, host_dir: Path, ino: int, parent_ino: int) -> None:
        entries: list[tuple[int, int, str]] = []
        for item in sorted(host_dir.iterdir(), key=lambda p: p.name):
            if item.is_symlink():
                c_ino = self.alloc_inode()
                target = os.readlink(item).encode("utf-8")
                if len(target) <= 60:
                    self.write_inode(c_ino, 0o120777, len(target), 1, 0, [], inline_bytes=target)
                else:
                    direct, ind, dind, blks_512 = self.write_file_data(target)
                    self.write_inode(c_ino, 0o120777, len(target), 1, blks_512, direct, ind, dind)
                entries.append((c_ino, 7, item.name))
            elif item.is_dir():
                c_ino = self.alloc_inode()
                self.populate_dir(item, c_ino, ino)
                entries.append((c_ino, 2, item.name))
            elif item.is_file():
                c_ino = self.alloc_inode()
                data = item.read_bytes()
                direct, ind, dind, blks_512 = self.write_file_data(data)
                perm = item.stat().st_mode & 0o7777
                mode = 0o100000 | (perm if perm != 0 else 0o644)
                self.write_inode(c_ino, mode, len(data), 1, blks_512, direct, ind, dind)
                entries.append((c_ino, 1, item.name))
        dir_perm = host_dir.stat().st_mode & 0o7777
        self.write_dir_entries(ino, parent_ino, entries, dir_mode=dir_perm or 0o755)

    def finalize(self, out_path: Path) -> None:
        for g in range(self.num_groups):
            self.write_block(self.g_meta[g]["block_bitmap"], self.block_bms[g])
            self.write_block(self.g_meta[g]["inode_bitmap"], self.inode_bms[g])

        # Write Superblock at byte offset 1024 in block 0.
        sb = bytearray(1024)
        struct.pack_into("<I", sb, 0, self.total_inodes)
        struct.pack_into("<I", sb, 4, self.total_blocks)
        struct.pack_into("<I", sb, 8, 0)
        struct.pack_into("<I", sb, 12, self.free_blocks)
        struct.pack_into("<I", sb, 16, self.free_inodes)
        struct.pack_into("<I", sb, 20, 0)
        struct.pack_into("<I", sb, 24, 2)  # 4 KiB blocks
        struct.pack_into("<I", sb, 28, 2)
        struct.pack_into("<I", sb, 32, self.blocks_per_group)
        struct.pack_into("<I", sb, 36, self.blocks_per_group)
        struct.pack_into("<I", sb, 40, self.inodes_per_group)
        struct.pack_into("<H", sb, 54, 0xFFFF)  # s_max_mnt_count = -1
        struct.pack_into("<H", sb, 56, EXT2_MAGIC)
        struct.pack_into("<H", sb, 58, 1)  # EXT2_VALID_FS
        struct.pack_into("<H", sb, 60, 1)  # EXT2_ERRORS_CONTINUE
        struct.pack_into("<I", sb, 76, 1)  # EXT2_DYNAMIC_REV
        struct.pack_into("<I", sb, 84, 11)  # s_first_ino
        struct.pack_into("<H", sb, 88, INODE_SIZE)
        struct.pack_into("<H", sb, 90, 0)  # s_block_group_nr
        struct.pack_into("<I", sb, 92, 0)  # s_feature_compat
        struct.pack_into("<I", sb, 96, EXT2_FEATURE_INCOMPAT_FILETYPE)
        struct.pack_into("<I", sb, 100, EXT2_FEATURE_RO_COMPAT_SPARSE_SUPER)
        sb[104:120] = b"CORGOS-EXT2-ROOT"
        sb[120:126] = b"CORGOS"
        blk0 = self._get_block(0)
        blk0[1024:2048] = sb

        # The primary descriptor table starts at block 1.
        bg = bytearray(BLOCK_SIZE * self.gdt_blocks)
        for g, info in enumerate(self.g_meta):
            off = g * 32
            struct.pack_into(
                "<IIIHHH",
                bg,
                off,
                info["block_bitmap"],
                info["inode_bitmap"],
                info["inode_table"],
                info["free_blocks"] & 0xFFFF,
                info["free_inodes"] & 0xFFFF,
                info["used_dirs"] & 0xFFFF,
            )
        for page in range(self.gdt_blocks):
            self.write_block(1 + page, bg[page * BLOCK_SIZE:(page + 1) * BLOCK_SIZE])

        # Write backup Superblock + GDT in every secondary SPARSE_SUPER group (1, 3, 5, 7, 9, ...).
        for g in range(1, self.num_groups):
            if _group_has_super(g):
                g_base = self.g_meta[g]["base"]
                sb_copy = bytearray(sb)
                struct.pack_into("<H", sb_copy, 90, g & 0xFFFF)
                self.write_block(g_base, sb_copy)
                for page in range(self.gdt_blocks):
                    self.write_block(g_base + 1 + page, self.blocks[1 + page])

        # Write sparse ext2 disk image.
        total_size = self.total_blocks * BLOCK_SIZE
        with out_path.open("wb") as f:
            f.truncate(total_size)
            for bno in sorted(self.blocks.keys()):
                f.seek(bno * BLOCK_SIZE)
                f.write(self.blocks[bno])


def build_ext2_image(src_dir: Path, out_img: Path, size_mib: int = 32) -> None:
    total_blocks = (size_mib * 1024 * 1024) // BLOCK_SIZE
    inodes_per_group = 8192 if size_mib >= 256 else 1024
    builder = Ext2Builder(total_blocks=total_blocks, inodes_per_group=inodes_per_group)
    builder.populate_dir(src_dir, ino=2, parent_ino=2)
    builder.finalize(out_img)


if __name__ == "__main__":
    if len(sys.argv) < 3:
        print(f"Usage: {sys.argv[0]} <src_dir> <out_ext2.img> [size_mib]", file=sys.stderr)
        sys.exit(1)
    sz = int(sys.argv[3]) if len(sys.argv) > 3 else 32
    build_ext2_image(Path(sys.argv[1]), Path(sys.argv[2]), size_mib=sz)
    print(f"Created {sz} MiB ext2 image {sys.argv[2]} from {sys.argv[1]}")
