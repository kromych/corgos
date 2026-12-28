#!/usr/bin/env python3
"""Boot sparse 32 GiB ext2 roots with the metadata load of Linux source trees.

Build first with python3 run.py --build-only -r -a aarch64. On an Apple
Silicon host, run python3 tools/test_fsck_large.py -a aarch64 --accel.
"""

import argparse
from pathlib import Path
import re
import subprocess
import tempfile

from test_corgit_guest_history import Console
from test_https8 import ROOT, guest
from mkext2 import BLOCK_SIZE, Ext2Builder


class SourceRoot(Ext2Builder):
    """Emit source trees directly, avoiding 400,000 host files."""

    def __init__(self, directory, trees):
        super().__init__(total_blocks=8_388_608, inodes_per_group=4096)
        self.directory = directory
        self.trees = trees

    def populate_dir(self, host_dir, ino, parent_ino):
        if host_dir != self.directory:
            return super().populate_dir(host_dir, ino, parent_ino)
        entries = []
        for n in range(10_600 * self.trees):
            directory = self.alloc_inode()
            files = []
            for i in range(9):
                node = self.alloc_inode()
                # Break directory runs with real file data. Mix short and long
                # runs so the scan must stop and restart at a file block.
                if i == 0 and n % (4 if self.trees == 1 else 16) == 0:
                    block = self.alloc_block()
                    self.write_block(block, b"x")
                    self.write_inode(node, 0o100644, 1, 1, 8, [block])
                else:
                    self.write_inode(node, 0o100644, 0, 1, 0, [])
                files.append((node, 1, f"source-file-{i}.c"))
            self.write_dir_entries(directory, ino, files)
            entries.append((directory, 2, f"directory-{n}"))
        self.write_dir_entries(ino, parent_ino, entries)


def exercise(arch, accel, trees, work):
    (work / "ca.pem").touch()
    cmd = guest(arch, accel, work)
    for i in reversed(range(len(cmd) - 1)):
        if cmd[i] == "-netdev" or (cmd[i] == "-device" and ",netdev=" in cmd[i + 1]):
            del cmd[i:i + 2]
    root = work / "target" / f"rootfs-{arch}"
    (root / "etc/rc.sh").write_text("true\n")
    directory = root / "worktrees"
    directory.mkdir()
    image = SourceRoot(directory, trees)
    image.populate_dir(root, 2, 2)
    disk = work / f"disk-{arch}.img"
    image.finalize(disk)
    # A 32 GiB volume needs two descriptor pages. Check both the primary
    # copy and a backup before the guest updates its allocation counts.
    assert image.gdt_blocks == 2
    with disk.open("rb") as f:
        f.seek(BLOCK_SIZE)
        primary = f.read(2 * BLOCK_SIZE)
        f.seek((image.blocks_per_group + 1) * BLOCK_SIZE)
        assert f.read(2 * BLOCK_SIZE) == primary
        last = image.g_meta[-1]["block_bitmap"]
        assert int.from_bytes(primary[-32:-28], "little") == last
    expected = image.total_inodes - image.free_inodes - 9  # Root counts, other reserved inodes do not.
    del image
    with subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as proc:
        try:
            console = Console(proc)
            console.expect(b"tty1 login: ", 150)
            console.command("root", b"Password: ")
            console.command("corgos", b"corgos:/# ")
            report = b"\n".join(console.command("cat /proc/e2fsck", b"corgos:/# ")).decode()
            print(f"{trees} source trees, {expected} inodes\n{report}", flush=True)
            memory = console.command("free -v", b"corgos:/# ")
            assert any(b"conservation_delta=0 category_delta=0" in row for row in memory)
            for row in memory:
                if b"FreeTotal:" in row or b"conservation_delta" in row:
                    print(row.decode(), flush=True)
            if trees <= 3:
                assert f"status=clean errors=0 warnings=0 inodes={expected} " in report
                assert int(re.search(r"reads=(\d+)", report)[1]) > 16_384 or trees == 1
            else:
                assert "status=incomplete errors=0 warnings=1" in report
                assert f"allocated inodes {expected - 1} exceed scan limit 393216" in report
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("-a", "--arch", choices=("aarch64", "x86_64"), default="x86_64")
    parser.add_argument("--accel", action="store_true")
    parser.add_argument("--trees", nargs="+", type=int, choices=(1, 3, 4), default=(1, 3, 4))
    args = parser.parse_args()
    for trees in args.trees:
        with tempfile.TemporaryDirectory(dir=ROOT / "target") as work:
            exercise(args.arch, args.accel, trees, Path(work))


if __name__ == "__main__":
    main()
