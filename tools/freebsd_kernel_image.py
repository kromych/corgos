"""Prepare a disposable CorgOS disk containing an unmodified FreeBSD release.

The FreeBSD distribution is larger than an in-memory jail import. Copy its
members directly into ext2. No archive path is created or followed on the host.
"""
from __future__ import annotations

from collections import defaultdict
import hashlib
from pathlib import Path
import tarfile
import tempfile
import urllib.request

from test_freebsd_jails import release
from test_jails import run

# FreeBSD 14.4-RELEASE amd64 MANIFEST. Both architectures use the same sources.
SRC_URL = "https://download.freebsd.org/releases/amd64/amd64/14.4-RELEASE/src.txz"
SRC_HASH = "1b337069331dbf0791dc43129900377da256ba1ec0ef94e0d3f6e6232de84fe2"
SRC_LIMIT = 320 * 1024 * 1024
BLOCK = run.mkext2.BLOCK_SIZE


def verify_source(path: Path) -> None:
    digest = hashlib.sha256()
    if path.stat().st_size > SRC_LIMIT:
        raise ValueError(f"oversized archive {path}")
    with path.open("rb") as f:
        while chunk := f.read(1 << 20):
            digest.update(chunk)
    if digest.hexdigest() != SRC_HASH:
        raise ValueError(f"wrong FreeBSD source digest for {path}")


def archives(arch: str, cache: Path, fetch: bool) -> tuple[Path, Path]:
    base = release(arch, cache, fetch)
    src = cache / "src.txz"
    if src.exists():
        verify_source(src)
    else:
        if not fetch:
            raise FileNotFoundError(f"Use --fetch to populate {src}")
        print("Fetching", SRC_URL, flush=True)
        with tempfile.TemporaryDirectory(dir=cache) as folder:
            part = Path(folder) / src.name
            with urllib.request.urlopen(SRC_URL, timeout=180) as response, part.open("wb") as f:
                while chunk := response.read(1 << 20):
                    if f.tell() + len(chunk) > SRC_LIMIT:
                        raise ValueError("oversized source response")
                    f.write(chunk)
            verify_source(part)
            part.replace(src)
    return base, src


def normalize(path: str) -> str:
    path = path.removeprefix("./").rstrip("/")
    if path.startswith("/") or ".." in path.split("/"):
        raise ValueError(f"invalid guest member {path!r}")
    return "" if path == "." else path


class _ExistingDisk:
    """Let Ext2Builder.finalize write superblocks and inode tables over streamed data."""

    def __init__(self, path: Path):
        self.path = path

    def open(self, mode):
        if mode != "wb":
            raise ValueError(f"unexpected ext2 output mode {mode}")
        return self.path.open("r+b")


class ReleaseDisk(run.mkext2.Ext2Builder):
    """Stream file data to disk, holding only the ext2 metadata in memory."""

    def __init__(self, jail: Path, inputs: tuple[Path, Path]):
        super().__init__(total_blocks=8 * 1024**3 // BLOCK, inodes_per_group=8192)
        self.jail = jail
        self.inputs = inputs
        self.output = None
        self.logical_bytes = 0

    def write_block(self, bno, data):
        if self.output is None:
            super().write_block(bno, data)
        else:
            self.output.seek(bno * BLOCK)
            self.output.write(data)

    def populate_dir(self, host_dir, ino, parent_ino):
        if host_dir != self.jail:
            return super().populate_dir(host_dir, ino, parent_ino)

        inodes = {"": ino}
        directories = {"": 0o755}
        children = defaultdict(list)
        files = {}
        links = defaultdict(lambda: 1)

        for archive in self.inputs:
            print("Packing", archive, flush=True)
            pending = []
            with tarfile.open(archive, "r|xz") as tf:
                for member in tf:
                    name = normalize(member.name)
                    parent, _, leaf = name.rpartition("/")
                    if member.islnk():
                        pending.append((parent, leaf, normalize(member.linkname)))
                        continue
                    if name in inodes:
                        # The base archive already has an empty /usr/src directory.
                        if member.isdir() and name in directories:
                            continue
                        raise ValueError(f"duplicate release member {name}")
                    index = inodes[name] = self.alloc_inode()
                    mode = member.mode & 0o777
                    if member.isdir():
                        directories[name] = mode
                        children[parent].append((index, 2, leaf))
                        continue
                    if member.issym():
                        data = member.linkname.encode()
                        children[parent].append((index, 7, leaf))
                        mode |= 0o120000
                        if len(data) <= 60:
                            self.write_inode(index, mode, len(data), 1, 0, [], inline_bytes=data)
                            continue
                    elif member.isfile():
                        data = tf.extractfile(member).read()
                        children[parent].append((index, 1, leaf))
                        mode |= 0o100000
                        self.logical_bytes += len(data)
                    else:
                        raise ValueError(f"unsupported release member {name}")
                    direct, indirect, double, blocks = self.write_file_data(data)
                    files[index] = (mode, len(data), blocks, direct, indirect, double)
            for parent, leaf, target in pending:
                index = inodes[target]
                links[index] += 1
                children[parent].append((index, 1, leaf))

        for index, (mode, size, blocks, direct, indirect, double) in files.items():
            self.write_inode(index, mode, size, links.get(index, 1), blocks, direct, indirect, double)
        for path, mode in directories.items():
            parent = inodes[path.rpartition("/")[0]] if path else parent_ino
            self.write_dir_entries(inodes[path], parent, children[path], mode)
        print(f"Prepared {len(inodes)} guest inodes, {self.logical_bytes} file bytes", flush=True)

    def build(self, root: Path, disk: Path) -> int:
        self.jail.mkdir(parents=True)
        with disk.open("wb") as self.output:
            self.populate_dir(root, 2, 2)
        self.output = None
        self.finalize(_ExistingDisk(disk))
        return self.logical_bytes
