#!/usr/bin/env python3
"""Compare verified Corgit batch reads with Git in the same packed repository."""
import argparse
import hashlib
import os
from pathlib import Path
import statistics
import subprocess
import sys
import tempfile
import time

from test_corgit_history import ENV, TARGET, git


def measure(source, binary, ids, verify):
    ids.seek(0)
    digest = hashlib.sha256()
    size = 0
    start = time.monotonic()
    with subprocess.Popen([binary, "cat-file", "--batch", "--buffer"],
                          cwd=source, env=ENV, stdin=ids,
                          stdout=subprocess.PIPE if verify else subprocess.DEVNULL) as child:
        if verify:
            while block := child.stdout.read(256 * 1024):
                digest.update(block)
                size += len(block)
        _, status, usage = os.wait4(child.pid, 0)
        child.returncode = os.waitstatus_to_exitcode(status)
        elapsed = time.monotonic() - start
        if child.returncode:
            raise RuntimeError(f"{binary} exited {child.returncode}")
    if verify:
        return size, digest.hexdigest()
    rss = usage.ru_maxrss / (2**20 if sys.platform == "darwin" else 1024)
    print(f"{Path(binary).name}  wall {elapsed:.3f}s  user {usage.ru_utime:.3f}s  "
          f"system {usage.ru_stime:.3f}s  peak RSS {rss:.1f} MiB", flush=True)
    return elapsed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True, type=Path)
    parser.add_argument("--corgit", type=Path, default=TARGET / "release" / "corgit")
    parser.add_argument("--runs", type=int, default=3)
    args = parser.parse_args()
    if args.runs <= 0:
        parser.error("--runs must be positive")
    source = args.source.resolve(strict=True)
    commands = [args.corgit.resolve(strict=True), "git"]
    commit = git(source, "rev-parse", "--verify", "HEAD^{commit}").strip().decode()
    with tempfile.TemporaryFile() as ids:
        # Include symlinks and duplicate blobs in tree order, skip gitlinks.
        paths = 0
        for entry in git(source, "ls-tree", "-rz", commit).split(b"\0"):
            if entry:
                _, kind, oid = entry.partition(b"\t")[0].split()
                if kind == b"blob":
                    ids.write(oid + b"\n")
                    paths += 1
        if not paths:
            raise RuntimeError("no blobs at HEAD")
        print(f"{commit}, {paths:,} paths", flush=True)
        expected, actual = [measure(source, cmd, ids, True) for cmd in reversed(commands)]
        if expected != actual:
            raise RuntimeError(f"batch output differs, Git {expected}, Corgit {actual}")
        print(f"Matched {expected[0]:,} bytes, sha256 {expected[1]}", flush=True)
        times = {cmd: [] for cmd in commands}
        for _ in range(args.runs):
            for cmd in commands:
                times[cmd].append(measure(source, cmd, ids, False))
            commands.reverse()
        for cmd, elapsed in times.items():
            print(f"{Path(cmd).name} median {statistics.median(elapsed):.3f}s")


if __name__ == "__main__":
    main()
