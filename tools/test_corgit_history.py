#!/usr/bin/env python3
r"""Benchmark two host Corgit packed clones and a round trip to another commit.

Use a trusted, idle SHA-1 repository with all objects packed, HEAD on a branch
and a tag pointing to a different commit. No source checkout is required.
The temporary directory must support case-sensitive names and symbolic links.
Allow space for two copies of the packs and indexes plus both worktrees and
the files staged during switches (at least 24 GiB free for current Linux).
Only the Corgit operations are timed. Git verification runs between phases.

Example command
  python3 tools/test_corgit_history.py --source ../linux --tag v6.12 \
      --corgit target/release/corgit
"""
import argparse
from contextlib import ExitStack
import hashlib
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import time


TARGET = Path(__file__).resolve().parents[1] / "target"
# Do not inherit remotes, alternate object directories, filters or Git overrides.
ENV = dict(PATH=os.environ["PATH"], LC_ALL="C", GIT_CONFIG_NOSYSTEM="1",
           GIT_CONFIG_GLOBAL=os.devnull, GIT_ATTR_NOSYSTEM="1", GIT_OPTIONAL_LOCKS="0",
           GIT_ALLOW_PROTOCOL="", GIT_NO_LAZY_FETCH="1", GIT_NO_REPLACE_OBJECTS="1",
           GIT_TERMINAL_PROMPT="0")


def run(command, cwd, timeout):
    result = subprocess.run(command, cwd=cwd, env=ENV, stdin=subprocess.DEVNULL,
                            capture_output=True, timeout=timeout)
    if result.returncode:
        details = (result.stderr or result.stdout)[-2000:].decode(errors="replace")
        raise RuntimeError(f"{cwd}: {command} exited {result.returncode}\n{details}")
    return result.stdout


def git(repo, *args):
    return run(["git", "-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false",
                "-c", "maintenance.auto=false", *args], repo, 1800)


def refs(repo, *prefixes):
    return git(repo, "for-each-ref", "--sort=refname", "--format=%(objectname) %(refname)",
               *prefixes)


def inventory(repo):
    metadata = repo / ".git" if (repo / ".git").is_dir() else repo
    if not (metadata / "HEAD").is_file() or not (metadata / "objects").is_dir():
        raise RuntimeError(f"{repo} must be a repository root or bare repository")
    for path in ("shallow", "commondir", "objects/info/alternates", "objects/info/http-alternates"):
        if os.path.lexists(metadata / path):
            raise RuntimeError(f"{repo} contains {path}")
    packs = metadata / "objects/pack"
    if any(packs.glob("*.promisor")):
        raise RuntimeError(f"{repo} is a partial clone")
    counts = dict(line.split(b": ", 1) for line in git(repo, "count-objects", "-v").splitlines())
    if int(counts[b"count"]) or not int(counts[b"in-pack"]):
        raise RuntimeError(f"{repo} needs a fully packed, nonempty object store")
    files = {p.name: p for p in packs.iterdir() if p.suffix in (".pack", ".idx")}
    return int(counts[b"in-pack"]), files


def check_objects(repo, expected):
    source_count, source_files = expected
    count, files = inventory(repo)
    if count != source_count or files.keys() != source_files.keys():
        raise RuntimeError(f"{repo} packed object count or pack names differ")
    print(f"{repo.name} comparing packs and indexes, then checking connectivity", flush=True)
    for name, path in files.items():
        info = path.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                or path.samefile(source_files[name])):
            raise RuntimeError(f"expected an independent file at {path}")
        run(["cmp", source_files[name], path], repo, 1800)
    git(repo, "fsck", "--connectivity-only", "--no-dangling", "--no-progress")
    print(f"{repo.name} verified {count:,} packed objects and connectivity", flush=True)


def check_checkout(repo, expected_refs, commit, branch):
    head = b"ref: " + branch if branch else commit
    tracking = b"".join(
        line.replace(b" refs/heads/", b" refs/remotes/origin/", 1)
        for line in expected_refs.splitlines(keepends=True) if b" refs/heads/" in line
    )
    if ((repo / ".git/HEAD").read_bytes().strip() != head
            or git(repo, "rev-parse", "--verify", "HEAD").strip() != commit
            or refs(repo, "refs/heads", "refs/tags") != expected_refs
            or refs(repo, "refs/remotes") != tracking):
        raise RuntimeError(f"{repo} HEAD or refs differ")
    git(repo, "diff-index", "--quiet", "--cached", "--no-ext-diff", "--no-textconv", "HEAD", "--")
    others = git(repo, "ls-files", "--others", "-z")
    if others:
        raise RuntimeError(f"{repo} contains untracked files {others[:300]!r}")

    # Ignore cached stat fields. Hash raw files and link targets instead
    # of refreshing the index or asking Git to apply working-tree filters.
    entries = git(repo, "ls-files", "--stage", "-z").split(b"\0")[:-1]
    links = 0
    for entry in entries:
        header, name = entry.split(b"\t", 1)
        mode, oid, stage = header.split()
        path = repo / os.fsdecode(name)
        info = path.lstat()
        if stage != b"0":
            raise RuntimeError(f"unmerged index entry {path}")
        if mode == b"160000" and stat.S_ISDIR(info.st_mode):
            continue
        if mode == b"120000" and stat.S_ISLNK(info.st_mode):
            data = os.readlink(os.fsencode(path))
            links += 1
        elif stat.S_ISREG(info.st_mode) and mode == (b"100755" if info.st_mode & 0o100 else b"100644"):
            data = path.read_bytes()
        else:
            raise RuntimeError(f"wrong file type or mode for {path}")
        digest = hashlib.sha1(f"blob {len(data)}\0".encode())
        digest.update(data)
        if digest.hexdigest().encode() != oid:
            raise RuntimeError(f"wrong contents for {path}")
    print(f"{repo.name} verified {commit.decode()}, entries {len(entries):,}, "
          f"symlinks {links:,}", flush=True)


def stop(child):
    if child.poll() is None:
        child.kill()
        child.wait(timeout=10)


def pair(phase, work, commands, timeout, env=ENV):
    print(f"Starting {phase}", flush=True)
    started = time.monotonic()
    with ExitStack() as cleanup:
        jobs = {}
        for repo, command in commands:
            log = cleanup.enter_context(tempfile.TemporaryFile(dir=work))
            child = subprocess.Popen(command, cwd=work, env=env, stdin=subprocess.DEVNULL,
                                     stdout=log, stderr=subprocess.STDOUT)
            cleanup.callback(stop, child)
            jobs[repo.name] = (child, log)
        while jobs:
            for name, (child, log) in list(jobs.items()):
                pid, status, usage = os.wait4(child.pid, os.WNOHANG)
                if not pid:
                    continue
                # wait4 reaped the child and returned its own high-water mark.
                child.returncode = os.waitstatus_to_exitcode(status)
                if child.returncode:
                    log.seek(max(0, log.tell() - 2000))
                    details = log.read().decode(errors="replace")
                    raise RuntimeError(f"{name} {phase} exited {child.returncode}\n{details}")
                rss = usage.ru_maxrss / (2**20 if sys.platform == "darwin" else 1024)
                print(f"{name} {phase} in {time.monotonic() - started:.2f}s, "
                      f"peak RSS {rss:.1f} MiB", flush=True)
                del jobs[name]
            if jobs:
                if time.monotonic() - started >= timeout:
                    raise TimeoutError(f"{phase} exceeded {timeout}s for {list(jobs)}")
                time.sleep(0.02)
    print(f"Both completed {phase} in {time.monotonic() - started:.2f}s", flush=True)


def benchmark(args, work):
    (work / "case").touch()
    if (work / "CASE").exists():
        raise RuntimeError(f"choose a case-sensitive volume for --work-dir ({work})")
    source = args.source
    expected = inventory(source)
    branch = git(source, "symbolic-ref", "HEAD").strip()
    if not branch.startswith(b"refs/heads/"):
        raise RuntimeError("source HEAD must name a local branch")
    head = git(source, "rev-parse", "--verify", "HEAD^{commit}").strip()
    if len(head) != 40:
        raise RuntimeError("a SHA-1 repository is required")
    tag = "refs/tags/" + args.tag
    git(source, "check-ref-format", tag)
    detached = git(source, "rev-parse", "--verify", tag + "^{commit}").strip()
    if head == detached:
        raise RuntimeError("choose a tag at a different commit from HEAD")
    expected_refs = refs(source, "refs/heads", "refs/tags")
    print(f"{expected[0]:,} packed objects, {len(expected_refs.splitlines()):,} refs, "
          f"{branch.decode()} {head.decode()}, {tag} {detached.decode()}", flush=True)
    repos = (work / "a", work / "b")
    if args.https:
        from corgit_pack_replay import serve
        advertisement = git(source, "upload-pack", "--stateless-rpc", "--advertise-refs", ".")
        env = dict(ENV, CURL_CA_BUNDLE=str(work / "ca.pem"))
        with serve(work, expected[1], advertisement) as url:
            pair("HTTPS clone", work, [(p, [args.corgit, "clone", url, p]) for p in repos],
                 args.timeout, env)
    else:
        pair("clone", work, [(p, [args.corgit, "clone", "--packed", source, p]) for p in repos],
             args.timeout)
    for repo in repos:
        check_checkout(repo, expected_refs, head, branch)
        check_objects(repo, expected)
    for action, commit, symref in [
        (["checkout", "--detach", tag], detached, None),
        (["switch", branch.decode().removeprefix("refs/heads/")], head, branch),
    ]:
        pair(" ".join(action), work, [(p, [args.corgit, "-C", p, *action]) for p in repos],
             args.timeout)
        for repo in repos:
            check_checkout(repo, expected_refs, commit, symref)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--https", action="store_true", help="replay one complete pack over loopback HTTPS")
    parser.add_argument("--tag", required=True, help="short name of a commit tag")
    parser.add_argument("--corgit", type=Path, default=TARGET / "release/corgit")
    parser.add_argument("--work-dir", type=Path, default=TARGET, help="temporary parent (default target/)")
    parser.add_argument("--timeout", type=int, default=3600, help="seconds per concurrent phase")
    args = parser.parse_args()
    args.source = args.source.resolve(strict=True)
    args.corgit = args.corgit.resolve(strict=True)
    parent = args.work_dir.resolve()
    if parent.is_relative_to(args.source):
        parser.error("--work-dir must be outside the source repository")
    if args.timeout <= 0:
        parser.error("--timeout must be positive")
    parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="corgit-history-", dir=parent) as temp:
        benchmark(args, Path(temp))


if __name__ == "__main__":
    try:
        main()
    except (OSError, RuntimeError, subprocess.TimeoutExpired) as exc:
        sys.exit(str(exc))
