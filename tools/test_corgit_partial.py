"""CorgOS partial clones against Git's HTTPS v2 upload-pack service."""
import re


def prepare(repo, git):
    git("init", "-q", "-b", "main")
    samples = {}
    for name, text in (("root", "oldest"), ("parent", "previous"), ("tip", "current")):
        (repo / "file").write_text(text + "\n")
        if name == "parent":
            # Leave distinct objects missing until show, cat-file, batch and
            # checkout each explicitly need their own historical contents.
            (repo / "other").write_text("previous content\n")
            (repo / "batch").write_text("batch content\n")
            (repo / "binary").write_bytes(bytes(range(256)) * 2049)
        elif name == "tip":
            git("rm", "-q", "other", "batch", "binary")
        git("add", ".")
        git("commit", "-qm", name)
        samples[name] = git("rev-parse", "HEAD").strip()
        samples[name + "-tree"] = git("write-tree").strip()
        for path in git("ls-files").decode().splitlines():
            samples[f"{name}:{path}"] = git("rev-parse", "HEAD:" + path).strip()
    git("fsck", "--strict")
    return samples


def check(command, url, samples, server):
    head = samples["tip"]
    parent = samples["parent"]
    root = samples["root"]
    git = "corgit -C thin "
    auth = "corgit --auth-file token "

    def run(line):
        lines = command(line + " && echo DONE")
        assert b"DONE" in lines, (line, lines[-10:])
        return lines

    def refuse_auth(line):
        before = len(server.v2_auth)
        lines = command(f"{auth}-C thin {line} || echo REFUSED")
        assert b"REFUSED" in lines, lines
        assert len(server.v2_auth) == before, "unexpected network activity with --auth-file"

    def history(*expected):
        rows = run(git + "rev-list HEAD")
        assert [line for line in rows if re.fullmatch(rb"[0-9a-f]{40}", line)] == list(expected), rows
        boundary = command("cat thin/.git/shallow")
        shallow = [line for line in boundary if re.fullmatch(rb"[0-9a-f]{40}", line)]
        assert shallow == ([] if len(expected) == 3 else [expected[-1]]), boundary
        assert head in run(git + "rev-parse HEAD")
        assert b"current" in run("cat thin/file")

    def hydrate(line, *wanted, refused=False):
        before = len(server.v2_fetches)
        start = len(server.v2_auth)
        if refused:
            rows = command(line + " || echo REFUSED")
            assert b"REFUSED" in rows, rows
        else:
            rows = run(line)
        requests = server.v2_fetches[before:]
        assert not any(server.v2_auth[start:]), "implicit fetch reused an authorization header"
        ids = [oid for request in requests for oid in re.findall(rb"want ([0-9a-f]{40})\n", request)]
        assert sorted(ids) == sorted(samples[name] for name in wanted), (line, ids)
        assert all(b"filter " not in request for request in requests)
        if not wanted:
            assert len(server.v2_auth) == start, "a cached read contacted the server"
        return rows

    run("echo 'Authorization: Bearer fixture' > token && chmod 600 token")
    run(f"{auth}clone --depth=1 --filter=blob:none {url}/v2.git thin")
    history(head)
    initial, tip = server.v2_fetches
    assert b"deepen 1\n" in initial and b"filter blob:none\n" in initial
    assert b"want " + samples["tip:file"] + b"\n" in tip

    def deepen(flag, boundary):
        before = len(server.v2_fetches)
        start = len(server.v2_auth)
        run(f"{auth}-C thin fetch {flag} {url}/v2.git main")
        assert any(server.v2_auth[start:]), "explicit fetch did not use the supplied credential"
        request, = server.v2_fetches[before:]
        assert b"shallow " + boundary + b"\n" in request
        assert b"filter blob:none\n" in request
        assert b"want " + head + b"\n" in request and b"done\n" in request
        return request

    refuse_auth("fetch --deepen=1 origin main")
    request = deepen("--deepen=1", head)
    assert b"deepen 1\n" in request and b"deepen-relative\n" in request
    history(head, parent)
    print("Verified HTTPS depth 1 to 2 with a new shallow boundary and unchanged worktree")

    refuse_auth("show 'HEAD~1:file'")
    assert b"previous" in hydrate(git + "show 'HEAD~1:file'", "parent:file")
    assert b"previous" in hydrate(git + "cat-file -p 'HEAD~1:file'")
    assert b"previous content" in hydrate(git + "cat-file -p 'HEAD~1:other'", "parent:other")
    batch = "echo 'HEAD~1:batch' | " + git + "cat-file --batch"
    assert b"batch content" in hydrate(batch, "parent:batch")
    assert samples["parent:batch"] + b" blob 14" in hydrate(batch + "-check")
    # The final missing object is needed only for checkout. A failed
    # retrieval must preserve the previous files, branch and index.
    checkout = git + "checkout --detach 'HEAD~1'"
    server.missing_blob = samples["parent:binary"]
    try:
        hydrate(checkout, "parent:binary", refused=True)
        history(head, parent)
        assert samples["tip-tree"] in run(git + "write-tree")
    finally:
        server.missing_blob = None
    hydrate(checkout, "parent:binary")
    assert parent in run(git + "rev-parse HEAD")
    assert samples["parent:binary"] in run(git + "hash-object binary")
    assert samples["parent-tree"] in run(git + "write-tree")
    hydrate(git + "switch main")
    history(head, parent)
    print("Verified anonymous historical reads, cache reuse and detached checkout against Git")

    request = deepen("--unshallow", parent)
    assert b"deepen 2147483647\n" in request and b"deepen-relative" not in request
    history(head, parent, root)
    run(git + "branch ancestor 'HEAD~2'")
    hydrate(git + "switch ancestor", "root:file")
    assert b"oldest" in run("cat thin/file")
    assert samples["root-tree"] in run(git + "write-tree")
    hydrate(git + "switch main")
    history(head, parent, root)
    print("Verified full history and branch switches with a previously missing root blob")
