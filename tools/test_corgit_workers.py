"""Git v2 workload for the native receiver and offset-delta process workers."""
import random
import re
import subprocess
import time

from test_corgit_static import packet


def prepare(repo, env):
    def git(*args, data=b""):
        return subprocess.check_output(["git", *args], input=data, cwd=repo, env=env, timeout=60)

    git("init", "-q", "--bare", "-b", "main")
    rng = random.Random(42)
    files = [rng.randbytes(2048) for _ in range(2560)]
    stream = bytearray()
    for step in range(2):
        stream.extend(f"commit refs/heads/main\ncommitter Test <tester@example.org> {1700000000+step} +0000\ndata 1\n{step}\n".encode())
        for i, content in enumerate(files):
            blob = content + bytes([step])
            stream.extend(f"M 100644 inline f{i:04}\ndata {len(blob)}\n".encode())
            stream.extend(blob)
            stream.extend(b"\n")
        stream.extend(b"\n")
    git("fast-import", "--quiet", data=stream)
    git("repack", "-adf", "--window=20", "--threads=1")
    git("fsck", "--strict")
    index = next((repo / "objects/pack").glob("*.idx"))
    records = git("verify-pack", "-v", index).splitlines()
    deltas = [row.split() for row in records if re.fullmatch(rb"[a-f0-9]{40}", row[:40]) and len(row.split()) == 7]
    roots = len({row[-1] for row in deltas})
    assert roots > 2000, roots
    pack = index.with_suffix(".pack").read_bytes()
    assert len(pack) > 4 * 1024 ** 2
    print(f"Worker fixture has {len(pack):,} pack bytes, {len(deltas):,} deltas and {roots:,} bases")
    return git("rev-parse", "HEAD").strip(), pack, index.name, git("hash-object", index).strip()


def serve(handler, discovery):
    if handler.headers.get("Git-Protocol") != "version=2":
        return handler.send_error(400)
    head, pack, _, _ = handler.server.workers
    fetch = False
    if discovery:
        response = packet(b"version 2\n") + packet(b"ls-refs\n") + packet(b"fetch\n")
    else:
        body = handler.rfile.read(int(handler.headers["Content-Length"]))
        if b"command=ls-refs" in body:
            response = packet(head + b" HEAD symref-target:refs/heads/main\n")
            response += packet(head + b" refs/heads/main\n")
        elif b"command=fetch" in body and b"want " + head in body and b"ofs-delta" in body:
            fetch = True
            if handler.path.startswith("/bad-record.git/"):
                # The scanner must stop the receiver when the first record
                # is invalid even while more response data is outstanding.
                pack = pack[:12] + b"\x00" + pack[13:]
            response = packet(b"packfile\n") + b"".join(
                packet(b"\x01" + pack[i:i + 60000]) for i in range(0, len(pack), 60000))
        else:
            return handler.send_error(400)
    # A complete, valid pack cannot be published before the v2 flush.
    if not (fetch and handler.path.startswith("/unfinished.git/")):
        response += b"0000"
    handler.send_response(200)
    kind = "advertisement" if discovery else "result"
    handler.send_header("Content-Type", f"application/x-git-upload-pack-{kind}")
    handler.send_header("Content-Length", str(len(response)))
    handler.end_headers()
    try:
        if fetch and handler.path.startswith(("/workers.git/", "/serial.git/", "/bad-record.git/")):
            split = len(response) // 2
            handler.wfile.write(response[:split])
            time.sleep(1.25)
            response = response[split:]
        handler.wfile.write(response)
    except (BrokenPipeError, ConnectionResetError):
        pass  # Input rejection and write limits stop the transfer early.


def check(command, url, workers):
    head, _, index, digest = workers

    def limit(flags):
        assert b"CHANGED" in command(f"sudo ulimit -U corgi {flags} && echo CHANGED")

    def attempt(source, dest, success):
        start = time.monotonic()
        lines = command(f"corgit clone --bare {url}/{source}.git {dest} && echo CLONED", timeout=240)
        assert (b"CLONED" in lines) == success, lines[-14:]
        if success:
            assert head in command(f"corgit -C {dest} rev-parse HEAD")
            assert digest in command(f"corgit hash-object {dest}/objects/pack/{index}")
        else:
            assert b"LEAK" not in command(f"cat {dest}/HEAD && echo LEAK")
            assert b"LEAK" not in command(f"ls {dest}/objects/pack/corgit-incoming.lock && echo LEAK")
        processes = command("sudo ps")
        assert any(b"PPID" in line for line in processes), processes
        assert not any(b"/bin/corgit" in line for line in processes), processes
        print(f"{source} completed in {time.monotonic()-start:.2f}s")
        return b"\n".join(lines)

    limit("-m 1024 -f 2")
    assert b"2 MiB file size limit" in attempt("quota-worker", "quota", False)
    limit("-f 64")
    assert b"invalid pack" in attempt("bad-record", "broken", False)
    assert b"Receiving and indexing" in attempt("unfinished", "unfinished", False)
    output = attempt("workers", "concurrent", True)
    assert b"Receiving and indexing" in output and b"Resolving deltas in parallel" in output, output
    assert re.search(rb"indexed [1-9][0-9]*/[1-9]", output), output
    # A tighter user budget must still produce the same index.
    limit("-m 128")
    serial = attempt("serial", "fallback", True)
    assert b"Resolving deltas in parallel" not in serial and b"Receiving and indexing" not in serial, serial
    print("CorgOS process workers and low-memory fallback matched Git indexes byte for byte")
