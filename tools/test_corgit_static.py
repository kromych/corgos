"""Loopback Git v2 clone with one interrupted static pack and an empty inline pack."""
import http.server
import os
import subprocess


def packet(data):
    return f"{len(data) + 4:04x}".encode() + data


class StaticHandler(http.server.BaseHTTPRequestHandler):
    def serve_static(self, discovery):
        if self.path == "/static.pack":
            return self.serve_pack()
        if self.headers.get("Git-Protocol") != "version=2":
            return self.send_error(400)
        head, pack, empty = self.server.static
        if discovery:
            response = b"".join(packet(line) for line in (
                b"version 2\n", b"ls-refs=unborn\n", b"fetch=sideband-all packfile-uris\n",
                b"object-format=sha1\n"))
        else:
            body = self.rfile.read(int(self.headers["Content-Length"]))
            if b"command=ls-refs" in body:
                response = packet(head + b" HEAD symref-target:refs/heads/main\n")
                response += packet(head + b" refs/heads/main\n")
            elif b"command=fetch" in body and b"packfile-uris https\n" in body:
                channel = b"\x01" if b"sideband-all\n" in body else b""
                oid = pack[-20:].hex().encode()
                if self.server.mode == "wrong-hash":
                    oid = b"1" * 40
                url = f"{self.server.static_origin}/static.pack".encode()
                response = packet(channel + b"packfile-uris\n")
                response += packet(channel + oid + b" " + url + b"\n") + b"0001"
                response += packet(channel + b"packfile\n") + packet(b"\x01" + empty)
            else:
                return self.send_error(400)
        response += b"0000"
        self.send_response(200)
        kind = "advertisement" if discovery else "result"
        self.send_header("Content-Type", f"application/x-git-upload-pack-{kind}")
        self.send_header("Content-Length", str(len(response)))
        self.end_headers()
        self.wfile.write(response)

    def serve_pack(self):
        if self.headers.get("Authorization") or self.headers.get("Git-Protocol"):
            return self.send_error(403)
        _, data, _ = self.server.static
        cut = len(data) // 2
        offset = 0
        if self.headers.get("Range"):
            if (self.headers["Range"] != f"bytes={cut}-"
                    or self.headers.get("If-Range") != '"stable"'):
                return self.send_error(416)
            offset = cut
        self.server.offsets.append(offset)
        self.send_response(206 if offset else 200)
        self.send_header("Content-Length", str(len(data) - offset))
        self.send_header("ETag", '"changed"' if offset and self.server.mode == "changed" else '"stable"')
        if offset:
            self.send_header("Content-Range", f"bytes {cut}-{len(data) - 1}/{len(data)}")
        self.end_headers()
        # Deliberately break the first GET midway through its advertised body.
        self.wfile.write(data[cut:] if offset else data[:cut])


def prepare_static(server, hostname):
    work = server.work
    env = server.env

    def git(*args, data=b""):
        return subprocess.check_output(["git", *args], cwd=work, env=env, input=data, timeout=30)

    git("init", "-qb", "main", "static-source")
    content = os.urandom(512 * 1024)
    (work / "static-source/file").write_bytes(content)
    git("-C", "static-source", "add", "file")
    git("-C", "static-source", "commit", "-qm", "static")
    head = git("-C", "static-source", "rev-parse", "HEAD").strip()
    args = ["-C", "static-source", "pack-objects", "--revs", "--stdout"]
    server.static = head, git(*args, data=head + b"\n"), git(*args)
    server.static_origin = f"https://{hostname}:{server.server_port}"
    server.mode = "good"
    server.offsets = []
    return git("-C", "static-source", "rev-parse", "HEAD:file").strip()


def exercise_static(server, corgit):
    work = server.work
    env = server.env
    prepare_static(server, "127.0.0.1")
    url = server.static_origin + "/static.git"
    for mode in ("good", "changed", "wrong-hash"):
        server.mode = mode
        server.offsets = []
        dest = work / f"static-{mode}"
        result = subprocess.run([corgit, "clone", url, dest.name], cwd=work, env=env,
                                timeout=30, capture_output=True)
        assert result.returncode == int(mode != "good"), (mode, result)
        assert server.offsets == [0, len(server.static[1]) // 2], (mode, server.offsets, result)
        if mode == "good":
            assert (dest / "file").read_bytes() == (work / "static-source/file").read_bytes()
            assert subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=dest, env=env).strip() == server.static[0]
            subprocess.run(["git", "fsck", "--strict"], cwd=dest, env=env, check=True)
        else:
            assert not (dest / ".git/HEAD").exists()
            assert not (dest / ".git/refs/heads/main").exists()
    print("Host Git v2 static pack resumed by strong ETag, changed identity and wrong hash refused")
