"""Serve one existing pack over loopback HTTPS to test Corgit's index builder.

No source index travels over the network. A trusted, quiescent single-pack
mirror gives repeatable bytes across runs, including offsets above 4 GiB.
"""
from contextlib import contextmanager
import http.server
import shutil
import threading

from fixture_tls import certificates


@contextmanager
def serve(work, packs, advertisement):
    files = [file for file in packs.values() if file.suffix == ".pack"]
    if len(files) != 1 or files[0].is_symlink() or not files[0].is_file():
        raise RuntimeError("HTTPS replay requires one regular pack file")
    pack = files[0]

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_GET(self):
            if self.path != "/repo/info/refs?service=git-upload-pack":
                return self.send_error(404)
            data = b"001e# service=git-upload-pack\n0000" + advertisement
            self.send_response(200)
            self.send_header("Content-Type", "application/x-git-upload-pack-advertisement")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_POST(self):
            if self.path != "/repo/git-upload-pack":
                return self.send_error(404)
            n = int(self.headers.get("Content-Length", "0"))
            if not 0 < n <= 2 ** 20 or not self.rfile.read(n).endswith(b"00000009done\n"):
                return self.send_error(400)
            self.send_response(200)
            self.send_header("Content-Type", "application/x-git-upload-pack-result")
            self.send_header("Content-Length", str(pack.stat().st_size + 8))
            self.end_headers()
            self.wfile.write(b"0008NAK\n")
            with pack.open("rb") as source:
                shutil.copyfileobj(source, self.wfile, 256 * 1024)
            print("Sent complete pack", flush=True)

    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        context = certificates(work, loopback=True)
        server.socket = context.wrap_socket(server.socket, server_side=True, do_handshake_on_connect=False)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield f"https://127.0.0.1:{server.server_port}/repo"
        finally:
            server.shutdown()
            thread.join()
