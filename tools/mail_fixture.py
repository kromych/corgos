"""Disposable TLS-only mailboxes for tools/test_mail.py. No external delivery.

Use MailFixture(work) as a context manager with a temporary directory. Copy
only ca_path into the guest's test trust store. The server binds IPv4 loopback
and its normal certificate identifies the guest's SLIRP host, 10.0.2.2.
"""
import base64
from contextlib import ExitStack
import hmac
from pathlib import Path
import re
import socket
import socketserver
import ssl
import tempfile
import threading

from fixture_tls import certificates

MAX_MESSAGE = 16 * 1024 * 1024
MAX_MAILBOX = 64 * 1024 * 1024
MAX_COUNT = 256


class MailFixture:
    """A fresh, in-memory Inbox shared by three isolated listeners.

    Set reject to return a final 550, lose_reply to retain the message and
    drop the connection before 250, or slow_seconds to delay EXAMINE/DATA.
    Configure wrong_cert on construction to present a mismatched IP address.
    Each accepted SMTP message receives a stable UID starting at one.
    """

    def __init__(self, work: Path, *, user="user@example.test", password="fixture-pass",
                 wrong_cert=False, slow_seconds=0.0, reject=False, lose_reply=False):
        for value in (user, password):
            if not (1 <= len(value) <= 256 and value.isascii() and value.isprintable()):
                raise ValueError("fixture credentials must be printable test strings")
        self.work = Path(work)
        self.user = user
        self.password = password
        self.wrong_cert = wrong_cert
        self.slow_seconds = slow_seconds
        self.reject = reject
        self.lose_reply = lose_reply
        self.uid_validity = 31001
        self.commands = []
        self.errors = []
        self._messages = []
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._cleanup = ExitStack()

    def __enter__(self):
        with ExitStack() as guard:
            root = Path(guard.enter_context(tempfile.TemporaryDirectory(dir=self.work)))
            self.ca_path = root / "ca.pem"
            self._tls = certificates(root, loopback=self.wrong_cert, key_ids=True)
            for mode in ("imap", "smtp", "starttls"):
                server = guard.enter_context(_Server(("127.0.0.1", 0), _Session))
                server.fixture = self
                server.mode = mode
                setattr(self, mode + "_port", server.server_address[1])
                thread = threading.Thread(target=server.serve_forever, args=(0.05,), daemon=True)
                thread.start()
                guard.callback(thread.join)
                guard.callback(server.shutdown)
            self._cleanup = guard.pop_all()
        return self

    def __exit__(self, *_):
        self._stop.set()
        self._cleanup.close()

    @property
    def messages(self):
        with self._lock:
            return list(self._messages)

    def deliver(self, raw: bytes) -> int:
        if not isinstance(raw, bytes) or len(raw) > MAX_MESSAGE:
            raise ValueError("invalid fixture message")
        with self._lock:
            if (len(self._messages) >= MAX_COUNT
                    or sum(map(len, self._messages)) + len(raw) > MAX_MAILBOX):
                raise ValueError("fixture mailbox full")
            self._messages.append(raw)
            return len(self._messages)


class _Server(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = False

    def handle_error(self, request, client_address):
        # Never print request objects or exception strings.
        self.fixture.errors.append(self.mode + " handler failed")


class _Session(socketserver.BaseRequestHandler):
    def handle(self):
        self.m = self.server.fixture
        self.sock = self.request
        self.sock.settimeout(15)
        self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        try:
            with ExitStack() as cleanup:
                upgrade = self.server.mode == "starttls"
                if upgrade:
                    self.prelude()
                self.sock = cleanup.enter_context(
                    self.m._tls.wrap_socket(self.sock, server_side=True))
                self.input = cleanup.enter_context(self.sock.makefile("rb"))
                if self.server.mode == "imap":
                    self.imap()
                else:
                    self.smtp(upgrade)
        except (EOFError, ConnectionError, ssl.SSLError):
            # Expected on cancellation, certificate rejection or early close.
            pass
        except (OSError, ValueError):
            self.m.errors.append(self.server.mode + " protocol error")

    def record(self, verb):
        # All callers supply fixed operation names. Never record command text.
        self.m.commands.append(verb)

    def put(self, data):
        self.sock.sendall(data + b"\r\n")

    def line(self):
        data = self.input.readline(8194)
        if not data:
            raise EOFError
        if not data.endswith(b"\r\n"):
            raise ValueError
        return data[:-2]

    def pause(self):
        if self.m._stop.wait(self.m.slow_seconds):
            raise EOFError

    def prelude(self):
        # Only EHLO and STARTTLS are accepted before encryption. Avoid
        # buffered reads so no byte of the TLS handshake is consumed here.
        self.put(b"220 fixture ESMTP")
        with self.sock.makefile("rb", buffering=0) as self.input:
            if not self.line().startswith(b"EHLO "):
                raise ValueError
            self.record("EHLO")
            self.put(b"250-fixture\r\n250 STARTTLS")
            if self.line() != b"STARTTLS":
                raise ValueError
            self.record("STARTTLS")
            self.put(b"220 Ready for TLS")

    def smtp(self, upgraded):
        if not upgraded:
            self.put(b"220 fixture ESMTP")
        if not self.line().startswith(b"EHLO "):
            raise ValueError
        self.record("EHLO")
        self.put(b"250-fixture\r\n250-SIZE 16777216\r\n250 AUTH PLAIN")
        auth = self.line()
        self.record("AUTH")
        if auth == b"AUTH PLAIN":
            self.put(b"334 ")
            supplied = self.line()
        elif auth.startswith(b"AUTH PLAIN "):
            supplied = auth[11:]
        else:
            raise ValueError
        expected = b"\0" + self.m.user.encode() + b"\0" + self.m.password.encode()
        if not hmac.compare_digest(supplied, base64.b64encode(expected)):
            self.put(b"535 Authentication failed")
            return
        self.put(b"235 Signed in")
        sender = re.fullmatch(rb"MAIL FROM:<[^<>\r\n]+>(?: SIZE=(\d{1,9}))?", self.line())
        if not sender:
            raise ValueError
        self.record("MAIL")
        self.put(b"250 Sender OK")
        if not re.fullmatch(rb"RCPT TO:<[^<>\r\n]+>", self.line()):
            raise ValueError
        self.record("RCPT")
        self.put(b"250 Recipient OK")
        if self.line() != b"DATA":
            raise ValueError
        self.record("DATA")
        self.pause()
        self.put(b"354 Continue")
        raw = bytearray()
        while True:
            data = self.line()
            if data == b".":
                break
            if len(data) > 998 or (data.startswith(b".") and not data.startswith(b"..")):
                raise ValueError
            raw.extend(data.removeprefix(b".") + b"\r\n")
            if len(raw) > MAX_MESSAGE:
                raise ValueError
        if sender[1] is not None and len(raw) != int(sender[1]):
            raise ValueError
        if self.m.reject:
            self.put(b"550 Rejected by test policy")
            return
        self.m.deliver(bytes(raw))
        if self.m.lose_reply:
            return
        self.put(b"250 Accepted")
        if self.line() == b"QUIT":
            self.record("QUIT")
            self.put(b"221 Bye")

    def imap(self):
        def quote(value):
            return b'"' + value.encode().replace(b"\\", b"\\\\").replace(b'"', b'\\"') + b'"'

        self.put(b"* OK [CAPABILITY IMAP4rev1] fixture ready")
        logged_in = False
        messages = None
        for _ in range(12):
            tag, separator, command = self.line().partition(b" ")
            if not separator or not re.fullmatch(rb"[a-zA-Z0-9]{1,16}", tag):
                raise ValueError
            if command == b"CAPABILITY":
                self.record("CAPABILITY")
                self.put(b"* CAPABILITY IMAP4rev1")
            elif command.startswith(b"LOGIN ") and not logged_in:
                self.record("LOGIN")
                wanted = b"LOGIN " + quote(self.m.user) + b" " + quote(self.m.password)
                if not hmac.compare_digest(command, wanted):
                    self.put(tag + b" NO Authentication failed")
                    return
                logged_in = True
            elif command == b"LOGOUT":
                self.record("LOGOUT")
                self.put(b"* BYE closing")
                self.put(tag + b" OK bye")
                return
            elif not logged_in:
                raise ValueError
            elif command == b"EXAMINE INBOX":
                self.record("EXAMINE")
                self.pause()
                messages = self.m.messages
                self.put(f"* {len(messages)} EXISTS".encode())
                self.put(f"* OK [UIDVALIDITY {self.m.uid_validity}] stable".encode())
                self.put(tag + b" OK [READ-ONLY] INBOX")
                continue
            elif messages is not None:
                self.fetch(command, messages)
            else:
                raise ValueError
            self.put(tag + b" OK done")
        raise ValueError

    def fetch(self, command, messages):
        listing = re.fullmatch(
            rb"FETCH (\d{1,10}):(\d{1,10}) \(UID BODY\.PEEK\[HEADER\.FIELDS \(FROM SUBJECT DATE\)\]\)",
            command)
        if listing:
            self.record("FETCH")
            start, end = map(int, listing.groups())
            if not 1 <= start <= end <= len(messages):
                raise ValueError
            for uid in range(start, end + 1):
                data = summary_headers(messages[uid - 1])
                self.put(f"* {uid} FETCH (UID {uid} BODY[HEADER.FIELDS (FROM SUBJECT DATE)] {{{len(data)}}}".encode())
                self.put(data + b")")
            return
        query = re.fullmatch(
            rb"UID FETCH (\d{1,10}) \(UID (RFC822\.SIZE )?BODY\.PEEK\[\]<0\.(\d{1,10})>\)", command)
        if not query:
            raise ValueError
        self.record("UID FETCH")
        uid = int(query[1])
        if 1 <= uid <= len(messages):
            raw = messages[uid - 1]
            data = raw[:int(query[3])]
            size = f"RFC822.SIZE {len(raw)} " if query[2] else ""
            self.put(f"* {uid} FETCH ({size}BODY[]<0> {{{len(data)}}}".encode())
            self.put(data + f" UID {uid})".encode())


def summary_headers(raw):
    """Select the three requested fields while preserving folds and encoded words."""
    headers = bytearray()
    keep = False
    for line in raw.partition(b"\r\n\r\n")[0].split(b"\r\n"):
        if not line.startswith((b" ", b"\t")):
            keep = line.partition(b":")[0].lower() in (b"from", b"subject", b"date")
        if keep:
            headers.extend(line + b"\r\n")
    return bytes(headers) + b"\r\n"
