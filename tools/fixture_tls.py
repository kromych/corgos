"""Issue a temporary CA and server certificate for one isolated test."""
from pathlib import Path
import ssl
import subprocess


def certificates(work: Path, *, loopback: bool = False) -> ssl.SSLContext:
    # Only the temporary CA certificate enters the guest.
    def openssl(*args):
        subprocess.run(["openssl", *args], check=True, cwd=work, stdout=subprocess.DEVNULL)

    address = "127.0.0.1" if loopback else "10.0.2.2"
    options = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-new"]
    openssl("req", *options, "-x509", "-days", "2", "-subj", "/CN=CorgOS test CA",
            "-addext", "basicConstraints=critical,CA:TRUE", "-keyout", "ca.key", "-out", "ca.pem")
    openssl("req", *options, "-subj", f"/CN={address}", "-keyout", "server.key", "-out", "server.csr")
    (work / "extensions").write_text(f"subjectAltName=IP:{address}\nbasicConstraints=CA:FALSE\n")
    openssl("x509", "-req", "-in", "server.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
            "-CAcreateserial", "-days", "2", "-extfile", "extensions", "-out", "server.pem")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.load_cert_chain(work / "server.pem", work / "server.key")
    return context
