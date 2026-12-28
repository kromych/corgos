"""Use the fixture's explicit CA in lk-jwt-service on Darwin.

Its reqwest platform verifier on Darwin uses the system keychain. The service
documents SSL_CERT_FILE for Linux only. Preserve TLS and endpoint validation
without touching the login or system trust store.
"""

import hashlib
from pathlib import Path
import sys

path = Path(sys.argv[1]) / "src/helper.rs"
original = path.read_text()
old = ".danger_accept_invalid_certs(danger)"
new = """.tls_certs_only([reqwest::Certificate::from_pem(
                &std::fs::read(std::env::var("SSL_CERT_FILE").unwrap()).unwrap()
            ).unwrap()])"""
if (
    hashlib.sha256(path.read_bytes()).hexdigest()
    != "6f823347eb20b10c792832fcd0622baaf2a2f4a2927f4bc01028a29411fcc349"
    or original.count(old) != 1
):
    sys.exit("Unexpected lk-jwt-service source")
path.write_text(original.replace(old, new))
print("Darwin test CA build", hashlib.sha256(path.read_bytes()).hexdigest())
