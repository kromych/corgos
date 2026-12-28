"""Refresh the locked Cargo sources and remove the upstream SSH key fixture."""

import hashlib
import json
import subprocess

import check_vendor
import vendor_matrix


def sanitize_fixture() -> None:
    crate = check_vendor.VENDOR / "pem-rfc7468-1.0.0"
    fixture = crate / "tests/examples/ssh-id_ed25519.pem"
    if not fixture.exists():
        return
    # This upstream test measures line width. Give it two lines of inert data.
    test = crate / "tests/decode.rs"
    source = test.read_text(encoding="utf-8")
    include = 'include_bytes!("examples/ssh-id_ed25519.pem")'
    if source.count(include) != 1:
        raise SystemExit("Review the pem-rfc7468 line width fixture before updating")
    data = "-----BEGIN TEST-----\\n" + "A" * 70 + "\\nAA\\n-----END TEST-----\\n"
    test.write_bytes(source.replace(include, f'b"{data}"').encode())
    fixture.unlink()
    manifest = crate / ".cargo-checksum.json"
    checksums = json.loads(manifest.read_bytes())
    files = checksums["files"]
    del files[fixture.relative_to(crate).as_posix()]
    files[test.relative_to(crate).as_posix()] = hashlib.sha256(test.read_bytes()).hexdigest()
    manifest.write_text(json.dumps(checksums, separators=(",", ":")), encoding="utf-8")


def sanitize_matrix() -> None:
    for name, directories in vendor_matrix.FIXTURES.items():
        crate = check_vendor.VENDOR / name
        manifest = crate / ".cargo-checksum.json"
        checksums = json.loads(manifest.read_bytes())
        for path in list(checksums["files"]):
            if path.startswith(directories):
                (crate / path).unlink()
                del checksums["files"][path]
        manifest.write_text(json.dumps(checksums, separators=(",", ":")), encoding="utf-8")


if __name__ == "__main__":
    subprocess.run(
        ["cargo", "vendor", "--locked", "--versioned-dirs", "vendor/crates"],
        cwd=check_vendor.ROOT,
        check=True,
    )
    sanitize_fixture()
    sanitize_matrix()
    check_vendor.main()
