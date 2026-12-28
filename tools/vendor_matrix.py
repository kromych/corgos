"""Reproduce the no_std Matrix dependencies from their pinned crate archives."""
import argparse
import hashlib
import io
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
import tempfile
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "vendor/matrix"
FIXTURES = {
    "ed25519-3.0.0": ("tests/", "benches/"),
    "ed25519-dalek-3.0.0": ("tests/", "benches/"),
    "hpke-0.14.1": ("test-vectors/", "tests/", "benches/"),
    "x25519-dalek-3.0.0": ("tests/", "benches/"),
}
ARCHIVES = {
    "vodozemac-0.11.2": "cafdb6875115a436251b280d741286a9cec7fc4daab0588ea26481dd8e2bab2f",
    "matrix-pickle-0.2.3": "b3d65d46b7379dd0afa4a42f9b2269821d31afdee0111b5e0d74e3bee03553a0",
    "base64-0.23.1": "ac07cdecf99051d9a5238b80f35af32cdeba5b336e55d957b318b50137e18da5",
}
SOURCE_DIGEST = "3563714fcb0619dca8b67e18900eb1375ed6c39d47a0fdac94db0ff7712cac3a"


def digest(root):
    result = hashlib.sha256()
    for file in sorted(root.rglob("*")):
        if file.is_symlink():
            raise ValueError(f"Unexpected symlink {file}")
        if file.is_file():
            result.update(file.relative_to(root).as_posix().encode() + b"\0")
            result.update(hashlib.sha256(file.read_bytes()).digest())
    return result.hexdigest()


def verify(root=OUTPUT):
    if digest(root) != SOURCE_DIGEST:
        raise ValueError("Matrix device source digest differs from the pinned no_std port")


def subset(name, path, text):
    if path == "README.md":
        text = re.sub(r"(?m)^[ 	]+$", "", text)
    if path == "Cargo.toml":
        # No programs, examples, tests or development-only dependencies.
        text = re.sub(r"(?ms)^\[(?:\[(?:test|example|bench)\]|dev-dependencies\.[^\]]+)\]\n.*?(?=^\[|\Z)", "", text)
    elif name != "base64" and path.endswith(".rs"):
        # These releases put their test modules last, including key fixtures.
        text = re.split(r"(?m)^#\[cfg\(test\)\]\n", text, maxsplit=1)[0]
        text = text.split('#[cfg(all(test, feature = "libolm-compat"))]')[0]
    if path == "Cargo.toml" or path.endswith(".rs"):
        comment = "#" if path == "Cargo.toml" else "//"
        text = f"{comment} CorgOS no_std source subset. Changes are recorded in tools/matrix-no-std.patch.\n" + text
    return text.rstrip() + "\n"


def unpack(root, package, cache):
    name, _ = package.rsplit("-", 1)
    if cache:
        data = (cache / (package + ".crate")).read_bytes()
    else:
        url = f"https://static.crates.io/crates/{name}/{package}.crate"
        with urllib.request.urlopen(url, timeout=40) as response:
            data = response.read(4 << 20)
    if hashlib.sha256(data).hexdigest() != ARCHIVES[package]:
        raise ValueError(f"Unexpected archive for {package}")
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
        for member in archive:
            if not member.isfile():
                continue
            path = Path(member.name).relative_to(package)
            if ".." in path.parts:
                raise ValueError("unexpected archive path")
            if (path.parts[0] != "src" or path.suffix != ".rs" or path.name == "tests.rs") and (
                str(path) not in ("Cargo.toml", "README.md", "LICENSE", "LICENSE-APACHE", "LICENSE-MIT")
            ):
                continue
            file = root / name / path
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_text(subset(name, str(path), archive.extractfile(member).read().decode()))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cache", type=Path, help="local directory of .crate archives")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        for crate in ARCHIVES:
            unpack(work, crate, args.cache)
        subprocess.run(["git", "apply", "--unidiff-zero", "--no-index", str(ROOT / "tools/matrix-no-std.patch")],
                       cwd=work, check=True)
        verify(work)
        shutil.copytree(work, OUTPUT, dirs_exist_ok=True)
        verify()


if __name__ == "__main__":
    main()
