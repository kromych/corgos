"""Rebuild the pinned fixed-point Opus bundle. This is the only network step."""
from hashlib import sha256
from pathlib import Path
import subprocess
import tarfile
from tempfile import TemporaryDirectory

from opus_sources import NAME, flags
from vendor_rtc import ARCHIVES, DEST, bundle

URL = f"https://ftp.osuosl.org/pub/xiph/releases/opus/{NAME}.tar.gz"
SHA256 = "6ffcb593207be92584df15b32466ed64bbec99109f007c82205f0194572411a1"


def package(base: Path):
    # Select only the portable fixed-point blocks from the pinned upstream
    # makefiles. No neural models, multistream, projection or SIMD dispatch.
    sources = ["src/opus.c", "src/opus_encoder.c", "src/opus_decoder.c", "src/extensions.c",
               "src/repacketizer.c"]
    for part, section in [("celt", "CELT_SOURCES"), ("silk", "SILK_SOURCES"),
                          ("silk", "SILK_SOURCES_FIXED")]:
        text = (base / (part + "_sources.mk")).read_text()
        block = text.split(section + " = ", 1)[1].split("\n\n", 1)[0]
        sources.extend(token for token in block.split() if token.endswith(".c"))
    # Use relative names for reproducibility across workspaces.
    deps = subprocess.check_output(["clang", "-MM", *flags(Path(".")), *sources], cwd=base, text=True)
    files = [base / token for token in deps.split() if token.endswith((".h", ".c"))]
    files += [base / "COPYING"]
    (DEST / f"{NAME}-LICENSE").write_bytes((base / "COPYING").read_bytes())
    bundle(base, files)


if __name__ == "__main__":
    ARCHIVES.mkdir(parents=True, exist_ok=True)
    DEST.mkdir(parents=True, exist_ok=True)
    archive = ARCHIVES / (NAME + ".tar.gz")
    if not archive.exists():
        subprocess.run(["curl", "-fsSL", URL, "-o", archive], check=True)
    if sha256(archive.read_bytes()).hexdigest() != SHA256:
        raise ValueError(f"Source digest mismatch for {NAME}")
    with TemporaryDirectory() as folder:
        with tarfile.open(archive) as source:
            source.extractall(folder, filter="data")
        package(Path(folder) / NAME)
