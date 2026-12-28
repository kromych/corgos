"""Compile only the offline source bundles, for Snout and its host tests."""
from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))
import opus_sources
from rtc_sources import BUNDLES, verify

OUT = Path(os.environ["OUT_DIR"])
GUEST = os.environ["TARGET"].endswith("-none")


def unpack(name, path):
    # A changed source bundle can remove files. Only compile current entries.
    sources = []
    with tarfile.open(path) as tar:
        for item in tar:
            if not item.isfile() or ".." in item.name or not item.name.startswith(name + "/"):
                raise ValueError(f"Unexpected file in {name}")
            dst = OUT / item.name
            dst.parent.mkdir(exist_ok=True, parents=True)
            dst.write_bytes(tar.extractfile(item).read())
            if dst.suffix == ".c":
                sources.append(dst)
    return OUT / name, sources


def archive_tool():
    if not GUEST:
        return "ar"
    sysroot = subprocess.check_output([os.environ["RUSTC"], "--print", "sysroot"], text=True).strip()
    llvm_ar = Path(sysroot) / "lib/rustlib" / os.environ["HOST"] / "bin/llvm-ar"
    return str(llvm_ar) if llvm_ar.exists() else (shutil.which("llvm-ar") or "ar")


def main():
    libraries = [unpack(name, verify(name)) for name in BUNDLES]
    libraries.append(unpack(opus_sources.NAME, opus_sources.verify()))
    tls, srtp, vp8, opus = [root for root, _ in libraries]
    cc = ["clang", "-std=c11", "-Os", "-fPIC", "-fvisibility=hidden", "-DNDEBUG",
          "-fno-strict-aliasing", "-ffunction-sections", "-fdata-sections",
          "-fno-asynchronous-unwind-tables", f"-ffile-prefix-map={OUT}=rtc"]
    others = ["-DHAVE_CONFIG_H", '-DMBEDTLS_CONFIG_FILE="dtls.h"', "-Inative",
              f"-I{tls}/include", f"-I{srtp}/include", f"-I{srtp}/crypto/include", f"-I{vp8}"]
    decoder = opus_sources.flags(opus)
    compiler_env = os.environ.copy()
    if GUEST:
        # Keep Clang's builtin headers, but never let __has_include select a
        # host libc header (notably arpa/inet.h in Mbed TLS) for the guest.
        for name in ("CPATH", "C_INCLUDE_PATH"):
            compiler_env.pop(name, None)
        cc += ["--target=" + os.environ["CARGO_CFG_TARGET_ARCH"] + "-unknown-none-elf",
               "-ffreestanding", "-nostdlibinc", "-fno-stack-protector", "-Inative/freestanding"]
        decoder += ["-Inative/opus"]
    sources = [source for _, files in libraries for source in sorted(files)]
    sources.extend(p for p in sorted(Path("native").rglob("*.c"))
                   if GUEST or "freestanding" not in p.parts)
    objects = [OUT / f"{i}.o" for i in range(len(sources))]

    def compile_source(pair):
        src, obj = pair
        flags = decoder if opus in src.parents or src == Path("native/opus.c") else others
        subprocess.run([*cc, *flags, "-c", src, "-o", obj], check=True, env=compiler_env)

    with ThreadPoolExecutor(max_workers=min(8, int(os.environ.get("NUM_JOBS", 4)))) as pool:
        list(pool.map(compile_source, zip(sources, objects)))
    archive = OUT / "librtc.a"
    archive.unlink(missing_ok=True)
    subprocess.run([archive_tool(), "crs", archive, *objects], check=True)


if __name__ == "__main__":
    main()
