"""Rebuild Snout's offline C source bundles from checked upstream archives.

Run from the project root. Only this maintenance command needs the network,
make and Perl. No objects or test certificates are packaged.
"""
from hashlib import sha256
import io
from pathlib import Path
import subprocess
import tarfile
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
ARCHIVES = ROOT / "target/rtc-native"
DEST = ROOT / "vendor/rtc"
SOURCES = {
    "mbedtls-3.6.8.tar.bz2": (
        "https://github.com/Mbed-TLS/mbedtls/releases/download/mbedtls-3.6.8/mbedtls-3.6.8.tar.bz2",
        "bc54b818e87f49c0b3281dd85d24adaede0e63b4e822e3fbd49c005a38b9595b"),
    "libsrtp-2.8.3.tar.gz": (
        "https://codeload.github.com/cisco/libsrtp/tar.gz/refs/tags/v2.8.3",
        "dd658603493bfca0c66acee174c9655083a267f56f69d92a9d931300eb21b059"),
    "libvpx-1.17.0.tar.gz": (
        "https://codeload.github.com/webmproject/libvpx/tar.gz/refs/tags/v1.17.0",
        "1020f184046187baa2985dbde38e0691f49c44088bca7a1842b0236c6081dc0a"),
}
TLS = """aes asn1parse asn1write bignum bignum_core bignum_mod bignum_mod_raw
block_cipher cipher cipher_wrap constant_time ctr_drbg ecdh ecdsa ecp ecp_curves
ecp_curves_new gcm md oid pk pk_ecc pk_wrap pkparse pkwrite platform platform_util
sha1 sha256 ssl_ciphersuites ssl_client ssl_msg ssl_tls ssl_tls12_client x509
x509_create x509_crt x509write x509write_crt""".split()
SRTP = """srtp/srtp crypto/cipher/cipher crypto/cipher/cipher_test_cases
crypto/cipher/null_cipher crypto/cipher/aes_icm_mbedtls crypto/cipher/aes_gcm_mbedtls
crypto/hash/auth crypto/hash/auth_test_cases crypto/hash/null_auth crypto/hash/hmac_mbedtls
crypto/kernel/alloc crypto/kernel/crypto_kernel crypto/kernel/err crypto/kernel/key
crypto/math/datatypes crypto/replay/rdb crypto/replay/rdbx""".split()


def extract(folder, archive):
    url, digest = SOURCES[archive]
    path = ARCHIVES / archive
    if not path.exists():
        subprocess.run(["curl", "-fsSL", url, "-o", path], check=True)
    if sha256(path.read_bytes()).hexdigest() != digest:
        raise ValueError(f"Source digest mismatch for {archive}")
    with tarfile.open(path) as bundle:
        bundle.extractall(folder, filter="data")
    return folder / archive.split(".tar.")[0]


def bundle(base, files):
    name = base.name
    for notice in ("LICENSE", "PATENTS", "AUTHORS"):
        path = base / notice
        if path.exists():
            (DEST / f"{name}-{notice}").write_bytes(path.read_bytes())
    out = DEST / f"{name}.tar.xz"
    with tarfile.open(out, "w:xz", format=tarfile.GNU_FORMAT) as package:
        for path in sorted(set(files)):
            data = path.read_bytes()
            info = tarfile.TarInfo(f"{name}/{path.relative_to(base).as_posix()}")
            info.size = len(data)
            package.addfile(info, io.BytesIO(data))
    print(sha256(out.read_bytes()).hexdigest(), out.name)


def vpx(base):
    build = base / "out"
    build.mkdir()
    subprocess.run(["../configure", "--target=generic-gnu", "--disable-examples",
                    "--disable-tools", "--disable-docs", "--disable-unit-tests",
                    "--disable-webm-io", "--disable-vp9", "--enable-realtime-only",
                    "--disable-multithread", "--disable-runtime-cpu-detect",
                    "--disable-postproc", "--disable-libyuv", "--enable-pic"],
                   cwd=build, check=True)
    subprocess.run(["make", "-j4"], cwd=build, check=True)
    files = []
    for dependency in build.rglob("*.c.d"):
        for token in dependency.read_text().split():
            if token.startswith("../") and token.endswith((".c", ".h")):
                files.append((build / token).resolve())
    for header in build.glob("*.h"):
        text = header.read_text()
        for feature in ("HAVE_PTHREAD_H", "HAVE_UNISTD_H", "CONFIG_OS_SUPPORT"):
            text = text.replace(f"#define {feature} 1", f"#define {feature} 0")
        path = base / header.name
        path.write_text(text)
        files.append(path)
    bundle(base, files)


def main():
    ARCHIVES.mkdir(exist_ok=True, parents=True)
    DEST.mkdir(exist_ok=True, parents=True)
    with TemporaryDirectory() as temp:
        tls, srtp, vp8 = [extract(Path(temp).resolve(), a) for a in SOURCES]
        bundle(tls, [*tls.glob("include/**/*.h"), *tls.glob("library/*.h"),
                     *(tls / f"library/{name}.c" for name in TLS)])
        bundle(srtp, [*srtp.glob("include/*.h"), *srtp.glob("crypto/**/*.h"),
                      *(srtp / f"{name}.c" for name in SRTP)])
        vpx(vp8)


if __name__ == "__main__":
    main()
