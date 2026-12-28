//! Host unit & integration tests for `corgos_pkg`:
//! 1. `.deb` (`ar` + `data.tar.xz` / `data.tar.gz` / `data.tar.zst`) extraction + jail confinement
//! 2. `.rpm` (RPM v4 header + gzip/xz CPIO `070701`) extraction + jail confinement
//! 3. Adversarial tar/cpio path-traversal (`../../etc/passwd`) rejection
//! 4. Debian `Packages` parser + transitive `Depends`/`Provides`/alternative topological solver
//! 5. Fedora `repomd.xml` + `primary.xml` parser

use corgos_pkg::archive::{extract_deb_to_jail, extract_rpm_to_jail};
use corgos_pkg::debian::{DebIndex, TOOLCHAIN_SEED_PACKAGES};
use corgos_pkg::decompress::{decompress_all, sha256_hex, verify_sha256_hex};
use corgos_pkg::rpm::{parse_repomd_primary_href, parse_rpm_primary_xml};
use corgos_pkg::{FsSink, PkgError};
use std::collections::BTreeMap;

#[derive(Default)]
struct MemJailFs {
    dirs: Vec<String>,
    files: BTreeMap<String, Vec<u8>>,
    symlinks: BTreeMap<String, String>,
    hardlinks: Vec<(String, String)>,
}

impl FsSink for MemJailFs {
    type FileHandle = (String, Vec<u8>);

    fn mkdir_p(&mut self, host_path: &str, _mode: u32) -> Result<(), PkgError> {
        self.dirs.push(String::from(host_path));
        Ok(())
    }
    fn create_file(&mut self, host_path: &str, _mode: u32) -> Result<Self::FileHandle, PkgError> {
        Ok((String::from(host_path), Vec::new()))
    }
    fn write_file(&mut self, handle: &mut Self::FileHandle, data: &[u8]) -> Result<(), PkgError> {
        handle.1.extend_from_slice(data);
        Ok(())
    }
    fn finish_file(&mut self, handle: Self::FileHandle) -> Result<(), PkgError> {
        self.files.insert(handle.0, handle.1);
        Ok(())
    }
    fn create_symlink(&mut self, host_path: &str, target: &str) -> Result<(), PkgError> {
        self.symlinks.insert(String::from(host_path), String::from(target));
        Ok(())
    }
    fn create_hard_link(&mut self, existing: &str, new: &str) -> Result<(), PkgError> {
        self.hardlinks.push((String::from(existing), String::from(new)));
        Ok(())
    }
}

fn make_tar_entry(name: &str, typeflag: u8, data: &[u8], linkname: &str) -> Vec<u8> {
    let mut hdr = [0u8; 512];
    let nb = name.as_bytes();
    hdr[..nb.len()].copy_from_slice(nb);
    hdr[100..108].copy_from_slice(b"0000755\0");
    hdr[108..116].copy_from_slice(b"0000000\0");
    hdr[116..124].copy_from_slice(b"0000000\0");
    let sz_oct = format!("{:011o}\0", data.len());
    hdr[124..136].copy_from_slice(sz_oct.as_bytes());
    hdr[136..148].copy_from_slice(b"00000000000\0");
    hdr[148..156].copy_from_slice(b"        ");
    hdr[156] = typeflag;
    let lb = linkname.as_bytes();
    hdr[157..157 + lb.len()].copy_from_slice(lb);
    hdr[257..263].copy_from_slice(b"ustar\0");
    hdr[263..265].copy_from_slice(b"00");
    let csum: u32 = hdr.iter().map(|&b| b as u32).sum();
    let cs_oct = format!("{csum:06o}\0 ");
    hdr[148..156].copy_from_slice(cs_oct.as_bytes());

    let mut out = hdr.to_vec();
    out.extend_from_slice(data);
    let pad = (512 - (data.len() % 512)) % 512;
    out.resize(out.len() + pad, 0);
    out
}

#[test]
fn incomplete_or_corrupt_member_never_replaces_previous_file() {
    use corgos_pkg::{archive::extract_tar_stream, decompress::AutoDecompressor};
    let path = "/jail/note";
    let mut fs = MemJailFs::default();
    fs.files.insert(path.into(), b"keep".to_vec());
    let mut entry = make_tar_entry("note", b'0', b"change", "");
    for end in 1..entry.len() {
        let mut reader = AutoDecompressor::Raw(&entry[..end]);
        assert!(extract_tar_stream(&mut reader, "/jail", 0, &mut fs).is_err(), "cut {end}");
        assert_eq!(fs.files[path], b"keep");
    }
    for i in [0, 100, 124, 148, 156, 500] {
        entry[i] ^= 1;
        let mut reader = AutoDecompressor::Raw(&entry);
        assert!(extract_tar_stream(&mut reader, "/jail", 0, &mut fs).is_err());
        assert_eq!(fs.files[path], b"keep");
        entry[i] ^= 1;
    }
    let mut reader = AutoDecompressor::Raw(&entry);
    assert_eq!(extract_tar_stream(&mut reader, "/jail", 0, &mut fs).unwrap(), 1);
    assert_eq!(fs.files[path], b"change");
}

fn make_ar_archive(members: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = b"!<arch>\n".to_vec();
    for &(name, payload) in members {
        let hdr = format!("{name:<16}0           0     0     100644  {:<10}`\n", payload.len());
        out.extend_from_slice(hdr.as_bytes());
        out.extend_from_slice(payload);
        if payload.len() % 2 == 1 {
            out.push(b'\n');
        }
    }
    out
}

fn gzip_compress_uncompressed_deflate(raw: &[u8]) -> Vec<u8> {
    // Valid RFC 1952 gzip wrapping `miniz_oxide`-compressed deflate data.
    let deflated = miniz_oxide::deflate::compress_to_vec(raw, 6);
    let mut out = vec![0x1F, 0x8B, 0x08, 0x00, 0, 0, 0, 0, 0, 0xFF];
    out.extend_from_slice(&deflated);
    out.extend_from_slice(&0u32.to_le_bytes()); // CRC placeholder
    out.extend_from_slice(&(raw.len() as u32).to_le_bytes());
    out
}

#[test]
fn test_deb_extract_jail_confinement_and_symlinks() {
    let mut tar = Vec::new();
    tar.extend_from_slice(&make_tar_entry("./usr/bin/gcc", b'0', b"ELF-GCC-DATA", ""));
    tar.extend_from_slice(&make_tar_entry("./usr/bin/cc", b'2', &[], "gcc"));
    // Path traversal entry inside tar must be clamped inside `/linux`.
    tar.extend_from_slice(&make_tar_entry("../../../etc/pwned", b'0', b"CLAMPED", ""));
    tar.resize(tar.len() + 1024, 0);

    let gz_tar = gzip_compress_uncompressed_deflate(&tar);
    let deb = make_ar_archive(&[("debian-binary", b"2.0\n"), ("data.tar.gz", &gz_tar)]);

    let mut sink = MemJailFs::default();
    let count = extract_deb_to_jail(&deb, "/linux", &mut sink).expect("extract deb");
    assert_eq!(count, 3);
    assert_eq!(sink.files.get("/linux/usr/bin/gcc").unwrap(), b"ELF-GCC-DATA");
    assert_eq!(sink.symlinks.get("/linux/usr/bin/cc").unwrap(), "gcc");
    // Path traversal `../../../etc/pwned` must stay confined to `/linux/etc/pwned`, not `/etc/pwned`.
    assert!(sink.files.contains_key("/linux/etc/pwned"));
    assert!(!sink.files.contains_key("/etc/pwned"));

    // Verify SHA-256 round-trip
    let h = sha256_hex(&deb);
    assert!(verify_sha256_hex(&deb, &h));
    assert!(!verify_sha256_hex(&deb, "0000"));
}

#[test]
fn test_rpm_extract_cpio_newc_into_jail() {
    // Build a valid SVR4 newc cpio archive containing `./usr/bin/rustc` and `TRAILER!!!`
    fn cpio_entry(name: &str, mode: u32, data: &[u8]) -> Vec<u8> {
        let namesize = name.len() + 1;
        let hdr = format!(
            "070701{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}",
            1, mode, 0, 0, 1, 0, data.len(), 0, 0, 0, 0, namesize, 0
        );
        let mut out = hdr.into_bytes();
        out.extend_from_slice(name.as_bytes());
        out.push(0);
        while out.len() % 4 != 0 {
            out.push(0);
        }
        out.extend_from_slice(data);
        while out.len() % 4 != 0 {
            out.push(0);
        }
        out
    }
    let mut cpio = cpio_entry("./usr/bin/rustc", 0o100755, b"ELF-RUSTC-RPM");
    cpio.extend_from_slice(&cpio_entry("TRAILER!!!", 0, &[]));
    let gz_cpio = gzip_compress_uncompressed_deflate(&cpio);

    // Build minimal valid RPM v4 lead (96 B) + 2 empty headers (16 B each, aligned to 8 B) + payload
    let mut rpm = vec![0u8; 96];
    rpm[0..4].copy_from_slice(b"\xED\xAB\xEE\xDB");
    for _ in 0..2 {
        let mut h = [0u8; 16];
        h[0..4].copy_from_slice(&[0x8E, 0xAD, 0xE8, 0x01]);
        rpm.extend_from_slice(&h);
    }
    rpm.extend_from_slice(&gz_cpio);

    let mut sink = MemJailFs::default();
    let count = extract_rpm_to_jail(&rpm, "/linux", &mut sink).expect("extract rpm");
    assert_eq!(count, 1);
    assert_eq!(sink.files.get("/linux/usr/bin/rustc").unwrap(), b"ELF-RUSTC-RPM");
}

#[test]
fn test_debian_index_and_transitive_dependency_closure() {
    let sample = "\
Package: libc6
Version: 2.36-9
Filename: pool/main/g/glibc/libc6_2.36-9_arm64.deb
SHA256: aaaa
Size: 100

Package: libgcc-s1
Version: 12.2.0
Depends: libc6 (>= 2.34)
Filename: pool/main/g/gcc-12/libgcc-s1.deb
SHA256: bbbb
Size: 50

Package: gcc-12
Version: 12.2.0
Depends: libc6, libgcc-s1, binutils | gold
Provides: c-compiler
Filename: pool/main/g/gcc-12/gcc-12.deb
SHA256: cccc
Size: 200

Package: binutils
Version: 2.40
Depends: libc6
Filename: pool/main/b/binutils/binutils.deb
SHA256: dddd
Size: 150

Package: gcc
Version: 4:12.2.0
Depends: gcc-12
Filename: pool/main/g/gcc-defaults/gcc.deb
SHA256: eeee
Size: 10
";
    let mut idx = DebIndex::new();
    assert_eq!(idx.parse_str(sample), 5);
    let plan = idx.resolve_closure(&["gcc"]);
    let names: Vec<&str> = plan.iter().map(|p| p.name.as_str()).collect();
    assert_eq!(names, vec!["libc6", "libgcc-s1", "binutils", "gcc-12", "gcc"]);

    // Verify `Provides` virtual package resolution (`c-compiler` -> `gcc-12`)
    let vplan = idx.resolve_closure(&["c-compiler"]);
    assert!(vplan.iter().any(|p| p.name == "gcc-12"));
    assert!(TOOLCHAIN_SEED_PACKAGES.contains(&"gcc"));
    assert!(TOOLCHAIN_SEED_PACKAGES.contains(&"g++"));
    assert!(TOOLCHAIN_SEED_PACKAGES.contains(&"clang"));
    assert!(TOOLCHAIN_SEED_PACKAGES.contains(&"rustc"));
}

#[test]
fn test_rpm_repomd_and_primary_xml_parser() {
    let repomd = r#"<repomd><data type="primary"><location href="repodata/abc-primary.xml.gz"/></data></repomd>"#;
    assert_eq!(
        parse_repomd_primary_href(repomd).as_deref(),
        Some("repodata/abc-primary.xml.gz")
    );
    let primary = r#"<metadata><package type="rpm"><name>gcc</name><arch>aarch64</arch><checksum type="sha256">deadbeef</checksum><location href="Packages/g/gcc.rpm"/></package></metadata>"#;
    let pkgs = parse_rpm_primary_xml(primary, "aarch64");
    assert_eq!(pkgs.len(), 1);
    assert_eq!(pkgs[0].name, "gcc");
    assert_eq!(pkgs[0].location_href, "Packages/g/gcc.rpm");
    assert_eq!(pkgs[0].sha256, "deadbeef");
    let raw = decompress_all(b"plain-uncompressed-ok").unwrap();
    assert_eq!(raw, b"plain-uncompressed-ok");
}

#[test]
fn test_bzip2_decoder_against_real_system_bzip2() {
    use corgos_pkg::decompress::{detect_compression, CompressionKind};
    use std::io::Write;
    use std::process::{Command, Stdio};

    let compress = |input: &[u8], level: &str| -> Vec<u8> {
        let mut child = Command::new("bzip2")
            .args([level, "-c"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("host bzip2 required");
        child.stdin.as_mut().unwrap().write_all(input).unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success(), "bzip2 {level} failed");
        out.stdout
    };

    // 1. Empty payload, repetitive RLE1 payload (runs of 4, 5, 260 identical bytes), and mixed binary
    let mut mixed = Vec::new();
    let mut x = 0x1234_5678u64;
    for i in 0..140_000usize {
        if i % 500 < 20 {
            mixed.push(b'A'); // exercise RLE1 20-byte run
        } else {
            x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            mixed.push((x >> 33) as u8);
        }
    }
    let long_run = vec![b'Z'; 5000];
    let text = b"CorgOS no_std BZip2 decoder test payload. AAAA BBBBB CCCCCCCCCCCC 0123456789\n".repeat(200);

    for (name, payload, lvl) in [
        ("empty", &[][..], "-1"),
        ("text-1", &text[..], "-1"),
        ("text-9", &text[..], "-9"),
        ("long-rle", &long_run[..], "-5"),
        ("multi-block-100k", &mixed[..], "-1"), // > 100 KB at -1 forces multiple BZip2 blocks
    ] {
        let bz = compress(payload, lvl);
        assert_eq!(detect_compression(&bz), CompressionKind::Bzip2, "{name}");
        let decoded = decompress_all(&bz).unwrap_or_else(|e| panic!("bzip2 {name} failed: {e:?}"));
        assert_eq!(decoded, payload, "bzip2 {name} payload mismatch");
    }

    // 2. Concatenated multi-stream .bz2
    let mut concat = compress(b"first-stream-", "-1");
    concat.extend_from_slice(&compress(b"second-stream-ok!", "-9"));
    assert_eq!(decompress_all(&concat).unwrap(), b"first-stream-second-stream-ok!");

    // 3. Corrupted CRC must be rejected.
    let mut corrupted = compress(&text, "-1");
    let last = corrupted.len() - 1;
    corrupted[last] ^= 0xFF;
    assert!(decompress_all(&corrupted).is_err(), "corrupted bzip2 CRC must fail");
}

#[test]
fn test_create_linux_jail_from_root_tar_gz_bz2_xz() {
    use corgos_pkg::archive::extract_tar_stream;
    use corgos_pkg::decompress::{detect_compression, AutoDecompressor, CompressionKind};
    use std::io::Write;
    use std::process::{Command, Stdio};

    let mut tar = Vec::new();
    tar.extend_from_slice(&make_tar_entry("bin/", b'5', &[], ""));
    tar.extend_from_slice(&make_tar_entry("bin/busybox", b'0', b"\x7fELF-JAIL-ROOTFS", ""));
    tar.extend_from_slice(&make_tar_entry("bin/sh", b'2', &[], "busybox"));
    tar.extend_from_slice(&make_tar_entry("etc/os-release", b'0', b"NAME=CorgOS-Jail\n", ""));
    tar.extend_from_slice(&make_tar_entry("../../etc/escape_attempt", b'0', b"CONFINED", ""));
    tar.resize(tar.len() + 1024, 0);

    let run_comp = |prog: &str, args: &[&str]| -> Vec<u8> {
        let mut child = Command::new(prog)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap_or_else(|e| panic!("spawn {prog}: {e}"));
        child.stdin.as_mut().unwrap().write_all(&tar).unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success(), "{prog} failed");
        out.stdout
    };

    let cases = [
        ("root.tar.gz", CompressionKind::Gzip, run_comp("gzip", &["-c"])),
        ("root.tar.bz2", CompressionKind::Bzip2, run_comp("bzip2", &["-c"])),
        ("root.tar.xz", CompressionKind::Xz, run_comp("xz", &["-c"])),
    ];

    for (label, expected_kind, blob) in cases {
        assert_eq!(detect_compression(&blob), expected_kind, "{label}");
        let mut decomp = AutoDecompressor::new(&blob).expect(label);
        let mut sink = MemJailFs::default();
        let jail_root = format!("/jails/{label}");
        let cnt = extract_tar_stream(&mut decomp, &jail_root, 0, &mut sink).expect(label);
        assert_eq!(cnt, 4, "{label} extracted count");
        assert_eq!(
            sink.files.get(&format!("{jail_root}/bin/busybox")).unwrap(),
            b"\x7fELF-JAIL-ROOTFS"
        );
        assert_eq!(
            sink.symlinks.get(&format!("{jail_root}/bin/sh")).unwrap(),
            "busybox"
        );
        assert_eq!(
            sink.files.get(&format!("{jail_root}/etc/os-release")).unwrap(),
            b"NAME=CorgOS-Jail\n"
        );
        assert!(sink.files.contains_key(&format!("{jail_root}/etc/escape_attempt")));
        assert!(!sink.files.contains_key("/etc/escape_attempt"));
    }
}

/// Live Debian Bookworm closure sizing test (run manually with `--ignored`).
/// Verifies `corgos_pkg` downloads and resolves `gcc`, `g++`, `clang`, and `rustc`.
#[test]
#[ignore]
fn test_live_debian_bookworm_toolchain_closure() {
    // Download Debian Bookworm arm64 `Packages.gz` via curl and resolve closure.
    let out = std::process::Command::new("curl")
        .args(["-fsSL", "http://deb.debian.org/debian/dists/bookworm/main/binary-arm64/Packages.gz"])
        .output()
        .expect("curl Packages.gz");
    assert!(out.status.success());
    let mut decomp = corgos_pkg::decompress::AutoDecompressor::new(&out.stdout).expect("gzip");
    let mut idx = DebIndex::new();
    let parsed = idx.parse_from_source(&mut decomp).expect("parse Packages.gz");
    let closure = idx.resolve_closure(TOOLCHAIN_SEED_PACKAGES);
    let total_bytes: u64 = closure.iter().map(|p| p.size).sum();
    eprintln!(
        "[DEBIAN CLOSURE OK] parsed={parsed} total pkgs; toolchain closure = {} .debs, {:.1} MiB download!",
        closure.len(),
        (total_bytes as f64) / (1024.0 * 1024.0)
    );
    assert!(closure.iter().any(|p| p.name == "gcc" || p.name == "gcc-12"));
    assert!(closure.iter().any(|p| p.name == "g++" || p.name == "g++-12"));
    assert!(closure.iter().any(|p| p.name.starts_with("clang")));
    assert!(closure.iter().any(|p| p.name == "rustc"));
}
