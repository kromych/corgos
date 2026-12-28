//! Round 1 adversarial archive and decompression bomb fuzz tests for `corgos_pkg`.

use corgos_pkg::archive::{extract_cpio_stream, extract_tar_stream, parse_ar, rpm_payload_slice};
use corgos_pkg::decompress::decompress_all_bounded;
use corgos_pkg::{ByteSource, FsSink, PkgError};
use miniz_oxide::deflate::compress_to_vec;

struct SliceSource<'a>(&'a [u8]);
impl ByteSource for SliceSource<'_> {
    fn read(&mut self, dst: &mut [u8]) -> Result<usize, PkgError> {
        let n = dst.len().min(self.0.len());
        dst[..n].copy_from_slice(&self.0[..n]);
        self.0 = &self.0[n..];
        Ok(n)
    }
}

struct NullSink(Vec<String>);
impl FsSink for NullSink {
    type FileHandle = ();
    fn mkdir_p(&mut self, path: &str, _mode: u32) -> Result<(), PkgError> {
        self.0.push(String::from(path));
        Ok(())
    }
    fn create_file(&mut self, path: &str, _mode: u32) -> Result<(), PkgError> {
        self.0.push(String::from(path));
        Ok(())
    }
    fn write_file(&mut self, _h: &mut (), _data: &[u8]) -> Result<(), PkgError> {
        Ok(())
    }
    fn finish_file(&mut self, _h: ()) -> Result<(), PkgError> {
        Ok(())
    }
    fn create_symlink(&mut self, link_path: &str, _target: &str) -> Result<(), PkgError> {
        self.0.push(String::from(link_path));
        Ok(())
    }
    fn create_hard_link(&mut self, _existing: &str, new_link: &str) -> Result<(), PkgError> {
        self.0.push(String::from(new_link));
        Ok(())
    }
}

#[test]
fn test_cpio_rejects_4gib_namesize_oom_bomb() {
    // 110-byte SVR4 newc CPIO header with namesize = 0xFFFFFFFF (4 GiB).
    let mut hdr = *b"07070100000000000081a4000000000000000000000001000000000000000000000000000000000000000000000000FFFFFFFF00000000";
    assert_eq!(hdr.len(), 110);
    let mut src = SliceSource(&hdr);
    let mut sink = NullSink(Vec::new());
    assert!(
        extract_cpio_stream(&mut src, "/jail", &mut sink).is_err(),
        "4 GiB CPIO namesize bomb must be rejected without allocating"
    );
    // Also reject namesize = 0.
    hdr[94..102].copy_from_slice(b"00000000");
    let mut src0 = SliceSource(&hdr);
    assert!(extract_cpio_stream(&mut src0, "/jail", &mut sink).is_err());
}

#[test]
fn test_tar_rejects_pax_slice_panic_and_confines_traversal() {
    // Craft a tar PAX ('x') header containing a malformed record `1 a=b` (`rec_len <= sp + 1`),
    // followed by a traversal file `../../../../etc/shadow`.
    let mut tar = vec![0u8; 512 * 4];
    // Block 0: PAX extended header ('x'), size = 6 ("1 a=b\n")
    tar[0..8].copy_from_slice(b"paxhdr\0\0");
    tar[124..135].copy_from_slice(b"00000000006");
    tar[156] = b'x';
    // Block 1: malformed PAX body
    tar[512..518].copy_from_slice(b"1 a=b\n");
    // Block 2: traversal file header (`../../../../etc/shadow`, size 0)
    let bad_name = b"../../../../etc/shadow";
    tar[1024..1024 + bad_name.len()].copy_from_slice(bad_name);
    tar[1024 + 124..1024 + 135].copy_from_slice(b"00000000000");
    tar[1024 + 156] = b'0';
    // Keep the fixture valid through the header check so it reaches the PAX parser.
    for start in [0, 1024] {
        let hdr = &mut tar[start..start + 512];
        hdr[148..156].fill(b' ');
        let sum: u32 = hdr.iter().map(|&b| b as u32).sum();
        hdr[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    }

    let mut src = SliceSource(&tar);
    let mut sink = NullSink(Vec::new());
    let n = extract_tar_stream(&mut src, "/jail", 0, &mut sink).expect("tar extract");
    assert_eq!(n, 1);
    for p in &sink.0 {
        assert!(p.starts_with("/jail/"), "path escaped jail: {p}");
    }
}

#[test]
fn test_gzip_decompression_bomb_blocked_by_bound() {
    // Compress 4 MiB of zeros into a tiny ~4 KiB gzip stream and verify `decompress_all_bounded`
    // aborts once the 1 MiB ceiling is exceeded.
    let zeros = vec![0u8; 4 * 1024 * 1024];
    let deflated = compress_to_vec(&zeros, 6);
    let mut gz = Vec::with_capacity(10 + deflated.len() + 8);
    gz.extend_from_slice(&[0x1F, 0x8B, 8, 0, 0, 0, 0, 0, 0, 3]);
    gz.extend_from_slice(&deflated);
    gz.extend_from_slice(&[0u8; 8]);
    assert!(gz.len() < 16384);

    assert!(
        decompress_all_bounded(&gz, 1024 * 1024).is_err(),
        "4 MiB gzip bomb must be rejected by 1 MiB decompression ceiling"
    );
}

#[test]
fn test_ar_rpm_and_archive_fuzz_no_panic() {
    let mut x = 0xCAFE_BABE_1234_5678u64;
    for _ in 0..300 {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        let len = (x as usize % 256) + 1;
        let mut buf = vec![0u8; len];
        for b in &mut buf {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            *b = (x & 0xFF) as u8;
        }
        let _ = parse_ar(&buf);
        let _ = rpm_payload_slice(&buf);
        let _ = decompress_all_bounded(&buf, 65536);
        let mut src = SliceSource(&buf);
        let mut sink = NullSink(Vec::new());
        let _ = extract_tar_stream(&mut src, "/jail", 0, &mut sink);
    }
}
