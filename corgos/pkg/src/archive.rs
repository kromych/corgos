//! Jail-confined streaming `ar` (`.deb`), USTAR/PAX/GNU `tar`, and RPM v3/v4 + SVR4 `cpio`
//! extractors.
//!
//! Every extracted path is validated through `corgos_elf_posix::jail::{resolve_in_jail,
//! is_confined_to_jail}` before touching the target [`FsSink`].
//!
//! Limitations: PAX global headers (`g`) and special device/FIFO entries are skipped; symlink
//! targets are stored verbatim (to be resolved inside the jail by the VFS), while hard-link
//! targets are normalized and confined inside `jail_root`.

use crate::decompress::AutoDecompressor;
use crate::{ByteSource, FsSink, PkgError};
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use corgos_elf_posix::jail::{is_confined_to_jail, resolve_in_jail};

const MAX_ARCHIVE_ENTRIES: usize = 65_536;
const MAX_ARCHIVE_TOTAL_BYTES: u64 = 512 * 1024 * 1024;
const MAX_CPIO_NAME_BYTES: usize = 4096;

/// Parse a Unix `ar` archive (used by Debian `.deb` files) into `(member_name, payload_bytes)`.
pub fn parse_ar(data: &[u8]) -> Result<Vec<(&str, &[u8])>, PkgError> {
    if data.len() < 8 || &data[..8] != b"!<arch>\n" {
        return Err(PkgError::InvalidFormat(String::from("missing !<arch> magic")));
    }
    let mut pos = 8usize;
    let mut out = Vec::new();
    while pos + 60 <= data.len() && out.len() < 1024 {
        let hdr = &data[pos..pos + 60];
        pos += 60;
        if &hdr[58..60] != b"`\n" {
            return Err(PkgError::InvalidFormat(String::from("bad ar header trailer")));
        }
        let raw_name = core::str::from_utf8(&hdr[0..16])
            .map_err(|_| PkgError::InvalidFormat(String::from("non-utf8 ar member name")))?
            .trim()
            .trim_end_matches('/');
        let size_str = core::str::from_utf8(&hdr[48..58])
            .map_err(|_| PkgError::InvalidFormat(String::from("non-utf8 ar size")))?
            .trim();
        let size = size_str
            .parse::<usize>()
            .map_err(|_| PkgError::InvalidFormat(String::from("invalid ar member size")))?;
        if size > data.len().saturating_sub(pos) {
            return Err(PkgError::InvalidFormat(String::from("truncated ar member")));
        }
        out.push((raw_name, &data[pos..pos + size]));
        pos += size;
        if pos % 2 == 1 {
            pos = pos.saturating_add(1);
        }
    }
    Ok(out)
}

fn parse_tar_number(field: &[u8]) -> Result<u64, PkgError> {
    let invalid = || PkgError::InvalidFormat(String::from("invalid tar number"));
    // GNU base-256. Lengths and modes must be nonnegative and fit in u64.
    if let Some(bytes) = field.strip_prefix(&[0x80]) {
        return bytes.iter().try_fold(0u64, |n, &b| {
            n.checked_mul(256).and_then(|n| n.checked_add(b as u64)).ok_or_else(invalid)
        });
    }
    let mut value = 0u64;
    let mut ended = false;
    for &b in field.trim_ascii_start() {
        if b == 0 || b == b' ' {
            ended = true;
        } else if !ended && (b'0'..=b'7').contains(&b) {
            value = value * 8 + u64::from(b - b'0');
        } else {
            return Err(invalid());
        }
    }
    Ok(value)
}

/// Finish only after both the payload and its record padding arrived.
/// A failed read drops the unpublished handle even for a mid-member EOF.
fn copy_member<R: ByteSource, S: FsSink>(
    reader: &mut R, sink: &mut S, mut file: S::FileHandle,
    buf: &mut [u8], mut remaining: u64, padding: u64,
) -> Result<(), PkgError> {
    while remaining != 0 {
        let n = buf.len().min(remaining as usize);
        if reader.read_exact_or_eof(&mut buf[..n])? != n {
            return Err(PkgError::InvalidFormat(String::from("truncated archive member")));
        }
        sink.write_file(&mut file, &buf[..n])?;
        remaining -= n as u64;
    }
    reader.skip_exact(padding)?;
    sink.finish_file(file)
}

fn cstr_trim(field: &[u8]) -> &str {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    core::str::from_utf8(&field[..end]).unwrap_or("")
}

fn strip_path_components(raw: &str, strip: usize) -> Option<String> {
    let mut comps = Vec::new();
    for seg in raw.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        comps.push(seg);
    }
    if comps.len() <= strip {
        return None;
    }
    let mut out = String::new();
    for c in &comps[strip..] {
        out.push('/');
        out.push_str(c);
    }
    Some(out)
}

fn parent_dir(path: &str) -> Option<&str> {
    let t = path.trim_end_matches('/');
    match t.rfind('/') {
        Some(0) | None => None,
        Some(pos) => Some(&t[..pos]),
    }
}

fn parse_pax_records(data: &[u8]) -> (Option<String>, Option<String>, Option<u64>) {
    let mut path = None;
    let mut linkpath = None;
    let mut size = None;
    let mut pos = 0usize;
    while pos < data.len() {
        let Some(sp) = data[pos..].iter().position(|&b| b == b' ') else {
            break;
        };
        let len_str = core::str::from_utf8(&data[pos..pos + sp]).unwrap_or("");
        let Ok(rec_len) = len_str.parse::<usize>() else {
            break;
        };
        if rec_len <= sp + 1 || rec_len > data.len().saturating_sub(pos) {
            break;
        }
        let kv = &data[pos + sp + 1..pos + rec_len];
        let kv_str = core::str::from_utf8(kv).unwrap_or("").trim_end_matches('\n');
        if let Some((k, v)) = kv_str.split_once('=') {
            match k {
                "path" => path = Some(String::from(v)),
                "linkpath" => linkpath = Some(String::from(v)),
                "size" => size = v.parse::<u64>().ok(),
                _ => {}
            }
        }
        pos += rec_len;
    }
    (path, linkpath, size)
}

/// Stream-extract a POSIX USTAR / PAX / GNU `tar` archive confined inside `jail_root`.
pub fn extract_tar_stream<R: ByteSource, S: FsSink>(
    reader: &mut R,
    jail_root: &str,
    strip_components: usize,
    sink: &mut S,
) -> Result<usize, PkgError> {
    let mut hdr = [0u8; 512];
    let mut copy_buf = vec![0u8; 32768];
    let mut extracted = 0usize;
    let mut total_bytes = 0u64;
    let mut next_long_name: Option<String> = None;
    let mut next_long_link: Option<String> = None;
    let mut next_pax_size: Option<u64> = None;

    loop {
        let got = reader.read_exact_or_eof(&mut hdr)?;
        if got == 0 {
            break;
        }
        if got < 512 {
            return Err(PkgError::InvalidFormat(String::from("truncated tar header")));
        }
        if hdr.iter().all(|&b| b == 0) {
            break;
        }
        if extracted >= MAX_ARCHIVE_ENTRIES {
            return Err(PkgError::InvalidFormat(String::from("tar entry limit exceeded")));
        }

        let stored = parse_tar_number(&hdr[148..156])?;
        hdr[148..156].fill(b' ');
        if stored != hdr.iter().map(|&b| u64::from(b)).sum::<u64>() {
            return Err(PkgError::InvalidFormat(String::from("tar header checksum mismatch")));
        }
        let typeflag = hdr[156];
        let size = match next_pax_size.take() {
            Some(n) => n,
            None => parse_tar_number(&hdr[124..136])?,
        };
        let mode = (parse_tar_number(&hdr[100..108])? as u32) & 0o7777;
        let pad = (512 - (size % 512)) % 512;
        let size_with_pad = size
            .checked_add(pad)
            .ok_or_else(|| PkgError::InvalidFormat(String::from("tar size overflow")))?;
        if total_bytes.saturating_add(size) > MAX_ARCHIVE_TOTAL_BYTES {
            return Err(PkgError::InvalidFormat(String::from("tar output byte limit exceeded")));
        }

        // GNU LongName ('L'), GNU LongLink ('K'), or PAX extended header ('x')
        if typeflag == b'L' || typeflag == b'K' || typeflag == b'x' {
            let cap = (size as usize).min(65536);
            let mut meta = vec![0u8; cap];
            if reader.read_exact_or_eof(&mut meta)? != cap {
                return Err(PkgError::InvalidFormat(String::from("truncated tar meta")));
            }
            if size > cap as u64 {
                reader.skip_exact(size - cap as u64)?;
            }
            reader.skip_exact(pad)?;
            match typeflag {
                b'L' => next_long_name = Some(String::from(cstr_trim(&meta))),
                b'K' => next_long_link = Some(String::from(cstr_trim(&meta))),
                b'x' => {
                    let (p, lp, sz) = parse_pax_records(&meta);
                    if p.is_some() {
                        next_long_name = p;
                    }
                    if lp.is_some() {
                        next_long_link = lp;
                    }
                    if sz.is_some() {
                        next_pax_size = sz;
                    }
                }
                _ => {}
            }
            continue;
        }

        // Ignore PAX global header ('g') metadata blocks.
        if typeflag == b'g' {
            reader.skip_exact(size_with_pad)?;
            continue;
        }

        let raw_name = if let Some(ln) = next_long_name.take() {
            ln
        } else {
            let prefix = cstr_trim(&hdr[345..500]);
            let name = cstr_trim(&hdr[0..100]);
            if prefix.is_empty() {
                String::from(name)
            } else {
                format!("{prefix}/{name}")
            }
        };
        let raw_link = next_long_link
            .take()
            .unwrap_or_else(|| String::from(cstr_trim(&hdr[157..257])));

        let Some(virt_rel) = strip_path_components(&raw_name, strip_components) else {
            reader.skip_exact(size_with_pad)?;
            continue;
        };
        let (host_path, _) = resolve_in_jail(jail_root, "/", &virt_rel);
        if !is_confined_to_jail(jail_root, &host_path) {
            return Err(PkgError::JailEscapeBlocked(host_path));
        }

        match typeflag {
            b'5' => {
                sink.mkdir_p(&host_path, if mode == 0 { 0o755 } else { mode })?;
                reader.skip_exact(size_with_pad)?;
            }
            b'0' | 0 => {
                if let Some(pdir) = parent_dir(&host_path) {
                    if is_confined_to_jail(jail_root, pdir) {
                        sink.mkdir_p(pdir, 0o755)?;
                    }
                }
                let fh = sink.create_file(&host_path, if mode == 0 { 0o644 } else { mode })?;
                copy_member(reader, sink, fh, &mut copy_buf, size, pad)?;
                total_bytes += size;
                extracted += 1;
            }
            b'2' => {
                if let Some(pdir) = parent_dir(&host_path) {
                    if is_confined_to_jail(jail_root, pdir) {
                        sink.mkdir_p(pdir, 0o755)?;
                    }
                }
                sink.create_symlink(&host_path, &raw_link)?;
                reader.skip_exact(size_with_pad)?;
                extracted += 1;
            }
            b'1' => {
                if let Some(pdir) = parent_dir(&host_path) {
                    if is_confined_to_jail(jail_root, pdir) {
                        sink.mkdir_p(pdir, 0o755)?;
                    }
                }
                if let Some(target_rel) = strip_path_components(&raw_link, strip_components) {
                    let (target_host, _) = resolve_in_jail(jail_root, "/", &target_rel);
                    if is_confined_to_jail(jail_root, &target_host) {
                        sink.create_hard_link(&target_host, &host_path)?;
                        extracted += 1;
                    }
                }
                reader.skip_exact(size_with_pad)?;
            }
            _ => {
                reader.skip_exact(size_with_pad)?;
            }
        }
    }

    Ok(extracted)
}

/// Extract a Debian `.deb` package (`ar` containing `data.tar.{xz,gz,zst,}`) into `jail_root`.
pub fn extract_deb_to_jail<S: FsSink>(
    deb_bytes: &[u8],
    jail_root: &str,
    sink: &mut S,
) -> Result<usize, PkgError> {
    let members = parse_ar(deb_bytes)?;
    let (_, data_payload) = members
        .into_iter()
        .find(|(name, _)| name.starts_with("data.tar"))
        .ok_or_else(|| PkgError::InvalidFormat(String::from("missing data.tar.* in .deb")))?;
    let mut decomp = AutoDecompressor::new(data_payload)?;
    extract_tar_stream(&mut decomp, jail_root, 0, sink)
}

/// Locate the compressed CPIO payload offset inside an RPM v3/v4 binary package.
pub fn rpm_payload_slice(rpm_bytes: &[u8]) -> Result<&[u8], PkgError> {
    if rpm_bytes.len() < 96 || &rpm_bytes[0..4] != b"\xED\xAB\xEE\xDB" {
        return Err(PkgError::InvalidFormat(String::from("missing RPM lead magic")));
    }
    let mut pos = 96usize;
    // Skip the 8-byte-aligned signature header and the main immutable header.
    for hdr_idx in 0..2 {
        if pos + 16 > rpm_bytes.len() || &rpm_bytes[pos..pos + 3] != b"\x8E\xAD\xE8" {
            return Err(PkgError::InvalidFormat(String::from("missing RPM header magic")));
        }
        let nindex = u32::from_be_bytes(rpm_bytes[pos + 8..pos + 12].try_into().unwrap()) as usize;
        let hsize = u32::from_be_bytes(rpm_bytes[pos + 12..pos + 16].try_into().unwrap()) as usize;
        let header_end = pos
            .checked_add(16)
            .and_then(|v| v.checked_add(nindex.checked_mul(16)?))
            .and_then(|v| v.checked_add(hsize))
            .ok_or_else(|| PkgError::InvalidFormat(String::from("RPM header overflow")))?;
        if header_end > rpm_bytes.len() {
            return Err(PkgError::InvalidFormat(String::from("truncated RPM header")));
        }
        pos = header_end;
        if hdr_idx == 0 {
            let rem = pos % 8;
            if rem != 0 {
                pos += 8 - rem;
            }
        }
    }
    Ok(&rpm_bytes[pos..])
}

fn parse_cpio_hex(field: &[u8]) -> Result<u32, PkgError> {
    let s = core::str::from_utf8(field)
        .map_err(|_| PkgError::InvalidFormat(String::from("non-utf8 cpio hex")))?;
    u32::from_str_radix(s, 16)
        .map_err(|_| PkgError::InvalidFormat(String::from("invalid cpio hex")))
}

/// Stream-extract an SVR4 Newc `cpio` (`070701`/`070702`) stream confined inside `jail_root`.
pub fn extract_cpio_stream<R: ByteSource, S: FsSink>(
    reader: &mut R,
    jail_root: &str,
    sink: &mut S,
) -> Result<usize, PkgError> {
    let mut hdr = [0u8; 110];
    let mut copy_buf = vec![0u8; 32768];
    let mut extracted = 0usize;
    let mut total_bytes = 0u64;

    loop {
        let got = reader.read_exact_or_eof(&mut hdr)?;
        if got == 0 {
            break;
        }
        if got < 110 || (&hdr[0..6] != b"070701" && &hdr[0..6] != b"070702") {
            return Err(PkgError::InvalidFormat(String::from("bad cpio newc magic")));
        }
        if extracted >= MAX_ARCHIVE_ENTRIES {
            return Err(PkgError::InvalidFormat(String::from("cpio entry limit exceeded")));
        }
        let mode = parse_cpio_hex(&hdr[14..22])?;
        let filesize = parse_cpio_hex(&hdr[54..62])? as u64;
        let namesize = parse_cpio_hex(&hdr[94..102])? as usize;
        if namesize == 0 || namesize > MAX_CPIO_NAME_BYTES {
            return Err(PkgError::InvalidFormat(String::from("invalid cpio name length")));
        }
        if total_bytes.saturating_add(filesize) > MAX_ARCHIVE_TOTAL_BYTES {
            return Err(PkgError::InvalidFormat(String::from("cpio output byte limit exceeded")));
        }

        let mut name_buf = vec![0u8; namesize];
        if reader.read_exact_or_eof(&mut name_buf)? != namesize {
            return Err(PkgError::InvalidFormat(String::from("truncated cpio name")));
        }
        let name_pad = (4 - ((110 + namesize) % 4)) % 4;
        if name_pad > 0 {
            reader.skip_exact(name_pad as u64)?;
        }
        let raw_name = cstr_trim(&name_buf);
        let data_pad = (4 - ((filesize as usize) % 4)) % 4;

        if raw_name == "TRAILER!!!" {
            break;
        }

        let Some(virt_rel) = strip_path_components(raw_name, 0) else {
            reader.skip_exact(filesize + data_pad as u64)?;
            continue;
        };
        let (host_path, _) = resolve_in_jail(jail_root, "/", &virt_rel);
        if !is_confined_to_jail(jail_root, &host_path) {
            return Err(PkgError::JailEscapeBlocked(host_path));
        }

        let ftype = mode & 0o170000;
        if ftype == 0o040000 {
            sink.mkdir_p(&host_path, mode & 0o7777)?;
            reader.skip_exact(filesize + data_pad as u64)?;
        } else if ftype == 0o120000 {
            if let Some(pdir) = parent_dir(&host_path) {
                if is_confined_to_jail(jail_root, pdir) {
                    sink.mkdir_p(pdir, 0o755)?;
                }
            }
            let mut target_buf = vec![0u8; (filesize as usize).min(4096)];
            if reader.read_exact_or_eof(&mut target_buf)? != target_buf.len() {
                return Err(PkgError::InvalidFormat(String::from("truncated cpio symlink")));
            }
            if filesize > target_buf.len() as u64 {
                reader.skip_exact(filesize - target_buf.len() as u64)?;
            }
            reader.skip_exact(data_pad as u64)?;
            let target = core::str::from_utf8(&target_buf).unwrap_or("");
            sink.create_symlink(&host_path, target)?;
            extracted += 1;
        } else if ftype == 0o100000 {
            if let Some(pdir) = parent_dir(&host_path) {
                if is_confined_to_jail(jail_root, pdir) {
                    sink.mkdir_p(pdir, 0o755)?;
                }
            }
            let fh = sink.create_file(&host_path, mode & 0o7777)?;
            copy_member(reader, sink, fh, &mut copy_buf, filesize, data_pad as u64)?;
            total_bytes += filesize;
            extracted += 1;
        } else {
            reader.skip_exact(filesize + data_pad as u64)?;
        }
    }
    Ok(extracted)
}

/// Extract an `.rpm` binary package (RPM v3/v4 lead+headers -> gzip/xz/zstd -> SVR4 cpio) into `jail_root`.
pub fn extract_rpm_to_jail<S: FsSink>(
    rpm_bytes: &[u8],
    jail_root: &str,
    sink: &mut S,
) -> Result<usize, PkgError> {
    let payload = rpm_payload_slice(rpm_bytes)?;
    let mut decomp = AutoDecompressor::new(payload)?;
    extract_cpio_stream(&mut decomp, jail_root, sink)
}
