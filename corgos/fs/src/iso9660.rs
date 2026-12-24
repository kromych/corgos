//! `no_std + alloc` ISO 9660 (ECMA-119) + Rock Ridge (`NM`/`PX`) + El Torito UEFI reader/writer.
//!
//! Zero `unsafe` code. Supports streaming random-access reads over any [`IsoSource`]
//! (so `vfsd` can loop-mount multi-GiB ISOs without loading them into RAM) and packing
//! arbitrary directory trees into standard 2048-byte-sector ISO 9660 images with optional
//! El Torito UEFI (`0xEF`) boot catalogs.
//!
//! Limitations: level-1/Rock-Ridge names up to 255 bytes; single-extent files up to 4 GiB
//! per ISO 9660 32-bit extent length field; no Joliet UCS-2 supplementary volume descriptor.

#![forbid(unsafe_code)]

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

pub const ISO_SECTOR_SIZE: usize = 2048;
const PVD_SECTOR: u32 = 16;
const FLAG_DIR: u8 = 0x02;

/// Random-access byte source backing an ISO 9660 image (slice, host file, or `vfsd` file).
pub trait IsoSource {
    fn byte_len(&self) -> u64;
    fn read_at(&self, offset: u64, dst: &mut [u8]) -> Result<usize, i32>;
}

impl IsoSource for [u8] {
    fn byte_len(&self) -> u64 {
        self.len() as u64
    }

    fn read_at(&self, offset: u64, dst: &mut [u8]) -> Result<usize, i32> {
        let off = offset as usize;
        if off >= self.len() {
            return Ok(0);
        }
        let take = dst.len().min(self.len() - off);
        dst[..take].copy_from_slice(&self[off..off + take]);
        Ok(take)
    }
}

impl IsoSource for Vec<u8> {
    fn byte_len(&self) -> u64 {
        self.len() as u64
    }

    fn read_at(&self, offset: u64, dst: &mut [u8]) -> Result<usize, i32> {
        self.as_slice().read_at(offset, dst)
    }
}

/// Decoded ISO 9660 directory entry (with Rock Ridge `NM`/`PX` overrides when present).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IsoEntry {
    pub name: String,
    pub is_dir: bool,
    pub extent_lba: u32,
    pub size: u32,
    pub mode: u32,
}

/// Parsed Primary Volume Descriptor metadata.
#[derive(Debug, Clone)]
pub struct IsoVolumeInfo {
    pub volume_id: String,
    pub block_size: u16,
    pub volume_sectors: u32,
    pub root_lba: u32,
    pub root_size: u32,
    pub has_el_torito: bool,
}

fn read_u16_le(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}

fn read_u32_le(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

fn write_both_u16(b: &mut [u8], off: usize, v: u16) {
    b[off..off + 2].copy_from_slice(&v.to_le_bytes());
    b[off + 2..off + 4].copy_from_slice(&v.to_be_bytes());
}

fn write_both_u32(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_le_bytes());
    b[off + 4..off + 8].copy_from_slice(&v.to_be_bytes());
}

fn read_exact_at<S: IsoSource + ?Sized>(src: &S, offset: u64, dst: &mut [u8]) -> Result<(), i32> {
    let mut done = 0usize;
    while done < dst.len() {
        let n = src.read_at(offset + done as u64, &mut dst[done..])?;
        if n == 0 {
            return Err(-5);
        }
        done += n;
    }
    Ok(())
}

/// Probe and parse the ISO 9660 Primary Volume Descriptor (and optional El Torito Boot Record).
pub fn parse_volume<S: IsoSource + ?Sized>(src: &S) -> Result<IsoVolumeInfo, i32> {
    let mut sec = [0u8; ISO_SECTOR_SIZE];
    let mut pvd: Option<IsoVolumeInfo> = None;
    let mut has_el_torito = false;

    for lba in PVD_SECTOR..PVD_SECTOR + 16 {
        let off = (lba as u64) * ISO_SECTOR_SIZE as u64;
        if off + ISO_SECTOR_SIZE as u64 > src.byte_len() {
            break;
        }
        read_exact_at(src, off, &mut sec)?;
        if &sec[1..6] != b"CD001" {
            break;
        }
        match sec[0] {
            0 => {
                if sec[7..39].starts_with(b"EL TORITO SPECIFICATION") {
                    has_el_torito = true;
                }
            }
            1 => {
                let vol_id = core::str::from_utf8(&sec[40..72])
                    .unwrap_or("")
                    .trim()
                    .into();
                let volume_sectors = read_u32_le(&sec, 80);
                let block_size = read_u16_le(&sec, 128);
                let root_lba = read_u32_le(&sec, 156 + 2);
                let root_size = read_u32_le(&sec, 156 + 10);
                pvd = Some(IsoVolumeInfo {
                    volume_id: vol_id,
                    block_size: if block_size == 0 { 2048 } else { block_size },
                    volume_sectors,
                    root_lba,
                    root_size,
                    has_el_torito: false,
                });
            }
            255 => break,
            _ => {}
        }
    }

    let mut info = pvd.ok_or(-22)?;
    info.has_el_torito = has_el_torito;
    Ok(info)
}

fn parse_susp_rock_ridge(su: &[u8]) -> (Option<String>, Option<u32>) {
    let mut rr_name = String::new();
    let mut rr_mode = None;
    let mut pos = 0usize;
    while pos + 4 <= su.len() {
        let sig0 = su[pos];
        let sig1 = su[pos + 1];
        let len = su[pos + 2] as usize;
        if len < 4 || pos + len > su.len() {
            break;
        }
        if sig0 == b'N' && sig1 == b'M' && len >= 5 {
            let flags = su[pos + 4];
            if (flags & 0x06) == 0 {
                if let Ok(part) = core::str::from_utf8(&su[pos + 5..pos + len]) {
                    rr_name.push_str(part);
                }
            }
        } else if sig0 == b'P' && sig1 == b'X' && len >= 12 {
            rr_mode = Some(read_u32_le(su, pos + 4));
        }
        pos += len;
    }
    let name_opt = if rr_name.is_empty() { None } else { Some(rr_name) };
    (name_opt, rr_mode)
}

fn clean_iso_name(raw: &[u8], is_dir: bool) -> String {
    let s = core::str::from_utf8(raw).unwrap_or("");
    let no_ver = s.split(';').next().unwrap_or(s);
    let trimmed = if !is_dir {
        no_ver.strip_suffix('.').unwrap_or(no_ver)
    } else {
        no_ver
    };
    trimmed.to_ascii_lowercase()
}

/// List all child entries (excluding `.` and `..`) of a directory extent.
pub fn read_dir_entries<S: IsoSource + ?Sized>(
    src: &S,
    dir_lba: u32,
    dir_size: u32,
) -> Result<Vec<IsoEntry>, i32> {
    let sz = (dir_size as usize).min(4 * 1024 * 1024);
    let mut raw = vec![0u8; sz];
    read_exact_at(src, (dir_lba as u64) * ISO_SECTOR_SIZE as u64, &mut raw)?;

    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < raw.len() {
        let rec_len = raw[pos] as usize;
        if rec_len == 0 {
            // Directory records cannot cross a 2048-byte sector boundary; jump to next sector.
            let next_sec = ((pos / ISO_SECTOR_SIZE) + 1) * ISO_SECTOR_SIZE;
            if next_sec >= raw.len() {
                break;
            }
            pos = next_sec;
            continue;
        }
        if rec_len < 34 || pos + rec_len > raw.len() {
            break;
        }
        let rec = &raw[pos..pos + rec_len];
        let extent_lba = read_u32_le(rec, 2);
        let data_len = read_u32_le(rec, 10);
        let flags = rec[25];
        let is_dir = (flags & FLAG_DIR) != 0;
        let id_len = rec[32] as usize;
        if 33 + id_len <= rec_len {
            let id_bytes = &rec[33..33 + id_len];
            // Skip `.` (`0x00`) and `..` (`0x01`) records.
            if !(id_len == 1 && (id_bytes[0] == 0 || id_bytes[0] == 1)) {
                let su_off = 33 + id_len + usize::from(id_len.is_multiple_of(2));
                let (rr_name, rr_mode) = if su_off < rec_len {
                    parse_susp_rock_ridge(&rec[su_off..rec_len])
                } else {
                    (None, None)
                };
                let name = rr_name.unwrap_or_else(|| clean_iso_name(id_bytes, is_dir));
                let default_mode = if is_dir { 0o040555 } else { 0o100444 };
                out.push(IsoEntry {
                    name,
                    is_dir,
                    extent_lba,
                    size: data_len,
                    mode: rr_mode.unwrap_or(default_mode),
                });
            }
        }
        pos += rec_len;
    }
    Ok(out)
}

/// Resolve an absolute or relative path inside an ISO 9660 volume.
pub fn resolve_path<S: IsoSource + ?Sized>(
    src: &S,
    vol: &IsoVolumeInfo,
    path: &str,
) -> Result<IsoEntry, i32> {
    let mut cur = IsoEntry {
        name: String::from("/"),
        is_dir: true,
        extent_lba: vol.root_lba,
        size: vol.root_size,
        mode: 0o040555,
    };
    for comp in path.split('/').filter(|c| !c.is_empty() && *c != ".") {
        if !cur.is_dir {
            return Err(-20);
        }
        let entries = read_dir_entries(src, cur.extent_lba, cur.size)?;
        let found = entries
            .into_iter()
            .find(|e| e.name == comp || e.name.eq_ignore_ascii_case(comp))
            .ok_or(-2)?;
        cur = found;
    }
    Ok(cur)
}

/// Read up to `dst.len()` bytes of a regular file entry starting at `offset`.
pub fn read_file_slice<S: IsoSource + ?Sized>(
    src: &S,
    entry: &IsoEntry,
    offset: u64,
    dst: &mut [u8],
) -> Result<usize, i32> {
    if entry.is_dir {
        return Err(-21);
    }
    if offset >= entry.size as u64 || dst.is_empty() {
        return Ok(0);
    }
    let avail = (entry.size as u64 - offset) as usize;
    let take = dst.len().min(avail);
    let base = (entry.extent_lba as u64) * ISO_SECTOR_SIZE as u64 + offset;
    read_exact_at(src, base, &mut dst[..take])?;
    Ok(take)
}

// ---------------------------------------------------------------------------
// ISO 9660 + Rock Ridge + El Torito UEFI Builder
// ---------------------------------------------------------------------------

struct BuildDir {
    mode: u32,
    subdirs: BTreeMap<String, usize>,
    files: Vec<BuildFile>,
    parent: usize,
    extent_lba: u32,
    extent_bytes: u32,
}

struct BuildFile {
    name: String,
    mode: u32,
    data: Vec<u8>,
    extent_lba: u32,
}

/// Builder that packs an in-memory directory tree into a standard ISO 9660 + Rock Ridge image,
/// optionally embedding an El Torito UEFI (`0xEF`) bootable FAT ESP image.
pub struct Iso9660Builder {
    volume_id: String,
    dirs: Vec<BuildDir>,
    efi_boot_img: Option<Vec<u8>>,
}

impl Iso9660Builder {
    pub fn new(volume_id: &str) -> Self {
        let clean: String = volume_id
            .chars()
            .take(32)
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '_' {
                    c.to_ascii_uppercase()
                } else {
                    '_'
                }
            })
            .collect();
        let root = BuildDir {
            mode: 0o040755,
            subdirs: BTreeMap::new(),
            files: Vec::new(),
            parent: 0,
            extent_lba: 0,
            extent_bytes: 0,
        };
        Self {
            volume_id: if clean.is_empty() {
                String::from("CORGOS_ISO")
            } else {
                clean
            },
            dirs: vec![root],
            efi_boot_img: None,
        }
    }

    /// Attach a FAT12/16/32 UEFI System Partition image for El Torito UEFI boot (`Platform 0xEF`).
    pub fn set_efi_boot_image(&mut self, img: Vec<u8>) {
        self.efi_boot_img = Some(img);
    }

    fn ensure_dir(&mut self, path: &str, mode: u32) -> usize {
        let mut cur = 0usize;
        for comp in path.split('/').filter(|c| !c.is_empty() && *c != ".") {
            if let Some(&next) = self.dirs[cur].subdirs.get(comp) {
                cur = next;
            } else {
                let idx = self.dirs.len();
                self.dirs.push(BuildDir {
                    mode: if (mode & 0o170000) == 0 {
                        0o040000 | (mode & 0o7777)
                    } else {
                        mode
                    },
                    subdirs: BTreeMap::new(),
                    files: Vec::new(),
                    parent: cur,
                    extent_lba: 0,
                    extent_bytes: 0,
                });
                self.dirs[cur].subdirs.insert(String::from(comp), idx);
                cur = idx;
            }
        }
        cur
    }

    pub fn add_dir(&mut self, path: &str, mode: u32) {
        let _ = self.ensure_dir(path, mode);
    }

    pub fn add_file(&mut self, path: &str, mode: u32, data: Vec<u8>) {
        let trimmed = path.trim_start_matches('/');
        let (dir_part, file_name) = match trimmed.rfind('/') {
            Some(i) => (&trimmed[..i], &trimmed[i + 1..]),
            None => ("", trimmed),
        };
        if file_name.is_empty() {
            return;
        }
        let dir_idx = self.ensure_dir(dir_part, 0o040755);
        let full_mode = if (mode & 0o170000) == 0 {
            0o100000 | (mode & 0o7777)
        } else {
            mode
        };
        if let Some(existing) = self.dirs[dir_idx].files.iter_mut().find(|f| f.name == file_name) {
            existing.mode = full_mode;
            existing.data = data;
        } else {
            self.dirs[dir_idx].files.push(BuildFile {
                name: String::from(file_name),
                mode: full_mode,
                data,
                extent_lba: 0,
            });
        }
    }

    fn make_iso_ident(name: &str, is_dir: bool, seq: usize) -> Vec<u8> {
        let mut s = String::new();
        for ch in name.chars() {
            if ch.is_ascii_alphanumeric() || ch == '_' {
                s.push(ch.to_ascii_uppercase());
            } else if ch == '.' && !is_dir {
                s.push('.');
            } else {
                s.push('_');
            }
            if s.len() >= 18 {
                break;
            }
        }
        if s.is_empty() {
            s = format!("F{seq}");
        }
        if !is_dir {
            s.push_str(";1");
        }
        s.into_bytes()
    }

    fn encode_dir_record(
        iso_id: &[u8],
        rr_name: Option<&str>,
        extent_lba: u32,
        data_len: u32,
        is_dir: bool,
        mode: u32,
    ) -> Vec<u8> {
        let mut su = Vec::new();
        // Rock Ridge PX entry (POSIX file mode + links + uid/gid, 36 bytes).
        su.extend_from_slice(&[b'P', b'X', 36, 1]);
        let mut px = [0u8; 32];
        write_both_u32(&mut px, 0, mode);
        write_both_u32(&mut px, 8, if is_dir { 2 } else { 1 });
        write_both_u32(&mut px, 16, 0);
        write_both_u32(&mut px, 24, 0);
        su.extend_from_slice(&px);

        if let Some(nm) = rr_name {
            let nb = nm.as_bytes();
            let take = nb.len().min(180);
            su.push(b'N');
            su.push(b'M');
            su.push((5 + take) as u8);
            su.push(1);
            su.push(0); // flags = 0
            su.extend_from_slice(&nb[..take]);
        }

        let id_len = iso_id.len().min(31);
        let pad = usize::from(id_len.is_multiple_of(2));
        let mut rec_len = 33 + id_len + pad + su.len();
        if !rec_len.is_multiple_of(2) {
            su.push(0);
            rec_len += 1;
        }

        let mut rec = vec![0u8; rec_len];
        rec[0] = rec_len as u8;
        write_both_u32(&mut rec, 2, extent_lba);
        write_both_u32(&mut rec, 10, data_len);
        // Recording date: 2026-12-24 00:00:00 UTC
        rec[18..25].copy_from_slice(&[126, 12, 24, 0, 0, 0, 0]);
        rec[25] = if is_dir { FLAG_DIR } else { 0 };
        write_both_u16(&mut rec, 28, 1); // volume sequence number
        rec[32] = id_len as u8;
        rec[33..33 + id_len].copy_from_slice(&iso_id[..id_len]);
        rec[33 + id_len + pad..33 + id_len + pad + su.len()].copy_from_slice(&su);
        rec
    }

    fn encode_dir_extent(&self, dir_idx: usize) -> Vec<u8> {
        let d = &self.dirs[dir_idx];
        let p = &self.dirs[d.parent];
        let mut recs: Vec<Vec<u8>> = Vec::new();
        recs.push(Self::encode_dir_record(&[0], None, d.extent_lba, d.extent_bytes, true, d.mode));
        recs.push(Self::encode_dir_record(&[1], None, p.extent_lba, p.extent_bytes, true, p.mode));

        for (seq, (name, &sub_idx)) in d.subdirs.iter().enumerate() {
            let sd = &self.dirs[sub_idx];
            let id = Self::make_iso_ident(name, true, seq);
            recs.push(Self::encode_dir_record(
                &id,
                Some(name),
                sd.extent_lba,
                sd.extent_bytes,
                true,
                sd.mode,
            ));
        }
        for (seq, f) in d.files.iter().enumerate() {
            let id = Self::make_iso_ident(&f.name, false, seq);
            recs.push(Self::encode_dir_record(
                &id,
                Some(&f.name),
                f.extent_lba,
                f.data.len() as u32,
                false,
                f.mode,
            ));
        }

        let mut out = Vec::new();
        for r in recs {
            let rem = ISO_SECTOR_SIZE - (out.len() % ISO_SECTOR_SIZE);
            if rem < r.len() && rem < ISO_SECTOR_SIZE {
                out.resize(out.len() + rem, 0);
            }
            out.extend_from_slice(&r);
        }
        let rem = out.len() % ISO_SECTOR_SIZE;
        if out.is_empty() || rem != 0 {
            out.resize(out.len() + (ISO_SECTOR_SIZE - rem), 0);
        }
        out
    }

    /// Finalize and emit the complete 2048-byte-aligned ISO 9660 image.
    pub fn build(mut self) -> Vec<u8> {
        let has_efi = self.efi_boot_img.is_some();
        // Sector layout:
        //  0..16: System Area (zeros)
        //  16:    Primary Volume Descriptor
        //  17:    El Torito Boot Record (if `has_efi`) else Terminator
        //  18:    Volume Descriptor Set Terminator (if `has_efi`)
        //  19:    El Torito Boot Catalog (if `has_efi`)
        let boot_cat_lba = if has_efi { 19u32 } else { 0 };
        let mut next_lba = if has_efi { 20u32 } else { 18u32 };

        // 1. First pass: compute directory extent sizes and assign directory LBAs.
        for i in 0..self.dirs.len() {
            let est = self.encode_dir_extent(i).len() as u32;
            let sectors = (est as usize).div_ceil(ISO_SECTOR_SIZE) as u32;
            self.dirs[i].extent_lba = next_lba;
            self.dirs[i].extent_bytes = sectors * ISO_SECTOR_SIZE as u32;
            next_lba += sectors;
        }

        // 2. Assign optional El Torito UEFI boot image LBA.
        let efi_lba = if let Some(ref img) = self.efi_boot_img {
            let lba = next_lba;
            let sectors = img.len().div_ceil(ISO_SECTOR_SIZE).max(1) as u32;
            next_lba += sectors;
            lba
        } else {
            0
        };

        // 3. Assign regular file data LBAs.
        for d in &mut self.dirs {
            for f in &mut d.files {
                f.extent_lba = next_lba;
                let sectors = f.data.len().div_ceil(ISO_SECTOR_SIZE).max(1) as u32;
                next_lba += sectors;
            }
        }

        // 4. Allocate total output buffer and populate descriptors + extents.
        let total_sectors = next_lba;
        let mut image = vec![0u8; (total_sectors as usize) * ISO_SECTOR_SIZE];

        // Primary Volume Descriptor at sector 16.
        {
            let pvd = &mut image[16 * ISO_SECTOR_SIZE..17 * ISO_SECTOR_SIZE];
            pvd[0] = 1;
            pvd[1..6].copy_from_slice(b"CD001");
            pvd[6] = 1;
            pvd[8..40].fill(b' ');
            pvd[8..14].copy_from_slice(b"CORGOS");
            pvd[40..72].fill(b' ');
            let vb = self.volume_id.as_bytes();
            let vlen = vb.len().min(32);
            pvd[40..40 + vlen].copy_from_slice(&vb[..vlen]);
            write_both_u32(pvd, 80, total_sectors);
            write_both_u16(pvd, 120, 1); // volume set size
            write_both_u16(pvd, 124, 1); // volume sequence number
            write_both_u16(pvd, 128, ISO_SECTOR_SIZE as u16);
            // Root directory record (34 bytes) at PVD offset 156.
            let root = &self.dirs[0];
            pvd[156] = 34;
            write_both_u32(pvd, 156 + 2, root.extent_lba);
            write_both_u32(pvd, 156 + 10, root.extent_bytes);
            pvd[156 + 18..156 + 25].copy_from_slice(&[126, 12, 24, 0, 0, 0, 0]);
            pvd[156 + 25] = FLAG_DIR;
            write_both_u16(pvd, 156 + 28, 1);
            pvd[156 + 32] = 1;
            pvd[156 + 33] = 0;
            pvd[881] = 1; // file structure version
        }

        if has_efi {
            // El Torito Boot Record Volume Descriptor at sector 17.
            let br = &mut image[17 * ISO_SECTOR_SIZE..18 * ISO_SECTOR_SIZE];
            br[0] = 0;
            br[1..6].copy_from_slice(b"CD001");
            br[6] = 1;
            br[7..30].copy_from_slice(b"EL TORITO SPECIFICATION");
            br[71..75].copy_from_slice(&boot_cat_lba.to_le_bytes());

            // Volume Descriptor Set Terminator at sector 18.
            let term = &mut image[18 * ISO_SECTOR_SIZE..19 * ISO_SECTOR_SIZE];
            term[0] = 255;
            term[1..6].copy_from_slice(b"CD001");
            term[6] = 1;

            // El Torito Boot Catalog at sector 19 (Validation Entry + Initial UEFI Entry).
            let cat = &mut image[19 * ISO_SECTOR_SIZE..20 * ISO_SECTOR_SIZE];
            // Validation Entry (bytes 0..32): Header ID=1, Platform ID=0xEF (UEFI), Key=0x55AA.
            cat[0] = 0x01;
            cat[1] = 0xEF; // UEFI platform
            cat[4..10].copy_from_slice(b"CorgOS");
            cat[30] = 0x55;
            cat[31] = 0xAA;
            let mut sum = 0u16;
            for w in 0..16usize {
                if w == 14 {
                    continue; // checksum word at bytes 28..30
                }
                sum = sum.wrapping_add(u16::from_le_bytes([cat[w * 2], cat[w * 2 + 1]]));
            }
            let cksum = 0u16.wrapping_sub(sum);
            cat[28..30].copy_from_slice(&cksum.to_le_bytes());

            // Initial/Default Entry (bytes 32..64): Bootable=0x88, No Emulation=0, Sector Count (512B), LBA.
            let efi_bytes = self.efi_boot_img.as_ref().map_or(0, Vec::len);
            let sect_512 = efi_bytes.div_ceil(512).min(0xFFFF) as u16;
            cat[32] = 0x88; // bootable
            cat[33] = 0x00; // no emulation
            cat[38..40].copy_from_slice(&sect_512.to_le_bytes());
            cat[40..44].copy_from_slice(&efi_lba.to_le_bytes());
        } else {
            let term = &mut image[17 * ISO_SECTOR_SIZE..18 * ISO_SECTOR_SIZE];
            term[0] = 255;
            term[1..6].copy_from_slice(b"CD001");
            term[6] = 1;
        }

        // Write directory extents (now that all child & file LBAs are final).
        for i in 0..self.dirs.len() {
            let raw = self.encode_dir_extent(i);
            let off = (self.dirs[i].extent_lba as usize) * ISO_SECTOR_SIZE;
            image[off..off + raw.len()].copy_from_slice(&raw);
        }

        // Write optional UEFI boot image.
        if let Some(ref img) = self.efi_boot_img {
            let off = (efi_lba as usize) * ISO_SECTOR_SIZE;
            image[off..off + img.len()].copy_from_slice(img);
        }

        // Write file extents.
        for d in &self.dirs {
            for f in &d.files {
                let off = (f.extent_lba as usize) * ISO_SECTOR_SIZE;
                image[off..off + f.data.len()].copy_from_slice(&f.data);
            }
        }

        image
    }
}
