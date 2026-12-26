//! Read-only NTFS filesystem reader (`#![forbid(unsafe_code)]`, `no_std + alloc`).
//!
//! Parses NTFS boot sectors, Update Sequence Array (USA) fixups on `FILE` and `INDX`
//! records, MFT `$DATA` runs (including fragmented `$MFT` and `$ATTRIBUTE_LIST`),
//! resident and non-resident unnamed `$DATA` attributes, sparse data runs, `$INDEX_ROOT`,
//! and `$INDEX_ALLOCATION` B-tree directories over any [`BlockDevice`].
//!
//! Limitations: strictly read-only (protects host/user NTFS volumes from modification);
//! does not decompress LZNT1/XPRESS compressed files or EFS-encrypted streams.

#![forbid(unsafe_code)]

use crate::{BlockDevice, BLOCK_SIZE, MAX_BATCH_BLOCKS};
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use corgos_abi::posix::{PosixStat, EINVAL, EIO, ENOENT, ENOTDIR, S_IFDIR, S_IFREG};
use spin::Mutex;

const ATTR_STANDARD_INFO: u32 = 0x10;
const ATTR_ATTRIBUTE_LIST: u32 = 0x20;
const ATTR_DATA: u32 = 0x80;
const ATTR_INDEX_ROOT: u32 = 0x90;
const ATTR_INDEX_ALLOCATION: u32 = 0xA0;
const ATTR_BITMAP: u32 = 0xB0;
const ATTR_END: u32 = 0xFFFF_FFFF;

const MFT_RECORD_ROOT: u64 = 5;
const MFT_FLAG_IN_USE: u16 = 0x0001;
const MFT_FLAG_DIR: u16 = 0x0002;
const FILE_NAME_NS_DOS: u8 = 2;

/// Validated NTFS BIOS Parameter Block parsed from sector 0.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NtfsBpb {
    pub bytes_per_sector: u32,
    pub sectors_per_cluster: u32,
    pub bytes_per_cluster: u64,
    pub total_sectors: u64,
    pub mft_lcn: u64,
    pub mft_record_size: usize,
    pub index_block_size: usize,
}

impl NtfsBpb {
    pub fn parse(sec0: &[u8]) -> Result<Self, i32> {
        if sec0.len() < 512 || &sec0[3..11] != b"NTFS    " {
            return Err(-EINVAL);
        }
        let bps = u16::from_le_bytes([sec0[11], sec0[12]]) as u32;
        let spc_raw = sec0[13];
        let spc = if spc_raw == 0 {
            return Err(-EINVAL);
        } else if spc_raw <= 128 {
            spc_raw as u32
        } else {
            1u32.checked_shl((256u32 - spc_raw as u32).min(24))
                .ok_or(-EINVAL)?
        };
        if !(512..=4096).contains(&bps) || !bps.is_power_of_two() || !spc.is_power_of_two() {
            return Err(-EINVAL);
        }
        let bpc = (bps as u64).checked_mul(spc as u64).ok_or(-EINVAL)?;
        if bpc == 0 || bpc > 2 * 1024 * 1024 {
            return Err(-EINVAL);
        }
        let total_sectors = u64::from_le_bytes(sec0[40..48].try_into().unwrap());
        let mft_lcn = u64::from_le_bytes(sec0[48..56].try_into().unwrap());
        if total_sectors < 64 || mft_lcn == 0 {
            return Err(-EINVAL);
        }
        let mft_rec_raw = sec0[64] as i8;
        let mft_record_size = if mft_rec_raw < 0 {
            1usize.checked_shl((-mft_rec_raw) as u32).ok_or(-EINVAL)?
        } else {
            (mft_rec_raw as usize).checked_mul(bpc as usize).ok_or(-EINVAL)?
        };
        let idx_raw = sec0[68] as i8;
        let index_block_size = if idx_raw < 0 {
            1usize.checked_shl((-idx_raw) as u32).ok_or(-EINVAL)?
        } else {
            (idx_raw as usize).checked_mul(bpc as usize).ok_or(-EINVAL)?
        };
        if !(512..=65536).contains(&mft_record_size)
            || !(512..=65536).contains(&index_block_size)
        {
            return Err(-EINVAL);
        }
        Ok(Self {
            bytes_per_sector: bps,
            sectors_per_cluster: spc,
            bytes_per_cluster: bpc,
            total_sectors,
            mft_lcn,
            mft_record_size,
            index_block_size,
        })
    }
}

/// Contiguous run of clusters (`lcn = None` denotes a zero-filled sparse run).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DataRun {
    pub vcn_start: u64,
    pub cluster_count: u64,
    pub lcn: Option<u64>,
}

#[derive(Debug, Clone)]
enum StreamContent {
    Resident(Vec<u8>),
    NonResident { size: u64, runs: Vec<DataRun> },
}

#[derive(Debug, Clone)]
struct DirChild {
    mft_idx: u64,
    is_dir: bool,
    name: String,
    ns: u8,
}

#[inline]
fn r16(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}

#[inline]
fn r32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

#[inline]
fn r64(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        b[off],
        b[off + 1],
        b[off + 2],
        b[off + 3],
        b[off + 4],
        b[off + 5],
        b[off + 6],
        b[off + 7],
    ])
}

/// Decode NTFS variable-length signed/unsigned mapping-pair data runs.
pub fn parse_data_runs(raw: &[u8], start_vcn: u64) -> Vec<DataRun> {
    let mut runs = Vec::new();
    let mut pos = 0usize;
    let mut cur_vcn = start_vcn;
    let mut cur_lcn: i64 = 0;

    while pos < raw.len() && runs.len() < 16384 {
        let hdr = raw[pos];
        pos += 1;
        if hdr == 0 {
            break;
        }
        let len_sz = (hdr & 0x0F) as usize;
        let off_sz = ((hdr >> 4) & 0x0F) as usize;
        if len_sz == 0 || len_sz > 8 || off_sz > 8 || pos + len_sz + off_sz > raw.len() {
            break;
        }
        let mut cluster_count = 0u64;
        for i in 0..len_sz {
            cluster_count |= (raw[pos + i] as u64) << (i * 8);
        }
        pos += len_sz;

        let lcn = if off_sz == 0 {
            None
        } else {
            let mut delta_u = 0u64;
            for i in 0..off_sz {
                delta_u |= (raw[pos + i] as u64) << (i * 8);
            }
            if (raw[pos + off_sz - 1] & 0x80) != 0 && off_sz < 8 {
                for i in off_sz..8 {
                    delta_u |= 0xFFu64 << (i * 8);
                }
            }
            pos += off_sz;
            cur_lcn = cur_lcn.wrapping_add(delta_u as i64);
            if cur_lcn < 0 {
                None
            } else {
                Some(cur_lcn as u64)
            }
        };
        if cluster_count > 0 {
            runs.push(DataRun {
                vcn_start: cur_vcn,
                cluster_count,
                lcn,
            });
            cur_vcn = cur_vcn.saturating_add(cluster_count);
        }
    }
    runs
}

/// Apply NTFS Update Sequence Array (USA) multi-sector transfer fixups in place.
fn apply_usa_fixup(buf: &mut [u8], expected_sig: &[u8; 4]) -> Result<(), i32> {
    if buf.len() < 48 || &buf[0..4] != expected_sig {
        return Err(-EIO);
    }
    let usa_off = r16(buf, 4) as usize;
    let usa_cnt = r16(buf, 6) as usize;
    if usa_cnt < 2 || usa_off + usa_cnt * 2 > buf.len() {
        return Err(-EIO);
    }
    let usn = r16(buf, usa_off);
    for s in 1..usa_cnt {
        let end_off = s * 512;
        if end_off > buf.len() {
            break;
        }
        let tail_val = r16(buf, end_off - 2);
        if tail_val != usn {
            return Err(-EIO);
        }
        let orig0 = buf[usa_off + s * 2];
        let orig1 = buf[usa_off + s * 2 + 1];
        buf[end_off - 2] = orig0;
        buf[end_off - 1] = orig1;
    }
    Ok(())
}

fn decode_utf16le(raw: &[u8]) -> String {
    let mut s = String::with_capacity(raw.len() / 2);
    for pair in raw.as_chunks::<2>().0 {
        let cu = u16::from_le_bytes(*pair);
        if let Some(ch) = char::from_u32(cu as u32) {
            s.push(ch);
        } else {
            s.push('?');
        }
    }
    s
}

/// Convert Windows FILETIME (100-ns ticks since 1601-01-01) to Unix seconds.
fn filetime_to_unix(ft: u64) -> i64 {
    const EPOCH_DIFF_100NS: u64 = 116_444_736_000_000_000;
    if ft >= EPOCH_DIFF_100NS {
        ((ft - EPOCH_DIFF_100NS) / 10_000_000) as i64
    } else {
        0
    }
}

const NTFS_STREAM_CACHE_CAP: usize = 16;

struct NtfsRuntimeCache {
    /// Cached resolved unnamed `$DATA` streams for immutable read-only NTFS files.
    streams: Vec<(String, StreamContent)>,
    /// Reusable contiguous block-read staging buffer (avoids per-read heap allocation + zeroing).
    batch_buf: Vec<[u8; BLOCK_SIZE]>,
}

impl NtfsRuntimeCache {
    fn new() -> Self {
        Self {
            streams: Vec::new(),
            batch_buf: Vec::new(),
        }
    }
}

/// Read-only NTFS volume mounted over a 4 KiB-block [`BlockDevice`].
pub struct NtfsFs<D: BlockDevice> {
    dev: D,
    bpb: NtfsBpb,
    mft_runs: Vec<DataRun>,
    rt: Mutex<NtfsRuntimeCache>,
}

impl<D: BlockDevice> NtfsFs<D> {
    pub fn mount(dev: D) -> Result<Self, i32> {
        let mut blk0 = [0u8; BLOCK_SIZE];
        dev.read_block(0, &mut blk0)?;
        let bpb = NtfsBpb::parse(&blk0[..512])?;

        // Bootstrap MFT run list from MFT record 0 at `mft_lcn * bytes_per_cluster`.
        let mut fs = Self {
            dev,
            bpb,
            mft_runs: vec![DataRun {
                vcn_start: 0,
                cluster_count: 64,
                lcn: Some(bpb.mft_lcn),
            }],
            rt: Mutex::new(NtfsRuntimeCache::new()),
        };
        let rec0 = fs.read_mft_record(0)?;
        if let Ok(StreamContent::NonResident { runs, .. }) =
            fs.extract_unnamed_stream(&rec0, ATTR_DATA)
        {
            if !runs.is_empty() {
                fs.mft_runs = runs;
            }
        }
        // Sanity check root directory record #5.
        let _ = fs.read_mft_record(MFT_RECORD_ROOT)?;
        Ok(fs)
    }

    pub fn device(&self) -> &D {
        &self.dev
    }

    pub fn bpb(&self) -> NtfsBpb {
        self.bpb
    }

    /// Read `dst.len()` bytes starting at absolute byte offset `vol_off` in the partition,
    /// using contiguous batched 4 KiB block reads (`read_blocks`) for large sequential spans.
    fn read_volume_bytes(&self, vol_off: u64, dst: &mut [u8]) -> Result<(), i32> {
        let mut done = 0usize;
        let mut blk_buf = [0u8; BLOCK_SIZE];
        while done < dst.len() {
            let cur_off = vol_off.saturating_add(done as u64);
            let blk_idx = cur_off / (BLOCK_SIZE as u64);
            let blk_off = (cur_off % (BLOCK_SIZE as u64)) as usize;
            let rem = dst.len() - done;
            let blk_u32 = u32::try_from(blk_idx).map_err(|_| -EIO)?;

            if blk_off == 0 && rem >= BLOCK_SIZE * 2 {
                let full_blocks = (rem / BLOCK_SIZE).min(MAX_BATCH_BLOCKS);
                let mut rt = self.rt.lock();
                if rt.batch_buf.len() < full_blocks {
                    rt.batch_buf.resize(full_blocks, [0u8; BLOCK_SIZE]);
                }
                let batch = &mut rt.batch_buf[..full_blocks];
                self.dev.read_blocks(blk_u32, batch)?;
                for (i, b) in batch.iter().enumerate() {
                    let s = done + i * BLOCK_SIZE;
                    dst[s..s + BLOCK_SIZE].copy_from_slice(b);
                }
                drop(rt);
                done += full_blocks * BLOCK_SIZE;
                continue;
            }
            self.dev.read_block(blk_u32, &mut blk_buf)?;
            let take = rem.min(BLOCK_SIZE - blk_off);
            dst[done..done + take].copy_from_slice(&blk_buf[blk_off..blk_off + take]);
            done += take;
        }
        Ok(())
    }

    fn read_runs_slice(&self, runs: &[DataRun], stream_off: u64, dst: &mut [u8]) -> Result<(), i32> {
        let bpc = self.bpb.bytes_per_cluster;
        let mut done = 0usize;
        while done < dst.len() {
            let cur_off = stream_off.saturating_add(done as u64);
            let vcn = cur_off / bpc;
            let clus_off = cur_off % bpc;
            // `runs` are ordered by ascending `vcn_start`; binary search avoids O(N) scans on fragmented files.
            let pos = runs.partition_point(|r| r.vcn_start <= vcn);
            let run = if pos > 0 {
                let cand = &runs[pos - 1];
                if vcn < cand.vcn_start.saturating_add(cand.cluster_count) {
                    Some(cand)
                } else {
                    None
                }
            } else {
                None
            };
            match run {
                Some(r) => {
                    let clus_in_run = vcn - r.vcn_start;
                    let rem_clus = r.cluster_count.saturating_sub(clus_in_run);
                    let rem_bytes = rem_clus.saturating_mul(bpc);
                    if rem_bytes <= clus_off {
                        return Err(-EIO);
                    }
                    let rem_in_run = rem_bytes - clus_off;
                    let take = ((dst.len() - done) as u64).min(rem_in_run) as usize;
                    if let Some(lcn) = r.lcn {
                        let phys_off = lcn
                            .checked_add(clus_in_run)
                            .and_then(|c| c.checked_mul(bpc))
                            .and_then(|v| v.checked_add(clus_off))
                            .ok_or(-EIO)?;
                        self.read_volume_bytes(phys_off, &mut dst[done..done + take])?;
                    } else {
                        dst[done..done + take].fill(0);
                    }
                    done += take;
                }
                None => {
                    dst[done..].fill(0);
                    break;
                }
            }
        }
        Ok(())
    }

    fn read_mft_record(&self, rec_idx: u64) -> Result<Vec<u8>, i32> {
        let rec_sz = self.bpb.mft_record_size;
        let mut buf = vec![0u8; rec_sz];
        let off = rec_idx.checked_mul(rec_sz as u64).ok_or(-EIO)?;
        self.read_runs_slice(&self.mft_runs, off, &mut buf)?;
        apply_usa_fixup(&mut buf, b"FILE")?;
        let flags = r16(&buf, 22);
        if (flags & MFT_FLAG_IN_USE) == 0 {
            return Err(-ENOENT);
        }
        Ok(buf)
    }

    /// Collect all MFT record buffers relevant to an inode (base record + any extension records
    /// referenced by an `$ATTRIBUTE_LIST` attribute for matching `wanted_type`).
    fn collect_attr_records(&self, base_rec: &[u8], wanted_type: u32) -> Vec<Vec<u8>> {
        let mut out = vec![base_rec.to_vec()];
        let mut ext_ids: Vec<u64> = Vec::new();
        let mut off = r16(base_rec, 20) as usize;
        if off < 48 {
            return out;
        }
        while off + 16 <= base_rec.len() {
            let atype = r32(base_rec, off);
            if atype == ATTR_END {
                break;
            }
            let alen = r32(base_rec, off + 4) as usize;
            if alen < 16 || off + alen > base_rec.len() {
                break;
            }
            if atype == ATTR_ATTRIBUTE_LIST {
                let non_res = base_rec[off + 8] != 0;
                let list_bytes = if !non_res {
                    let vlen = r32(base_rec, off + 16) as usize;
                    let voff = r16(base_rec, off + 20) as usize;
                    if off + voff + vlen <= off + alen {
                        Some(base_rec[off + voff..off + voff + vlen].to_vec())
                    } else {
                        None
                    }
                } else if alen >= 64 {
                    let start_vcn = r64(base_rec, off + 16);
                    let run_off = r16(base_rec, off + 32) as usize;
                    let real_sz = (r64(base_rec, off + 48) as usize).min(262_144);
                    if run_off < alen {
                        let runs = parse_data_runs(&base_rec[off + run_off..off + alen], start_vcn);
                        let mut tmp = vec![0u8; real_sz];
                        if self.read_runs_slice(&runs, 0, &mut tmp).is_ok() {
                            Some(tmp)
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                } else {
                    None
                };
                if let Some(lb) = list_bytes {
                    let mut p = 0usize;
                    while p + 26 <= lb.len() {
                        let etype = r32(&lb, p);
                        let elen = r16(&lb, p + 4) as usize;
                        if elen < 26 || p + elen > lb.len() {
                            break;
                        }
                        if etype == wanted_type {
                            let mft_ref = r64(&lb, p + 16) & 0x0000_FFFF_FFFF_FFFF;
                            if !ext_ids.contains(&mft_ref) && ext_ids.len() < 64 {
                                ext_ids.push(mft_ref);
                            }
                        }
                        p += elen;
                    }
                }
            }
            off += alen;
        }
        let base_num = if base_rec.len() >= 48 {
            r32(base_rec, 44) as u64
        } else {
            u64::MAX
        };
        for id in ext_ids {
            if id != base_num {
                if let Ok(rec) = self.read_mft_record(id) {
                    out.push(rec);
                }
            }
        }
        out
    }

    /// Extract the unnamed stream (`ATTR_DATA` or named `$I30` `ATTR_INDEX_ALLOCATION`) across
    /// base + extension MFT records.
    fn extract_stream(
        &self,
        base_rec: &[u8],
        wanted_type: u32,
        expected_name: Option<&str>,
    ) -> Result<StreamContent, i32> {
        let recs = self.collect_attr_records(base_rec, wanted_type);
        let mut non_res_size: Option<u64> = None;
        let mut all_runs: Vec<DataRun> = Vec::new();

        for rec in &recs {
            let mut off = r16(rec, 20) as usize;
            while off + 16 <= rec.len() {
                let atype = r32(rec, off);
                if atype == ATTR_END {
                    break;
                }
                let alen = r32(rec, off + 4) as usize;
                if alen < 16 || off + alen > rec.len() {
                    break;
                }
                if atype == wanted_type {
                    let nlen = rec[off + 9] as usize;
                    let noff = r16(rec, off + 10) as usize;
                    let name_matches = match expected_name {
                        None => nlen == 0,
                        Some(exp) => {
                            nlen > 0
                                && off + noff + nlen * 2 <= off + alen
                                && decode_utf16le(&rec[off + noff..off + noff + nlen * 2]) == exp
                        }
                    };
                    if name_matches {
                        let non_res = rec[off + 8] != 0;
                        if !non_res {
                            let vlen = r32(rec, off + 16) as usize;
                            let voff = r16(rec, off + 20) as usize;
                            if off + voff + vlen <= off + alen {
                                return Ok(StreamContent::Resident(
                                    rec[off + voff..off + voff + vlen].to_vec(),
                                ));
                            }
                        } else if alen >= 64 {
                            let start_vcn = r64(rec, off + 16);
                            let run_off = r16(rec, off + 32) as usize;
                            let real_sz = r64(rec, off + 48);
                            if start_vcn == 0 || non_res_size.is_none() {
                                non_res_size = Some(real_sz);
                            }
                            if run_off < alen {
                                let runs = parse_data_runs(&rec[off + run_off..off + alen], start_vcn);
                                all_runs.extend(runs);
                            }
                        }
                    }
                }
                off += alen;
            }
        }
        if let Some(sz) = non_res_size {
            all_runs.sort_by_key(|r| r.vcn_start);
            Ok(StreamContent::NonResident {
                size: sz,
                runs: all_runs,
            })
        } else {
            Err(-ENOENT)
        }
    }

    fn extract_unnamed_stream(&self, base_rec: &[u8], wanted_type: u32) -> Result<StreamContent, i32> {
        self.extract_stream(base_rec, wanted_type, None)
    }

    fn parse_index_entries(entries_slice: &[u8], out: &mut Vec<DirChild>) {
        let mut pos = 0usize;
        while pos + 16 <= entries_slice.len() {
            let mft_ref = r64(entries_slice, pos) & 0x0000_FFFF_FFFF_FFFF;
            let entry_len = r16(entries_slice, pos + 8) as usize;
            let key_len = r16(entries_slice, pos + 10) as usize;
            let flags = r32(entries_slice, pos + 12);
            if entry_len < 16 || pos + entry_len > entries_slice.len() {
                break;
            }
            if (flags & 0x02) != 0 {
                // End-of-node sentinel entry.
                break;
            }
            if key_len >= 66 && pos + 16 + key_len <= pos + entry_len {
                let fn_attr = &entries_slice[pos + 16..pos + 16 + key_len];
                let file_flags = r64(fn_attr, 56);
                let name_len = fn_attr[64] as usize;
                let ns = fn_attr[65];
                if 66 + name_len * 2 <= fn_attr.len() && name_len > 0 {
                    let name = decode_utf16le(&fn_attr[66..66 + name_len * 2]);
                    let is_dir = (file_flags & 0x1000_0000) != 0;
                    // Skip NTFS internal metafiles ($MFT, $Volume, etc. in root dir).
                    if mft_ref >= 16 || mft_ref == MFT_RECORD_ROOT {
                        out.push(DirChild {
                            mft_idx: mft_ref,
                            is_dir,
                            name,
                            ns,
                        });
                    }
                }
            }
            pos += entry_len;
        }
    }

    fn read_dir_children(&self, dir_rec: &[u8]) -> Result<Vec<DirChild>, i32> {
        let flags = r16(dir_rec, 22);
        if (flags & MFT_FLAG_DIR) == 0 {
            return Err(-ENOTDIR);
        }
        let mut raw_children = Vec::new();

        // 1. Parse `$INDEX_ROOT` (`0x90`, named `"$I30"`).
        if let Ok(StreamContent::Resident(root_data)) =
            self.extract_stream(dir_rec, ATTR_INDEX_ROOT, Some("$I30"))
        {
            if root_data.len() >= 32 {
                let entries_off = 16usize.saturating_add(r32(&root_data, 16) as usize);
                let total_sz = 16usize.saturating_add(r32(&root_data, 20) as usize);
                let end = total_sz.min(root_data.len());
                if entries_off < end {
                    Self::parse_index_entries(&root_data[entries_off..end], &mut raw_children);
                }
            }
        }

        // 2. Parse allocated `$INDEX_ALLOCATION` (`0xA0`, named `"$I30"`) blocks if present,
        // consulting the directory's `$BITMAP` (`0xB0`, named `"$I30"`) to skip freed B-tree blocks.
        if let Ok(StreamContent::NonResident { size, runs }) =
            self.extract_stream(dir_rec, ATTR_INDEX_ALLOCATION, Some("$I30"))
        {
            let bitmap: Option<Vec<u8>> = match self.extract_stream(dir_rec, ATTR_BITMAP, Some("$I30"))
            {
                Ok(StreamContent::Resident(v)) => Some(v),
                Ok(StreamContent::NonResident {
                    size: bm_sz,
                    runs: bm_runs,
                }) => {
                    let len = (bm_sz as usize).min(65536);
                    let mut v = vec![0u8; len];
                    if self.read_runs_slice(&bm_runs, 0, &mut v).is_ok() {
                        Some(v)
                    } else {
                        None
                    }
                }
                Err(_) => None,
            };
            let ib_sz = self.bpb.index_block_size;
            let num_blocks = ((size as usize) / ib_sz).min(4096);
            let mut blk = vec![0u8; ib_sz];
            for bi in 0..num_blocks {
                if let Some(ref bm) = bitmap {
                    let byte_idx = bi / 8;
                    if byte_idx >= bm.len() || (bm[byte_idx] & (1u8 << (bi % 8))) == 0 {
                        continue;
                    }
                }
                let off = (bi as u64) * (ib_sz as u64);
                if self.read_runs_slice(&runs, off, &mut blk).is_err() {
                    continue;
                }
                if apply_usa_fixup(&mut blk, b"INDX").is_err() || blk.len() < 40 {
                    continue;
                }
                let entries_off = 24usize.saturating_add(r32(&blk, 24) as usize);
                let total_sz = 24usize.saturating_add(r32(&blk, 28) as usize);
                let end = total_sz.min(blk.len());
                if entries_off < end {
                    Self::parse_index_entries(&blk[entries_off..end], &mut raw_children);
                }
            }
        }

        // Deduplicate MFT entries that carry both DOS 8.3 and Win32 long names (prefer non-DOS).
        let mut dedup: Vec<DirChild> = Vec::new();
        for ch in raw_children {
            if let Some(existing) = dedup.iter_mut().find(|e| e.mft_idx == ch.mft_idx) {
                if existing.ns == FILE_NAME_NS_DOS && ch.ns != FILE_NAME_NS_DOS {
                    *existing = ch;
                }
            } else {
                dedup.push(ch);
            }
        }
        dedup.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(dedup)
    }

    fn resolve_path(&self, path: &str) -> Result<(u64, Vec<u8>), i32> {
        let mut cur_idx = MFT_RECORD_ROOT;
        let mut cur_rec = self.read_mft_record(cur_idx)?;
        let trimmed = path.trim_matches('/');
        if trimmed.is_empty() {
            return Ok((cur_idx, cur_rec));
        }
        for comp in trimmed.split('/') {
            if comp.is_empty() || comp == "." {
                continue;
            }
            let children = self.read_dir_children(&cur_rec)?;
            let found = children
                .iter()
                .find(|c| c.name == comp)
                .or_else(|| children.iter().find(|c| c.name.eq_ignore_ascii_case(comp)))
                .ok_or(-ENOENT)?;
            cur_idx = found.mft_idx;
            cur_rec = self.read_mft_record(cur_idx)?;
        }
        Ok((cur_idx, cur_rec))
    }

    pub fn stat_path(&self, path: &str) -> Result<PosixStat, i32> {
        let (ino, rec) = self.resolve_path(path)?;
        let flags = r16(&rec, 22);
        let is_dir = (flags & MFT_FLAG_DIR) != 0;
        let mut mtime = 0i64;
        let mut atime = 0i64;
        let mut ctime = 0i64;
        let mut off = r16(&rec, 20) as usize;
        while off + 16 <= rec.len() {
            let atype = r32(&rec, off);
            if atype == ATTR_END {
                break;
            }
            let alen = r32(&rec, off + 4) as usize;
            if alen < 16 || off + alen > rec.len() {
                break;
            }
            if atype == ATTR_STANDARD_INFO && rec[off + 8] == 0 {
                let vlen = r32(&rec, off + 16) as usize;
                let voff = r16(&rec, off + 20) as usize;
                if vlen >= 32 && off + voff + 32 <= off + alen {
                    let b = &rec[off + voff..off + voff + 32];
                    ctime = filetime_to_unix(r64(b, 0));
                    mtime = filetime_to_unix(r64(b, 8));
                    atime = filetime_to_unix(r64(b, 24));
                }
                break;
            }
            off += alen;
        }
        let size = if is_dir {
            0u64
        } else {
            match self.extract_unnamed_stream(&rec, ATTR_DATA) {
                Ok(StreamContent::Resident(v)) => v.len() as u64,
                Ok(StreamContent::NonResident { size, .. }) => size,
                Err(_) => 0,
            }
        };
        Ok(PosixStat {
            st_dev: 3,
            st_ino: ino,
            st_mode: if is_dir { S_IFDIR | 0o555 } else { S_IFREG | 0o444 },
            st_nlink: 1,
            st_uid: 0,
            st_gid: 0,
            st_rdev: 0,
            st_size: size as i64,
            st_blksize: BLOCK_SIZE as i64,
            st_blocks: size.div_ceil(512) as i64,
            st_atime: atime,
            st_mtime: mtime,
            st_ctime: ctime,
        })
    }

    pub fn list_dir(&self, path: &str) -> Result<Vec<(u64, u8, String)>, i32> {
        let (_, rec) = self.resolve_path(path)?;
        let children = self.read_dir_children(&rec)?;
        Ok(children
            .into_iter()
            .map(|c| (c.mft_idx, if c.is_dir { 4u8 } else { 8u8 }, c.name))
            .collect())
    }

    pub fn read_file(&self, path: &str, offset: usize, dst: &mut [u8]) -> Result<usize, i32> {
        let cached = {
            let mut rt = self.rt.lock();
            if let Some(pos) = rt.streams.iter().position(|(p, _)| p == path) {
                let entry = rt.streams.remove(pos);
                let cloned = entry.1.clone();
                rt.streams.push(entry);
                Some(cloned)
            } else {
                None
            }
        };
        let stream = match cached {
            Some(s) => s,
            None => {
                let (_, rec) = self.resolve_path(path)?;
                if (r16(&rec, 22) & MFT_FLAG_DIR) != 0 {
                    return Err(-corgos_abi::posix::EISDIR);
                }
                let s = self.extract_unnamed_stream(&rec, ATTR_DATA)?;
                let mut rt = self.rt.lock();
                if rt.streams.len() >= NTFS_STREAM_CACHE_CAP {
                    rt.streams.remove(0);
                }
                rt.streams.push((String::from(path), s.clone()));
                s
            }
        };
        match stream {
            StreamContent::Resident(data) => {
                if offset >= data.len() {
                    return Ok(0);
                }
                let take = (data.len() - offset).min(dst.len());
                dst[..take].copy_from_slice(&data[offset..offset + take]);
                Ok(take)
            }
            StreamContent::NonResident { size, runs } => {
                let off64 = offset as u64;
                if off64 >= size || dst.is_empty() {
                    return Ok(0);
                }
                let take = (size - off64).min(dst.len() as u64) as usize;
                self.read_runs_slice(&runs, off64, &mut dst[..take])?;
                Ok(take)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MemBlkDev(Vec<[u8; BLOCK_SIZE]>);

    impl BlockDevice for MemBlkDev {
        fn block_count(&self) -> u64 {
            self.0.len() as u64
        }
        fn read_block(&self, blk_num: u32, dst: &mut [u8; BLOCK_SIZE]) -> Result<(), i32> {
            *dst = *self.0.get(blk_num as usize).ok_or(-EIO)?;
            Ok(())
        }
        fn write_block(&mut self, blk_num: u32, src: &[u8; BLOCK_SIZE]) -> Result<(), i32> {
            *self.0.get_mut(blk_num as usize).ok_or(-EIO)? = *src;
            Ok(())
        }
    }

    fn stamp_usa(rec: &mut [u8], sig: &[u8; 4], usa_off: usize, usn: u16) {
        rec[0..4].copy_from_slice(sig);
        let sectors = rec.len() / 512;
        rec[4..6].copy_from_slice(&(usa_off as u16).to_le_bytes());
        rec[6..8].copy_from_slice(&((sectors + 1) as u16).to_le_bytes());
        rec[usa_off..usa_off + 2].copy_from_slice(&usn.to_le_bytes());
        for s in 1..=sectors {
            let end = s * 512;
            rec[usa_off + s * 2] = rec[end - 2];
            rec[usa_off + s * 2 + 1] = rec[end - 1];
            rec[end - 2..end].copy_from_slice(&usn.to_le_bytes());
        }
    }

    fn append_resident_attr(rec: &mut [u8], pos: &mut usize, atype: u32, name: Option<&str>, val: &[u8]) {
        let nlen = name.map_or(0, |s| s.len());
        let noff = 24usize;
        let voff = (noff + nlen * 2 + 7) & !7;
        let alen = (voff + val.len() + 7) & !7;
        let p = *pos;
        rec[p..p + 4].copy_from_slice(&atype.to_le_bytes());
        rec[p + 4..p + 8].copy_from_slice(&(alen as u32).to_le_bytes());
        rec[p + 8] = 0; // resident
        rec[p + 9] = nlen as u8;
        rec[p + 10..p + 12].copy_from_slice(&(noff as u16).to_le_bytes());
        rec[p + 16..p + 20].copy_from_slice(&(val.len() as u32).to_le_bytes());
        rec[p + 20..p + 22].copy_from_slice(&(voff as u16).to_le_bytes());
        if let Some(n) = name {
            for (i, ch) in n.encode_utf16().enumerate() {
                rec[p + noff + i * 2..p + noff + i * 2 + 2].copy_from_slice(&ch.to_le_bytes());
            }
        }
        rec[p + voff..p + voff + val.len()].copy_from_slice(val);
        *pos += alen;
    }

    fn append_nonres_attr(
        rec: &mut [u8],
        pos: &mut usize,
        atype: u32,
        real_size: u64,
        runs_raw: &[u8],
    ) {
        let run_off = 64usize;
        let alen = (run_off + runs_raw.len() + 7) & !7;
        let p = *pos;
        rec[p..p + 4].copy_from_slice(&atype.to_le_bytes());
        rec[p + 4..p + 8].copy_from_slice(&(alen as u32).to_le_bytes());
        rec[p + 8] = 1; // non-resident
        rec[p + 16..p + 24].copy_from_slice(&0u64.to_le_bytes()); // start_vcn
        rec[p + 32..p + 34].copy_from_slice(&(run_off as u16).to_le_bytes());
        rec[p + 48..p + 56].copy_from_slice(&real_size.to_le_bytes());
        rec[p + run_off..p + run_off + runs_raw.len()].copy_from_slice(runs_raw);
        *pos += alen;
    }

    #[test]
    fn ntfs_data_runs_and_synthetic_volume_read() {
        // Test signed delta + sparse data run decoding.
        let runs = parse_data_runs(&[0x11, 0x04, 0x0A, 0x01, 0x02, 0x11, 0x03, 0xFE, 0x00], 0);
        assert_eq!(runs.len(), 3);
        assert_eq!(runs[0], DataRun { vcn_start: 0, cluster_count: 4, lcn: Some(10) });
        assert_eq!(runs[1], DataRun { vcn_start: 4, cluster_count: 2, lcn: None });
        assert_eq!(runs[2], DataRun { vcn_start: 6, cluster_count: 3, lcn: Some(8) });

        // Build a synthetic 32-cluster (128 KiB, 4 KiB/cluster) NTFS volume.
        let mut dev = MemBlkDev(vec![[0u8; BLOCK_SIZE]; 32]);
        // Cluster 0: NTFS boot sector (512 B/sec, 8 sec/clus = 4 KiB/clus, MFT at LCN 2, 1 KiB MFT records).
        let b0 = &mut dev.0[0];
        b0[3..11].copy_from_slice(b"NTFS    ");
        b0[11..13].copy_from_slice(&512u16.to_le_bytes());
        b0[13] = 8;
        b0[40..48].copy_from_slice(&(32u64 * 8).to_le_bytes());
        b0[48..56].copy_from_slice(&2u64.to_le_bytes()); // MFT LCN = 2
        b0[64] = (-10i8) as u8; // 2^10 = 1024-byte MFT records
        b0[68] = 1; // 1 cluster = 4096-byte index blocks

        // MFT lives at LCN 2..=7 (6 clusters = 24 records of 1024 B each).
        let write_mft = |d: &mut MemBlkDev, idx: usize, rec: &[u8; 1024]| {
            let byte_off = 2 * BLOCK_SIZE + idx * 1024;
            let blk = byte_off / BLOCK_SIZE;
            let off = byte_off % BLOCK_SIZE;
            d.0[blk][off..off + 1024].copy_from_slice(rec);
        };

        // Record 0 ($MFT): non-resident DATA run = 6 clusters at LCN 2.
        let mut r0 = [0u8; 1024];
        r0[20..22].copy_from_slice(&56u16.to_le_bytes());
        r0[22..24].copy_from_slice(&MFT_FLAG_IN_USE.to_le_bytes());
        let mut pos = 56usize;
        append_nonres_attr(&mut r0, &mut pos, ATTR_DATA, 24 * 1024, &[0x11, 0x06, 0x02, 0x00]);
        r0[pos..pos + 4].copy_from_slice(&ATTR_END.to_le_bytes());
        stamp_usa(&mut r0, b"FILE", 48, 0x1234);
        write_mft(&mut dev, 0, &r0);

        // Record 16 ("hello.txt"): resident DATA.
        let mut r16 = [0u8; 1024];
        r16[20..22].copy_from_slice(&56u16.to_le_bytes());
        r16[22..24].copy_from_slice(&MFT_FLAG_IN_USE.to_le_bytes());
        pos = 56;
        append_resident_attr(&mut r16, &mut pos, ATTR_DATA, None, b"CorgOS NTFS OK!");
        r16[pos..pos + 4].copy_from_slice(&ATTR_END.to_le_bytes());
        stamp_usa(&mut r16, b"FILE", 48, 0x2222);
        write_mft(&mut dev, 16, &r16);

        // Record 17 ("big.bin"): non-resident DATA (2 clusters at LCN 10 = 8192 B, real size = 5000 B).
        let mut r17 = [0u8; 1024];
        r17[20..22].copy_from_slice(&56u16.to_le_bytes());
        r17[22..24].copy_from_slice(&MFT_FLAG_IN_USE.to_le_bytes());
        pos = 56;
        append_nonres_attr(&mut r17, &mut pos, ATTR_DATA, 5000, &[0x11, 0x02, 0x0A, 0x00]);
        r17[pos..pos + 4].copy_from_slice(&ATTR_END.to_le_bytes());
        stamp_usa(&mut r17, b"FILE", 48, 0x3333);
        write_mft(&mut dev, 17, &r17);
        for i in 0..BLOCK_SIZE {
            dev.0[10][i] = (i & 0xFF) as u8;
            dev.0[11][i] = ((i + 7) & 0xFF) as u8;
        }

        // Record 5 (Root directory): resident $INDEX_ROOT "$I30" pointing to records 16 and 17.
        let build_idx_entry = |mft_ref: u64, name: &str| -> Vec<u8> {
            let key_len = 66 + name.len() * 2;
            let entry_len = (16 + key_len + 7) & !7;
            let mut e = vec![0u8; entry_len];
            e[0..8].copy_from_slice(&mft_ref.to_le_bytes());
            e[8..10].copy_from_slice(&(entry_len as u16).to_le_bytes());
            e[10..12].copy_from_slice(&(key_len as u16).to_le_bytes());
            e[16 + 64] = name.len() as u8;
            e[16 + 65] = 1; // Win32 namespace
            for (i, ch) in name.encode_utf16().enumerate() {
                e[16 + 66 + i * 2..16 + 66 + i * 2 + 2].copy_from_slice(&ch.to_le_bytes());
            }
            e
        };
        let mut idx_root = vec![0u8; 32];
        let e1 = build_idx_entry(16, "hello.txt");
        let e2 = build_idx_entry(17, "big.bin");
        let mut end_e = vec![0u8; 16];
        end_e[8..10].copy_from_slice(&16u16.to_le_bytes());
        end_e[12..16].copy_from_slice(&2u32.to_le_bytes()); // last entry flag
        idx_root.extend_from_slice(&e1);
        idx_root.extend_from_slice(&e2);
        idx_root.extend_from_slice(&end_e);
        let total_idx_len = (idx_root.len() - 16) as u32;
        idx_root[16..20].copy_from_slice(&16u32.to_le_bytes()); // entries offset relative to +16
        idx_root[20..24].copy_from_slice(&total_idx_len.to_le_bytes());

        // Also add a 2-block `$INDEX_ALLOCATION` (`LCN 14..=15`) with `$BITMAP = [0x01]`:
        // block 0 is allocated (`live.txt`), block 1 is freed (`deleted_ghost.txt`) and must be skipped.
        let build_indx_block = |entry: &[u8]| -> [u8; BLOCK_SIZE] {
            let mut blk = [0u8; BLOCK_SIZE];
            let mut body = Vec::new();
            body.extend_from_slice(entry);
            body.extend_from_slice(&end_e);
            let entries_off = 40u32;
            let total_sz = entries_off + body.len() as u32;
            blk[24..28].copy_from_slice(&entries_off.to_le_bytes());
            blk[28..32].copy_from_slice(&total_sz.to_le_bytes());
            blk[24 + entries_off as usize..24 + entries_off as usize + body.len()]
                .copy_from_slice(&body);
            stamp_usa(&mut blk, b"INDX", 40, 0x7777);
            blk
        };
        dev.0[14] = build_indx_block(&build_idx_entry(18, "live.txt"));
        dev.0[15] = build_indx_block(&build_idx_entry(19, "deleted_ghost.txt"));

        let mut r18 = [0u8; 1024];
        r18[20..22].copy_from_slice(&56u16.to_le_bytes());
        r18[22..24].copy_from_slice(&MFT_FLAG_IN_USE.to_le_bytes());
        pos = 56;
        append_resident_attr(&mut r18, &mut pos, ATTR_DATA, None, b"allocated-indx-ok");
        r18[pos..pos + 4].copy_from_slice(&ATTR_END.to_le_bytes());
        stamp_usa(&mut r18, b"FILE", 48, 0x4444);
        write_mft(&mut dev, 18, &r18);

        let mut r5 = [0u8; 1024];
        r5[20..22].copy_from_slice(&56u16.to_le_bytes());
        r5[22..24].copy_from_slice(&(MFT_FLAG_IN_USE | MFT_FLAG_DIR).to_le_bytes());
        pos = 56;
        append_resident_attr(&mut r5, &mut pos, ATTR_INDEX_ROOT, Some("$I30"), &idx_root);
        // Named non-resident `$INDEX_ALLOCATION` ("$I30"): 2 blocks at LCN 14.
        {
            let name = "$I30";
            let run_off = 64 + name.len() * 2;
            let runs_raw = &[0x11u8, 0x02, 0x0E, 0x00];
            let alen = (run_off + runs_raw.len() + 7) & !7;
            let p = pos;
            r5[p..p + 4].copy_from_slice(&ATTR_INDEX_ALLOCATION.to_le_bytes());
            r5[p + 4..p + 8].copy_from_slice(&(alen as u32).to_le_bytes());
            r5[p + 8] = 1;
            r5[p + 9] = name.len() as u8;
            r5[p + 10..p + 12].copy_from_slice(&64u16.to_le_bytes());
            r5[p + 16..p + 24].copy_from_slice(&0u64.to_le_bytes());
            r5[p + 32..p + 34].copy_from_slice(&(run_off as u16).to_le_bytes());
            r5[p + 48..p + 56].copy_from_slice(&((2 * BLOCK_SIZE) as u64).to_le_bytes());
            for (i, ch) in name.encode_utf16().enumerate() {
                r5[p + 64 + i * 2..p + 64 + i * 2 + 2].copy_from_slice(&ch.to_le_bytes());
            }
            r5[p + run_off..p + run_off + runs_raw.len()].copy_from_slice(runs_raw);
            pos += alen;
        }
        append_resident_attr(&mut r5, &mut pos, ATTR_BITMAP, Some("$I30"), &[0x01]);
        r5[pos..pos + 4].copy_from_slice(&ATTR_END.to_le_bytes());
        stamp_usa(&mut r5, b"FILE", 48, 0x5555);
        write_mft(&mut dev, 5, &r5);

        let fs = NtfsFs::mount(dev).unwrap();
        let entries = fs.list_dir("/").unwrap();
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0].2, "big.bin");
        assert_eq!(entries[1].2, "hello.txt");
        assert_eq!(entries[2].2, "live.txt");
        assert!(!entries.iter().any(|e| e.2 == "deleted_ghost.txt"));

        let mut buf = [0u8; 64];
        let n = fs.read_file("/hello.txt", 0, &mut buf).unwrap();
        assert_eq!(&buf[..n], b"CorgOS NTFS OK!");
        let n2 = fs.read_file("/live.txt", 0, &mut buf).unwrap();
        assert_eq!(&buf[..n2], b"allocated-indx-ok");

        let st = fs.stat_path("/big.bin").unwrap();
        assert_eq!(st.st_size, 5000);
        let mut big = vec![0u8; 5000];
        assert_eq!(fs.read_file("/big.bin", 0, &mut big).unwrap(), 5000);
        assert_eq!(big[0], 0);
        assert_eq!(big[4095], 255);
        assert_eq!(big[4096], 7);
        assert_eq!(big[4999], ((4999 - 4096 + 7) & 0xFF) as u8);
        // Second read exercises cached stream metadata + reusable batch buffer.
        let mut big2 = vec![0u8; 5000];
        assert_eq!(fs.read_file("/big.bin", 0, &mut big2).unwrap(), 5000);
        assert_eq!(big, big2);
    }
}
