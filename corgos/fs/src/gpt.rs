//! Safe GPT (GUID Partition Table) parser and UEFI installer planner.
//!
//! Validates primary GPT header signatures (`"EFI PART"`), header CRC32, and partition
//! entry array CRC32. Provides two capabilities:
//! 1. Strict `CorgOS-Scratch` partition isolation (`find_corgos_scratch_partition`) used
//!    by AHCI/NVMe drivers so host OS partitions remain unreachable.
//! 2. UEFI installer table inspection and no-shrink partition planning (`parse_gpt_table`,
//!    `plan_uefi_install`, `encode_updated_gpt`) that verifies a pre-existing EFI System
//!    Partition and either a pre-created Linux/CorgOS partition or existing unallocated
//!    free space without ever shrinking or moving existing partitions.

#![forbid(unsafe_code)]

use alloc::string::String;
use alloc::vec::Vec;

/// Mixed-endian on-disk GPT `PartitionTypeGUID` for `434F5247-4F53-5343-5241-544348000001`
/// (ASCII `"CORGOS-SCRATCH"` + version `0x0001`).
pub const CORGOS_SCRATCH_TYPE_GUID: [u8; 16] = [
    0x47, 0x52, 0x4f, 0x43, // 434F5247 little-endian u32
    0x53, 0x4f,             // 4F53 little-endian u16
    0x43, 0x53,             // 5343 little-endian u16
    0x52, 0x41,             // 5241 big-endian
    0x54, 0x43, 0x48, 0x00, 0x00, 0x01, // 544348000001 big-endian
];

/// UEFI EFI System Partition `PartitionTypeGUID` (`C12A7328-F81F-11D2-BA4B-00A0C93EC93B`).
pub const EFI_SYSTEM_PART_GUID: [u8; 16] = [
    0x28, 0x73, 0x2A, 0xC1,
    0x1F, 0xF8,
    0xD2, 0x11,
    0xBA, 0x4B,
    0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B,
];

/// Linux / CorgOS filesystem data `PartitionTypeGUID` (`0FC63DAF-8483-4772-8E79-3D69D8477DE4`).
pub const LINUX_FS_TYPE_GUID: [u8; 16] = [
    0xAF, 0x3D, 0xC6, 0x0F,
    0x83, 0x84,
    0x72, 0x47,
    0x8E, 0x79,
    0x3D, 0x69, 0xD8, 0x47, 0x7D, 0xE4,
];

/// Expected GPT UTF-16LE partition name (`"CorgOS-Scratch"`).
pub const CORGOS_SCRATCH_LABEL: &str = "CorgOS-Scratch";

/// Default GPT UTF-16LE partition label written by the installer.
pub const CORGOS_ROOT_LABEL: &str = "CorgOS-Root";

/// Minimum required root partition size in bytes (64 MiB).
pub const MIN_INSTALL_ROOT_BYTES: u64 = 64 * 1024 * 1024;

/// Inclusive physical 512-byte LBA bounds of a validated GPT partition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GptPartitionBounds {
    pub first_lba: u64,
    pub last_lba: u64,
    pub sector_count: u64,
}

impl GptPartitionBounds {
    /// Translate a partition-relative 512-byte LBA and sector count into a physical disk LBA,
    /// returning `None` if any sector would fall outside `[first_lba, last_lba]` or overflow.
    pub fn checked_phys_lba(&self, rel_lba: u64, sectors: u64) -> Option<u64> {
        if sectors == 0 || self.sector_count == 0 {
            return None;
        }
        let rel_end = rel_lba.checked_add(sectors)?;
        if rel_end > self.sector_count {
            return None;
        }
        let phys_start = self.first_lba.checked_add(rel_lba)?;
        let phys_last = phys_start.checked_add(sectors - 1)?;
        if phys_start < self.first_lba || phys_last > self.last_lba {
            return None;
        }
        Some(phys_start)
    }
}

/// Standard IEEE 802.3 CRC-32 (`0xEDB88320` reflected polynomial) used by UEFI GPT headers.
pub fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320u32 & mask);
        }
    }
    !crc
}

fn read_u32_le(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

fn read_u64_le(b: &[u8], off: usize) -> u64 {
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

/// Validated metadata extracted from a primary GPT header at LBA 1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GptHeader {
    pub my_lba: u64,
    pub alternate_lba: u64,
    pub first_usable_lba: u64,
    pub last_usable_lba: u64,
    pub part_entry_lba: u64,
    pub num_part_entries: u32,
    pub part_entry_size: u32,
    pub part_array_crc32: u32,
}

/// Parse and CRC32-validate a 512-byte GPT header sector (LBA 1).
pub fn parse_gpt_header(sector: &[u8]) -> Option<GptHeader> {
    if sector.len() < 92 || &sector[0..8] != b"EFI PART" {
        return None;
    }
    let header_size = read_u32_le(sector, 12) as usize;
    if header_size < 92 || header_size > sector.len().min(512) {
        return None;
    }
    let stored_crc = read_u32_le(sector, 16);
    let mut hdr_copy = [0u8; 512];
    hdr_copy[..header_size].copy_from_slice(&sector[..header_size]);
    hdr_copy[16..20].fill(0);
    if crc32_ieee(&hdr_copy[..header_size]) != stored_crc {
        return None;
    }

    let my_lba = read_u64_le(sector, 24);
    let alternate_lba = read_u64_le(sector, 32);
    let first_usable_lba = read_u64_le(sector, 40);
    let last_usable_lba = read_u64_le(sector, 48);
    let part_entry_lba = read_u64_le(sector, 72);
    let num_part_entries = read_u32_le(sector, 80);
    let part_entry_size = read_u32_le(sector, 84);
    let part_array_crc32 = read_u32_le(sector, 88);

    if my_lba != 1
        || first_usable_lba > last_usable_lba
        || part_entry_lba < 2
        || part_entry_size < 128
        || num_part_entries == 0
    {
        return None;
    }

    Some(GptHeader {
        my_lba,
        alternate_lba,
        first_usable_lba,
        last_usable_lba,
        part_entry_lba,
        num_part_entries,
        part_entry_size,
        part_array_crc32,
    })
}

fn utf16le_label_matches(name_bytes: &[u8], expected_ascii: &str) -> bool {
    let exp = expected_ascii.as_bytes();
    if name_bytes.len() < exp.len() * 2 {
        return false;
    }
    for (i, &ch) in exp.iter().enumerate() {
        let cu = u16::from_le_bytes([name_bytes[i * 2], name_bytes[i * 2 + 1]]);
        if cu != ch as u16 {
            return false;
        }
    }
    let next_off = exp.len() * 2;
    if next_off + 2 <= name_bytes.len() {
        let term = u16::from_le_bytes([name_bytes[next_off], name_bytes[next_off + 1]]);
        if term != 0 {
            return false;
        }
    }
    true
}

fn decode_utf16le_name(name_bytes: &[u8]) -> String {
    let mut u16s = Vec::with_capacity(36);
    for pair in name_bytes.as_chunks::<2>().0 {
        let cu = u16::from_le_bytes(*pair);
        if cu == 0 {
            break;
        }
        u16s.push(cu);
    }
    core::char::decode_utf16(u16s)
        .map(|r| r.unwrap_or('?'))
        .collect()
}

/// Locate the dedicated `CorgOS-Scratch` partition from a validated GPT header sector (LBA 1)
/// and partition entry array bytes starting at `header.part_entry_lba`.
///
/// Requires both `CORGOS_SCRATCH_TYPE_GUID` and `CORGOS_SCRATCH_LABEL` to match, and ensures
/// the partition lies strictly within `[header.first_usable_lba, header.last_usable_lba]`.
pub fn find_corgos_scratch_partition(
    header_sector: &[u8],
    entries_bytes: &[u8],
) -> Option<GptPartitionBounds> {
    let hdr = parse_gpt_header(header_sector)?;
    let stride = hdr.part_entry_size as usize;
    let max_in_buf = entries_bytes.len() / stride;
    let count = (hdr.num_part_entries as usize).min(max_in_buf);

    for idx in 0..count {
        let off = idx * stride;
        let entry = &entries_bytes[off..off + stride];
        if entry[0..16] != CORGOS_SCRATCH_TYPE_GUID {
            continue;
        }
        if !utf16le_label_matches(&entry[56..128], CORGOS_SCRATCH_LABEL) {
            continue;
        }
        let first_lba = read_u64_le(entry, 32);
        let last_lba = read_u64_le(entry, 40);
        if first_lba < hdr.first_usable_lba
            || last_lba > hdr.last_usable_lba
            || first_lba > last_lba
        {
            return None;
        }
        let sector_count = last_lba.checked_sub(first_lba)?.checked_add(1)?;
        return Some(GptPartitionBounds {
            first_lba,
            last_lba,
            sector_count,
        });
    }
    None
}

/// Decoded active GPT partition entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GptPartInfo {
    /// 1-based GPT partition slot number (1..=num_part_entries).
    pub part_num: usize,
    pub type_guid: [u8; 16],
    pub part_guid: [u8; 16],
    pub first_lba: u64,
    pub last_lba: u64,
    pub attributes: u64,
    pub name: String,
}

impl GptPartInfo {
    pub fn sector_count(&self) -> u64 {
        self.last_lba.saturating_sub(self.first_lba).saturating_add(1)
    }

    pub fn size_bytes(&self) -> u64 {
        self.sector_count().saturating_mul(512)
    }

    pub fn bounds(&self) -> GptPartitionBounds {
        GptPartitionBounds {
            first_lba: self.first_lba,
            last_lba: self.last_lba,
            sector_count: self.sector_count(),
        }
    }

    pub fn is_esp(&self) -> bool {
        self.type_guid == EFI_SYSTEM_PART_GUID
    }

    pub fn is_linux_or_corgos(&self) -> bool {
        self.type_guid == LINUX_FS_TYPE_GUID || self.type_guid == CORGOS_SCRATCH_TYPE_GUID
    }

    pub fn type_label(&self) -> &'static str {
        if self.type_guid == EFI_SYSTEM_PART_GUID {
            "EFI System"
        } else if self.type_guid == LINUX_FS_TYPE_GUID {
            "Linux/CorgOS FS"
        } else if self.type_guid == CORGOS_SCRATCH_TYPE_GUID {
            "CorgOS-Scratch"
        } else {
            "Other"
        }
    }
}

/// Unallocated contiguous LBA interval inside the GPT usable region.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FreeGap {
    pub first_lba: u64,
    pub last_lba: u64,
}

impl FreeGap {
    pub fn sector_count(&self) -> u64 {
        self.last_lba.saturating_sub(self.first_lba).saturating_add(1)
    }

    pub fn size_bytes(&self) -> u64 {
        self.sector_count().saturating_mul(512)
    }
}

/// Full validated GPT table parsed from LBA 1 and its entry array.
#[derive(Debug, Clone)]
pub struct GptTable {
    pub header: GptHeader,
    pub disk_guid: [u8; 16],
    pub partitions: Vec<GptPartInfo>,
    pub raw_entries: Vec<u8>,
}

/// Read a complete primary table in bounded transfers. Validate its placement against
/// the device before any installer writes or root partition selection.
pub fn read_disk_table(
    sectors: u64,
    mut read: impl FnMut(u64, &mut [u8]) -> bool,
) -> Result<GptTable, &'static str> {
    let mut header = [0u8; 512];
    if !read(1, &mut header) {
        return Err("cannot read GPT header");
    }
    let h = parse_gpt_header(&header).ok_or("invalid GPT header")?;
    let bytes = u64::from(h.num_part_entries) * u64::from(h.part_entry_size);
    let count = bytes.div_ceil(512);
    if bytes > 256 * 1024
        || h.part_entry_lba.checked_add(count).is_none_or(|lba| lba > h.first_usable_lba)
        || h.alternate_lba >= sectors
        || h.alternate_lba.saturating_sub(count) <= h.last_usable_lba
    {
        return Err("invalid GPT table geometry");
    }
    let mut entries = alloc::vec![0; count as usize * 512];
    let mut lba = h.part_entry_lba;
    for chunk in entries.chunks_mut(64 * 1024) {
        if !read(lba, chunk) {
            return Err("cannot read GPT entries");
        }
        lba += chunk.len() as u64 / 512;
    }
    parse_gpt_table(&header, &entries)
}

/// Parse and verify both header CRC32 and partition entry array CRC32 for a GPT disk.
pub fn parse_gpt_table(header_sector: &[u8], entries_bytes: &[u8]) -> Result<GptTable, &'static str> {
    let hdr = parse_gpt_header(header_sector).ok_or("invalid or missing GPT header at LBA 1")?;
    let stride = hdr.part_entry_size as usize;
    let array_len = (hdr.num_part_entries as usize)
        .checked_mul(stride)
        .ok_or("GPT partition array size overflow")?;
    if entries_bytes.len() < array_len {
        return Err("truncated GPT partition entry array");
    }
    let array_slice = &entries_bytes[..array_len];
    if crc32_ieee(array_slice) != hdr.part_array_crc32 {
        return Err("GPT partition entry array CRC32 mismatch");
    }

    let mut disk_guid = [0u8; 16];
    disk_guid.copy_from_slice(&header_sector[56..72]);

    let mut partitions = Vec::new();
    for idx in 0..(hdr.num_part_entries as usize) {
        let off = idx * stride;
        let ent = &array_slice[off..off + 128];
        if ent[0..16].iter().all(|&b| b == 0) {
            continue;
        }
        let first_lba = read_u64_le(ent, 32);
        let last_lba = read_u64_le(ent, 40);
        if first_lba < hdr.first_usable_lba
            || last_lba > hdr.last_usable_lba
            || first_lba > last_lba
        {
            return Err("GPT partition entry LBA outside usable range");
        }
        let mut type_guid = [0u8; 16];
        let mut part_guid = [0u8; 16];
        type_guid.copy_from_slice(&ent[0..16]);
        part_guid.copy_from_slice(&ent[16..32]);
        partitions.push(GptPartInfo {
            part_num: idx + 1,
            type_guid,
            part_guid,
            first_lba,
            last_lba,
            attributes: read_u64_le(ent, 48),
            name: decode_utf16le_name(&ent[56..128]),
        });
    }

    let mut ordered: Vec<_> = partitions.iter().collect();
    ordered.sort_unstable_by_key(|p| p.first_lba);
    if ordered.windows(2).any(|pair| pair[0].last_lba >= pair[1].first_lba) {
        return Err("overlapping GPT partitions");
    }
    ordered.sort_unstable_by_key(|p| p.part_guid);
    if ordered.first().is_some_and(|p| p.part_guid == [0; 16])
        || ordered.windows(2).any(|pair| pair[0].part_guid == pair[1].part_guid)
    {
        return Err("missing or duplicate GPT partition GUID");
    }
    Ok(GptTable {
        header: hdr,
        disk_guid,
        partitions,
        raw_entries: array_slice.to_vec(),
    })
}

impl GptTable {
    /// A configured PARTUUID must match exactly. Older media have a CorgOS
    /// partition name or ext2 volume label. Never take an arbitrary Linux volume.
    pub fn root_partition(
        &self,
        guid: [u8; 16],
        mut read: impl FnMut(u64, &mut [u8]) -> bool,
    ) -> Option<GptPartitionBounds> {
        let mut found = None;
        for p in &self.partitions {
            if !p.is_linux_or_corgos() || (guid != [0; 16] && p.part_guid != guid) {
                continue;
            }
            let bounds = p.bounds();
            let mut sb = [0u8; 512];
            if !read(bounds.checked_phys_lba(2, 1)?, &mut sb) {
                return None;
            }
            let label = sb[120..136].split(|&b| b == 0).next()?;
            if sb[56..58] != [0x53, 0xef]
                || (guid == [0; 16] && p.name != CORGOS_ROOT_LABEL && label != CORGOS_ROOT_LABEL.as_bytes())
            {
                continue;
            }
            if found.replace(bounds).is_some() {
                return None;
            }
        }
        found
    }

    /// Return all unallocated LBA intervals aligned up to `align_lbas` (e.g., 2048 for 1 MiB)
    /// that do not overlap any existing GPT partition.
    pub fn find_free_gaps(&self, align_lbas: u64) -> Vec<FreeGap> {
        let align = align_lbas.max(1);
        let align_up = |v: u64| -> Option<u64> {
            let rem = v % align;
            if rem == 0 {
                Some(v)
            } else {
                v.checked_add(align - rem)
            }
        };

        let mut spans: Vec<(u64, u64)> = self
            .partitions
            .iter()
            .map(|p| (p.first_lba, p.last_lba))
            .collect();
        spans.sort_unstable();

        let mut gaps = Vec::new();
        let mut cursor = self.header.first_usable_lba;
        for (start, end) in spans {
            if start > cursor {
                if let Some(aligned_start) = align_up(cursor) {
                    if aligned_start < start {
                        gaps.push(FreeGap {
                            first_lba: aligned_start,
                            last_lba: start - 1,
                        });
                    }
                }
            }
            cursor = cursor.max(end.saturating_add(1));
        }
        if cursor <= self.header.last_usable_lba {
            if let Some(aligned_start) = align_up(cursor) {
                if aligned_start <= self.header.last_usable_lba {
                    gaps.push(FreeGap {
                        first_lba: aligned_start,
                        last_lba: self.header.last_usable_lba,
                    });
                }
            }
        }
        gaps
    }

    /// Return the first free 1-based GPT partition slot index, if any.
    pub fn first_free_slot(&self) -> Option<usize> {
        (1..=(self.header.num_part_entries as usize))
            .find(|&num| !self.partitions.iter().any(|p| p.part_num == num))
    }
}

/// How the installer will place the CorgOS root filesystem on the target GPT disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RootInstallTarget {
    /// Format an existing pre-created Linux/CorgOS GPT partition without altering partition bounds.
    UseExistingPartition {
        part_num: usize,
        bounds: GptPartitionBounds,
    },
    /// Allocate one new GPT entry strictly inside existing unallocated space (no shrinking).
    CreateInUnallocatedSpace {
        part_num: usize,
        bounds: GptPartitionBounds,
    },
}

/// Validated UEFI installation plan guaranteeing zero partition shrinking.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UefiInstallPlan {
    pub esp_part_num: usize,
    pub esp_bounds: GptPartitionBounds,
    pub root: RootInstallTarget,
}

/// Reason a UEFI disk failed pre-install validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InstallPlanError {
    NoEfiSystemPartition,
    InvalidEspPartition(usize),
    InvalidRootPartition(usize),
    RootPartitionWrongType(usize),
    RootPartitionTooSmall {
        part_num: usize,
        size_bytes: u64,
        required_bytes: u64,
    },
    InsufficientUnallocatedSpace {
        largest_gap_bytes: u64,
        required_bytes: u64,
    },
    NoFreeGptSlot,
}

/// Plan a UEFI-only installation on a GPT disk without shrinking or resizing any partition.
///
/// - Locates the specified (or first) FAT32 EFI System Partition (`EFI_SYSTEM_PART_GUID`).
/// - If `root_part_num` is specified, validates it is an existing Linux/CorgOS partition
///   distinct from the ESP with size `>= min_root_bytes`.
/// - Otherwise selects the largest unallocated GPT free gap `>= min_root_bytes` (1 MiB aligned)
///   and reserves a new unused GPT slot. If insufficient free space exists, returns
///   `Err(InstallPlanError::InsufficientUnallocatedSpace)` instead of shrinking existing partitions.
pub fn plan_uefi_install(
    table: &GptTable,
    esp_part_num: Option<usize>,
    root_part_num: Option<usize>,
    min_root_bytes: u64,
) -> Result<UefiInstallPlan, InstallPlanError> {
    let esp = match esp_part_num {
        Some(n) => table
            .partitions
            .iter()
            .find(|p| p.part_num == n && p.is_esp())
            .ok_or(InstallPlanError::InvalidEspPartition(n))?,
        None => table
            .partitions
            .iter()
            .find(|p| p.is_esp())
            .ok_or(InstallPlanError::NoEfiSystemPartition)?,
    };

    let root = if let Some(n) = root_part_num {
        if n == esp.part_num {
            return Err(InstallPlanError::InvalidRootPartition(n));
        }
        let part = table
            .partitions
            .iter()
            .find(|p| p.part_num == n)
            .ok_or(InstallPlanError::InvalidRootPartition(n))?;
        if !part.is_linux_or_corgos() {
            return Err(InstallPlanError::RootPartitionWrongType(n));
        }
        if part.size_bytes() < min_root_bytes {
            return Err(InstallPlanError::RootPartitionTooSmall {
                part_num: n,
                size_bytes: part.size_bytes(),
                required_bytes: min_root_bytes,
            });
        }
        RootInstallTarget::UseExistingPartition {
            part_num: n,
            bounds: part.bounds(),
        }
    } else {
        let gaps = table.find_free_gaps(2048);
        let best = gaps
            .iter()
            .copied()
            .max_by_key(|g| g.size_bytes());
        let largest = best.map_or(0, |g| g.size_bytes());
        let Some(gap) = best.filter(|g| g.size_bytes() >= min_root_bytes) else {
            return Err(InstallPlanError::InsufficientUnallocatedSpace {
                largest_gap_bytes: largest,
                required_bytes: min_root_bytes,
            });
        };
        let slot = table
            .first_free_slot()
            .ok_or(InstallPlanError::NoFreeGptSlot)?;
        // Align ending LBA down to a whole 4 KiB ext2 block boundary (8 sectors) so mkfs uses clean blocks.
        let sectors = gap.sector_count() & !7u64;
        if sectors.saturating_mul(512) < min_root_bytes {
            return Err(InstallPlanError::InsufficientUnallocatedSpace {
                largest_gap_bytes: sectors.saturating_mul(512),
                required_bytes: min_root_bytes,
            });
        }
        RootInstallTarget::CreateInUnallocatedSpace {
            part_num: slot,
            bounds: GptPartitionBounds {
                first_lba: gap.first_lba,
                last_lba: gap.first_lba + sectors - 1,
                sector_count: sectors,
            },
        }
    };

    Ok(UefiInstallPlan {
        esp_part_num: esp.part_num,
        esp_bounds: esp.bounds(),
        root,
    })
}

/// Encoded primary + backup GPT headers and partition entry array ready to write to disk.
#[derive(Debug, Clone)]
pub struct EncodedGptUpdate {
    pub primary_hdr: [u8; 512],
    pub backup_hdr: [u8; 512],
    pub entries: Vec<u8>,
    pub primary_entries_lba: u64,
    pub backup_entries_lba: u64,
    pub backup_hdr_lba: u64,
}

/// Add a new GPT partition entry into a previously unused slot inside unallocated space,
/// re-computing primary and backup GPT header CRC32 and entry array CRC32 without touching
/// any existing partition entry.
pub fn encode_add_gpt_partition(
    table: &GptTable,
    slot_part_num: usize,
    type_guid: [u8; 16],
    part_guid: [u8; 16],
    bounds: GptPartitionBounds,
    label: &str,
    disk_total_sectors: u64,
) -> Result<EncodedGptUpdate, &'static str> {
    let stride = table.header.part_entry_size as usize;
    if part_guid == [0; 16] || table.partitions.iter().any(|p| p.part_guid == part_guid) {
        return Err("missing or duplicate GPT partition GUID");
    }
    if slot_part_num == 0 || slot_part_num > table.header.num_part_entries as usize {
        return Err("GPT slot out of range");
    }
    if bounds.first_lba < table.header.first_usable_lba
        || bounds.last_lba > table.header.last_usable_lba
        || bounds.first_lba > bounds.last_lba
    {
        return Err("new GPT partition bounds outside usable LBA range");
    }
    for existing in &table.partitions {
        if existing.part_num == slot_part_num {
            return Err("GPT slot already occupied");
        }
        if bounds.first_lba <= existing.last_lba && bounds.last_lba >= existing.first_lba {
            return Err("new GPT partition overlaps an existing partition");
        }
    }

    let mut entries = table.raw_entries.clone();
    let off = (slot_part_num - 1) * stride;
    if off + 128 > entries.len() {
        return Err("GPT entries array too short");
    }
    let ent = &mut entries[off..off + 128];
    ent.fill(0);
    ent[0..16].copy_from_slice(&type_guid);
    ent[16..32].copy_from_slice(&part_guid);
    ent[32..40].copy_from_slice(&bounds.first_lba.to_le_bytes());
    ent[40..48].copy_from_slice(&bounds.last_lba.to_le_bytes());
    ent[48..56].copy_from_slice(&0u64.to_le_bytes());
    for (i, ch) in label.encode_utf16().take(35).enumerate() {
        ent[56 + i * 2..56 + i * 2 + 2].copy_from_slice(&ch.to_le_bytes());
    }

    let entries_crc = crc32_ieee(&entries);
    let entry_sectors = entries.len().div_ceil(512) as u64;
    let backup_hdr_lba = if table.header.alternate_lba > table.header.last_usable_lba
        && table.header.alternate_lba < disk_total_sectors
    {
        table.header.alternate_lba
    } else if disk_total_sectors > entry_sectors + 2 {
        disk_total_sectors - 1
    } else {
        return Err("disk too small for backup GPT header");
    };
    let backup_entries_lba = backup_hdr_lba
        .checked_sub(entry_sectors)
        .ok_or("backup GPT entry LBA underflow")?;
    if backup_entries_lba <= table.header.last_usable_lba {
        return Err("backup GPT entries overlap usable LBA range");
    }

    let build_hdr = |my_lba: u64, alt_lba: u64, ent_lba: u64| -> [u8; 512] {
        let mut h = [0u8; 512];
        h[0..8].copy_from_slice(b"EFI PART");
        h[8..12].copy_from_slice(&0x0001_0000u32.to_le_bytes());
        h[12..16].copy_from_slice(&92u32.to_le_bytes());
        h[24..32].copy_from_slice(&my_lba.to_le_bytes());
        h[32..40].copy_from_slice(&alt_lba.to_le_bytes());
        h[40..48].copy_from_slice(&table.header.first_usable_lba.to_le_bytes());
        h[48..56].copy_from_slice(&table.header.last_usable_lba.to_le_bytes());
        h[56..72].copy_from_slice(&table.disk_guid);
        h[72..80].copy_from_slice(&ent_lba.to_le_bytes());
        h[80..84].copy_from_slice(&table.header.num_part_entries.to_le_bytes());
        h[84..88].copy_from_slice(&table.header.part_entry_size.to_le_bytes());
        h[88..92].copy_from_slice(&entries_crc.to_le_bytes());
        let hcrc = crc32_ieee(&h[0..92]);
        h[16..20].copy_from_slice(&hcrc.to_le_bytes());
        h
    };

    let primary_hdr = build_hdr(1, backup_hdr_lba, table.header.part_entry_lba);
    let backup_hdr = build_hdr(backup_hdr_lba, 1, backup_entries_lba);

    Ok(EncodedGptUpdate {
        primary_hdr,
        backup_hdr,
        entries,
        primary_entries_lba: table.header.part_entry_lba,
        backup_entries_lba,
        backup_hdr_lba,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn decode_hex(s: &str, out: &mut [u8]) {
        let b = s.as_bytes();
        let val = |c: u8| match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            b'A'..=b'F' => c - b'A' + 10,
            _ => 0,
        };
        for i in 0..(b.len() / 2).min(out.len()) {
            out[i] = (val(b[i * 2]) << 4) | val(b[i * 2 + 1]);
        }
    }

    fn make_synthetic_gpt(
        disk_sectors: u64,
        parts: &[(usize, [u8; 16], u64, u64, &str)],
    ) -> ([u8; 512], Vec<u8>) {
        let mut entries = vec![0u8; 128 * 128];
        for &(slot, type_guid, first, last, label) in parts {
            let off = (slot - 1) * 128;
            entries[off..off + 16].copy_from_slice(&type_guid);
            entries[off + 16..off + 32].copy_from_slice(&[slot as u8; 16]);
            entries[off + 32..off + 40].copy_from_slice(&first.to_le_bytes());
            entries[off + 40..off + 48].copy_from_slice(&last.to_le_bytes());
            for (i, ch) in label.encode_utf16().take(35).enumerate() {
                entries[off + 56 + i * 2..off + 56 + i * 2 + 2].copy_from_slice(&ch.to_le_bytes());
            }
        }
        let entries_crc = crc32_ieee(&entries);
        let mut hdr = [0u8; 512];
        hdr[0..8].copy_from_slice(b"EFI PART");
        hdr[8..12].copy_from_slice(&0x0001_0000u32.to_le_bytes());
        hdr[12..16].copy_from_slice(&92u32.to_le_bytes());
        hdr[24..32].copy_from_slice(&1u64.to_le_bytes());
        hdr[32..40].copy_from_slice(&(disk_sectors - 1).to_le_bytes());
        hdr[40..48].copy_from_slice(&34u64.to_le_bytes());
        hdr[48..56].copy_from_slice(&(disk_sectors - 34).to_le_bytes());
        hdr[56..72].copy_from_slice(&[0xC0u8; 16]);
        hdr[72..80].copy_from_slice(&2u64.to_le_bytes());
        hdr[80..84].copy_from_slice(&128u32.to_le_bytes());
        hdr[84..88].copy_from_slice(&128u32.to_le_bytes());
        hdr[88..92].copy_from_slice(&entries_crc.to_le_bytes());
        let hcrc = crc32_ieee(&hdr[0..92]);
        hdr[16..20].copy_from_slice(&hcrc.to_le_bytes());
        (hdr, entries)
    }

    #[test]
    fn test_real_gpd_micropc_gpt_scratch_partition_and_clamping() {
        const HDR92: &str = "4546492050415254000001005c00000056a1b587000000000100000000000000\
afc2e70e0000000022000000000000008ec2e70e0000000080e95f583b7eb040aa2ad5914bfacc74\
02000000000000008000000080000000874b0323";
        const PART0: &str = "28732ac11ff8d211ba4b00a0c93ec93b1332fb6f75dc574498ce3de46146d5c0\
0008000000000000ffc7120000000000000000000000000045004600490020005300790073007400\
65006d00200050006100720074006900740069006f006e0000000000000000000000000000000000\
00000000000000000000000000000000";
        const PART1: &str = "af3dc60f838472478e793d69d8477de4ae02646e6313bb458848f255caab95fa\
00c8120000000000ffc7520000000000000000000000000000000000000000000000000000000000\
00000000000000000000000000000000000000000000000000000000000000000000000000000000\
00000000000000000000000000000000";
        const PART2: &str = "af3dc60f838472478e793d69d8477de454bcdb691895864b89b73be890e993b8\
00c8520000000000ffbfa70e00000000000000000000000000000000000000000000000000000000\
00000000000000000000000000000000000000000000000000000000000000000000000000000000\
00000000000000000000000000000000";
        const PART3: &str = "47524f43534f43535241544348000001cdca2dd28a121f488ebc8abc2b6c92f2\
00c0a70e00000000ffbfe70e00000000000000000000000043006f00720067004f0053002d005300\
63007200610074006300680000000000000000000000000000000000000000000000000000000000\
00000000000000000000000000000000";

        let mut hdr = [0u8; 512];
        decode_hex(HDR92, &mut hdr);
        let parsed = parse_gpt_header(&hdr).expect("real GPD GPT header CRC32 valid");
        assert_eq!(parsed.part_entry_lba, 2);
        assert_eq!(parsed.num_part_entries, 128);
        assert_eq!(parsed.part_entry_size, 128);

        let mut ents = [0u8; 512];
        decode_hex(PART0, &mut ents[0..128]);
        decode_hex(PART1, &mut ents[128..256]);
        decode_hex(PART2, &mut ents[256..384]);
        decode_hex(PART3, &mut ents[384..512]);

        assert!(find_corgos_scratch_partition(&hdr, &ents[0..384]).is_none());

        let b = find_corgos_scratch_partition(&hdr, &ents).expect("found CorgOS-Scratch");
        assert_eq!(b.first_lba, 245_874_688);
        assert_eq!(b.last_lba, 250_068_991);
        assert_eq!(b.sector_count, 4_194_304);

        assert_eq!(b.checked_phys_lba(0, 8), Some(245_874_688));
        assert_eq!(b.checked_phys_lba(4_194_296, 8), Some(250_068_984));
        assert_eq!(b.checked_phys_lba(4_194_304, 1), None);
        assert_eq!(b.checked_phys_lba(4_194_300, 8), None);
        assert_eq!(b.checked_phys_lba(u64::MAX, 1), None);
        assert_eq!(b.checked_phys_lba(0, 0), None);

        hdr[0] ^= 0xFF;
        assert!(find_corgos_scratch_partition(&hdr, &ents).is_none());
    }

    #[test]
    fn root_guid_selects_precreated_partition_beyond_first_page() {
        let (header, entries) = make_synthetic_gpt(40960, &[
            (2, LINUX_FS_TYPE_GUID, 2048, 4095, "Other"),
            (33, LINUX_FS_TYPE_GUID, 4096, 8191, "Existing"),
        ]);
        let table = parse_gpt_table(&header, &entries).unwrap();
        let root = table.partitions[1].bounds();
        let ext = |_: u64, sb: &mut [u8]| {
            sb[56..58].copy_from_slice(&[0x53, 0xef]);
            true
        };
        assert_eq!(table.root_partition([0; 16], ext), None);
        assert_eq!(table.root_partition([33; 16], |lba, sb| {
            assert_eq!(lba, root.first_lba + 2);
            ext(lba, sb)
        }), Some(root));
        assert_eq!(table.root_partition([33; 16], |_, _| false), None);
        let labeled = |lba, sb: &mut [u8]| {
            sb[120..120 + CORGOS_ROOT_LABEL.len()].copy_from_slice(CORGOS_ROOT_LABEL.as_bytes());
            ext(lba, sb)
        };
        assert_eq!(table.root_partition([42; 16], labeled), None);
        assert_eq!(table.root_partition([0; 16], labeled), None);
        assert_eq!(table.root_partition([0; 16], |lba, sb| {
            if lba == root.first_lba + 2 { labeled(lba, sb) } else { ext(lba, sb) }
        }), Some(root));
    }

    #[test]
    fn reject_unsafe_gpt_before_using_partition_bounds() {
        let disk = 40960;
        let first = (1, EFI_SYSTEM_PART_GUID, 2048, 4095, "ESP");
        let second = (2, LINUX_FS_TYPE_GUID, 4095, 8191, "Overlaps");
        let (header, entries) = make_synthetic_gpt(disk, &[first, second]);
        assert!(parse_gpt_table(&header, &entries).is_err());
        let (mut header, mut entries) = make_synthetic_gpt(disk, &[first]);
        let read = |lba, dst: &mut [u8]| {
            dst.copy_from_slice(match lba {
                1 => &header[..],
                2 => &entries[..],
                _ => panic!("out of range read"),
            });
            true
        };
        assert!(read_disk_table(disk - 1, read).is_err());
        assert!(read_disk_table(disk, |lba, dst| lba == 1 && read(lba, dst)).is_err());
        let table = read_disk_table(disk, read).unwrap();
        for guid in [[0; 16], [1; 16]] {
            assert!(encode_add_gpt_partition(
                &table, 2, LINUX_FS_TYPE_GUID, guid,
                GptPartitionBounds { first_lba: 4096, last_lba: 8191, sector_count: 4096 },
                "Root", disk,
            ).is_err());
        }
        entries[16..32].fill(0);
        assert!(parse_gpt_table(&header, &entries).is_err()); // bad entries CRC
        header[88..92].copy_from_slice(&crc32_ieee(&entries).to_le_bytes());
        header[16..20].fill(0);
        let crc = crc32_ieee(&header[..92]);
        header[16..20].copy_from_slice(&crc.to_le_bytes());
        assert!(parse_gpt_table(&header, &entries).is_err()); // null unique GUID
    }

    #[test]
    fn test_uefi_install_planner_never_shrinks_full_disk() {
        let disk_sectors = 512 * 2048; // 512 MiB
        let ms_data = [0xA2, 0xA0, 0xD0, 0xEB, 0xE5, 0xB9, 0x33, 0x44, 0x87, 0xC0, 0x68, 0xB6, 0xB7, 0x26, 0x99, 0xC7];
        let (hdr, ents) = make_synthetic_gpt(
            disk_sectors,
            &[
                (1, EFI_SYSTEM_PART_GUID, 2048, 2048 + 48 * 2048 - 1, "EFI System"),
                (2, ms_data, 2048 + 48 * 2048, disk_sectors - 2048, "Windows"),
            ],
        );
        let tbl = parse_gpt_table(&hdr, &ents).expect("valid GPT");
        // No free space exists -> must fail without shrinking Partition 2.
        let err = plan_uefi_install(&tbl, None, None, MIN_INSTALL_ROOT_BYTES).unwrap_err();
        assert!(matches!(err, InstallPlanError::InsufficientUnallocatedSpace { .. }));
        // Refuses targeting the non-Linux Windows partition even if specified explicitly.
        assert_eq!(
            plan_uefi_install(&tbl, None, Some(2), MIN_INSTALL_ROOT_BYTES),
            Err(InstallPlanError::RootPartitionWrongType(2))
        );
    }

    #[test]
    fn test_uefi_install_planner_uses_unallocated_space_and_updates_gpt() {
        let disk_sectors = 256 * 2048; // 256 MiB
        let (hdr, ents) = make_synthetic_gpt(
            disk_sectors,
            &[(1, EFI_SYSTEM_PART_GUID, 2048, 2048 + 48 * 2048 - 1, "EFI System")],
        );
        let tbl = parse_gpt_table(&hdr, &ents).expect("valid GPT");
        let plan = plan_uefi_install(&tbl, None, None, MIN_INSTALL_ROOT_BYTES).expect("plan ok");
        assert_eq!(plan.esp_part_num, 1);
        let (slot, bounds) = match plan.root {
            RootInstallTarget::CreateInUnallocatedSpace { part_num, bounds } => (part_num, bounds),
            other => panic!("unexpected root plan: {other:?}"),
        };
        assert_eq!(slot, 2);
        assert!(bounds.first_lba > plan.esp_bounds.last_lba);
        assert!(bounds.sector_count * 512 >= MIN_INSTALL_ROOT_BYTES);

        let upd = encode_add_gpt_partition(
            &tbl,
            slot,
            LINUX_FS_TYPE_GUID,
            [0x55u8; 16],
            bounds,
            CORGOS_ROOT_LABEL,
            disk_sectors,
        )
        .expect("encode GPT update");

        // Re-parse primary GPT and confirm both partitions exist with valid CRCs.
        let reparsed = parse_gpt_table(&upd.primary_hdr, &upd.entries).expect("reparsed valid");
        assert_eq!(reparsed.partitions.len(), 2);
        assert_eq!(reparsed.partitions[0].name, "EFI System");
        assert_eq!(reparsed.partitions[1].name, CORGOS_ROOT_LABEL);
        assert_eq!(reparsed.partitions[1].bounds(), bounds);

        // Verify backup header CRC32 is also valid.
        let mut bh = upd.backup_hdr;
        let stored = read_u32_le(&bh, 16);
        bh[16..20].fill(0);
        assert_eq!(crc32_ieee(&bh[0..92]), stored);
    }

    #[test]
    fn test_uefi_install_planner_accepts_precreated_linux_partition() {
        let disk_sectors = 256 * 2048;
        let (hdr, ents) = make_synthetic_gpt(
            disk_sectors,
            &[
                (1, EFI_SYSTEM_PART_GUID, 2048, 2048 + 48 * 2048 - 1, "EFI System"),
                (2, LINUX_FS_TYPE_GUID, 2048 + 48 * 2048, 2048 + 160 * 2048 - 1, "CorgOS"),
            ],
        );
        let tbl = parse_gpt_table(&hdr, &ents).expect("valid GPT");
        let plan = plan_uefi_install(&tbl, Some(1), Some(2), MIN_INSTALL_ROOT_BYTES)
            .expect("precreated partition ok");
        assert_eq!(plan.esp_part_num, 1);
        assert!(matches!(
            plan.root,
            RootInstallTarget::UseExistingPartition { part_num: 2, .. }
        ));
    }
}
