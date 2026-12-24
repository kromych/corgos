//! Safe GPT (GUID Partition Table) parser scoped exclusively to the CorgOS scratch partition.
//!
//! Validates the primary GPT header signature (`"EFI PART"`), header CRC32, and partition
//! entries, and only exposes a partition matching both the dedicated CorgOS scratch
//! `PartitionTypeGUID` (`434F5247-4F53-5343-5241-544348000001`) and UTF-16LE label
//! `"CorgOS-Scratch"`. All block translations are checked against the discovered inclusive
//! LBA range so storage drivers cannot read or overwrite host OS partitions.

/// Mixed-endian on-disk GPT `PartitionTypeGUID` for `434F5247-4F53-5343-5241-544348000001`
/// (ASCII `"CORGOS-SCRATCH"` + version `0x0001`).
pub const CORGOS_SCRATCH_TYPE_GUID: [u8; 16] = [
    0x47, 0x52, 0x4f, 0x43, // 434F5247 little-endian u32
    0x53, 0x4f,             // 4F53 little-endian u16
    0x43, 0x53,             // 5343 little-endian u16
    0x52, 0x41,             // 5241 big-endian
    0x54, 0x43, 0x48, 0x00, 0x00, 0x01, // 544348000001 big-endian
];

/// Expected GPT UTF-16LE partition name (`"CorgOS-Scratch"`).
pub const CORGOS_SCRATCH_LABEL: &str = "CorgOS-Scratch";

/// Inclusive physical 512-byte LBA bounds of the validated scratch partition.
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
    // Ensure the UTF-16LE name terminates cleanly (either at field end or NUL).
    let next_off = exp.len() * 2;
    if next_off + 2 <= name_bytes.len() {
        let term = u16::from_le_bytes([name_bytes[next_off], name_bytes[next_off + 1]]);
        if term != 0 {
            return false;
        }
    }
    true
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

#[cfg(test)]
mod tests {
    use super::*;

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

    #[test]
    fn test_real_gpd_micropc_gpt_scratch_partition_and_clamping() {
        // Real GPT header (LBA 1) and first 4 partition entries captured from GPD MicroPC /dev/sda.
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

        // Only partitions 0..3 present (no scratch) must return None.
        assert!(find_corgos_scratch_partition(&hdr, &ents[0..384]).is_none());

        // Full entry array matches /dev/sda4 (CorgOS-Scratch) exactly.
        let b = find_corgos_scratch_partition(&hdr, &ents).expect("found CorgOS-Scratch");
        assert_eq!(b.first_lba, 245_874_688);
        assert_eq!(b.last_lba, 250_068_991);
        assert_eq!(b.sector_count, 4_194_304);

        // Verified LBA boundary clamping protects Fedora partitions 1..3.
        assert_eq!(b.checked_phys_lba(0, 8), Some(245_874_688));
        assert_eq!(b.checked_phys_lba(4_194_296, 8), Some(250_068_984));
        assert_eq!(b.checked_phys_lba(4_194_304, 1), None);
        assert_eq!(b.checked_phys_lba(4_194_300, 8), None);
        assert_eq!(b.checked_phys_lba(u64::MAX, 1), None);
        assert_eq!(b.checked_phys_lba(0, 0), None);

        // Corrupting header CRC32 must reject the table completely.
        hdr[0] ^= 0xFF;
        assert!(find_corgos_scratch_partition(&hdr, &ents).is_none());
    }
}
