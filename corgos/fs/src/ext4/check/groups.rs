//! Validate classic ext2 group geometry before following bitmap or inode-table pointers.

use super::*;

const RESIZE_INODE: u32 = 0x10;
const MAX_ALLOCATED_INODES: u32 = 393_216;

/// Bitmaps are packed across group boundaries. Block numbers are zero based,
/// but inode 1 occupies bit 0 of the inode map.
pub(super) struct Maps {
    pub(super) blocks: Vec<u8>,
    pub(super) inodes: Vec<u8>,
    pub(super) metadata: Vec<u8>,
    pub(super) first_ino: u32,
    pub(super) allocated: usize,
    blocks_per_group: u32,
    sparse: bool,
    resize: core::ops::Range<u32>,
}

pub(super) fn bitmap(bits: u32) -> Result<Vec<u8>, i32> {
    let len = bits.div_ceil(8) as usize;
    let mut bytes = Vec::new();
    bytes.try_reserve_exact(len).map_err(|_| -ENOMEM)?;
    bytes.resize(len, 0);
    Ok(bytes)
}

fn bit(map: &[u8], n: u32) -> bool {
    map.get((n / 8) as usize)
        .is_some_and(|b| b & (1 << (n % 8)) != 0)
}

impl Maps {
    pub(super) fn block(&self, no: u32) -> bool {
        bit(&self.blocks, no)
    }

    pub(super) fn inode(&self, ino: u32) -> bool {
        ino != 0 && bit(&self.inodes, ino - 1)
    }

    pub(super) fn metadata(&self, no: u32) -> bool {
        bit(&self.metadata, no)
    }

    fn has_super(&self, group: u32) -> bool {
        !self.sparse || crate::mkfs::group_has_super(group)
    }

    /// The resize inode references reserved descriptor blocks in each group
    /// carrying a superblock. Its top-level pointer block is ordinary data.
    pub(super) fn resize_gdt(&self, no: u32) -> bool {
        self.resize.contains(&(no % self.blocks_per_group))
            && self.has_super(no / self.blocks_per_group)
            && self.metadata(no)
    }

    fn reserve(&mut self, report: &mut Report, group: u32, range: core::ops::Range<u32>) {
        let mut first_free = None;
        for block in range {
            self.metadata[(block / 8) as usize] |= 1 << (block % 8);
            if first_free.is_none() && !self.block(block) {
                first_free = Some(block);
            }
        }
        if let Some(block) = first_free {
            report.error(format_args!(
                "group {group} metadata block {block} marked free"
            ));
        }
    }
}

/// Copy only live bits and return the number of clear bits. Padding must
/// never affect the free count, even if its on-disk value is corrupt.
fn copy_bitmap(src: &[u8; BLOCK_SIZE], dst: &mut [u8], base: u32, len: u32) -> u32 {
    let start = (base / 8) as usize;
    let bytes = len.div_ceil(8) as usize;
    let out = &mut dst[start..start + bytes];
    out.copy_from_slice(&src[..bytes]);
    if !len.is_multiple_of(8) {
        out[bytes - 1] &= (1 << (len % 8)) - 1;
    }
    len - out.iter().map(|b| b.count_ones()).sum::<u32>()
}

pub(super) fn check<D: BlockDevice>(fs: &ExtFs<D>, report: &mut Report) -> Result<Maps, i32> {
    let sb = fs.sb;
    let groups = fs.groups.len() as u32;
    let mut buf = [0u8; BLOCK_SIZE];
    report.read(fs, 0, &mut buf)?;
    let raw = &buf[1024..2048];
    let state = r16(raw, 58);
    if state & 1 == 0 {
        report.warn(format_args!("filesystem not marked clean"));
    }
    if state & !1 != 0 || r32(raw, 232) != 0 {
        report.error(format_args!(
            "superblock errors or pending orphan list (state={state:#x})"
        ));
    }
    let rev = r32(raw, 76);
    let first_ino = if rev == 0 { 11 } else { r32(raw, 84) };
    // For 4 KiB ext2 blocks the first group starts at block 0. CorgOS
    // formatters also allow a single group ending part way through a byte.
    if rev > 1
        || r32(raw, 20) != 0
        || r32(raw, 28) != 2
        || r32(raw, 36) != sb.blocks_per_group
        || (groups > 1 && !sb.blocks_per_group.is_multiple_of(8))
        || !sb.inodes_per_group.is_multiple_of(8)
        || groups.checked_mul(sb.inodes_per_group) != Some(sb.inodes_count)
        || first_ino != 11
        || sb.inodes_per_group < first_ino
    {
        report.error(format_args!("invalid ext2 superblock geometry or revision"));
        return Err(-EINVAL);
    }
    let reserved = u32::from(r16(raw, 206));
    if reserved > PTRS_PER_BLOCK as u32 || (reserved != 0 && sb.features.compat & RESIZE_INODE == 0)
    {
        report.error(format_args!(
            "invalid reserved descriptor block count {reserved}"
        ));
        return Err(-EINVAL);
    }
    let gdt_end = 1 + (groups * u32::from(sb.desc_size)).div_ceil(BLOCK_SIZE as u32);
    let table_len = (sb.inodes_per_group * u32::from(sb.inode_size)).div_ceil(BLOCK_SIZE as u32);
    let mut maps = Maps {
        blocks: bitmap(sb.blocks_count)?,
        inodes: bitmap(sb.inodes_count)?,
        metadata: bitmap(sb.blocks_count)?,
        first_ino,
        allocated: 0,
        blocks_per_group: sb.blocks_per_group,
        sparse: sb.features.ro_compat & EXT2_FEATURE_RO_COMPAT_SPARSE_SUPER != 0,
        resize: gdt_end..gdt_end + reserved,
    };
    let mut total_blocks = 0;
    let mut total_inodes = 0;
    for (idx, gd) in fs.groups.iter().enumerate() {
        let group = idx as u32;
        let base = group * sb.blocks_per_group;
        let len = (sb.blocks_count - base).min(sb.blocks_per_group);
        let end = base + len;
        let start = base
            + if maps.has_super(group) {
                maps.resize.end
            } else {
                0
            };
        let usable = start..end;
        let table = gd.inode_table..gd.inode_table.saturating_add(table_len);
        if !usable.contains(&gd.block_bitmap)
            || !usable.contains(&gd.inode_bitmap)
            || !usable.contains(&gd.inode_table)
            || table.end > end
            || gd.inode_bitmap == gd.block_bitmap
            || table.contains(&gd.block_bitmap)
            || table.contains(&gd.inode_bitmap)
        {
            report.error(format_args!(
                "group {group} metadata overlaps or lies outside its group"
            ));
            return Err(-EINVAL);
        }
        report.read(fs, gd.block_bitmap, &mut buf)?;
        let free = copy_bitmap(&buf, &mut maps.blocks, base, len);
        if ExtFs::<D>::find_free_bit(&buf, len as usize, BLOCK_SIZE * 8).is_some() {
            report.error(format_args!("group {group} block bitmap padding is clear"));
        }
        if free != u32::from(gd.free_blocks_count) {
            report.error(format_args!(
                "group {group} free blocks {} expected {free}",
                gd.free_blocks_count
            ));
        }
        total_blocks += free;
        maps.reserve(report, group, base..start);
        maps.reserve(report, group, gd.block_bitmap..gd.block_bitmap + 1);
        maps.reserve(report, group, gd.inode_bitmap..gd.inode_bitmap + 1);
        maps.reserve(report, group, table);

        report.read(fs, gd.inode_bitmap, &mut buf)?;
        let n = sb.inodes_per_group;
        let free = copy_bitmap(&buf, &mut maps.inodes, group * n, n);
        if ExtFs::<D>::find_free_bit(&buf, n as usize, BLOCK_SIZE * 8).is_some() {
            report.error(format_args!("group {group} inode bitmap padding is clear"));
        }
        if free != u32::from(gd.free_inodes_count) {
            report.error(format_args!(
                "group {group} free inodes {} expected {free}",
                gd.free_inodes_count
            ));
        }
        total_inodes += free;
    }

    let mut allocated = sb.inodes_count - total_inodes;
    for ino in 1..first_ino {
        if maps.inode(ino) {
            allocated -= 1;
        } else {
            report.error(format_args!("reserved inode {ino} marked free"));
        }
    }
    if sb.free_blocks_count != total_blocks {
        report.error(format_args!(
            "superblock free blocks {} expected {total_blocks}",
            sb.free_blocks_count
        ));
    }
    if sb.free_inodes_count != total_inodes {
        report.error(format_args!(
            "superblock free inodes {} expected {total_inodes}",
            sb.free_inodes_count
        ));
    }
    if allocated > MAX_ALLOCATED_INODES {
        report.warn(format_args!(
            "allocated inodes {allocated} exceed scan limit {MAX_ALLOCATED_INODES}"
        ));
        return Err(-ENOSPC);
    }
    // The scan includes the root, which is one of the reserved inodes.
    maps.allocated = allocated as usize + usize::from(maps.inode(EXT_ROOT_INO));
    Ok(maps)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_aliases_and_invalid_table_spans_before_reading_bitmaps() {
        let mut fs = fixture();
        let original = fs.groups[0];
        for gd in [
            GroupDesc {
                inode_bitmap: original.block_bitmap,
                ..original
            },
            GroupDesc {
                inode_table: original.inode_bitmap,
                ..original
            },
            GroupDesc {
                inode_bitmap: original.inode_table + 1,
                ..original
            },
            GroupDesc {
                block_bitmap: 1,
                ..original
            },
            GroupDesc {
                inode_table: fs.sb.blocks_count - 1,
                ..original
            },
            GroupDesc {
                inode_table: u32::MAX,
                ..original
            },
        ] {
            fs.groups[0] = gd;
            let mut report = Report::default();
            assert!(matches!(check(&fs, &mut report), Err(e) if e == -EINVAL));
            assert_eq!(report.errors, 1);
        }
    }

    #[test]
    fn catches_free_metadata_reserved_inodes_and_both_counter_levels() {
        let mut fs = fixture();
        let gd = fs.groups[0];
        let mut buf = [0u8; BLOCK_SIZE];
        for (block, bit) in [(gd.block_bitmap, gd.inode_table), (gd.inode_bitmap, 1)] {
            fs.dev.read_block(block, &mut buf).unwrap();
            buf[(bit / 8) as usize] &= !(1 << (bit % 8));
            fs.dev.write_block(block, &buf).unwrap();
        }
        let mut report = Report::default();
        let maps = check(&fs, &mut report).unwrap();
        assert!(maps.metadata(gd.inode_table));
        assert!(!maps.block(gd.inode_table));
        assert!(!maps.inode(EXT_ROOT_INO));
        assert_eq!(report.errors, 6, "{}", report.details);
    }

    #[test]
    fn bitmap_padding_does_not_change_free_counts() {
        let mut fs = fixture();
        let gd = fs.groups[0];
        let mut buf = [0u8; BLOCK_SIZE];
        for (block, len) in [
            (gd.block_bitmap, fs.sb.blocks_count),
            (gd.inode_bitmap, fs.sb.inodes_count),
        ] {
            fs.dev.read_block(block, &mut buf).unwrap();
            buf[(len / 8) as usize] &= !(1 << (len % 8));
            fs.dev.write_block(block, &buf).unwrap();
        }
        let mut report = Report::default();
        let maps = check(&fs, &mut report).unwrap();
        assert_eq!(report.errors, 2, "{}", report.details);
        assert!(!maps.inode(0));
        assert!(!maps.inode(fs.sb.inodes_count + 1));
        assert!(!maps.block(fs.sb.blocks_count));
    }

    #[test]
    fn resize_reservations_follow_sparse_backups_and_partial_last_group() {
        // Model the bitmap layout of a Linux resize-enabled image. Groups
        // 0 and 1 each have a superblock, one GDT and two reserved GDT blocks.
        // Group 2 starts with ordinary bitmaps and ends on a partial byte.
        let mut fs = fixture();
        let mut buf = [0; BLOCK_SIZE];
        fs.dev.read_block(0, &mut buf).unwrap();
        let sb = &mut buf[1024..];
        w32(sb, 0, 3 * 128);
        w32(sb, 4, 4093);
        w32(sb, 12, 4093 - 26);
        w32(sb, 16, 3 * 128 - 10);
        w32(sb, 32, 1536);
        w32(sb, 36, 1536);
        w32(sb, 40, 128);
        w32(sb, 92, RESIZE_INODE);
        w16(sb, 206, 2);
        fs.dev.write_block(0, &buf).unwrap();
        let mut gdt = [0; BLOCK_SIZE];
        for (group, base, len, prefix) in [(0, 0, 1536, 4), (1, 1536, 1536, 4), (2, 3072, 1021, 0)]
        {
            let gd = &mut gdt[group * 32..];
            let block = base + prefix;
            let used = prefix + 6; // Two bitmaps and four inode table blocks.
            let reserved = if group == 0 { 10 } else { 0 };
            w32(gd, 0, block);
            w32(gd, 4, block + 1);
            w32(gd, 8, block + 2);
            w16(gd, 12, (len - used) as u16);
            w16(gd, 14, 128 - reserved);
            for (addr, start, end) in [(block, used, len), (block + 1, u32::from(reserved), 128)] {
                buf.fill(0xff);
                for bit in start..end {
                    buf[(bit / 8) as usize] &= !(1 << (bit % 8));
                }
                fs.dev.write_block(addr, &buf).unwrap();
            }
        }
        fs.dev.write_block(1, &gdt).unwrap();
        let fs = ExtFs::mount(fs.into_device()).unwrap();
        let mut report = Report::default();
        let maps = check(&fs, &mut report).unwrap();
        assert_eq!(report.errors, 0, "{}", report.details);
        assert!(maps.resize_gdt(2));
        assert!(maps.resize_gdt(1536 + 3));
        assert!(!maps.resize_gdt(1536 + 4));
        assert!(maps.metadata(3072 + 2));
        assert!(!maps.resize_gdt(3072 + 2));
        assert!(!maps.block(4093));
    }
}
