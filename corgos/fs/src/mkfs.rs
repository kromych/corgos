//! Ext2 (rev 1, 4 KiB blocks) formatter (`#![forbid(unsafe_code)]`, `no_std + alloc`).
//!
//! Formats any [`BlockDevice`] from 1 MiB up to 2 TiB with multi-block Group Descriptor
//! Tables, `SPARSE_SUPER` backup superblocks/GDTs, `FILETYPE`, and `LARGE_FILE` support
//! (compatible with Linux `e2fsck -fn` and files > 4 GiB).

#![forbid(unsafe_code)]

use crate::ext4::{
    EXT2_FEATURE_INCOMPAT_FILETYPE, EXT2_FEATURE_RO_COMPAT_LARGE_FILE,
    EXT2_FEATURE_RO_COMPAT_SPARSE_SUPER, EXT_MAGIC,
};
use crate::{BlockDevice, BLOCK_SIZE};
use alloc::vec;
use alloc::vec::Vec;
use corgos_abi::posix::{EINVAL, ENOSPC};

/// Supported volume size for the 4 KiB formatter (16,384 full block groups).
pub const MAX_EXT2_BYTES: u64 = 2 * 1024 * 1024 * 1024 * 1024;

const INODE_SIZE: usize = 128;
const MAX_BLOCKS_PER_GROUP: u32 = (BLOCK_SIZE as u32) * 8; // 32,768 blocks = 128 MiB/group
const GROUP_DESC_SIZE: usize = 32;
const ZERO_BATCH_BLOCKS: usize = 16; // 64 KiB batches (safe across NVMe and USB SCSI)

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MkfsStats {
    pub total_blocks: u32,
    pub total_inodes: u32,
    pub free_blocks: u32,
    pub free_inodes: u32,
    pub num_groups: u32,
    pub gdt_blocks: u32,
}

#[derive(Clone, Copy)]
struct GroupLayout {
    base: u32,
    len: u32,
    has_super: bool,
    block_bitmap: u32,
    inode_bitmap: u32,
    inode_table: u32,
    first_data: u32,
    free_blocks: u16,
    free_inodes: u16,
    used_dirs: u16,
}

#[inline]
fn w16(b: &mut [u8], o: usize, v: u16) {
    b[o..o + 2].copy_from_slice(&v.to_le_bytes());
}

#[inline]
fn w32(b: &mut [u8], o: usize, v: u32) {
    b[o..o + 4].copy_from_slice(&v.to_le_bytes());
}

fn is_power_of(mut n: u32, base: u32) -> bool {
    if n < base {
        return false;
    }
    while n.is_multiple_of(base) {
        n /= base;
    }
    n == 1
}

/// Return `true` if block group `g` holds a superblock + GDT backup under `SPARSE_SUPER`.
pub fn group_has_super(g: u32) -> bool {
    g <= 1 || is_power_of(g, 3) || is_power_of(g, 5) || is_power_of(g, 7)
}

fn write_zero_blocks<D: BlockDevice>(
    dev: &mut D,
    start_blk: u32,
    count: u32,
    zeros: &[[u8; BLOCK_SIZE]],
) -> Result<(), i32> {
    let mut done = 0u32;
    while done < count {
        let take = ((count - done) as usize).min(zeros.len());
        dev.write_blocks(start_blk + done, &zeros[..take])?;
        done += take as u32;
    }
    Ok(())
}

/// Format `dev` as an empty, `e2fsck`-valid rev-1 ext2 filesystem (4 KiB blocks).
pub fn format_ext2<D: BlockDevice>(
    dev: &mut D,
    volume_label: &str,
    now_unix: u32,
) -> Result<MkfsStats, i32> {
    format_with_uuid(dev, volume_label, now_unix, None)
}

/// Label a new raw VM test disk exactly as tools/mkext2.py does. Real
/// partitions retain their generated filesystem UUID and GPT identity.
pub fn format_test_root<D: BlockDevice>(dev: &mut D) -> Result<MkfsStats, i32> {
    format_with_uuid(dev, "CorgOS-Test", 0, Some(*b"CORGOS-EXT2-ROOT"))
}

fn format_with_uuid<D: BlockDevice>(
    dev: &mut D,
    volume_label: &str,
    now_unix: u32,
    uuid: Option<[u8; 16]>,
) -> Result<MkfsStats, i32> {
    // Never format a prefix of a device too large for the ext2 block count.
    let raw_blocks = u32::try_from(dev.block_count()).map_err(|_| -EINVAL)?;
    if raw_blocks < 128 {
        return Err(-ENOSPC);
    }
    let blocks_per_group = raw_blocks.min(MAX_BLOCKS_PER_GROUP);
    let mut total_blocks = raw_blocks;
    let mut num_groups = total_blocks.div_ceil(blocks_per_group);

    let inodes_per_group: u32 = if num_groups >= 16 {
        1024
    } else if blocks_per_group >= 4096 {
        2048
    } else {
        (blocks_per_group / 4).clamp(64, 1024) & !31
    };
    let inode_table_blocks = (inodes_per_group * (INODE_SIZE as u32)).div_ceil(BLOCK_SIZE as u32);
    let mut gdt_blocks = ((num_groups as usize) * GROUP_DESC_SIZE).div_ceil(BLOCK_SIZE) as u32;

    // Trim an undersized final partial group that cannot hold its own metadata + 2 data blocks.
    while num_groups > 1 {
        let last = num_groups - 1;
        let last_len = total_blocks - last * blocks_per_group;
        let overhead = (if group_has_super(last) { 1 + gdt_blocks } else { 0 })
            + 2
            + inode_table_blocks
            + 4;
        if last_len >= overhead {
            break;
        }
        total_blocks = last * blocks_per_group;
        num_groups = total_blocks.div_ceil(blocks_per_group);
        gdt_blocks = ((num_groups as usize) * GROUP_DESC_SIZE).div_ceil(BLOCK_SIZE) as u32;
    }

    let total_inodes = num_groups.checked_mul(inodes_per_group).ok_or(-EINVAL)?;
    let mut groups: Vec<GroupLayout> = Vec::with_capacity(num_groups as usize);
    let mut free_blocks_total = 0u32;
    let mut free_inodes_total = 0u32;

    for g in 0..num_groups {
        let base = g * blocks_per_group;
        let len = blocks_per_group.min(total_blocks - base);
        let has_super = group_has_super(g);
        let meta_start = base + if has_super { 1 + gdt_blocks } else { 0 };
        let block_bitmap = meta_start;
        let inode_bitmap = meta_start + 1;
        let inode_table = meta_start + 2;
        let first_data = inode_table + inode_table_blocks;
        // Group 0 allocates `first_data` for the root directory `/`.
        let extra_used = if g == 0 { 1 } else { 0 };
        let used_blks = (first_data - base) + extra_used;
        if used_blks > len {
            return Err(-ENOSPC);
        }
        let g_free_blks = (len - used_blks) as u16;
        let reserved_inos = if g == 0 { 10 } else { 0 };
        let g_free_inos = (inodes_per_group - reserved_inos) as u16;
        free_blocks_total += g_free_blks as u32;
        free_inodes_total += g_free_inos as u32;
        groups.push(GroupLayout {
            base,
            len,
            has_super,
            block_bitmap,
            inode_bitmap,
            inode_table,
            first_data,
            free_blocks: g_free_blks,
            free_inodes: g_free_inos,
            used_dirs: if g == 0 { 1 } else { 0 },
        });
    }

    // Build the full multi-block Group Descriptor Table once in RAM.
    let mut gdt_buf: Vec<[u8; BLOCK_SIZE]> = vec![[0u8; BLOCK_SIZE]; gdt_blocks as usize];
    for (g_idx, gl) in groups.iter().enumerate() {
        let byte_off = g_idx * GROUP_DESC_SIZE;
        let blk_i = byte_off / BLOCK_SIZE;
        let in_blk = byte_off % BLOCK_SIZE;
        let b = &mut gdt_buf[blk_i];
        w32(b, in_blk, gl.block_bitmap);
        w32(b, in_blk + 4, gl.inode_bitmap);
        w32(b, in_blk + 8, gl.inode_table);
        w16(b, in_blk + 12, gl.free_blocks);
        w16(b, in_blk + 14, gl.free_inodes);
        w16(b, in_blk + 16, gl.used_dirs);
    }

    // Build primary superblock payload (1024 bytes).
    let mut sb_raw = [0u8; 1024];
    w32(&mut sb_raw, 0, total_inodes);
    w32(&mut sb_raw, 4, total_blocks);
    w32(&mut sb_raw, 8, 0); // s_r_blocks_count
    w32(&mut sb_raw, 12, free_blocks_total);
    w32(&mut sb_raw, 16, free_inodes_total);
    w32(&mut sb_raw, 20, 0); // s_first_data_block (0 for 4 KiB blocks)
    w32(&mut sb_raw, 24, 2); // s_log_block_size (1024 << 2 = 4096)
    w32(&mut sb_raw, 28, 2); // s_log_frag_size
    w32(&mut sb_raw, 32, blocks_per_group);
    w32(&mut sb_raw, 36, blocks_per_group);
    w32(&mut sb_raw, 40, inodes_per_group);
    w32(&mut sb_raw, 44, now_unix); // s_mtime
    w32(&mut sb_raw, 48, now_unix); // s_wtime
    w16(&mut sb_raw, 52, 0); // s_mnt_count
    w16(&mut sb_raw, 54, 0xFFFF); // s_max_mnt_count (-1)
    w16(&mut sb_raw, 56, EXT_MAGIC);
    w16(&mut sb_raw, 58, 1); // EXT2_VALID_FS
    w16(&mut sb_raw, 60, 1); // EXT2_ERRORS_CONTINUE
    w32(&mut sb_raw, 64, now_unix); // s_lastcheck
    w32(&mut sb_raw, 76, 1); // EXT2_DYNAMIC_REV
    w32(&mut sb_raw, 84, 11); // s_first_ino
    w16(&mut sb_raw, 88, INODE_SIZE as u16);
    w16(&mut sb_raw, 90, 0); // s_block_group_nr
    w32(&mut sb_raw, 92, 0); // s_feature_compat
    w32(&mut sb_raw, 96, EXT2_FEATURE_INCOMPAT_FILETYPE);
    w32(
        &mut sb_raw,
        100,
        EXT2_FEATURE_RO_COMPAT_SPARSE_SUPER | EXT2_FEATURE_RO_COMPAT_LARGE_FILE,
    );
    // Deterministic non-zero UUID seeded from volume size + timestamp.
    let seed = (total_blocks as u64) ^ ((now_unix as u64) << 32) ^ 0xC060_5E2F_5342_1234;
    let uuid_hi = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15).to_le_bytes();
    let uuid_lo = seed.wrapping_mul(0xBF58_476D_1CE4_E5B9).to_le_bytes();
    sb_raw[104..112].copy_from_slice(&uuid_hi);
    sb_raw[112..120].copy_from_slice(&uuid_lo);
    sb_raw[110] = (sb_raw[110] & 0x0F) | 0x40; // UUID v4 marker
    sb_raw[112] = (sb_raw[112] & 0x3F) | 0x80;
    if let Some(uuid) = uuid {
        sb_raw[104..120].copy_from_slice(&uuid);
    }
    let lbl = volume_label.as_bytes();
    let lbl_len = lbl.len().min(16);
    sb_raw[120..120 + lbl_len].copy_from_slice(&lbl[..lbl_len]);

    let zeros: Vec<[u8; BLOCK_SIZE]> = vec![[0u8; BLOCK_SIZE]; ZERO_BATCH_BLOCKS];

    // Invalidate a previous primary before reusing its metadata. A cut during
    // formatting must leave an unmountable volume, never a valid superblock
    // pointing at a mixture of old and new allocation tables.
    dev.write_block(0, &[0; BLOCK_SIZE])?;
    dev.flush()?;

    for (g_idx, gl) in groups.iter().enumerate() {
        if gl.has_super {
            if g_idx != 0 {
                // Backup superblocks in 4 KiB-block ext2 sit at offset 0 of `gl.base`.
                let mut backup = [0; BLOCK_SIZE];
                backup[..1024].copy_from_slice(&sb_raw);
                w16(&mut backup, 90, g_idx as u16);
                dev.write_block(gl.base, &backup)?;
            }
            dev.write_blocks(gl.base + 1, &gdt_buf)?;
        }

        // Block bitmap: mark metadata (+ root dir block in group 0) and trailing padding bits.
        let mut bbm = [0u8; BLOCK_SIZE];
        let used_meta = (gl.first_data - gl.base) + if g_idx == 0 { 1 } else { 0 };
        for bit in 0..used_meta {
            bbm[(bit / 8) as usize] |= 1 << (bit % 8);
        }
        for bit in gl.len..MAX_BLOCKS_PER_GROUP {
            bbm[(bit / 8) as usize] |= 1 << (bit % 8);
        }
        dev.write_block(gl.block_bitmap, &bbm)?;

        // Inode bitmap: mark reserved inodes 1..=10 in group 0 and trailing padding bits.
        let mut ibm = [0u8; BLOCK_SIZE];
        if g_idx == 0 {
            for bit in 0..10u32 {
                ibm[(bit / 8) as usize] |= 1 << (bit % 8);
            }
        }
        for bit in inodes_per_group..(BLOCK_SIZE as u32 * 8) {
            ibm[(bit / 8) as usize] |= 1 << (bit % 8);
        }
        dev.write_block(gl.inode_bitmap, &ibm)?;

        // Zero entire inode table in 64 KiB batches.
        write_zero_blocks(dev, gl.inode_table, inode_table_blocks, &zeros)?;
    }

    // Populate root directory `/` (inode 2) and its data block at `groups[0].first_data`.
    let root_blk = groups[0].first_data;
    let mut dir_data = [0u8; BLOCK_SIZE];
    // `.` entry (12 bytes)
    w32(&mut dir_data, 0, 2);
    w16(&mut dir_data, 4, 12);
    dir_data[6] = 1;
    dir_data[7] = 2; // FT_DIR
    dir_data[8] = b'.';
    // `..` entry (remaining 4084 bytes)
    w32(&mut dir_data, 12, 2);
    w16(&mut dir_data, 16, (BLOCK_SIZE - 12) as u16);
    dir_data[18] = 2;
    dir_data[19] = 2; // FT_DIR
    dir_data[20] = b'.';
    dir_data[21] = b'.';
    dev.write_block(root_blk, &dir_data)?;

    let mut it0 = [0u8; BLOCK_SIZE];
    let ino2_off = INODE_SIZE; // inode 2 is index 1 in inode table block 0
    w16(&mut it0, ino2_off, 0o040755); // i_mode: S_IFDIR | 0755
    w32(&mut it0, ino2_off + 4, BLOCK_SIZE as u32); // i_size
    w32(&mut it0, ino2_off + 8, now_unix); // i_atime
    w32(&mut it0, ino2_off + 12, now_unix); // i_ctime
    w32(&mut it0, ino2_off + 16, now_unix); // i_mtime
    w16(&mut it0, ino2_off + 26, 2); // i_links_count ('.' and '..')
    w32(&mut it0, ino2_off + 28, (BLOCK_SIZE / 512) as u32); // i_blocks (512-byte sectors)
    w32(&mut it0, ino2_off + 40, root_blk); // i_block[0]
    dev.write_block(groups[0].inode_table, &it0)?;

    // Zero the trailing 2 blocks of the physical device so any stale backup GPT header
    // from a prior partition table is cleared without touching ext2 metadata.
    write_zero_blocks(dev, raw_blocks - 2, 2, &zeros)?;

    dev.flush()?;
    // Publish the primary only once the root and all group metadata are durable.
    let mut primary = [0; BLOCK_SIZE];
    primary[1024..2048].copy_from_slice(&sb_raw);
    dev.write_block(0, &primary)?;
    dev.flush()?;

    Ok(MkfsStats {
        total_blocks,
        total_inodes,
        free_blocks: free_blocks_total,
        free_inodes: free_inodes_total,
        num_groups,
        gdt_blocks,
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::ExtFs;
    use alloc::collections::BTreeMap;
    use spin::Mutex;

    pub(crate) struct SparseBlockDev {
        blocks: Mutex<BTreeMap<u32, [u8; BLOCK_SIZE]>>,
        count: u64,
        fail_after_write: Option<u32>,
    }

    impl SparseBlockDev {
        pub(crate) fn new(count: u64) -> Self {
            Self {
                blocks: Mutex::new(BTreeMap::new()),
                count,
                fail_after_write: None,
            }
        }
    }

    impl BlockDevice for SparseBlockDev {
        fn block_count(&self) -> u64 {
            self.count
        }
        fn read_block(&self, blk_num: u32, dst: &mut [u8; BLOCK_SIZE]) -> Result<(), i32> {
            if let Some(b) = self.blocks.lock().get(&blk_num) {
                dst.copy_from_slice(b);
            } else {
                dst.fill(0);
            }
            Ok(())
        }
        fn write_block(&mut self, blk_num: u32, src: &[u8; BLOCK_SIZE]) -> Result<(), i32> {
            if src.iter().all(|&b| b == 0) {
                self.blocks.lock().remove(&blk_num);
            } else {
                self.blocks.lock().insert(blk_num, *src);
            }
            if self.fail_after_write == Some(blk_num) {
                self.fail_after_write = None;
                return Err(-corgos_abi::posix::EIO);
            }
            Ok(())
        }
    }

    #[test]
    fn oversized_device_is_rejected_before_writing() {
        let mut dev = SparseBlockDev::new(u64::from(u32::MAX) + 1);
        assert_eq!(format_ext2(&mut dev, "BIG", 0).err(), Some(-EINVAL));
        assert!(dev.blocks.lock().is_empty());
    }

    #[test]
    fn raw_test_root_marker_is_present_in_backups_only_when_requested() {
        let mut image = SparseBlockDev::new(65536);
        let mut buf = [0; BLOCK_SIZE];
        format_ext2(&mut image, "real", 0).unwrap();
        image.read_block(0, &mut buf).unwrap();
        assert_ne!(&buf[1128..1144], b"CORGOS-EXT2-ROOT");
        format_test_root(&mut image).unwrap();
        image.read_block(0, &mut buf).unwrap();
        assert_eq!(&buf[1128..1144], b"CORGOS-EXT2-ROOT");
        image.read_block(MAX_BLOCKS_PER_GROUP, &mut buf).unwrap();
        assert_eq!(&buf[104..120], b"CORGOS-EXT2-ROOT");
    }

    #[test]
    fn enospc_does_not_publish_or_leak_indirect_tables() {
        const PTRS: usize = BLOCK_SIZE / 4;
        const SINGLE: usize = 12;
        const DOUBLE: usize = SINGLE + PTRS;
        const TRIPLE: usize = DOUBLE + PTRS * PTRS;
        for (target, sibling, missing) in [
            (SINGLE, None, 1),
            (DOUBLE, None, 2),
            (TRIPLE, None, 3),
            (DOUBLE + PTRS, Some(DOUBLE), 1),
            (TRIPLE + PTRS, Some(TRIPLE), 1),
            (TRIPLE + PTRS * PTRS, Some(TRIPLE), 2),
        ] {
            for available in 1..=missing {
                let mut dev = SparseBlockDev::new(128);
                let stats = format_ext2(&mut dev, "FULL", 1_798_170_000).unwrap();
                let mut fs = ExtFs::mount(dev).unwrap();
                fs.create_file("/target", 0o644).unwrap();
                if let Some(lb) = sibling {
                    fs.write_file("/target", lb * BLOCK_SIZE, b"keep").unwrap();
                }
                // The filler also uses one single-indirect table.
                fs.create_file("/pad", 0o644).unwrap();
                let pad = fs.free_blocks() as usize - available - 1;
                fs.write_file("/pad", 0, &vec![0; pad * BLOCK_SIZE]).unwrap();
                let before = fs.device().blocks.lock().clone();
                let offset = target * BLOCK_SIZE;
                for length in [1, BLOCK_SIZE] {
                    assert_eq!(fs.write_file("/target", offset, &vec![1; length]), Err(-ENOSPC));
                    assert_eq!(fs.free_blocks() as usize, available);
                    // Include the on-disk bitmap, counters, inode and any existing parent.
                    assert!(*fs.device().blocks.lock() == before);
                }
                let mut fs = ExtFs::mount(fs.into_device()).unwrap();
                fs.unlink("/pad").unwrap();
                fs.write_file("/target", offset, b"ok").unwrap();
                if let Some(lb) = sibling {
                    assert_eq!(fs.read_file("/target", lb * BLOCK_SIZE, 4).unwrap(), b"keep");
                }
                assert_eq!(fs.read_file("/target", offset, 2).unwrap(), b"ok");
                fs.unlink("/target").unwrap();
                assert_eq!(fs.free_blocks(), stats.free_blocks);
            }
        }
    }

    #[test]
    fn failed_indirect_writes_reclaim_only_unpublished_branches() {
        const PTRS: usize = BLOCK_SIZE / 4;
        const TRIPLE: usize = 12 + PTRS + PTRS * PTRS;
        const BLOCK_BITMAP: u32 = 2;
        // Add a second branch under an existing triple-indirect root. Inject
        // an error after storing either new table or the final parent link.
        for level in 0..3 {
            let mut dev = SparseBlockDev::new(128);
            let stats = format_ext2(&mut dev, "IOERR", 1_798_170_000).unwrap();
            let mut fs = ExtFs::mount(dev).unwrap();
            let ino = fs.create_file("/target", 0o644).unwrap();
            fs.write_file("/target", TRIPLE * BLOCK_SIZE, b"keep").unwrap();
            let parent = fs.read_inode(ino).unwrap().triple_indirect();
            let free = fs.free_blocks();
            // This single-group fixture allocates from the first free block.
            let first = stats.total_blocks - free;
            let mut dev = fs.into_device();
            let bitmap = dev.blocks.lock()[&BLOCK_BITMAP];
            dev.fail_after_write = Some([parent, first, first + 1][level]);
            let mut fs = ExtFs::mount(dev).unwrap();
            let offset = (TRIPLE + PTRS * PTRS) * BLOCK_SIZE;
            assert_eq!(
                fs.write_file("/target", offset, &[1; 2 * BLOCK_SIZE]),
                Err(-corgos_abi::posix::EIO)
            );
            let mut fs = ExtFs::mount(fs.into_device()).unwrap();
            assert_eq!(fs.read_file("/target", TRIPLE * BLOCK_SIZE, 4).unwrap(), b"keep");
            if level == 0 {
                // The existing parent already references both new tables and data blocks.
                assert_eq!(fs.free_blocks(), free - 4);
            } else {
                assert_eq!(fs.free_blocks(), free);
                assert!(fs.device().blocks.lock()[&BLOCK_BITMAP] == bitmap);
            }
            fs.unlink("/target").unwrap();
            assert_eq!(fs.free_blocks(), stats.free_blocks);
        }
    }

    #[test]
    fn format_and_mount_30gib_multi_gdt_and_large_file_over_4gib() {
        // 30 GiB = 7,864,320 4 KiB blocks -> 240 block groups -> 2 GDT blocks!
        let mut dev = SparseBlockDev::new(7_864_320);
        let stats = format_ext2(&mut dev, "CORGOS-USB", 1_798_170_000).expect("format 30 GiB");
        assert_eq!(stats.num_groups, 240);
        assert_eq!(stats.gdt_blocks, 2);
        assert!(stats.free_blocks > 7_800_000);

        let mut fs = ExtFs::mount(dev).expect("mount formatted 30 GiB ext2");
        assert_eq!(fs.free_blocks(), stats.free_blocks);

        // Create and write a file spanning > 4 GiB (verifying triple-indirect + 64-bit i_size_high).
        fs.create_file("/ubuntu-desktop.iso", 0o644).unwrap();
        let high_off = (4usize << 30) + 8192;
        let marker = b"CORGOS-64BIT-LARGE-FILE-OK";
        fs.write_file("/ubuntu-desktop.iso", high_off, marker).unwrap();
        let st = fs.stat_path("/ubuntu-desktop.iso").unwrap();
        assert_eq!(st.st_size as usize, high_off + marker.len());
        let mut back = [0u8; 26];
        assert_eq!(fs.read_file_into("/ubuntu-desktop.iso", high_off, &mut back).unwrap(), marker.len());
        assert_eq!(&back, marker);
    }

    #[test]
    fn consume_only_archived_boot_record_and_preserve_superblock() {
        use corgos_abi::crash::{CrashKind, CrashRecord, DiskCrashRecord, DISK_CRASH_BYTES};

        let mut dev = SparseBlockDev::new(4096);
        format_ext2(&mut dev, "TEST", 1_798_170_000).unwrap();
        let mut record = CrashRecord::zeroed();
        record.kind = CrashKind::FatalDaemonExit as u32;
        record.seq = 17;
        let disk = DiskCrashRecord::from_crash(&record);
        let mut block = [0u8; BLOCK_SIZE];
        dev.read_block(0, &mut block).unwrap();
        block[..DISK_CRASH_BYTES].copy_from_slice(&disk.encode());
        dev.write_block(0, &block).unwrap();
        let mut fs = ExtFs::mount(crate::CachedBlockDev::new(dev, 64)).unwrap();
        assert!(fs.consume_boot_crash(18, disk.crc32).is_err());
        assert!(fs.consume_boot_crash(17, disk.crc32 ^ 1).is_err());
        fs.consume_boot_crash(17, disk.crc32).unwrap();
        assert!(fs.consume_boot_crash(17, disk.crc32).is_err());
        fs.mkdir("/new", 0o755).unwrap();
        fs.device().flush_all().unwrap();
        let fs = ExtFs::mount(fs.into_device()).unwrap();
        fs.device().read_block(0, &mut block).unwrap();
        let stored = DiskCrashRecord::decode(block.first_chunk().unwrap()).unwrap();
        assert_eq!(stored.consumed, 1);
        assert!(fs.stat_path("/new").is_ok());
    }

    #[test]
    fn format_16mib_ext2_and_check_directory_ops() {
        let mut dev = SparseBlockDev::new(4096); // 16 MiB
        let stats = format_ext2(&mut dev, "TEST16M", 1_798_170_000).expect("format 16 MiB");
        assert_eq!(stats.num_groups, 1);
        assert_eq!(stats.gdt_blocks, 1);

        let mut fs = ExtFs::mount(dev).unwrap();
        fs.mkdir("/isos", 0o755).unwrap();
        fs.create_file("/isos/hello.txt", 0o644).unwrap();
        fs.write_file("/isos/hello.txt", 0, b"hello usb").unwrap();
        let mut buf = [0u8; 16];
        let n = fs.read_file_into("/isos/hello.txt", 0, &mut buf).unwrap();
        assert_eq!(&buf[..n], b"hello usb");
    }

    #[test]
    fn unlink_reports_metadata_errors_and_retires_inode_before_reuse() {
        use corgos_abi::posix::EIO;

        struct FailOnce {
            disk: SparseBlockDev,
            fail_block: Option<u32>,
        }

        impl BlockDevice for FailOnce {
            fn block_count(&self) -> u64 {
                self.disk.block_count()
            }
            fn read_block(&self, b: u32, dst: &mut [u8; BLOCK_SIZE]) -> Result<(), i32> {
                self.disk.read_block(b, dst)
            }
            fn write_block(&mut self, b: u32, src: &[u8; BLOCK_SIZE]) -> Result<(), i32> {
                if self.fail_block == Some(b) {
                    self.fail_block = None;
                    return Err(-EIO);
                }
                self.disk.write_block(b, src)
            }
        }

        // Group zero follows the superblock and the single descriptor block.
        const BLOCK_BITMAP: u32 = 2;
        const INODE_BITMAP: u32 = 3;
        const INODE_TABLE: u32 = 4;
        let mut disk = SparseBlockDev::new(4096);
        let stats = format_ext2(&mut disk, "UNLINK", 1_798_170_000).unwrap();
        let mut fs = ExtFs::mount(disk).unwrap();
        let ino = fs.create_file("/app", 0o755).unwrap();
        let off = (ino as usize - 1) * INODE_SIZE;
        assert!(off + INODE_SIZE <= BLOCK_SIZE);
        fs.write_file("/app", 0, b"old").unwrap();
        fs.create_file("/new", 0o755).unwrap();
        let free = fs.free_blocks();
        let mut fs = ExtFs::mount(FailOnce {
            disk: fs.into_device(),
            fail_block: Some(INODE_TABLE),
        })
        .unwrap();
        assert_eq!(fs.rename("/new", "/app"), Err(-EIO));
        assert!(fs.stat_path("/new").is_ok());
        assert_eq!(fs.read_file("/app", 0, 3).unwrap(), b"old");
        assert_eq!(fs.free_blocks(), free);

        fs.set_now(0);
        fs.unlink("/app").unwrap();
        assert_eq!(fs.free_blocks(), stats.free_blocks);
        let mut block = [0; BLOCK_SIZE];
        fs.device().read_block(INODE_TABLE, &mut block).unwrap();
        assert_ne!(&block[off + 20..off + 24], &[0; 4]); // i_dtime
        assert_eq!(&block[off + 26..off + 28], &[0; 2]); // i_links_count
        assert_eq!(fs.create_file("/app", 0o755).unwrap(), ino);
        fs.device().read_block(INODE_TABLE, &mut block).unwrap();
        assert_eq!(&block[off + 20..off + 24], &[0; 4]);

        for bitmap in [BLOCK_BITMAP, INODE_BITMAP] {
            fs.write_file("/app", 0, b"data").unwrap();
            let old_ino = fs.stat_path("/app").unwrap().st_ino;
            let mut dev = fs.into_device();
            dev.fail_block = Some(bitmap);
            fs = ExtFs::mount(dev).unwrap();
            assert_eq!(fs.unlink("/app"), Err(-EIO));
            let replacement = fs.create_file("/app", 0o755).unwrap();
            assert_ne!(u64::from(replacement), old_ino);
        }
    }
}
