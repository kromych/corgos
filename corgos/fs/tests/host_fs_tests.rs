//! Host-side tests for `corgos_fs` (Ext2/Ext3/Ext4):
//! - Multi-block directories (> 200 files in one directory)
//! - Direct + single-indirect + double-indirect large files (> 4.5 MiB)
//! - Block bitmap reclamation on `truncate_file`
//! - Fast inline & block symlinks + resolution
//! - `rename`, `unlink`, persistence across remount
//! - Ext4 Extent Tree (`EXT4_EXTENTS_FL`, magic `0xF30A`) reading

use corgos_abi::posix::*;
use corgos_fs::{BlockDevice, ExtFs, BLOCK_SIZE};

struct MemBlockDev {
    blocks: Vec<[u8; BLOCK_SIZE]>,
}

impl MemBlockDev {
    fn format_ext2(num_blocks: usize) -> Self {
        let mut blocks = vec![[0u8; BLOCK_SIZE]; num_blocks];
        let inodes_count = 1024u32;
        let inode_size = 128u16;
        let inode_table_blocks = (inodes_count as usize * inode_size as usize) / BLOCK_SIZE; // 32
        let blk_bitmap = 2u32;
        let ino_bitmap = 3u32;
        let ino_table = 4u32;
        let first_data = ino_table + inode_table_blocks as u32; // 36
        let root_dir_blk = first_data;

        // Superblock @ block 0 offset 1024
        let sb = &mut blocks[0][1024..2048];
        sb[0..4].copy_from_slice(&inodes_count.to_le_bytes());
        sb[4..8].copy_from_slice(&(num_blocks as u32).to_le_bytes());
        sb[12..16].copy_from_slice(&((num_blocks as u32) - root_dir_blk - 1).to_le_bytes());
        sb[16..20].copy_from_slice(&(inodes_count - 10).to_le_bytes());
        sb[24..28].copy_from_slice(&2u32.to_le_bytes()); // log_block_size = 2 (4096 B)
        sb[32..36].copy_from_slice(&(num_blocks as u32).to_le_bytes());
        sb[40..44].copy_from_slice(&inodes_count.to_le_bytes());
        sb[56..58].copy_from_slice(&0xEF53u16.to_le_bytes());
        sb[76..80].copy_from_slice(&1u32.to_le_bytes()); // rev 1
        sb[88..90].copy_from_slice(&inode_size.to_le_bytes());
        // Mark Ext3 journal + Ext4 extents feature bits for testing feature inspection
        sb[92..96].copy_from_slice(&0x0004u32.to_le_bytes());
        sb[96..100].copy_from_slice(&0x0040u32.to_le_bytes());

        // Block group descriptor @ block 1
        let bg = &mut blocks[1];
        bg[0..4].copy_from_slice(&blk_bitmap.to_le_bytes());
        bg[4..8].copy_from_slice(&ino_bitmap.to_le_bytes());
        bg[8..12].copy_from_slice(&ino_table.to_le_bytes());
        bg[12..14].copy_from_slice(&(((num_blocks as u32) - root_dir_blk - 1) as u16).to_le_bytes());
        bg[14..16].copy_from_slice(&((inodes_count - 10) as u16).to_le_bytes());
        bg[16..18].copy_from_slice(&1u16.to_le_bytes());

        // Mark metadata + root_dir_blk used in block bitmap
        for b in 0..=(root_dir_blk as usize) {
            blocks[blk_bitmap as usize][b / 8] |= 1 << (b % 8);
        }
        // Mark reserved inodes 1..=10 used in inode bitmap
        for i in 0..10 {
            blocks[ino_bitmap as usize][i / 8] |= 1 << (i % 8);
        }

        // Root inode (#2 -> index 1 * 128)
        let root_off = 128usize;
        let ri = &mut blocks[ino_table as usize][root_off..root_off + 128];
        ri[0..2].copy_from_slice(&((S_IFDIR | 0o755) as u16).to_le_bytes());
        ri[4..8].copy_from_slice(&(BLOCK_SIZE as u32).to_le_bytes());
        ri[26..28].copy_from_slice(&2u16.to_le_bytes());
        ri[28..32].copy_from_slice(&8u32.to_le_bytes());
        ri[40..44].copy_from_slice(&root_dir_blk.to_le_bytes());

        // Root dir "." and ".."
        let rd = &mut blocks[root_dir_blk as usize];
        rd[0..4].copy_from_slice(&2u32.to_le_bytes());
        rd[4..6].copy_from_slice(&12u16.to_le_bytes());
        rd[6] = 1;
        rd[7] = 2;
        rd[8] = b'.';
        rd[12..16].copy_from_slice(&2u32.to_le_bytes());
        rd[16..18].copy_from_slice(&((BLOCK_SIZE - 12) as u16).to_le_bytes());
        rd[18] = 2;
        rd[19] = 2;
        rd[20] = b'.';
        rd[21] = b'.';

        Self { blocks }
    }
}

impl BlockDevice for MemBlockDev {
    fn block_count(&self) -> u64 {
        self.blocks.len() as u64
    }
    fn read_block(&self, blk_num: u32, dst: &mut [u8; BLOCK_SIZE]) -> Result<(), i32> {
        let b = self.blocks.get(blk_num as usize).ok_or(-EIO)?;
        dst.copy_from_slice(b);
        Ok(())
    }
    fn write_block(&mut self, blk_num: u32, src: &[u8; BLOCK_SIZE]) -> Result<(), i32> {
        let b = self.blocks.get_mut(blk_num as usize).ok_or(-EIO)?;
        b.copy_from_slice(src);
        Ok(())
    }
}

#[test]
fn test_multiblock_dir_symlinks_rename_and_remount() {
    let dev = MemBlockDev::format_ext2(2048);
    let mut fs = ExtFs::mount(dev).expect("mount");
    assert!(fs.features().has_journal());
    assert!(fs.features().has_extents());

    fs.mkdir("/usr", 0o755).unwrap();
    fs.mkdir("/usr/bin", 0o755).unwrap();

    // Create 220 files in `/usr/bin` to span multiple 4 KiB directory blocks.
    for i in 0..220 {
        let p = format!("/usr/bin/tool_{i:04}_binary");
        fs.create_file(&p, 0o755).unwrap();
    }
    let ents = fs.read_dir_entries(fs.resolve_path("/usr/bin").unwrap()).unwrap();
    assert_eq!(ents.len(), 222); // "." + ".." + 220 tools

    // Write + symlink + rename
    fs.write_file("/usr/bin/tool_0219_binary", 0, b"ELF-payload").unwrap();
    fs.create_symlink("/usr/bin/git", "/usr/bin/tool_0219_binary").unwrap();
    assert_eq!(fs.read_file("/usr/bin/git", 0, 64).unwrap(), b"ELF-payload");

    fs.rename("/usr/bin/tool_0000_binary", "/usr/renamed_tool").unwrap();
    assert!(fs.stat_path("/usr/bin/tool_0000_binary").is_err());
    assert!(fs.stat_path("/usr/renamed_tool").is_ok());

    // Remount same block device and verify persistence.
    let raw_dev = fs.into_device();
    let fs2 = ExtFs::mount(raw_dev).expect("remount");
    assert_eq!(fs2.read_file("/usr/bin/git", 0, 64).unwrap(), b"ELF-payload");
    assert_eq!(fs2.read_dir_entries(fs2.resolve_path("/usr/bin").unwrap()).unwrap().len(), 222);
}

#[test]
fn test_double_indirect_large_file_and_truncate_reclaim() {
    // 2048 blocks = 8 MiB image; write a 4.5 MiB file (> 12 direct + 1024 single-indirect = 4.04 MiB).
    let dev = MemBlockDev::format_ext2(2048);
    let mut fs = ExtFs::mount(dev).expect("mount");
    let free_initial = fs.free_blocks();

    fs.create_file("/big.bin", 0o644).unwrap();
    let total_bytes = (12 + 1024 + 100) * BLOCK_SIZE; // 1136 blocks = 4,653,056 bytes (double-indirect)
    let mut chunk = vec![0u8; 64 * 1024];
    let mut off = 0usize;
    while off < total_bytes {
        let len = chunk.len().min(total_bytes - off);
        for (i, b) in chunk[..len].iter_mut().enumerate() {
            *b = (((off + i) / BLOCK_SIZE) ^ ((off + i) & 0xFF)) as u8;
        }
        assert_eq!(fs.write_file("/big.bin", off, &chunk[..len]).unwrap(), len);
        off += len;
    }

    let st = fs.stat_path("/big.bin").unwrap();
    assert_eq!(st.st_size as usize, total_bytes);
    assert!(fs.free_blocks() < free_initial - 1136);

    // Spot-check reads across direct, single-indirect, and double-indirect boundaries.
    for blk in [0usize, 11, 12, 1035, 1036, 1100, 1135] {
        let got = fs.read_file("/big.bin", blk * BLOCK_SIZE, 16).unwrap();
        for (i, &b) in got.iter().enumerate() {
            assert_eq!(b, ((blk ^ i) & 0xFF) as u8, "mismatch at blk={blk} i={i}");
        }
    }

    // Truncate must reclaim all 1136 data blocks plus indirect and double-indirect metadata blocks.
    fs.truncate_file("/big.bin").unwrap();
    assert_eq!(fs.stat_path("/big.bin").unwrap().st_size, 0);
    assert_eq!(fs.free_blocks(), free_initial);
}

#[test]
fn test_ext4_extent_tree_read() {
    let mut dev = MemBlockDev::format_ext2(256);
    // Synthesize an Ext4 extent-tree inode (#12) pointing to 2 contiguous blocks at phys 100..102.
    dev.blocks[100][..16].copy_from_slice(b"EXT4-EXTENT-BLK0");
    dev.blocks[101][..16].copy_from_slice(b"EXT4-EXTENT-BLK1");

    // Inode 12 sits at inode_table (block 4), index 11 -> offset 11 * 128 = 1408
    let off = 11 * 128;
    let raw = &mut dev.blocks[4][off..off + 128];
    raw[0..2].copy_from_slice(&((S_IFREG | 0o644) as u16).to_le_bytes());
    raw[4..8].copy_from_slice(&((2 * BLOCK_SIZE) as u32).to_le_bytes());
    raw[26..28].copy_from_slice(&1u16.to_le_bytes());
    raw[32..36].copy_from_slice(&0x0008_0000u32.to_le_bytes()); // EXT4_EXTENTS_FL
    // ext4_extent_header @ i_block[0..12] (raw[40..52])
    raw[40..42].copy_from_slice(&0xF30Au16.to_le_bytes()); // eh_magic
    raw[42..44].copy_from_slice(&1u16.to_le_bytes());      // eh_entries = 1
    raw[44..46].copy_from_slice(&4u16.to_le_bytes());      // eh_max = 4
    raw[46..48].copy_from_slice(&0u16.to_le_bytes());      // eh_depth = 0 (leaf)
    // ext4_extent @ raw[52..64]: logical 0, len 2, phys 100
    raw[52..56].copy_from_slice(&0u32.to_le_bytes());
    raw[56..58].copy_from_slice(&2u16.to_le_bytes());
    raw[60..64].copy_from_slice(&100u32.to_le_bytes());

    // Link inode 12 as `/ext4file` in root dir (block 36)
    let rd = &mut dev.blocks[36];
    rd[16..18].copy_from_slice(&12u16.to_le_bytes()); // shrink ".." rec_len to 12
    rd[24..28].copy_from_slice(&12u32.to_le_bytes());
    rd[28..30].copy_from_slice(&((BLOCK_SIZE - 24) as u16).to_le_bytes());
    rd[30] = 8;
    rd[31] = 1;
    rd[32..40].copy_from_slice(b"ext4file");

    let fs = ExtFs::mount(dev).expect("mount ext4");
    assert_eq!(fs.read_file("/ext4file", 0, 16).unwrap(), b"EXT4-EXTENT-BLK0");
    assert_eq!(fs.read_file("/ext4file", BLOCK_SIZE, 16).unwrap(), b"EXT4-EXTENT-BLK1");
}

#[test]
fn test_links_symlinks_rmdir_truncate_chmod_and_reclamation() {
    let dev = MemBlockDev::format_ext2(256);
    let mut fs = ExtFs::mount(dev).expect("mount");
    let free_initial = fs.free_blocks();

    fs.mkdir("/d", 0o755).unwrap();
    fs.create_file("/d/a.txt", 0o644).unwrap();
    fs.write_file("/d/a.txt", 0, &vec![0xABu8; 8192]).unwrap();
    assert!(fs.free_blocks() < free_initial);

    // Hard link keeps blocks alive until both links are unlinked.
    fs.create_hard_link("/d/a.txt", "/d/b.txt").unwrap();
    assert_eq!(fs.stat_path("/d/a.txt").unwrap().st_nlink, 2);
    fs.unlink("/d/a.txt").unwrap();
    assert_eq!(fs.stat_path("/d/b.txt").unwrap().st_nlink, 1);
    assert_eq!(fs.read_file("/d/b.txt", 0, 4).unwrap(), &[0xAB; 4]);

    // Symlink readlink + lstat + nofollow
    fs.create_symlink("/d/sym", "/d/b.txt").unwrap();
    assert_eq!(fs.readlink_path("/d/sym").unwrap(), "/d/b.txt");
    assert_eq!(fs.lstat_path("/d/sym").unwrap().st_mode & S_IFMT, S_IFLNK);
    assert_eq!(fs.stat_path("/d/sym").unwrap().st_mode & S_IFMT, S_IFREG);

    // chmod + truncate_to
    fs.chmod("/d/b.txt", 0o755).unwrap();
    assert_eq!(fs.stat_path("/d/b.txt").unwrap().st_mode & 0o777, 0o755);
    fs.truncate_to("/d/b.txt", 100).unwrap();
    assert_eq!(fs.stat_path("/d/b.txt").unwrap().st_size, 100);

    // rmdir must reject non-empty directory with -ENOTEMPTY
    assert_eq!(fs.rmdir("/d"), Err(-ENOTEMPTY));

    fs.unlink("/d/sym").unwrap();
    fs.unlink("/d/b.txt").unwrap();
    fs.rmdir("/d").unwrap();
    assert_eq!(
        fs.free_blocks(),
        free_initial,
        "Unlink + rmdir must reclaim 100% of allocated data & dir blocks!"
    );
}

#[test]
fn test_adversarial_cyclic_extent_tree_rejected() {
    let mut dev = MemBlockDev::format_ext2(256);
    // Craft a self-referencing extent index block at block 100 with `eh_depth=1` pointing to itself.
    {
        let b = &mut dev.blocks[100];
        b[0..2].copy_from_slice(&0xF30Au16.to_le_bytes());
        b[2..4].copy_from_slice(&1u16.to_le_bytes());
        b[4..6].copy_from_slice(&4u16.to_le_bytes());
        b[6..8].copy_from_slice(&1u16.to_le_bytes()); // eh_depth = 1 (cyclic)
        b[12..16].copy_from_slice(&0u32.to_le_bytes());
        b[16..20].copy_from_slice(&100u32.to_le_bytes());
    }
    let off = 11 * 128;
    let raw = &mut dev.blocks[4][off..off + 128];
    raw[0..2].copy_from_slice(&((S_IFREG | 0o644) as u16).to_le_bytes());
    raw[4..8].copy_from_slice(&(BLOCK_SIZE as u32).to_le_bytes());
    raw[26..28].copy_from_slice(&1u16.to_le_bytes());
    raw[32..36].copy_from_slice(&0x0008_0000u32.to_le_bytes());
    raw[40..42].copy_from_slice(&0xF30Au16.to_le_bytes());
    raw[42..44].copy_from_slice(&1u16.to_le_bytes());
    raw[44..46].copy_from_slice(&4u16.to_le_bytes());
    raw[46..48].copy_from_slice(&1u16.to_le_bytes()); // depth=1 -> points to block 100 (also depth=1)
    raw[52..56].copy_from_slice(&0u32.to_le_bytes());
    raw[56..60].copy_from_slice(&100u32.to_le_bytes());

    let rd = &mut dev.blocks[36];
    rd[16..18].copy_from_slice(&12u16.to_le_bytes());
    rd[24..28].copy_from_slice(&12u32.to_le_bytes());
    rd[28..30].copy_from_slice(&((BLOCK_SIZE - 24) as u16).to_le_bytes());
    rd[30] = 6;
    rd[31] = 1;
    rd[32..38].copy_from_slice(b"cyclic");

    let fs = ExtFs::mount(dev).expect("mount");
    assert_eq!(fs.read_file("/cyclic", 0, 16), Err(-EIO));
}

#[test]
fn test_cached_block_dev_writeback_eviction_and_flush() {
    use corgos_fs::CachedBlockDev;
    let raw = MemBlockDev::format_ext2(1024);
    // Use a 16-block cache to force repeated Clock evictions and write-backs.
    let cached = CachedBlockDev::new(raw, 16);
    let mut fs = ExtFs::mount(cached).expect("mount cached");
    fs.mkdir("/cachetest", 0o755).unwrap();
    for i in 0..48 {
        let p = format!("/cachetest/f{i:02}.dat");
        fs.create_file(&p, 0o644).unwrap();
        let data = vec![(i as u8).wrapping_mul(7).wrapping_add(13); 5000];
        assert_eq!(fs.write_file(&p, 0, &data).unwrap(), data.len());
    }
    assert!(fs.device().has_dirty());
    fs.device().flush_all().unwrap();
    assert!(!fs.device().has_dirty());

    // Verify every byte reached the underlying raw block device after flush.
    let cached_back = fs.into_device();
    let fs2 = ExtFs::mount(cached_back).expect("remount");
    for i in 0..48 {
        let p = format!("/cachetest/f{i:02}.dat");
        let got = fs2.read_file(&p, 0, 5000).unwrap();
        let expected = vec![(i as u8).wrapping_mul(7).wrapping_add(13); 5000];
        assert_eq!(got, expected);
    }
}

#[test]
fn test_ext_timestamps_and_utimens_persistence() {
    let dev = MemBlockDev::format_ext2(256);
    let mut fs = ExtFs::mount(dev).expect("mount");

    fs.set_now(1_798_000_100);
    fs.create_file("/src.c", 0o644).unwrap();
    let st0 = fs.stat_path("/src.c").unwrap();
    assert_eq!(st0.st_mtime, 1_798_000_100);
    assert_eq!(st0.st_atime, 1_798_000_100);

    // Writing at a later timestamp strictly advances mtime/ctime (required by `make` & `configure`).
    fs.set_now(1_798_000_250);
    fs.write_file("/src.c", 0, b"int main(){return 0;}").unwrap();
    let st1 = fs.stat_path("/src.c").unwrap();
    assert_eq!(st1.st_mtime, 1_798_000_250);
    assert_eq!(st1.st_ctime, 1_798_000_250);

    // Explicit `set_times` with UTIME_OMIT preserves atime and sets explicit mtime.
    fs.set_now(1_798_000_500);
    fs.set_times("/src.c", UTIME_OMIT_IPC, 1_700_000_000, false).unwrap();
    let st2 = fs.stat_path("/src.c").unwrap();
    assert_eq!(st2.st_atime, 1_798_000_100);
    assert_eq!(st2.st_mtime, 1_700_000_000);
    assert_eq!(st2.st_ctime, 1_798_000_500);

    // Verify timestamps persist across remount.
    let fs2 = ExtFs::mount(fs.into_device()).expect("remount");
    let st3 = fs2.stat_path("/src.c").unwrap();
    assert_eq!(st3.st_atime, 1_798_000_100);
    assert_eq!(st3.st_mtime, 1_700_000_000);
    assert_eq!(st3.st_ctime, 1_798_000_500);
}
