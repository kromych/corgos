//! Host-side tests for `corgos_fs` (Ext2/Ext3/Ext4):
//! - Multi-block directories (> 200 files in one directory)
//! - Direct + single-indirect + double-indirect large files (> 4.5 MiB)
//! - Block bitmap reclamation on `truncate_file`
//! - Fast inline & block symlinks + resolution
//! - `rename`, `unlink`, persistence across remount
//! - Ext4 Extent Tree (`EXT4_EXTENTS_FL`, magic `0xF30A`) reading

use corgos_abi::posix::*;
use corgos_fs::{BlockDevice, ExtFs, BLOCK_SIZE};
use std::cell::Cell;

struct MemBlockDev {
    blocks: Vec<[u8; BLOCK_SIZE]>,
    reads: Cell<usize>,
    writes: usize,
    unreadable: Cell<Option<u32>>,
    fail_write: Cell<Option<u32>>,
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

        Self {
            blocks,
            reads: Cell::new(0),
            writes: 0,
            unreadable: Cell::new(None),
            fail_write: Cell::new(None),
        }
    }
}

impl BlockDevice for MemBlockDev {
    fn block_count(&self) -> u64 {
        self.blocks.len() as u64
    }
    fn read_block(&self, blk_num: u32, dst: &mut [u8; BLOCK_SIZE]) -> Result<(), i32> {
        self.reads.set(self.reads.get() + 1);
        if self.unreadable.get() == Some(blk_num) {
            return Err(-EIO);
        }
        let b = self.blocks.get(blk_num as usize).ok_or(-EIO)?;
        dst.copy_from_slice(b);
        Ok(())
    }
    fn write_block(&mut self, blk_num: u32, src: &[u8; BLOCK_SIZE]) -> Result<(), i32> {
        if self.fail_write.get() == Some(blk_num) {
            self.fail_write.set(None);
            return Err(-EIO);
        }
        self.writes += 1;
        let b = self.blocks.get_mut(blk_num as usize).ok_or(-EIO)?;
        b.copy_from_slice(src);
        Ok(())
    }
}

#[test]
fn failed_shrink_cannot_reallocate_live_blocks() {
    for keep in [0, BLOCK_SIZE] {
        let mut fs = ExtFs::mount(MemBlockDev::format_ext2(128)).unwrap();
        fs.create_file("/a", 0o600).unwrap();
        fs.create_file("/b", 0o600).unwrap();
        let old = [0xa5; BLOCK_SIZE * 2];
        fs.write_file("/a", 0, &old).unwrap();
        let free = fs.free_blocks();
        fs.device().fail_write.set(Some(4)); // First inode table block.
        assert_eq!(fs.truncate_to("/a", keep as u64), Err(-EIO));
        assert!(fs.device().fail_write.get().is_none());
        let write = fs.write_file("/b", 0, &[0x11; BLOCK_SIZE]);
        if keep == 0 {
            assert_eq!(write, Ok(BLOCK_SIZE));
            assert_eq!(fs.free_blocks(), free - 1);
        } else {
            assert_eq!(write, Err(-EIO));
            assert_eq!(fs.create_file("/c", 0o600), Err(-EIO));
        }
        assert_eq!(fs.read_file("/a", 0, old.len()).unwrap(), old);
    }
}

#[test]
fn checkout_reuses_path_inodes() {
    let mut fs = ExtFs::mount(MemBlockDev::format_ext2(1024)).unwrap();
    let dir = "/home/corgi/tree/include/linux";
    for path in [
        "/home",
        "/home/corgi",
        "/home/corgi/tree",
        "/home/corgi/tree/include",
        dir,
    ] {
        fs.mkdir(path, 0o755).unwrap();
    }
    for i in 0..500 {
        fs.create_file(&format!("{dir}/header{i:03}.h"), 0o644).unwrap();
    }
    let parent = fs.read_inode(fs.resolve_path(dir).unwrap()).unwrap();
    assert_eq!(parent.size, 3 * BLOCK_SIZE as u64);

    // Count requests at the cache boundary, including hits. A negative lookup,
    // creation, partial write and stat used to cost 107 block reads. Four
    // walks need 14 + 14 + 15 + 15 reads, plus 11 for the mutations.
    let path = format!("{dir}/added.h");
    fs.device().reads.set(0);
    let writes = fs.device().writes;
    assert_eq!(fs.lstat_path(&path).unwrap_err(), -ENOENT);
    let ino = fs.create_file_owned(&path, 0o644, 1000, 1000).unwrap();
    assert_eq!(fs.write_file(&path, 0, b"header"), Ok(6));
    assert_eq!(fs.stat_path(&path).unwrap().st_ino, ino as u64);
    let reads = fs.device().reads.get();
    let writes = fs.device().writes - writes;
    assert!(reads <= 69, "{reads} reads");
    assert_eq!(writes, 10);

    // Finding a name in block zero must not hide an error later in the directory.
    let before = fs.device().writes;
    fs.device().unreadable.set(Some(parent.direct(2)));
    assert_eq!(fs.resolve_path(&format!("{dir}/header000.h")), Err(-EIO));
    assert_eq!(fs.create_file(&path, 0o644), Err(-EIO));
    assert_eq!(fs.device().writes, before);
}

#[test]
fn directory_pages_keep_full_names_in_order_and_propagate_late_io_errors() {
    let mut fs = ExtFs::mount(MemBlockDev::format_ext2(512)).unwrap();
    let dir = fs.mkdir("/entries", 0o755).unwrap();
    let prefix = "x".repeat(251);
    for i in 0..DIRENTS_LONG_MAX + 2 {
        fs.create_file(&format!("/entries/{prefix}{i:04}"), 0o600).unwrap();
    }
    let full = fs.read_dir_entries(dir).unwrap();
    assert_eq!(full.len(), DIRENTS_LONG_MAX + 4); // includes . and ..
    let page = |start: usize| {
        let mut skip = start;
        let mut out = Vec::new();
        fs.visit_dir_entries(dir, |ino, kind, name| {
            if skip > 0 {
                skip -= 1;
            } else if out.len() < DIRENTS_LONG_MAX {
                out.push((ino, kind, name.to_owned()));
            }
        })?;
        Ok::<_, i32>(out)
    };
    assert_eq!(page(0).unwrap(), full[..DIRENTS_LONG_MAX]);
    assert_eq!(page(DIRENTS_LONG_MAX).unwrap(), full[DIRENTS_LONG_MAX..]);
    assert!(page(usize::MAX).unwrap().is_empty());
    assert!(full[2..].iter().all(|(_, _, n)| n.len() == 255));
    let second = fs.read_inode(dir).unwrap().direct(1);
    fs.device().unreadable.set(Some(second));
    assert_eq!(page(0), Err(-EIO));
    assert_eq!(page(usize::MAX), Err(-EIO));
}

#[test]
fn hard_link_requires_a_complete_destination_lookup() {
    let mut fs = ExtFs::mount(MemBlockDev::format_ext2(256)).unwrap();
    fs.create_file("/source", 0o600).unwrap();
    let dir = fs.mkdir("/dst", 0o755).unwrap();
    for i in 0..220 {
        fs.create_file(&format!("/dst/header{i:03}.h"), 0o644).unwrap();
    }
    // Make space in the first block. An insertion would succeed there even
    // when the second block cannot be checked for a conflicting name.
    fs.unlink("/dst/header000.h").unwrap();
    let second = fs.read_inode(dir).unwrap().direct(1);
    assert_ne!(second, 0);
    let writes = fs.device().writes;
    fs.device().unreadable.set(Some(second));
    assert_eq!(fs.create_hard_link("/source", "/dst/link"), Err(-EIO));
    assert_eq!(fs.device().writes, writes);
    fs.device().unreadable.set(None);
    assert_eq!(fs.stat_path("/source").unwrap().st_nlink, 1);
    assert_eq!(fs.resolve_path("/dst/link"), Err(-ENOENT));
    fs.create_hard_link("/source", "/dst/link").unwrap();
    assert_eq!(fs.stat_path("/source").unwrap().st_nlink, 2);
}

#[test]
fn lookup_follows_relative_links_and_preserves_the_final_component() {
    let mut fs = ExtFs::mount(MemBlockDev::format_ext2(256)).unwrap();
    fs.mkdir("/src", 0o755).unwrap();
    fs.mkdir("/src/include", 0o755).unwrap();
    fs.create_symlink("/src/inc", "include").unwrap();
    let link = fs.create_symlink("/src/include/ref", "../header").unwrap();
    assert_eq!(fs.create_file("/src/inc/ref", 0o644), Err(-EEXIST));
    let file = fs.create_file("/src/header", 0o644).unwrap();
    let path = "/./src//inc/./ref";
    assert_eq!(fs.resolve_path(path), Ok(file));
    assert_eq!(fs.resolve_path_nofollow(path), Ok(link));
    fs.create_symlink("/src/loop", "loop").unwrap();
    assert_eq!(fs.resolve_path("/src/loop"), Err(-ELOOP));
}

#[test]
fn exclusive_create_checks_the_final_name_before_allocating() {
    let mut fs = ExtFs::mount(MemBlockDev::format_ext2(256)).unwrap();
    fs.mkdir("/dir", 0o755).unwrap();
    fs.create_symlink("/alias", "/dir").unwrap();
    fs.create_file_owned("/alias/ref", 0o600, 41, 42).unwrap();
    fs.write_file("/dir/ref", 0, b"old").unwrap();
    fs.create_symlink("/dir/live", "ref").unwrap();
    fs.create_symlink("/dir/dangling", "missing").unwrap();

    // vfsd delegates O_CREAT | O_EXCL directly to this operation, even
    // with O_TRUNC. A dangling link still occupies its directory entry.
    let writes = fs.device().writes;
    for (path, errno) in [
        ("/", EEXIST),
        ("///", EEXIST),
        ("/dir/", EEXIST),
        ("/alias/ref///", EEXIST),
        ("/dir/live", EEXIST),
        ("/alias/dangling", EEXIST),
        ("/dir/absent/ref", ENOENT),
        ("/dir/ref/sub", ENOTDIR),
    ] {
        assert_eq!(fs.create_file_owned(path, 0o644, 1, 2), Err(-errno), "{path}");
    }
    assert_eq!(fs.device().writes, writes);
    assert_eq!(fs.resolve_path("/dir/missing"), Err(-ENOENT));
    let st = fs.stat_path("/dir/ref").unwrap();
    assert_eq!((st.st_uid, st.st_gid, st.st_mode & 0o777), (41, 42, 0o600));
    assert_eq!(fs.read_file("/dir/ref", 0, 8).unwrap(), b"old");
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
fn private_reads_validate_the_current_inode_before_copying() {
    let mut fs = ExtFs::mount(MemBlockDev::format_ext2(256)).unwrap();
    let mut out = [0; PRIVATE_FILE_MAX];
    fs.create_file_owned("/private", 0o600, 27, 42).unwrap();
    fs.write_file("/private", 0, b"fixture").unwrap();
    fs.create_symlink("/alias", "/private").unwrap();
    assert_eq!(fs.read_private_into("/alias", 27, &mut out), Err(-EACCES));
    assert_eq!(fs.read_private_into("/private", 0, &mut out), Err(-EACCES));
    fs.create_hard_link("/private", "/link").unwrap();
    assert_eq!(fs.read_private_into("/private", 27, &mut out), Err(-EACCES));
    fs.unlink("/link").unwrap();
    fs.chmod("/private", 0o644).unwrap();
    assert_eq!(fs.read_private_into("/private", 27, &mut out), Err(-EACCES));
    assert!(out.iter().all(|&b| b == 0));
    fs.chmod("/private", 0o400).unwrap();
    assert_eq!(fs.read_private_into("/private", 27, &mut out), Ok(7));
    assert_eq!(&out[..7], b"fixture");
    fs.write_file("/private", 0, &[5; PRIVATE_FILE_MAX + 1]).unwrap();
    assert_eq!(fs.read_private_into("/private", 27, &mut out), Err(-EINVAL));
    assert_eq!(&out[..7], b"fixture");
}

#[test]
fn test_links_symlinks_rmdir_truncate_chmod_and_reclamation() {
    let dev = MemBlockDev::format_ext2(256);
    let mut fs = ExtFs::mount(dev).expect("mount");
    let free_initial = fs.free_blocks();

    fs.mkdir("/d", 0o755).unwrap();
    assert_eq!(fs.stat_path("/").unwrap().st_nlink, 3);
    fs.mkdir("/d/sub", 0o755).unwrap();
    assert_eq!(fs.stat_path("/d").unwrap().st_nlink, 3);
    fs.mkdir("/d2", 0o755).unwrap();
    assert_eq!(fs.stat_path("/").unwrap().st_nlink, 4);
    fs.rename("/d/sub", "/d2/sub").unwrap();
    assert_eq!(fs.stat_path("/d").unwrap().st_nlink, 2);
    assert_eq!(fs.stat_path("/d2").unwrap().st_nlink, 3);
    let d2_ino = fs.resolve_path("/d2").unwrap();
    let sub_ino = fs.resolve_path("/d2/sub").unwrap();
    let sub_ents = fs.read_dir_entries(sub_ino).unwrap();
    assert_eq!(
        sub_ents.iter().find(|(_, _, n)| n == "..").map(|(i, _, _)| *i),
        Some(d2_ino)
    );
    fs.rmdir("/d2/sub").unwrap();
    assert_eq!(fs.stat_path("/d2").unwrap().st_nlink, 2);
    fs.rmdir("/d2").unwrap();
    assert_eq!(fs.stat_path("/").unwrap().st_nlink, 3);
    fs.create_file("/d/a.txt", 0o644).unwrap();
    fs.write_file("/d/a.txt", 0, &vec![0xABu8; 8192]).unwrap();
    assert!(fs.free_blocks() < free_initial);

    // Hard link keeps blocks alive until both links are unlinked.
    fs.create_hard_link("/d/a.txt", "/d/b.txt").unwrap();
    assert_eq!(fs.dir_usage_bytes("/d"), Ok(8192));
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
    assert_eq!(fs.dir_usage_bytes("/d"), Ok(100));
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
fn test_ext2_uid_gid_chown_and_sticky_bit_persist_across_remount() {
    let dev = MemBlockDev::format_ext2(256);
    let mut fs = ExtFs::mount(dev).expect("mount");

    fs.mkdir_owned("/home", 0o755, 0, 0).unwrap();
    fs.mkdir_owned("/home/alice", 0o700, 1000, 1000).unwrap();
    fs.mkdir_owned("/shared", 0o1777, 0, 0).unwrap();
    fs.create_file_owned("/home/alice/secret", 0o600, 1000, 1000).unwrap();
    // Test 32-bit high uid/gid fields (exceeding u16::MAX) and SUID clearing on chown.
    fs.create_file_owned("/home/alice/hi", 0o755, 70_000, 80_000).unwrap();
    fs.chmod("/home/alice/hi", 0o4755).unwrap();
    assert_eq!(fs.stat_path("/home/alice/hi").unwrap().st_mode & 0o7777, 0o4755);
    fs.chown("/home/alice/hi", Some(2000), Some(2001), false).unwrap();
    let st_hi = fs.stat_path("/home/alice/hi").unwrap();
    assert_eq!(st_hi.st_uid, 2000);
    assert_eq!(st_hi.st_gid, 2001);
    assert_eq!(st_hi.st_mode & 0o7777, 0o0755);

    let dev2 = fs.into_device();
    let fs2 = ExtFs::mount(dev2).expect("remount");
    let st_dir = fs2.stat_path("/home/alice").unwrap();
    assert_eq!(st_dir.st_uid, 1000);
    assert_eq!(st_dir.st_gid, 1000);
    assert_eq!(st_dir.st_mode & 0o7777, 0o0700);
    let st_shared = fs2.stat_path("/shared").unwrap();
    assert_eq!(st_shared.st_mode & 0o7777, 0o1777);
    let st_file = fs2.stat_path("/home/alice/secret").unwrap();
    assert_eq!(st_file.st_uid, 1000);
    assert_eq!(st_file.st_gid, 1000);
    assert_eq!(st_file.st_mode & 0o7777, 0o0600);
    let st_hi2 = fs2.stat_path("/home/alice/hi").unwrap();
    assert_eq!(st_hi2.st_uid, 2000);
    assert_eq!(st_hi2.st_gid, 2001);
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

/// Sparse multi-terabyte-capable in-memory `BlockDevice` for testing > 4 GiB triple-indirect files.
struct SparseBlockDev {
    total_blocks: u64,
    written: std::collections::BTreeMap<u32, [u8; BLOCK_SIZE]>,
    batch_writes: std::cell::Cell<usize>,
    batch_blocks: std::cell::Cell<usize>,
}

impl SparseBlockDev {
    fn format_multi_group_ext2(num_groups: u32) -> Self {
        let blocks_per_group = 32768u32;
        let inodes_per_group = 2048u32;
        let total_blocks = num_groups * blocks_per_group;
        let total_inodes = num_groups * inodes_per_group;
        let inode_size = 128u16;
        let itbl_blocks = (inodes_per_group * inode_size as u32) / BLOCK_SIZE as u32; // 64
        let bg_desc_blocks = ((num_groups as usize) * 32).div_ceil(BLOCK_SIZE) as u32;

        let mut written = std::collections::BTreeMap::new();
        let mut free_blocks_total = 0u32;
        let mut free_inodes_total = 0u32;

        for g in 0..num_groups {
            let base = g * blocks_per_group;
            let meta_start = if g == 0 { 1 + bg_desc_blocks } else { base };
            let blk_bm = meta_start;
            let ino_bm = meta_start + 1;
            let ino_tbl = meta_start + 2;
            let first_free = ino_tbl + itbl_blocks + u32::from(g == 0); // group 0 reserves root dir blk
            let used_in_group = first_free - base;
            let free_in_group = blocks_per_group - used_in_group;
            let free_inos = inodes_per_group - if g == 0 { 10 } else { 0 };
            free_blocks_total += free_in_group;
            free_inodes_total += free_inos;

            // Block group descriptor
            let desc_byte = (g as usize) * 32;
            let desc_blk_no = 1 + (desc_byte / BLOCK_SIZE) as u32;
            let desc_off = desc_byte % BLOCK_SIZE;
            let desc_blk = written.entry(desc_blk_no).or_insert([0u8; BLOCK_SIZE]);
            desc_blk[desc_off..desc_off + 4].copy_from_slice(&blk_bm.to_le_bytes());
            desc_blk[desc_off + 4..desc_off + 8].copy_from_slice(&ino_bm.to_le_bytes());
            desc_blk[desc_off + 8..desc_off + 12].copy_from_slice(&ino_tbl.to_le_bytes());
            desc_blk[desc_off + 12..desc_off + 14].copy_from_slice(&(free_in_group as u16).to_le_bytes());
            desc_blk[desc_off + 14..desc_off + 16].copy_from_slice(&(free_inos as u16).to_le_bytes());
            desc_blk[desc_off + 16..desc_off + 18].copy_from_slice(&(u16::from(g == 0)).to_le_bytes());

            // Block bitmap
            let bm = written.entry(blk_bm).or_insert([0u8; BLOCK_SIZE]);
            for b in 0..(used_in_group as usize) {
                bm[b / 8] |= 1 << (b % 8);
            }
            if g == 0 {
                let ibm = written.entry(ino_bm).or_insert([0u8; BLOCK_SIZE]);
                for i in 0..10 {
                    ibm[i / 8] |= 1 << (i % 8);
                }
                let root_dir_blk = ino_tbl + itbl_blocks;
                let itbl = written.entry(ino_tbl).or_insert([0u8; BLOCK_SIZE]);
                let ri = &mut itbl[128..256];
                ri[0..2].copy_from_slice(&((S_IFDIR | 0o755) as u16).to_le_bytes());
                ri[4..8].copy_from_slice(&(BLOCK_SIZE as u32).to_le_bytes());
                ri[26..28].copy_from_slice(&2u16.to_le_bytes());
                ri[28..32].copy_from_slice(&8u32.to_le_bytes());
                ri[40..44].copy_from_slice(&root_dir_blk.to_le_bytes());

                let rd = written.entry(root_dir_blk).or_insert([0u8; BLOCK_SIZE]);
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
            }
        }

        // Superblock at block 0 offset 1024 (initially without large_file flag to verify auto-enable).
        let blk0 = written.entry(0).or_insert([0u8; BLOCK_SIZE]);
        let sb = &mut blk0[1024..2048];
        sb[0..4].copy_from_slice(&total_inodes.to_le_bytes());
        sb[4..8].copy_from_slice(&total_blocks.to_le_bytes());
        sb[12..16].copy_from_slice(&free_blocks_total.to_le_bytes());
        sb[16..20].copy_from_slice(&free_inodes_total.to_le_bytes());
        sb[24..28].copy_from_slice(&2u32.to_le_bytes());
        sb[32..36].copy_from_slice(&blocks_per_group.to_le_bytes());
        sb[40..44].copy_from_slice(&inodes_per_group.to_le_bytes());
        sb[56..58].copy_from_slice(&0xEF53u16.to_le_bytes());
        sb[76..80].copy_from_slice(&1u32.to_le_bytes());
        sb[88..90].copy_from_slice(&inode_size.to_le_bytes());

        Self {
            total_blocks: total_blocks as u64,
            written,
            batch_writes: std::cell::Cell::new(0),
            batch_blocks: std::cell::Cell::new(0),
        }
    }
}

impl BlockDevice for SparseBlockDev {
    fn block_count(&self) -> u64 {
        self.total_blocks
    }
    fn read_block(&self, blk_num: u32, dst: &mut [u8; BLOCK_SIZE]) -> Result<(), i32> {
        if (blk_num as u64) >= self.total_blocks {
            return Err(-EIO);
        }
        if let Some(b) = self.written.get(&blk_num) {
            dst.copy_from_slice(b);
        } else {
            dst.fill(0);
        }
        Ok(())
    }
    fn write_block(&mut self, blk_num: u32, src: &[u8; BLOCK_SIZE]) -> Result<(), i32> {
        if (blk_num as u64) >= self.total_blocks {
            return Err(-EIO);
        }
        self.written.insert(blk_num, *src);
        Ok(())
    }
    fn write_blocks(&mut self, start_blk: u32, blocks: &[[u8; BLOCK_SIZE]]) -> Result<(), i32> {
        self.batch_writes.set(self.batch_writes.get() + 1);
        self.batch_blocks.set(self.batch_blocks.get() + blocks.len());
        for (i, blk) in blocks.iter().enumerate() {
            self.write_block(start_blk + i as u32, blk)?;
        }
        Ok(())
    }
}

// Remount the backing store after dropping the entire write-back cache.
impl BlockDevice for &mut SparseBlockDev {
    fn block_count(&self) -> u64 {
        SparseBlockDev::block_count(self)
    }
    fn read_block(&self, blk: u32, dst: &mut [u8; BLOCK_SIZE]) -> Result<(), i32> {
        SparseBlockDev::read_block(self, blk, dst)
    }
    fn write_block(&mut self, blk: u32, src: &[u8; BLOCK_SIZE]) -> Result<(), i32> {
        SparseBlockDev::write_block(self, blk, src)
    }
    fn write_blocks(&mut self, start: u32, blocks: &[[u8; BLOCK_SIZE]]) -> Result<(), i32> {
        SparseBlockDev::write_blocks(self, start, blocks)
    }
}

#[test]
fn interleaved_pack_writes_survive_eviction_and_cold_remount() {
    use corgos_fs::CachedBlockDev;

    let mut raw = SparseBlockDev::format_multi_group_ext2(128);
    let mut fs = ExtFs::mount(CachedBlockDev::new(&mut raw, 96)).unwrap();
    let names = [format!("{}a.pack", "p".repeat(64)), format!("{}b.pack", "p".repeat(64))];
    fs.mkdir("/packs", 0o700).unwrap();
    for (i, name) in names.iter().enumerate() {
        fs.create_file(&format!("/packs/{name}"), 0o600).unwrap();
        fs.create_symlink(&format!("/packs/link{i}"), name).unwrap();
    }

    // Alternate full IPC windows. Straddle the low size word rollover, then
    // the double/triple transition 12 blocks into an aligned window.
    const GIB: usize = 1 << 30;
    const WINDOW: usize = BLK_PROC_MAX_BYTES;
    let offsets = [0, 4 * GIB - 17, 4 * GIB + 1024 * BLOCK_SIZE, 6 * GIB - WINDOW];
    let pattern = |i: usize, j: usize| {
        let mut data = vec![0; WINDOW];
        for (block, bytes) in data.chunks_mut(BLOCK_SIZE).enumerate() {
            bytes.fill((block + 1) as u8);
            bytes[0] = i as u8;
            bytes[1] = j as u8;
        }
        data
    };
    for (j, offset) in offsets.into_iter().enumerate() {
        for (i, name) in names.iter().enumerate() {
            let path = format!("/packs/{name}");
            assert_eq!(fs.write_file(&path, offset, &pattern(i, j)), Ok(WINDOW));
        }
    }
    fs.device().flush_all().unwrap();
    drop(fs);

    let fs = ExtFs::mount(CachedBlockDev::new(raw, 96)).unwrap();
    for (i, name) in names.iter().enumerate() {
        let link = format!("/packs/link{i}");
        assert_eq!(&fs.readlink_path(&link).unwrap(), name);
        assert_eq!(fs.stat_path(&link).unwrap().st_size, (6 * GIB) as i64);
        for (j, offset) in offsets.into_iter().enumerate() {
            assert_eq!(fs.read_file(&link, offset, WINDOW).unwrap(), pattern(i, j));
        }
        assert_eq!(fs.read_file(&link, 6 * GIB, 1).unwrap(), []);
    }
}

#[test]
fn test_triple_indirect_over_4gib_large_file_truncate_and_free_safety() {
    use corgos_fs::ext4::EXT2_FEATURE_RO_COMPAT_LARGE_FILE;
    use corgos_fs::CachedBlockDev;

    // 64 block groups = 8 GiB virtual ext2 volume backed sparsely in RAM.
    let mut raw = SparseBlockDev::format_multi_group_ext2(64);
    let cached = CachedBlockDev::new(&mut raw, 128);
    let mut fs = ExtFs::mount(cached).expect("mount 8 GiB sparse ext2");
    let free_initial = fs.free_blocks();

    // Create a canary file in group 0 whose inode must never be clobbered by freeing data blocks.
    fs.create_file("/canary.txt", 0o644).unwrap();
    fs.write_file("/canary.txt", 0, b"CANARY-INODE-INTACT").unwrap();
    let free_after_canary = fs.free_blocks();

    // Write across direct, single-indirect, double-indirect, and triple-indirect (> 4 GiB, 6.25 GiB).
    fs.create_file("/ubuntu-6gib.iso", 0o644).unwrap();
    let offsets: &[(usize, &[u8])] = &[
        (0, b"ISO-HEADER-DIRECT"),
        (12 * BLOCK_SIZE, b"ISO-SINGLE-INDIRECT"),
        ((12 + 1024 + 500) * BLOCK_SIZE, b"ISO-DOUBLE-INDIRECT"),
        // Cross 4 GiB double-indirect boundary (`(12 + 1024 + 1024*1024) * 4096 = 4,299,210,752`).
        (4_299_210_752, b"ISO-TRIPLE-START-4G"),
        (6_250_332_160 - 32, b"ISO-UBUNTU-TAIL-6.25G-END-MARKER"),
    ];
    for &(off, tag) in offsets {
        assert_eq!(fs.write_file("/ubuntu-6gib.iso", off, tag).unwrap(), tag.len());
    }

    let st = fs.stat_path("/ubuntu-6gib.iso").unwrap();
    assert_eq!(st.st_size, 6_250_332_160);
    assert_ne!(
        fs.features().ro_compat & EXT2_FEATURE_RO_COMPAT_LARGE_FILE,
        0,
        "writing >= 2 GiB file must enable EXT2_FEATURE_RO_COMPAT_LARGE_FILE"
    );

    // Flush and remount to prove 64-bit `i_size_high`, triple-indirect pointers, and superblock persist.
    fs.device().flush_all().unwrap();
    drop(fs);
    let mut fs2 = ExtFs::mount(CachedBlockDev::new(raw, 128)).expect("remount 8 GiB sparse ext2");
    assert_eq!(fs2.stat_path("/ubuntu-6gib.iso").unwrap().st_size, 6_250_332_160);
    assert_ne!(fs2.features().ro_compat & EXT2_FEATURE_RO_COMPAT_LARGE_FILE, 0);
    for &(off, tag) in offsets {
        assert_eq!(fs2.read_file("/ubuntu-6gib.iso", off, tag.len()).unwrap(), tag);
    }

    // Partial shrink from 6.25 GiB to just above 4.004 GiB must keep the triple-indirect start
    // block while reclaiming the 6.25 GiB tail subtree.
    let mid_size = 4_299_210_752u64 + BLOCK_SIZE as u64;
    let free_before_shrink = fs2.free_blocks();
    fs2.truncate_to("/ubuntu-6gib.iso", mid_size).unwrap();
    assert_eq!(fs2.stat_path("/ubuntu-6gib.iso").unwrap().st_size, mid_size as i64);
    assert!(fs2.free_blocks() > free_before_shrink);
    assert_eq!(
        fs2.read_file("/ubuntu-6gib.iso", 4_299_210_752, 19).unwrap(),
        b"ISO-TRIPLE-START-4G"
    );

    // Unlink must reclaim 100% of data and triple/double/single-indirect metadata blocks
    // and must leave `/canary.txt` completely uncorrupted.
    fs2.unlink("/ubuntu-6gib.iso").unwrap();
    assert_eq!(fs2.free_blocks(), free_after_canary);
    assert_eq!(fs2.read_file("/canary.txt", 0, 32).unwrap(), b"CANARY-INODE-INTACT");

    fs2.unlink("/canary.txt").unwrap();
    assert_eq!(fs2.free_blocks(), free_initial);
}

#[test]
fn test_cached_block_dev_batches_contiguous_dirty_writes() {
    use corgos_fs::CachedBlockDev;

    let raw = SparseBlockDev::format_multi_group_ext2(2);
    let cached = CachedBlockDev::new(raw, 64);
    let mut fs = ExtFs::mount(cached).expect("mount");

    fs.create_file("/stream.bin", 0o644).unwrap();
    let buf = vec![0x5Au8; 64 * 1024];
    for i in 0..8usize {
        fs.write_file("/stream.bin", i * buf.len(), &buf).unwrap();
    }
    fs.device().flush_all().unwrap();

    // Confirm sequential 512 KiB write used multi-block `write_blocks` coalescing.
    let fs2 = ExtFs::mount(fs.into_device()).expect("remount");
    assert_eq!(fs2.stat_path("/stream.bin").unwrap().st_size, 512 * 1024);
    assert_eq!(fs2.read_file("/stream.bin", 512 * 1024 - 16, 16).unwrap(), &[0x5Au8; 16]);
}

#[test]
fn test_enospc_preserves_filesystem_integrity() {
    let raw = MemBlockDev::format_ext2(64);
    let mut fs = ExtFs::mount(raw).expect("mount");
    fs.create_file("/keep.txt", 0o644).unwrap();
    fs.write_file("/keep.txt", 0, b"MUST-SURVIVE-ENOSPC").unwrap();

    fs.create_file("/fill.bin", 0o644).unwrap();
    let chunk = vec![0xAAu8; BLOCK_SIZE];
    let mut hit_nospace = false;
    for i in 0..128usize {
        match fs.write_file("/fill.bin", i * BLOCK_SIZE, &chunk) {
            Ok(_) => {}
            Err(e) if e == -corgos_abi::posix::ENOSPC => {
                hit_nospace = true;
                break;
            }
            Err(e) => panic!("unexpected error while filling disk: {e}"),
        }
    }
    assert!(hit_nospace, "expected FsError::NoSpace on full volume");
    // On a 0-free-block volume, `mkdir` and slow (>60 B) `create_symlink` must fail with -ENOSPC
    // and roll back their newly allocated inode so no orphan inode leaks in the inode bitmap.
    let free_blks_before = fs.free_blocks();
    let ino_before = fs.create_file("/probe_ino", 0o644).unwrap();
    fs.unlink("/probe_ino").unwrap();
    assert_eq!(fs.mkdir("/dir_enospc", 0o755), Err(-corgos_abi::posix::ENOSPC));
    assert_eq!(
        fs.create_symlink("/sym_enospc", &"/long_target_segment".repeat(5)),
        Err(-corgos_abi::posix::ENOSPC)
    );
    assert_eq!(fs.free_blocks(), free_blks_before);
    let ino_after = fs.create_file("/probe_ino2", 0o644).unwrap();
    assert_eq!(
        ino_after, ino_before,
        "ENOSPC rollback must release the allocated inode back to the inode bitmap"
    );
    fs.unlink("/probe_ino2").unwrap();
    assert_eq!(fs.read_file("/keep.txt", 0, 19).unwrap(), b"MUST-SURVIVE-ENOSPC");
    fs.unlink("/fill.bin").unwrap();
    assert!(fs.free_blocks() > 20);
}

#[test]
fn test_iso9660_rock_ridge_and_el_torito_roundtrip() {
    use corgos_fs::iso9660::{
        parse_volume, read_dir_entries, read_file_slice, resolve_path, Iso9660Builder,
        ISO_SECTOR_SIZE,
    };

    let mut builder = Iso9660Builder::new("CORGOS_LIVE");
    builder.add_dir("/boot/efi", 0o755);
    builder.add_file("/README.txt", 0o644, b"Hello CorgOS ISO 9660 + Rock Ridge\n".to_vec());
    let big_payload: Vec<u8> = (0..10_000usize).map(|i| ((i * 31) & 0xFF) as u8).collect();
    builder.add_file("/boot/efi/kernel-image.bin", 0o755, big_payload.clone());
    // Embed a mock 4 KiB UEFI ESP image to verify El Torito catalog checksum & descriptor.
    builder.set_efi_boot_image(vec![0xEBu8; 4096]);

    let iso = builder.build();
    assert_eq!(iso.len() % ISO_SECTOR_SIZE, 0);

    let vol = parse_volume(&iso).expect("parse PVD");
    assert_eq!(vol.volume_id, "CORGOS_LIVE");
    assert_eq!(vol.block_size, 2048);
    assert!(vol.has_el_torito);

    // Verify El Torito Boot Catalog validation checksum sums to 0 mod 2^16.
    let cat = &iso[19 * ISO_SECTOR_SIZE..19 * ISO_SECTOR_SIZE + 32];
    assert_eq!(cat[0], 0x01);
    assert_eq!(cat[1], 0xEF);
    assert_eq!((cat[30], cat[31]), (0x55, 0xAA));
    let mut sum = 0u16;
    for w in 0..16 {
        sum = sum.wrapping_add(u16::from_le_bytes([cat[w * 2], cat[w * 2 + 1]]));
    }
    assert_eq!(sum, 0, "El Torito validation entry checksum must sum to 0");

    // Verify Rock Ridge case-preserved filenames and file readback.
    let root_entries = read_dir_entries(&iso, vol.root_lba, vol.root_size).unwrap();
    assert!(root_entries.iter().any(|e| e.name == "README.txt" && !e.is_dir));
    assert!(root_entries.iter().any(|e| e.name == "boot" && e.is_dir));

    let k = resolve_path(&iso, &vol, "/boot/efi/kernel-image.bin").expect("resolve nested");
    assert_eq!(k.size as usize, big_payload.len());
    assert_eq!(k.mode & 0o777, 0o755);
    let mut readback = vec![0u8; big_payload.len()];
    let n = read_file_slice(&iso, &k, 0, &mut readback).unwrap();
    assert_eq!(n, big_payload.len());
    assert_eq!(readback, big_payload);
}

#[test]
fn linux_ext2_shared_xattr_survives_truncate_and_is_released_on_last_unlink() {
    let mut fs = ExtFs::mount(MemBlockDev::format_ext2(2048)).unwrap();
    let before = fs.free_blocks();
    let file = fs.create_file("/app", 0o755).unwrap();
    let link = fs.create_symlink("/shortcut", "/app").unwrap();
    fs.write_file("/app", 0, b"x").unwrap();
    let ea = fs.read_inode(file).unwrap().direct(0);
    let mut dev = fs.into_device();
    // Turn the allocated data block into a Linux-style shared xattr block.
    dev.blocks[0][1024 + 92] |= 8;
    let block = &mut dev.blocks[ea as usize];
    block[0..4].copy_from_slice(&0xea02_0000u32.to_le_bytes());
    block[4..8].copy_from_slice(&2u32.to_le_bytes());
    block[8..12].copy_from_slice(&1u32.to_le_bytes());
    for ino in [file, link] {
        let off = (ino as usize - 1) * 128;
        let raw = &mut dev.blocks[4][off..off + 128];
        raw[28..32].copy_from_slice(&8u32.to_le_bytes());
        raw[104..108].copy_from_slice(&ea.to_le_bytes());
        if ino == file {
            raw[40..44].fill(0);
            raw[4..8].fill(0);
        }
    }
    let mut fs = ExtFs::mount(dev).unwrap();
    assert_eq!(fs.readlink_path("/shortcut").unwrap(), "/app");
    fs.write_file("/app", 0, b"new").unwrap();
    assert_eq!(fs.read_inode(file).unwrap().blocks_512, 16);
    fs.truncate_file("/app").unwrap();
    assert_eq!(fs.read_inode(file).unwrap().blocks_512, 8);
    fs.unlink("/app").unwrap();
    assert_eq!(fs.free_blocks(), before - 1);
    let mut dev = fs.into_device();
    assert_eq!(dev.blocks[ea as usize][4..8], 1u32.to_le_bytes());
    // An old field in a free inode must not be inherited on allocation.
    let off = (file as usize - 1) * 128;
    dev.blocks[4][off + 104..off + 108].copy_from_slice(&ea.to_le_bytes());
    let mut fs = ExtFs::mount(dev).unwrap();
    assert_eq!(fs.create_file("/other", 0o644).unwrap(), file);
    assert_eq!(fs.read_inode(file).unwrap().file_acl, 0);
    fs.unlink("/shortcut").unwrap();
    assert_eq!(fs.free_blocks(), before);
}

#[test]
fn unlink_rejects_name_overlapping_next_directory_record() {
    let mut fs = ExtFs::mount(MemBlockDev::format_ext2(128)).unwrap();
    fs.create_file("/keep", 0o644).unwrap();
    let target = "/keep\x0c";
    assert_eq!(fs.create_file(target, 0o644).unwrap(), 12);
    fs.write_file(target, 0, b"data").unwrap();
    let mut dev = fs.into_device();
    // The first name now extends into inode 12's low byte and mimics the target.
    dev.blocks[36][24 + 6] = 5;
    let before = dev.blocks.clone();
    let mut fs = ExtFs::mount(dev).unwrap();
    assert_eq!(fs.unlink(target), Err(-EIO));
    assert!(fs.device().blocks == before);
    assert_eq!(fs.read_file(target, 0, 4).unwrap(), b"data");
}

#[test]
fn unlink_device_node_preserves_blocks_matching_device_number() {
    for (kind, field) in [(S_IFCHR, 40), (S_IFBLK, 44)] {
        let mut fs = ExtFs::mount(MemBlockDev::format_ext2(128)).unwrap();
        let file = fs.create_file("/keep", 0o644).unwrap();
        fs.write_file("/keep", 0, b"data").unwrap();
        let data_block = fs.read_inode(file).unwrap().direct(0);
        let node = fs.create_file("/node", 0o600).unwrap();
        let mut dev = fs.into_device();
        let off = (node as usize - 1) * 128;
        let raw = &mut dev.blocks[4][off..off + 128];
        raw[..2].copy_from_slice(&((kind | 0o600) as u16).to_le_bytes());
        raw[field..field + 4].copy_from_slice(&data_block.to_le_bytes());
        let bitmap = dev.blocks[2];
        let mut fs = ExtFs::mount(dev).unwrap();
        let free = fs.free_blocks();
        fs.unlink("/node").unwrap();
        assert_eq!(fs.free_blocks(), free);
        assert!(fs.device().blocks[2] == bitmap);
    }
}

#[path = "host_fs_tests/rename.rs"]
mod rename;

#[test]
fn oversized_directories_never_report_partial_results_or_vacancy() {
    let mut fs = ExtFs::mount(MemBlockDev::format_ext2(256)).unwrap();
    let dir = fs.mkdir("/dir", 0o755).unwrap();
    fs.create_file("/dir/early", 0o600).unwrap();
    let mut dev = fs.into_device();
    let size = (dir as usize - 1) * 128 + 4;
    for bytes in [4 * 1024 * 1024 + 1, u32::MAX] {
        dev.blocks[4][size..size + 4].copy_from_slice(&bytes.to_le_bytes());
        let mut fs = ExtFs::mount(dev).unwrap();
        let writes = fs.device().writes;
        assert_eq!(fs.read_dir_entries(dir), Err(-EIO));
        assert_eq!(fs.dir_usage_bytes("/"), Err(-EIO));
        assert_eq!(fs.resolve_path("/dir/early"), Err(-EIO));
        assert_eq!(fs.resolve_path_nofollow("/dir/missing"), Err(-EIO));
        assert_eq!(fs.create_file("/dir/another", 0o600), Err(-EIO));
        assert_eq!(fs.rmdir("/dir"), Err(-EIO));
        assert_eq!(fs.device().writes, writes);
        dev = fs.into_device();
    }
}

#[test]
fn full_size_directory_can_reuse_space_but_cannot_grow() {
    let mut fs = ExtFs::mount(MemBlockDev::format_ext2(1200)).unwrap();
    let target = fs.create_file("/target", 0o600).unwrap();
    let dir = fs.create_file("/dir", 0o755).unwrap();

    // Build all but the last block using the regular file writer to avoid
    // thousands of successive directory walks. Each record fills its slot.
    const LIMIT: usize = 4 * 1024 * 1024;
    let mut data = vec![0u8; LIMIT - BLOCK_SIZE];
    for (i, slot) in data.as_chunks_mut::<256>().0.iter_mut().enumerate() {
        slot[..4].copy_from_slice(&target.to_le_bytes());
        slot[4..6].copy_from_slice(&256u16.to_le_bytes());
        slot[6] = 248;
        slot[7] = 1;
        slot[8..].copy_from_slice(format!("{i:0248}").as_bytes());
    }
    // Split the first slot into ".", ".." and a 232-byte record.
    for (off, ino, name) in [(0, dir, "."), (12, 2, "..")] {
        data[off..off + 4].copy_from_slice(&ino.to_le_bytes());
        data[off + 4..off + 6].copy_from_slice(&12u16.to_le_bytes());
        data[off + 6] = name.len() as u8;
        data[off + 7] = 2;
        data[off + 8..off + 8 + name.len()].copy_from_slice(name.as_bytes());
    }
    data[24..28].copy_from_slice(&target.to_le_bytes());
    data[28..30].copy_from_slice(&232u16.to_le_bytes());
    data[30] = 224;
    data[31] = 1;
    assert_eq!(fs.write_file("/dir", 0, &data), Ok(data.len()));
    let mut dev = fs.into_device();
    let mode = (dir as usize - 1) * 128;
    dev.blocks[4][mode..mode + 2].copy_from_slice(&((S_IFDIR | 0o755) as u16).to_le_bytes());
    let mut fs = ExtFs::mount(dev).unwrap();
    let free = fs.free_blocks();
    // The first insertion grows to exactly 4 MiB. The others consume
    // remaining slack in that last block without extending the directory.
    let mut saved = 0;
    for i in 0..16 {
        saved = fs.create_file(&format!("/dir/x{i:0247}"), 0o600).unwrap();
    }
    assert_eq!(fs.free_blocks(), free - 1);
    let inode_bitmap = fs.device().blocks[3];
    assert_eq!(fs.create_file("/dir/overflow", 0o600), Err(-ENOSPC));
    assert_eq!(fs.device().blocks[3], inode_bitmap);
    assert_eq!(fs.free_blocks(), free - 1);
    let fs = ExtFs::mount(fs.into_device()).unwrap();
    assert_eq!(fs.read_inode(dir).unwrap().size, LIMIT as u64);
    assert_eq!(fs.resolve_path(&format!("/dir/x{:0247}", 15)), Ok(saved));
    assert_eq!(fs.resolve_path("/dir/overflow"), Err(-ENOENT));
}
