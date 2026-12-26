//! Round 1 adversarial filesystem and storage fuzz tests (`ext4`, `ntfs`, `fat32`, `iso9660`).

use corgos_fs::ext4::{ExtFs, BLOCK_SIZE, EXT_MAGIC};
use corgos_fs::fat32::{Fat32Bpb, Fat32Fs};
use corgos_fs::iso9660;
use corgos_fs::ntfs::{parse_data_runs, NtfsBpb, NtfsFs};
use corgos_fs::BlockDevice;

struct MemDisk(Vec<[u8; BLOCK_SIZE]>);
impl MemDisk {
    fn new(blocks: usize) -> Self {
        Self(vec![[0u8; BLOCK_SIZE]; blocks])
    }
}
impl BlockDevice for MemDisk {
    fn block_count(&self) -> u64 {
        self.0.len() as u64
    }
    fn read_block(&self, blk_num: u32, dst: &mut [u8; BLOCK_SIZE]) -> Result<(), i32> {
        let b = self.0.get(blk_num as usize).ok_or(-5)?;
        dst.copy_from_slice(b);
        Ok(())
    }
    fn write_block(&mut self, blk_num: u32, src: &[u8; BLOCK_SIZE]) -> Result<(), i32> {
        let b = self.0.get_mut(blk_num as usize).ok_or(-5)?;
        b.copy_from_slice(src);
        Ok(())
    }
}

struct XorShift64(u64);
impl XorShift64 {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn fill(&mut self, buf: &mut [u8]) {
        for b in buf.iter_mut() {
            *b = (self.next_u64() & 0xFF) as u8;
        }
    }
}

#[test]
fn test_ext4_rejects_hostile_superblock_overflows_and_oom_bombs() {
    // 1. Shift overflow (`s_log_block_size = 64` and `u32::MAX`).
    for bad_log_bs in [0u32, 1, 3, 31, 64, u32::MAX] {
        let mut disk = MemDisk::new(64);
        let mut blk0 = [0u8; BLOCK_SIZE];
        blk0[1024 + 56..1024 + 58].copy_from_slice(&EXT_MAGIC.to_le_bytes());
        blk0[1024 + 24..1024 + 28].copy_from_slice(&bad_log_bs.to_le_bytes());
        disk.write_block(0, &blk0).unwrap();
        assert!(ExtFs::mount(disk).is_err(), "log_bs={bad_log_bs} must be rejected");
    }

    // 2. OOM bomb: `blocks_count = u32::MAX`, `blocks_per_group = 1` -> 4B groups.
    {
        let mut disk = MemDisk::new(64);
        let mut blk0 = [0u8; BLOCK_SIZE];
        let sb = &mut blk0[1024..2048];
        sb[56..58].copy_from_slice(&EXT_MAGIC.to_le_bytes());
        sb[24..28].copy_from_slice(&2u32.to_le_bytes()); // 4 KiB
        sb[0..4].copy_from_slice(&64u32.to_le_bytes());
        sb[4..8].copy_from_slice(&u32::MAX.to_le_bytes());
        sb[32..36].copy_from_slice(&1u32.to_le_bytes());
        sb[40..44].copy_from_slice(&64u32.to_le_bytes());
        disk.write_block(0, &blk0).unwrap();
        assert!(ExtFs::mount(disk).is_err(), "4B group OOM bomb must be rejected");
    }

    // 3. Corrupt odd `inode_size = 4095` and `desc_size = 4095`.
    {
        let mut disk = MemDisk::new(64);
        let mut blk0 = [0u8; BLOCK_SIZE];
        let sb = &mut blk0[1024..2048];
        sb[56..58].copy_from_slice(&EXT_MAGIC.to_le_bytes());
        sb[24..28].copy_from_slice(&2u32.to_le_bytes());
        sb[0..4].copy_from_slice(&64u32.to_le_bytes());
        sb[4..8].copy_from_slice(&64u32.to_le_bytes());
        sb[32..36].copy_from_slice(&64u32.to_le_bytes());
        sb[40..44].copy_from_slice(&64u32.to_le_bytes());
        sb[76..80].copy_from_slice(&1u32.to_le_bytes()); // rev 1
        sb[88..90].copy_from_slice(&4095u16.to_le_bytes());
        disk.write_block(0, &blk0).unwrap();
        assert!(ExtFs::mount(disk).is_err(), "misaligned inode_size must be rejected");
    }
}

#[test]
fn test_ntfs_fuzz_bpb_data_runs_and_hostile_index_offsets() {
    let mut rng = XorShift64(0xAA55_7777_0001_0003);
    for _ in 0..500 {
        let mut sec = [0u8; 512];
        rng.fill(&mut sec);
        if rng.next_u64() % 3 == 0 {
            sec[3..11].copy_from_slice(b"NTFS    ");
        }
        let _ = NtfsBpb::parse(&sec);
        let _ = parse_data_runs(&sec, 0);
    }

    // Extreme data run length (`0x7FFF_FFFF_FFFF_FFFF`) must not panic with multiplication overflow.
    let mut big_run = [0u8; 16];
    big_run[0] = 0x18; // 8-byte cluster count, 1-byte LCN delta
    big_run[1..9].copy_from_slice(&0x7FFF_FFFF_FFFF_FFFFu64.to_le_bytes());
    big_run[9] = 1;
    let runs = parse_data_runs(&big_run, 0);
    assert_eq!(runs.len(), 1);

    // Random disk passed to NtfsFs::mount must return an error without panicking.
    let mut disk = MemDisk::new(32);
    let mut blk = [0u8; BLOCK_SIZE];
    rng.fill(&mut blk);
    disk.write_block(0, &blk).unwrap();
    assert!(NtfsFs::mount(disk).is_err());
}

#[test]
fn test_fat32_and_iso9660_fuzz_500_hostile_images() {
    let mut rng = XorShift64(0xF00D_1509_6600_0004);
    for _ in 0..500 {
        let mut sec = [0u8; 512];
        rng.fill(&mut sec);
        sec[510] = 0x55;
        sec[511] = 0xAA;
        let _ = Fat32Bpb::parse(&sec);
    }
    let disk = MemDisk::new(32);
    assert!(Fat32Fs::mount(disk).is_err());

    // Fuzz ISO 9660 volume + dir parser on random buffers.
    let mut iso = vec![0u8; 20 * 2048];
    rng.fill(&mut iso);
    iso[16 * 2048] = 1;
    iso[16 * 2048 + 1..16 * 2048 + 6].copy_from_slice(b"CD001");
    if let Ok(info) = iso9660::parse_volume(&iso) {
        let _ = iso9660::read_dir_entries(&iso, info.root_lba, info.root_size.min(8192));
    }
}

#[test]
fn test_round2_ext4_unlink_dir_and_rename_overwrite_nonempty_rejected() {
    use corgos_abi::posix::{EISDIR, ENOTDIR, ENOTEMPTY};
    use corgos_fs::mkfs::format_ext2;

    let mut disk = MemDisk::new(256);
    format_ext2(&mut disk, "SEC", 1_798_010_000).unwrap();
    let mut fs = ExtFs::mount(disk).unwrap();

    fs.mkdir("/dir", 0o755).unwrap();
    fs.create_file("/dir/keep.txt", 0o644).unwrap();
    fs.write_file("/dir/keep.txt", 0, b"important").unwrap();
    fs.create_file("/file.txt", 0o644).unwrap();
    fs.mkdir("/dir2", 0o755).unwrap();

    // `unlink` on a directory must fail with `-EISDIR` (prevents orphaning child blocks).
    assert_eq!(fs.unlink("/dir"), Err(-EISDIR));
    // Renaming a file over a directory must fail with `-EISDIR`.
    assert_eq!(fs.rename("/file.txt", "/dir"), Err(-EISDIR));
    // Renaming a directory over a file must fail with `-ENOTDIR`.
    assert_eq!(fs.rename("/dir2", "/file.txt"), Err(-ENOTDIR));
    // Renaming a directory over a non-empty directory must fail with `-ENOTEMPTY`.
    assert_eq!(fs.rename("/dir2", "/dir"), Err(-ENOTEMPTY));
    // Verify `/dir/keep.txt` survived intact.
    assert_eq!(fs.read_file("/dir/keep.txt", 0, 9).unwrap(), b"important");
}

#[test]
fn test_hfsplus_apfs_hpfs_fuzz_500_hostile_images() {
    use corgos_fs::apfs::ApfsContainerHeader;
    use corgos_fs::hfsplus::HfsPlusHeader;
    use corgos_fs::hpfs::HpfsSuperblock;
    use corgos_fs::{ApfsFs, HfsPlusFs, HpfsFs};

    let mut rng = XorShift64(0xA9F5_482B_F995_0007);
    for _ in 0..500 {
        let mut sec = [0u8; 512];
        rng.fill(&mut sec);
        // Inject HFS+, HFSX, and HPFS signatures to exercise validation & bounds paths.
        sec[0..2].copy_from_slice(&0x482Bu16.to_be_bytes());
        sec[2..4].copy_from_slice(&4u16.to_be_bytes());
        let _ = HfsPlusHeader::parse(&sec);
        sec[0..4].copy_from_slice(&0xF995_E849u32.to_le_bytes());
        sec[4..8].copy_from_slice(&0xFA53_E9C5u32.to_le_bytes());
        let _ = HpfsSuperblock::parse(&sec);

        let mut blk = [0u8; BLOCK_SIZE];
        rng.fill(&mut blk);
        blk[32..36].copy_from_slice(b"NXSB");
        let _ = ApfsContainerHeader::parse(&blk);
    }

    // Random disk images must never panic on mount or traversal.
    let mut disk = MemDisk::new(32);
    for b in &mut disk.0 {
        rng.fill(b);
    }
    assert!(HfsPlusFs::mount(MemDisk(disk.0.clone())).is_err());
    assert!(ApfsFs::mount(MemDisk(disk.0.clone())).is_err());
    assert!(HpfsFs::mount(disk).is_err());
}
