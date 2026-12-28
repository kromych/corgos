use super::*;
use std::cell::Cell;

/// Fail exactly one read or tear one write, including reads after a logical unlink.
struct FaultDisk {
    dev: MemBlockDev,
    at: Cell<usize>,
    calls: Cell<usize>,
}

impl FaultDisk {
    fn step(&self) -> bool {
        let next = self.calls.get() + 1;
        self.calls.set(next);
        next == self.at.get()
    }
}

impl BlockDevice for FaultDisk {
    fn block_count(&self) -> u64 {
        self.dev.block_count()
    }
    fn read_block(&self, block: u32, out: &mut [u8; BLOCK_SIZE]) -> Result<(), i32> {
        if self.step() {
            return Err(-EIO);
        }
        self.dev.read_block(block, out)
    }
    fn write_block(&mut self, block: u32, data: &[u8; BLOCK_SIZE]) -> Result<(), i32> {
        if self.step() {
            self.dev.blocks[block as usize][..512].copy_from_slice(&data[..512]);
            return Err(-EIO);
        }
        self.dev.write_block(block, data)
    }
}

fn exercise_failures(old: &str, new: &str, directory: bool) {
    let dev = FaultDisk {
        dev: MemBlockDev::format_ext2(128),
        at: Cell::new(0),
        calls: Cell::new(0),
    };
    let mut fs = ExtFs::mount(dev).unwrap();
    fs.mkdir("/refs", 0o700).unwrap();
    if directory {
        fs.mkdir(old, 0o700).unwrap();
        fs.mkdir(new, 0o700).unwrap();
    } else {
        fs.create_file(old, 0o600).unwrap();
        fs.write_file(old, 0, b"next").unwrap();
        fs.create_file(new, 0o600).unwrap();
        fs.write_file(new, 0, b"previous").unwrap();
    }
    let before = fs.device().dev.blocks.clone();
    let free = fs.free_blocks();
    let source = fs.resolve_path(old).unwrap();
    for fault in 1..512 {
        fs.device().at.set(fault);
        fs.device().calls.set(0);
        let result = fs.rename(old, new);
        let calls = fs.device().calls.get();
        fs.device().at.set(0);
        if calls < fault {
            result.unwrap();
            let fs = ExtFs::mount(fs.into_device()).unwrap();
            assert_eq!(fs.resolve_path(old), Err(-ENOENT));
            assert_eq!(fs.resolve_path(new), Ok(source));
            if directory {
                assert_eq!(fs.resolve_path("/refs/main/.."), fs.resolve_path("/refs"));
                assert_eq!(fs.stat_path("/refs").unwrap().st_nlink, 3);
                assert_eq!(fs.stat_path("/").unwrap().st_nlink, 3);
            } else {
                assert_eq!(fs.read_file(new, 0, 64).unwrap(), b"next");
            }
            assert_eq!(fs.free_blocks(), free + 1);
            return;
        }
        assert_eq!(result, Err(-EIO), "ignored I/O failure #{fault}");
        assert!(
            fs.device().dev.blocks == before,
            "modified disk at failure #{fault}"
        );
        assert_eq!(fs.free_blocks(), free);
        assert_eq!(fs.resolve_path(old), Ok(source));
        assert_ne!(fs.resolve_path(new).unwrap(), source);
    }
    panic!("rename exceeded the expected I/O bound");
}

#[test]
fn ref_replacement_recovers_from_each_io_failure() {
    exercise_failures("/refs/main.lock", "/refs/main", false);
}

#[test]
fn directory_replacement_recovers_from_each_io_failure() {
    exercise_failures("/incoming", "/refs/main", true);
}

#[test]
fn validate_paths_before_mutation() {
    let mut fs = ExtFs::mount(MemBlockDev::format_ext2(128)).unwrap();
    fs.mkdir("/a", 0o700).unwrap();
    fs.mkdir("/a/sub", 0o700).unwrap();
    fs.create_symlink("/alias", "/a/sub").unwrap();
    fs.create_file("/a/ref", 0o600).unwrap();
    fs.create_hard_link("/a/ref", "/a/link").unwrap();
    let before = fs.device().blocks.clone();
    assert_eq!(fs.rename("/absent", "/absent"), Err(-ENOENT));
    assert_eq!(fs.rename("/a", "/a/sub/new"), Err(-EINVAL));
    assert_eq!(fs.rename("/a", "/alias/new"), Err(-EINVAL));
    assert_eq!(fs.rename("/a/ref", "/a/.."), Err(-EINVAL));
    assert_eq!(fs.rename("/a/.", "/b"), Err(-EINVAL));
    assert_eq!(
        fs.rename("/a/ref", &format!("/{}", "x".repeat(256))),
        Err(-ENAMETOOLONG)
    );
    assert_eq!(fs.rename("/a/ref", "/a/link"), Ok(()));
    assert!(fs.device().blocks == before);
}

#[test]
fn failed_cached_publication_restores_the_disk_before_returning() {
    use corgos_fs::CachedBlockDev;
    use std::{cell::RefCell, rc::Rc};

    #[derive(Clone)]
    struct Shared(Rc<RefCell<FaultDisk>>);
    impl BlockDevice for Shared {
        fn block_count(&self) -> u64 {
            self.0.borrow().block_count()
        }
        fn read_block(&self, block: u32, out: &mut [u8; BLOCK_SIZE]) -> Result<(), i32> {
            self.0.borrow().dev.read_block(block, out)
        }
        fn write_block(&mut self, block: u32, data: &[u8; BLOCK_SIZE]) -> Result<(), i32> {
            self.0.borrow_mut().write_block(block, data)
        }
    }

    let disk = Shared(Rc::new(RefCell::new(FaultDisk {
        dev: MemBlockDev::format_ext2(128),
        calls: Cell::new(0),
        at: Cell::new(0),
    })));
    let mut fs = ExtFs::mount(CachedBlockDev::new(disk.clone(), 16)).unwrap();
    for (path, value) in [("/main", b"old"), ("/main.lock", b"new")] {
        fs.create_file(path, 0o600).unwrap();
        fs.write_file(path, 0, value).unwrap();
    }
    fs.device().flush_all().unwrap();
    let before = disk.0.borrow().dev.blocks.clone();
    let free = fs.free_blocks();
    for at in 1..32 {
        disk.0.borrow().calls.set(0);
        disk.0.borrow().at.set(at);
        let result = fs.rename("/main.lock", "/main");
        disk.0.borrow().at.set(0);
        assert!(!fs.device().has_dirty());
        if result.is_ok() {
            assert!(at > 2 && disk.0.borrow().calls.get() < at);
            let fresh = ExtFs::mount(disk).unwrap();
            assert_eq!(fresh.read_file("/main", 0, 8).unwrap(), b"new");
            assert_eq!(fresh.resolve_path("/main.lock"), Err(-ENOENT));
            assert_eq!(fresh.free_blocks(), free + 1);
            return;
        }
        assert_eq!(result, Err(-EIO));
        assert!(disk.0.borrow().dev.blocks == before, "torn write {at}");
        assert_eq!(fs.read_file("/main", 0, 8).unwrap(), b"old");
        assert_eq!(fs.read_file("/main.lock", 0, 8).unwrap(), b"new");
        // Drive every cache slot through eviction, flush, then mount the
        // underlying disk independently of the still-live cache.
        for block in 60..100 {
            fs.device().read_block(block, &mut [0; BLOCK_SIZE]).unwrap();
        }
        fs.device().flush_all().unwrap();
        let fresh = ExtFs::mount(disk.clone()).unwrap();
        assert_eq!(fresh.read_file("/main", 0, 8).unwrap(), b"old");
        assert_eq!(fresh.read_file("/main.lock", 0, 8).unwrap(), b"new");
        assert_eq!(fresh.free_blocks(), free);
        assert!(disk.0.borrow().dev.blocks == before);
    }
    panic!("cached rename exceeded expected I/O bound");
}

#[test]
fn replacement_never_discards_an_unlisted_byte_name() {
    let mut fs = ExtFs::mount(MemBlockDev::format_ext2(128)).unwrap();
    fs.mkdir("/source", 0o700).unwrap();
    fs.mkdir("/target", 0o700).unwrap();
    fs.create_file("/target/uniquechild", 0o600).unwrap();
    let block = fs
        .read_inode(fs.resolve_path("/target").unwrap())
        .unwrap()
        .direct(0);
    let mut disk = fs.into_device();
    let dir = &mut disk.blocks[block as usize];
    let at = dir.windows(11).position(|s| s == b"uniquechild").unwrap();
    dir[at] = 0xff;
    let before = disk.blocks.clone();
    let mut fs = ExtFs::mount(disk).unwrap();
    assert_eq!(fs.rmdir("/target"), Err(-ENOTEMPTY));
    assert_eq!(fs.rename("/source", "/target"), Err(-ENOTEMPTY));
    assert!(fs.device().blocks == before);
}

#[test]
fn replacing_the_sources_parent_checks_emptiness_before_unlink() {
    let mut fs = ExtFs::mount(MemBlockDev::format_ext2(128)).unwrap();
    fs.mkdir("/parent", 0o700).unwrap();
    fs.mkdir("/parent/child", 0o700).unwrap();
    let before = fs.device().blocks.clone();
    assert_eq!(fs.rename("/parent/child", "/parent"), Err(-ENOTEMPTY));
    assert!(fs.device().blocks == before);
}

#[test]
fn replacing_through_the_source_symlink_uses_the_original_parent() {
    let mut fs = ExtFs::mount(MemBlockDev::format_ext2(128)).unwrap();
    fs.mkdir("/dir", 0o700).unwrap();
    fs.create_file("/dir/live", 0o600).unwrap();
    let link = fs.create_symlink("/alias", "/dir").unwrap();
    fs.rename("/alias", "/alias/live").unwrap();
    let fs = ExtFs::mount(fs.into_device()).unwrap();
    assert_eq!(fs.resolve_path_nofollow("/alias"), Err(-ENOENT));
    assert_eq!(fs.resolve_path_nofollow("/dir/live"), Ok(link));
    assert_eq!(fs.readlink_path("/dir/live").unwrap(), "/dir");
}

#[test]
fn replacement_preserves_other_links_to_both_files() {
    let mut fs = ExtFs::mount(MemBlockDev::format_ext2(128)).unwrap();
    for (file, alias) in [("/old", "/previous"), ("/new", "/next")] {
        fs.create_file(file, 0o600).unwrap();
        fs.write_file(file, 0, file.as_bytes()).unwrap();
        fs.create_hard_link(file, alias).unwrap();
    }
    let free = fs.free_blocks();
    fs.rename("/new", "/old").unwrap();
    let fs = ExtFs::mount(fs.into_device()).unwrap();
    assert_eq!(fs.free_blocks(), free);
    assert_eq!(fs.resolve_path("/new"), Err(-ENOENT));
    assert_eq!(fs.resolve_path("/old"), fs.resolve_path("/next"));
    assert_eq!(fs.stat_path("/old").unwrap().st_nlink, 2);
    assert_eq!(fs.read_file("/old", 0, 10).unwrap(), b"/new");
    assert_eq!(fs.stat_path("/previous").unwrap().st_nlink, 1);
    assert_eq!(fs.read_file("/previous", 0, 10).unwrap(), b"/old");
}

#[test]
fn replacement_rollback_commits_metadata_before_restoring_the_old_name() {
    use corgos_fs::CachedBlockDev;
    use std::{cell::{Cell, RefCell}, rc::Rc};

    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Fault {
        Preflush,
        SwitchFlush,
        Reclaim,
        ReclaimAndUndoFlush,
    }

    struct VolatileDisk {
        current: MemBlockDev,
        stable: Rc<RefCell<Vec<[u8; BLOCK_SIZE]>>>,
        armed: Rc<Cell<bool>>,
        fault: Fault,
        barriers: usize,
        torn: bool,
    }

    impl BlockDevice for VolatileDisk {
        fn block_count(&self) -> u64 {
            self.current.block_count()
        }

        fn read_block(&self, block: u32, out: &mut [u8; BLOCK_SIZE]) -> Result<(), i32> {
            self.current.read_block(block, out)
        }

        fn write_block(&mut self, block: u32, data: &[u8; BLOCK_SIZE]) -> Result<(), i32> {
            // The directory must still point to the new file until the
            // undo of the old inode is durable, even on a sorted writeback.
            if self.torn && block == 36 {
                assert_eq!(self.fault, Fault::Reclaim);
                assert_eq!(self.stable.borrow()[4], self.current.blocks[4]);
            }
            self.current.write_block(block, data)?;
            // Allow the retired destination inode to reach media before
            // the metadata write reports an error. Inode table starts at 4.
            if self.barriers == 2 && block == 4 && !self.torn
                && matches!(self.fault, Fault::Reclaim | Fault::ReclaimAndUndoFlush)
            {
                self.torn = true;
                self.stable.borrow_mut().clone_from(&self.current.blocks);
                return Err(-EIO);
            }
            Ok(())
        }

        fn flush(&mut self) -> Result<(), i32> {
            if !self.armed.get() {
                self.stable.borrow_mut().clone_from(&self.current.blocks);
                return Ok(());
            }
            self.barriers += 1;
            if self.fault == Fault::ReclaimAndUndoFlush && self.barriers == 3 {
                return Err(-EIO);
            }
            // A failed acknowledgement need not mean the media stayed unchanged.
            self.stable.borrow_mut().clone_from(&self.current.blocks);
            match (self.fault, self.barriers) {
                (Fault::Preflush, 1) | (Fault::SwitchFlush, 2) => Err(-EIO),
                _ => Ok(()),
            }
        }
    }

    for fault in [Fault::Preflush, Fault::SwitchFlush, Fault::Reclaim, Fault::ReclaimAndUndoFlush] {
        let stable = Rc::new(RefCell::new(Vec::new()));
        let armed = Rc::new(Cell::new(false));
        let disk = VolatileDisk {
            armed: armed.clone(),
            current: MemBlockDev::format_ext2(128),
            stable: stable.clone(),
            fault,
            barriers: 0,
            torn: false,
        };
        let mut fs = ExtFs::mount(CachedBlockDev::new(disk, 16)).unwrap();
        for (name, bytes) in [("/live", b"old"), ("/staged", b"new")] {
            fs.create_file(name, 0o600).unwrap();
            fs.write_file(name, 0, bytes).unwrap();
        }
        // Only count barriers issued by rename. New allocations also flush.
        armed.set(true);
        let free = fs.free_blocks();
        assert_eq!(fs.rename("/staged", "/live"), Err(-EIO), "{fault:?}");
        // Cut power immediately. Never flush the cache or the volatile device again.
        drop(fs);
        let mut disk = MemBlockDev::format_ext2(128);
        disk.blocks = stable.take();
        let fs = ExtFs::mount(disk).unwrap();
        if fault == Fault::ReclaimAndUndoFlush {
            // Do not resurrect the old name pointing at a retired inode.
            assert_eq!(fs.read_file("/live", 0, 8).unwrap(), b"new");
        } else {
            assert_eq!(fs.read_file("/live", 0, 8).unwrap(), b"old", "{fault:?}");
            assert_eq!(fs.read_file("/staged", 0, 8).unwrap(), b"new");
            assert_eq!(fs.stat_path("/live").unwrap().st_nlink, 1);
            assert_eq!(fs.stat_path("/staged").unwrap().st_nlink, 1);
            assert_eq!(fs.free_blocks(), free);
        }
    }
}
