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
