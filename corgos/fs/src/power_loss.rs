//! Deterministic power cuts on sparse memory-only media. Replay the actual
//! device writes below the cache, dropping all volatile state on every reopen.
//! Assume sectors are atomic. Cover issue order and alternate block order
//! within each flush, preserving the order of writes to the same block.

use super::{trace_disk::Disk, *};
use std::rc::Rc;

impl Disk {
    pub(crate) fn replay(&self, label: &str, run: impl FnOnce(Self), mut reopen: impl FnMut(Self)) {
        self.events.borrow_mut().clear();
        run(self.clone());
        let mut events = self.events.take();
        assert!(
            matches!(events.last(), Some(None)),
            "{label}: missing final flush"
        );
        let mut cuts = 0;
        for reverse in [false, true] {
            let mut media = self.clone();
            reopen(media.clone());
            cuts += 1;
            for batch in events.split_mut(Option::is_none) {
                if batch.is_empty() {
                    continue;
                }
                if reverse {
                    batch.sort_by_key(|e| core::cmp::Reverse(e.as_ref().unwrap().0));
                }
                for (b, page) in batch.iter().flatten() {
                    for sec in (0..BLOCK_SIZE).step_by(512) {
                        let at = media
                            .blocks
                            .entry(*b)
                            .or_insert_with(|| Rc::new([0; BLOCK_SIZE]));
                        Rc::make_mut(at)[sec..sec + 512].copy_from_slice(&page[sec..sec + 512]);
                        reopen(media.clone());
                        cuts += 1;
                    }
                }
                // Losing every unflushed write returns to the preceding
                // barrier, which is also the starting state of the next batch.
                reopen(media.clone());
                cuts += 1;
            }
        }
        assert!(self.events.borrow().is_empty(), "reopen modified the disk");
        println!("{label}: {cuts} cuts (issue order + descending block order)");
    }
}

const OLD: &[u8] = b"old executable";
const NEW: &[u8] = &[0x9c; BLOCK_SIZE + 13];

fn ext_fixture() -> Disk {
    let mut disk = Disk::new(512);
    mkfs::format_ext2(&mut disk, "ROOT", 1_798_010_000).unwrap();
    let mut fs = ExtFs::mount(disk).unwrap();
    fs.mkdir("/etc", 0o755).unwrap();
    fs.mkdir("/bin", 0o755).unwrap();
    for (name, bytes) in [("/etc/rc.sh", OLD), ("/bin/sh", OLD), ("/bin/staged", NEW)] {
        fs.create_file(name, 0o755).unwrap();
        fs.write_file(name, 0, bytes).unwrap();
    }
    assert_eq!(fs.check_root().status(), "clean");
    fs.into_device()
}

#[test]
fn ext2_rename_reopens_old_new_or_fenced() {
    let base = ext_fixture();
    let mut counts = [0; 4];
    base.replay(
        "ext2 rename",
        |disk| {
            let mut fs = ExtFs::mount(CachedBlockDev::new(disk, 16)).unwrap();
            fs.rename("/bin/staged", "/bin/sh").unwrap();
            fs.device().flush_all().unwrap();
        },
        |disk| {
            let mut fs = ExtFs::mount(CachedBlockDev::new(disk, 16)).unwrap();
            let r = fs.check_and_protect_root(None);
            assert_eq!(fs.read_file("/etc/rc.sh", 0, 32).unwrap(), OLD);
            let live = fs.read_file("/bin/sh", 0, NEW.len() + 1);
            let staged = fs.read_file("/bin/staged", 0, NEW.len() + 1);
            if fs.device().is_read_only() {
                assert!(r.errors > 0);
                assert_eq!(
                    fs.write_file("/etc/rc.sh", 0, NEW),
                    Err(-corgos_abi::posix::EROFS)
                );
                assert!(fs.check_volume().errors > 0);
                if live.as_deref() == Ok(OLD) {
                    assert_eq!(staged.unwrap(), NEW);
                    counts[2] += 1;
                } else {
                    assert_eq!(live.as_deref(), Ok(NEW));
                    counts[3] += 1;
                }
            } else {
                assert_eq!(r.status(), "clean", "{}", r.details);
                let live = live.unwrap();
                if live == OLD {
                    assert_eq!(staged.unwrap(), NEW);
                    counts[0] += 1;
                } else {
                    assert_eq!(live, NEW);
                    assert_eq!(staged, Err(-corgos_abi::posix::ENOENT));
                    counts[1] += 1;
                }
            }
        },
    );
    println!("ext2 rename old/new/fenced-old/fenced-new {counts:?}");
    assert!(counts[0] > 0 && counts[1] > 0);
}

#[test]
fn ext2_replacement_across_directory_sectors_and_blocks() {
    use corgos_abi::posix::{ENOENT, EROFS};

    const SRC: &str = "/split/incoming";
    const DST: &str = "/split/previous";
    for separate_blocks in [false, true] {
        for source_first in [false, true] {
            let mut fs = ExtFs::mount(ext_fixture()).unwrap();
            let dir = fs.mkdir("/split", 0o755).unwrap();
            let (first, last) = if source_first { (SRC, DST) } else { (DST, SRC) };
            let first_ino = fs.create_file(first, 0o755).unwrap();
            // Dot entries and the first name occupy 40 bytes. With sixteen
            // 248-byte entries and one 88-byte entry this fills exactly 4 KiB.
            // With two, the final entry and its predecessor are in sector two.
            let n = if separate_blocks { 16 } else { 2 };
            let mut neighbors: Vec<_> = (0..n).map(|i| format!("/split/{i:0240}")).collect();
            neighbors.push(format!("/split/{n:080}"));
            for path in &neighbors {
                fs.create_file(path, 0o644).unwrap();
                fs.write_file(path, 0, path.as_bytes()).unwrap();
            }
            let last_ino = fs.create_file(last, 0o755).unwrap();
            fs.write_file(DST, 0, OLD).unwrap();
            fs.write_file(SRC, 0, NEW).unwrap();
            assert_eq!(fs.check_root().status(), "clean");
            let inode = fs.read_inode(dir).unwrap();
            let base = fs.into_device();
            // Check actual layout so allocator changes cannot collapse the test.
            let entry = |block, off: usize| {
                let page = &base.blocks[&inode.direct(block)];
                u32::from_le_bytes(page[off..off + 4].try_into().unwrap())
            };
            assert_eq!(entry(0, 24), first_ino);
            if separate_blocks {
                assert_ne!(inode.direct(0), inode.direct(1));
                assert_eq!(entry(1, 0), last_ino);
            } else {
                assert_eq!(entry(0, 624), last_ino);
            }

            let unit = if separate_blocks { "blocks" } else { "sectors" };
            let label = format!("ext2 rename across {unit}, {first} first");
            let mut counts = [0; 4];
            base.replay(
                &label,
                |disk| {
                    let mut fs = ExtFs::mount(CachedBlockDev::new(disk, 16)).unwrap();
                    fs.rename(SRC, DST).unwrap();
                    fs.device().flush_all().unwrap();
                    assert_eq!(fs.read_file(DST, 0, NEW.len() + 1).unwrap(), NEW);
                    assert_eq!(fs.resolve_path(SRC), Err(-ENOENT));
                },
                |disk| {
                    let mut fs = ExtFs::mount(CachedBlockDev::new(disk, 16)).unwrap();
                    let report = fs.check_and_protect_root(None);
                    let fenced = fs.device().is_read_only();
                    let live = fs.read_file(DST, 0, NEW.len() + 1).unwrap();
                    assert!(
                        live == OLD || live == NEW,
                        "{label}: incomplete destination"
                    );
                    let staged = match fs.read_file(SRC, 0, NEW.len() + 1) {
                        Ok(bytes) => {
                            assert_eq!(bytes, NEW);
                            true
                        }
                        Err(e) => {
                            assert_eq!(e, -ENOENT);
                            false
                        }
                    };
                    if fenced {
                        assert!(report.errors > 0);
                        assert_eq!(fs.write_file(DST, 0, OLD), Err(-EROFS));
                    } else {
                        assert_eq!(report.status(), "clean", "{label}: {}", report.details);
                        assert_eq!(staged, live == OLD, "{label}: inconsistent writable names");
                    }
                    for path in &neighbors {
                        assert_eq!(
                            fs.read_file(path, 0, path.len() + 1).unwrap(),
                            path.as_bytes()
                        );
                    }
                    for (path, bytes) in
                        [("/etc/rc.sh", OLD), ("/bin/sh", OLD), ("/bin/staged", NEW)]
                    {
                        assert_eq!(fs.read_file(path, 0, bytes.len() + 1).unwrap(), bytes);
                    }
                    counts[2 * usize::from(fenced) + usize::from(live == NEW)] += 1;
                },
            );
            println!("{label} old/new/fenced-old/fenced-new {counts:?}");
            assert!(counts[0] > 0 && counts[1] > 0);
        }
    }
}

#[test]
fn ext2_reformat_never_mounts_partial_metadata() {
    let base = ext_fixture();
    let mut counts = [0; 3];
    base.replay(
        "ext2 reformat",
        |mut disk| {
            mkfs::format_ext2(&mut disk, "EMPTY", 1_798_010_001).unwrap();
        },
        |disk| {
            let Ok(fs) = ExtFs::mount(CachedBlockDev::new(disk, 16)) else {
                counts[2] += 1;
                return;
            };
            let r = fs.check_volume();
            assert_eq!(r.status(), "clean", "{}", r.details);
            if fs.stat_path("/etc").is_ok() {
                assert_eq!(fs.read_file("/etc/rc.sh", 0, 32).unwrap(), OLD);
                counts[0] += 1;
            } else {
                assert_eq!(fs.read_dir_entries(2).unwrap().len(), 2);
                counts[1] += 1;
            }
        },
    );
    println!("ext2 reformat old/new/refused {counts:?}");
    assert!(counts.iter().all(|&n| n > 0));
}

#[test]
fn ext2_corrupt_metadata_never_admits_writes() {
    let base = ext_fixture();
    let fs = ExtFs::mount(base.clone()).unwrap();
    let root_dir = fs.read_inode(2).unwrap().direct(0);
    let mut counts = [0; 2];
    // One group of 512 blocks and 128 inodes. Walk every bit of both
    // allocation maps, the two free counters, and selected structural fields.
    for (b, range) in [
        (0, 1024 + 56..1024 + 58), // magic
        (0, 1024 + 12..1024 + 20),
        (1, 0..16), // bitmap/table pointers and group counters
        (2, 0..64),
        (3, 0..16),
        (4, 128 + 26..128 + 28), // root links
        (4, 128 + 40..128 + 44), // root first data block
        (root_dir, 0..6),        // dot inode and record length
    ] {
        for off in range {
            for bit in 0..8 {
                let mut damaged = base.clone();
                Rc::make_mut(damaged.blocks.get_mut(&b).unwrap())[off] ^= 1 << bit;
                let Ok(fs) = ExtFs::mount(CachedBlockDev::new(damaged, 16)) else {
                    counts[0] += 1;
                    continue;
                };
                let r = fs.check_and_protect_root(None);
                assert!(
                    fs.device().is_read_only(),
                    "block {b} offset {off} bit {bit}: {}",
                    r.details
                );
                assert!(r.errors > 0 && fs.check_volume().errors > 0);
                assert_eq!(
                    fs.into_device().write_block(0, &[0; BLOCK_SIZE]),
                    Err(-corgos_abi::posix::EROFS)
                );
                counts[1] += 1;
            }
        }
    }
    println!("ext2 single-bit damage refused/fenced {counts:?}");
}

#[test]
fn ext2_reuse_separates_file_lifetimes() {
    const FREED: &str = "/retiring";
    const NEXT: &str = "/new-owner";
    const PRIOR: &[u8] = b"previous file";
    const LATER: &[u8] = b"separate data";
    for truncate in [false, true] {
        for sync in [false, true] {
            let mut fs = ExtFs::mount(ext_fixture()).unwrap();
            let old_ino = fs.create_file_owned(FREED, 0o600, 41, 41).unwrap();
            fs.write_file(FREED, 0, PRIOR).unwrap();
            let block = fs.read_inode(old_ino).unwrap().direct(0);
            let base = fs.into_device();
            let label = format!("ext2 reuse truncate={truncate} sync={sync}");
            let mut saw_new = false;
            base.replay(
                &label,
                |disk| {
                    let mut fs = ExtFs::mount(CachedBlockDev::new(disk, 16)).unwrap();
                    if truncate {
                        fs.truncate_file(FREED).unwrap();
                    } else {
                        fs.unlink(FREED).unwrap();
                    }
                    if sync {
                        fs.device().flush_all().unwrap();
                    }
                    let ino = fs.create_file_owned(NEXT, 0o600, 42, 42).unwrap();
                    assert_eq!(ino == old_ino, !truncate);
                    fs.write_file(NEXT, 0, LATER).unwrap();
                    assert_eq!(fs.read_inode(ino).unwrap().direct(0), block);
                    fs.device().flush_all().unwrap();
                },
                |disk| {
                    let fs = ExtFs::mount(CachedBlockDev::new(disk, 16)).unwrap();
                    let old = fs.read_file(FREED, 0, BLOCK_SIZE);
                    let new = fs.read_file(NEXT, 0, BLOCK_SIZE);
                    for (bytes, expected) in [(&old, PRIOR), (&new, LATER)] {
                        match bytes {
                            Ok(b) if b.is_empty() => {}
                            Ok(b) => assert_eq!(b, expected, "{label}"),
                            Err(e) => assert_eq!(*e, -corgos_abi::posix::ENOENT),
                        }
                    }
                    saw_new |= new.as_deref() == Ok(LATER);
                    assert_eq!(fs.read_file("/etc/rc.sh", 0, 32).unwrap(), OLD);
                    assert_eq!(fs.read_file("/bin/sh", 0, 32).unwrap(), OLD);
                },
            );
            assert!(saw_new);
        }
    }
}
