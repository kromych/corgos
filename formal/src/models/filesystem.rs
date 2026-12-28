//! Explore the durable images of cached ext2 and FAT32 replacements. A crash
//! can happen at any state. One transition persists one changed 512-byte
//! sector. All writes preceding a completed flush must persist before later
//! writes, and a sector's own writes retain their order. Equal writes can
//! be omitted since a crash cannot distinguish their persistence.
use crate::model_checker::{check_progress, FormalModel};
use corgos_fs::{mkfs, CachedBlockDev, ExtFs, Fat32Fs, BLOCK_SIZE};
use std::{collections::BTreeMap, rc::Rc};

use super::trace_disk::{self, Disk};
mod transfers;

const SECTOR: usize = 512;
const OLD: &[u8] = b"old command";
const NEW: &[u8] = &[0x57; 2 * SECTOR + 1];
const OTHER: &[u8] = b"keep this sibling";

struct Write {
    block: u32,
    offset: usize,
    bytes: [u8; SECTOR],
    requires: u64,
}

#[derive(Clone, Copy, Debug)]
enum Format {
    Ext2,
    Fat32,
}

struct Replacement {
    format: Format,
    initial: Disk,
    writes: Vec<Write>,
}

impl Replacement {
    fn ext2_fixture() -> Disk {
        let mut disk = Disk::new(512);
        mkfs::format_ext2(&mut disk, "ROOT", 1_798_010_000).unwrap();
        let mut fs = ExtFs::mount(disk).unwrap();
        fs.mkdir("/etc", 0o755).unwrap();
        fs.mkdir("/bin", 0o755).unwrap();
        for (path, bytes) in [("/etc/rc.sh", OTHER), ("/bin/sh", OLD)] {
            fs.create_file(path, 0o755).unwrap();
            fs.write_file(path, 0, bytes).unwrap();
        }
        assert_eq!(fs.check_volume().errors, 0);
        fs.into_device()
    }

    fn ext2_trace() -> Disk {
        // Isolate switching the name from growth and allocation. The transfer
        // cases also exercise fresh creation and truncation.
        let mut fs = ExtFs::mount(Self::ext2_fixture()).unwrap();
        fs.create_file("/bin/incoming", 0o755).unwrap();
        fs.write_file("/bin/incoming", 0, &[0x22; NEW.len()])
            .unwrap();
        let initial = fs.into_device();
        initial.events.borrow_mut().clear();
        let mut fs = ExtFs::mount(CachedBlockDev::new(initial.clone(), 16)).unwrap();
        fs.write_file("/bin/incoming", 0, NEW).unwrap();
        fs.rename("/bin/incoming", "/bin/sh").unwrap();
        fs.device().flush_all().unwrap();

        initial
    }

    fn fat_trace() -> Disk {
        let disk = trace_disk::build_test_fat32(|n| Disk::new(n as u64));
        let mut fs = Fat32Fs::mount(disk).unwrap();
        fs.replace_file("/BOOT.EFI", OLD).unwrap();
        fs.replace_file("/OTHER.EFI", OTHER).unwrap();
        let initial = fs.device().clone();
        initial.events.borrow_mut().clear();
        let mut fs = Fat32Fs::mount(CachedBlockDev::new(initial.clone(), 16)).unwrap();
        fs.replace_file("/BOOT.EFI", NEW).unwrap();
        initial
    }

    fn record(format: Format, omit_flush: Option<usize>) -> Self {
        let initial = match format {
            Format::Ext2 => Self::ext2_trace(),
            Format::Fat32 => Self::fat_trace(),
        };
        Self::collect(format, initial, omit_flush)
    }

    fn collect(format: Format, initial: Disk, omit_flush: Option<usize>) -> Self {
        let events = initial.events.take();
        assert!(matches!(events.last(), Some(None)));
        let mut latest = initial.clone();
        let mut prior = BTreeMap::new();
        let mut barrier = 0u64;
        let mut flushes = 0;
        let mut writes = Vec::new();
        for event in events {
            let Some((block, image)) = event else {
                flushes += 1;
                if omit_flush != Some(flushes) {
                    barrier = (1u64 << writes.len()) - 1;
                }
                continue;
            };
            let before = latest.blocks.insert(block, image.clone());
            let before = before.as_deref().unwrap_or(&[0; BLOCK_SIZE]);
            for (i, bytes) in image.as_chunks::<SECTOR>().0.iter().enumerate() {
                let offset = i * SECTOR;
                if before[offset..offset + SECTOR] == *bytes {
                    continue;
                }
                assert!(writes.len() < 63);
                let last = prior
                    .insert((block, offset), 1u64 << writes.len())
                    .unwrap_or(0);
                writes.push(Write {
                    block,
                    offset,
                    bytes: *bytes,
                    requires: barrier | last,
                });
            }
        }
        assert!(writes.len() > 3);
        Self {
            format,
            initial,
            writes,
        }
    }

    fn reopen(&self, durable: u64) -> Result<(), String> {
        let mut disk = self.initial.clone();
        for (i, write) in self.writes.iter().enumerate() {
            if durable & (1 << i) != 0 {
                let block = disk
                    .blocks
                    .entry(write.block)
                    .or_insert_with(|| Rc::new([0; BLOCK_SIZE]));
                Rc::make_mut(block)[write.offset..write.offset + SECTOR]
                    .copy_from_slice(&write.bytes);
            }
        }
        if matches!(self.format, Format::Fat32) {
            let mut fs = Fat32Fs::mount(CachedBlockDev::new(disk, 16))
                .map_err(|e| format!("cannot reopen FAT32 volume ({e})"))?;
            let mut bytes = [0; NEW.len() + 1];
            let n = fs
                .read_file("/BOOT.EFI", 0, &mut bytes)
                .map_err(|e| format!("cannot read destination ({e})"))?;
            let live = &bytes[..n];
            if live != NEW && (live != OLD || self.is_valid_terminal(&durable)) {
                return Err("destination missing or incomplete".into());
            }
            if fs.read_file("/OTHER.EFI", 0, &mut bytes) != Ok(OTHER.len())
                || &bytes[..OTHER.len()] != OTHER
            {
                return Err("unrelated file changed".into());
            }
            return Ok(());
        }
        let fs = ExtFs::mount(CachedBlockDev::new(disk, 16))
            .map_err(|e| format!("cannot reopen volume ({e})"))?;
        let report = fs.check_and_protect_root(None);
        let live = fs.read_file("/bin/sh", 0, NEW.len() + 1);
        if !matches!(live.as_deref(), Ok(OLD) | Ok(NEW)) {
            return Err("destination missing or incomplete".into());
        }
        if fs.read_file("/etc/rc.sh", 0, OTHER.len() + 1).as_deref() != Ok(OTHER) {
            return Err("unrelated file changed".into());
        }
        if !fs.device().is_read_only() && (report.errors != 0 || fs.check_volume().errors != 0) {
            return Err(format!("inconsistent volume admitted writes, root {report}, offline {}", fs.check_volume()));
        }
        if self.is_valid_terminal(&durable)
            && (live.as_deref() != Ok(NEW)
                || fs.device().is_read_only()
                || fs.stat_path("/bin/incoming").err() != Some(-corgos_abi::posix::ENOENT))
        {
            return Err("completed and flushed replacement did not survive".into());
        }
        Ok(())
    }
}

impl FormalModel for Replacement {
    type State = u64;

    fn name(&self) -> &'static str {
        match self.format {
            Format::Ext2 => "ext2 durable sectors",
            Format::Fat32 => "FAT32 durable sectors",
        }
    }

    fn initial_states(&self) -> Vec<u64> {
        vec![0]
    }

    fn next_states(&self, &durable: &u64) -> Vec<(&'static str, u64)> {
        let mut next = Vec::new();
        for (i, write) in self.writes.iter().enumerate() {
            let bit = 1u64 << i;
            if durable & bit == 0 && durable & write.requires == write.requires {
                next.push(("persist sector", durable | bit));
            }
        }
        next
    }

    fn check_invariants(&self, &durable: &u64) -> Result<(), String> {
        self.reopen(durable)
    }

    fn is_valid_terminal(&self, &durable: &u64) -> bool {
        durable == (1u64 << self.writes.len()) - 1
    }
}

#[test]
fn ordered_replacement_survives_all_sector_interleavings() {
    for format in [Format::Ext2, Format::Fat32] {
        let model = Replacement::record(format, None);
        let stats = check_progress(&model, 4096).unwrap();
        assert!(stats.states_explored > model.writes.len() + 1);
        println!("{} changed sectors, {stats:?}", model.writes.len());
    }
}

#[test]
fn losing_either_flush_has_a_counterexample() {
    // Negative controls must find an actual safety failure, never just
    // hit the search limit or get stuck without a transition.
    for format in [Format::Ext2, Format::Fat32] {
        for flush in [1, 2] {
            let model = Replacement::record(format, Some(flush));
            let error = check_progress(&model, 4096).unwrap_err();
            assert!(
                error.contains("SAFETY VIOLATION") && error.contains("destination"),
                "{error}"
            );
            println!("omitted flush {flush}: {error}");
        }
    }
}
