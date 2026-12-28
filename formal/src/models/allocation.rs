//! Bounded refinement check against the production ext2 allocator. Keep the
//! entire history as the state so even two apparently empty namespaces with
//! different freed inodes, block contents or allocation hints get explored.
use crate::model_checker::{check_progress, FormalModel};
use corgos_abi::posix::ENOENT;
use corgos_fs::{mkfs, CachedBlockDev, ExtFs, BLOCK_SIZE};

use super::trace_disk::Disk;

const PATH: [&str; 2] = ["/a", "/b"];
const DEPTH: usize = 6;
// A sparse two-byte write straddles the direct/single-indirect boundary.
// Each inode needs one block for its prefix and two more for its suffix.
// Four free blocks let a second file make exactly one byte of progress.
const BOUNDARY: usize = 12 * BLOCK_SIZE;
const FREE: u32 = 4;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
enum Op {
    Create,
    Write,
    Link,
    Unlink,
    Truncate,
    Rename,
}

#[derive(Default, Clone, Copy)]
struct File {
    // Index of the create in the history. Unlike physical inode numbers
    // these logical identities are never reused.
    birth: usize,
    byte: u8,
    length: usize,
}

impl File {
    fn blocks(self) -> u32 {
        match self.length {
            0 => 0,
            1 => 1,
            _ => 3,
        }
    }
}

#[derive(Default)]
struct Namespace([Option<File>; 2]);

impl Namespace {
    fn free(&self) -> u32 {
        let [a, b] = self.0;
        let alias = a.map(|f| f.birth) == b.map(|f| f.birth);
        FREE - a.map_or(0, File::blocks) - if alias { 0 } else { b.map_or(0, File::blocks) }
    }

    fn step(&mut self, step: usize, (i, op): (usize, Op)) {
        let j = 1 - i;
        match op {
            Op::Create => {
                self.0[i] = Some(File {
                    birth: step,
                    ..File::default()
                })
            }
            Op::Unlink => self.0[i] = None,
            Op::Link => self.0[j] = self.0[i],
            Op::Rename => {
                if self.0[i].map(|f| f.birth) != self.0[j].map(|f| f.birth) {
                    self.0[j] = self.0[i].take();
                }
            }
            Op::Write | Op::Truncate => {
                let target = self.0[i].unwrap();
                let available = self.free() + target.blocks();
                for file in self
                    .0
                    .iter_mut()
                    .flatten()
                    .filter(|f| f.birth == target.birth)
                {
                    file.length = match op {
                        Op::Truncate => 0,
                        _ if available >= 3 => 2,
                        _ => 1,
                    };
                    file.byte = step as u8 + 1;
                }
            }
        }
    }
}

struct Allocation(Disk);

impl FormalModel for Allocation {
    type State = Vec<(usize, Op)>;

    fn name(&self) -> &'static str {
        "ext2 inode and block lifetimes"
    }

    fn initial_states(&self) -> Vec<Self::State> {
        vec![vec![]]
    }

    fn is_valid_terminal(&self, history: &Self::State) -> bool {
        history.len() == DEPTH
    }

    fn next_states(&self, history: &Self::State) -> Vec<(&'static str, Self::State)> {
        if self.is_valid_terminal(history) {
            return vec![];
        }
        let mut state = Namespace::default();
        for (step, &action) in history.iter().enumerate() {
            state.step(step, action);
        }
        let mut next = Vec::new();
        for i in 0..2 {
            let mut push = |op| {
                let mut path = history.clone();
                path.push((i, op));
                next.push(("filesystem operation", path));
            };
            if let Some(file) = state.0[i] {
                push(Op::Write);
                push(Op::Unlink);
                push(Op::Rename);
                if file.length != 0 {
                    push(Op::Truncate);
                }
                if state.0[1 - i].is_none() {
                    push(Op::Link);
                }
            } else {
                push(Op::Create);
            }
        }
        next
    }

    fn check_invariants(&self, history: &Self::State) -> Result<(), String> {
        let mut fs = ExtFs::mount(CachedBlockDev::new(self.0.clone(), 16)).unwrap();
        let mut state = Namespace::default();
        let mut numbers = [0; DEPTH];
        for (step, &(i, op)) in history.iter().enumerate() {
            state.step(step, (i, op));
            let (path, other) = (PATH[i], PATH[1 - i]);
            let result = match op {
                Op::Create => fs.create_file(path, 0o600).map(|n| numbers[step] = n),
                Op::Unlink => fs.unlink(path),
                Op::Link => fs.create_hard_link(path, other),
                Op::Rename => fs.rename(path, other),
                Op::Truncate => fs.truncate_file(path),
                Op::Write => {
                    let file = state.0[i].unwrap();
                    let written = fs.write_file(path, BOUNDARY - 1, &[file.byte; 2]);
                    if written != Ok(file.length) {
                        return Err(format!(
                            "step {step} expected {} bytes, got {written:?}",
                            file.length
                        ));
                    }
                    Ok(())
                }
            };
            result.map_err(|e| format!("step {step} returned {e}"))?;
        }
        fs.device().flush_all().unwrap();
        let mut disk = self.0.clone();
        disk.blocks
            .extend(self.0.events.take().into_iter().flatten());
        let fs = ExtFs::mount(disk).unwrap();
        let report = fs.check_volume();
        if !report.complete || report.errors != 0 || fs.free_blocks() != state.free() {
            return Err(format!(
                "{} free blocks, expected {}\n{report}",
                fs.free_blocks(),
                state.free()
            ));
        }
        for (i, &path) in PATH.iter().enumerate() {
            let Some(file) = state.0[i] else {
                if fs.resolve_path(path) != Err(-ENOENT) {
                    return Err(format!("unexpected name {path}"));
                }
                continue;
            };
            let links =
                1 + u32::from(state.0[1 - i].is_some_and(|other| other.birth == file.birth));
            let stat = fs
                .stat_path(path)
                .map_err(|e| format!("lost {path} ({e})"))?;
            if stat.st_ino != numbers[file.birth] as u64
                || stat.st_nlink != links
                || stat.st_blocks != (file.blocks() * 8) as i64
            {
                return Err(format!("incorrect inode, links or allocation for {path}"));
            }
            let size = if file.length == 0 {
                0
            } else {
                BOUNDARY - 1 + file.length
            };
            let data = fs
                .read_file(path, 0, BOUNDARY + 2)
                .map_err(|e| format!("read {path} ({e})"))?;
            if stat.st_size != size as i64
                || data.len() != size
                || data[..size - file.length].iter().any(|&b| b != 0)
                || data[size - file.length..].iter().any(|&b| b != file.byte)
            {
                return Err(format!("incorrect contents or length for {path}"));
            }
        }
        Ok(())
    }
}

#[test]
fn all_two_name_lifetimes() {
    let mut disk = Disk::new(128);
    mkfs::format_ext2(&mut disk, "ROOT", 1_798_010_000).unwrap();
    let mut fs = ExtFs::mount(disk).unwrap();
    fs.create_file("/pad", 0o600).unwrap();
    // The filler occupies one additional single-indirect table.
    let size = (fs.free_blocks() - FREE - 1) as usize * BLOCK_SIZE;
    assert_eq!(fs.write_file("/pad", 0, &vec![0x55; size]), Ok(size));
    assert_eq!(fs.free_blocks(), FREE);
    let initial = fs.into_device();
    initial.events.borrow_mut().clear();
    let stats = check_progress(&Allocation(initial), 40_000).unwrap();
    assert_eq!(stats.max_depth, DEPTH);
    println!("{stats:?}");
}
