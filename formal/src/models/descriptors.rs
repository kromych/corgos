//! Replay bounded namespace and fd interleavings against an ext2 image and
//! the actual posixd description table. The oracle relies only on the order
//! of the abstract actions, independently of their implementation.
use super::trace_disk::Disk;
use crate::model_checker::{check_progress, FormalModel};
use corgos_abi::posix::{PosixStat, EBUSY, EIO, ENOSPC, O_RDWR, S_IFDIR, S_IFREG};
use corgos_fs::{mkfs, ExtFs};
use std::collections::BTreeMap;

#[path = "../../../corgos/user/servers/src/hardlink.rs"]
mod hardlink;
#[path = "../../../corgos/user/servers/src/open_file.rs"]
mod open_file;

use open_file::{OpenFileDesc, MAX_UNLINKED_BYTES};

const A: &str = "/a";
const B: &str = "/dir/b";
const NEW: &str = "/incoming";

fn description(path: &str) -> OpenFileDesc {
    OpenFileDesc {
        path: path.into(),
        media_id: 0,
        offset: 0,
        flags: O_RDWR,
        private: false,
        refs: 1,
        unlinked_data: None,
    }
}

fn initial() -> Disk {
    let mut disk = Disk::new(512);
    mkfs::format_ext2(&mut disk, "ROOT", 1_798_010_000).unwrap();
    let mut fs = ExtFs::mount(disk).unwrap();
    fs.mkdir("/dir", 0o755).unwrap();
    for (path, bytes) in [(A, b"old"), (NEW, b"new")] {
        fs.create_file(path, 0o640).unwrap();
        fs.write_file(path, 0, bytes).unwrap();
    }
    fs.create_hard_link(A, B).unwrap();
    fs.into_device()
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum Step {
    SameInodeRename,
    Replace,
    Unlink,
    Reuse,
    Dup,
    Close,
    Write,
    CloseDup,
}

use Step::*;

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct History {
    replace_first: bool,
    steps: Vec<Step>,
}

impl History {
    fn progress(&self) -> (usize, usize) {
        let ns = self
            .steps
            .iter()
            .filter(|s| matches!(s, SameInodeRename | Replace | Unlink | Reuse))
            .count();
        (ns, self.steps.len() - ns)
    }
}

struct Descriptors(Disk);

impl FormalModel for Descriptors {
    type State = History;

    fn name(&self) -> &'static str {
        "open descriptions and hard links"
    }

    fn initial_states(&self) -> Vec<History> {
        [true, false]
            .into_iter()
            .map(|replace_first| History {
                replace_first,
                steps: vec![],
            })
            .collect()
    }

    fn next_states(&self, history: &History) -> Vec<(&'static str, History)> {
        let (ns, fd) = history.progress();
        let namespace = if history.replace_first {
            [SameInodeRename, Replace, Unlink, Reuse]
        } else {
            [SameInodeRename, Unlink, Replace, Reuse]
        };
        let mut next = vec![];
        for (name, step) in [
            ("namespace", namespace.get(ns)),
            ("fd", [Dup, Close, Write, CloseDup].get(fd)),
        ] {
            if let Some(&step) = step {
                let mut state = history.clone();
                state.steps.push(step);
                next.push((name, state));
            }
        }
        next
    }

    fn is_valid_terminal(&self, history: &History) -> bool {
        history.progress() == (4, 4)
    }

    fn check_invariants(&self, history: &History) -> Result<(), String> {
        self.0.events.borrow_mut().clear();
        let mut fs = ExtFs::mount(self.0.clone()).unwrap();
        let mut files = BTreeMap::new();
        let mut next = 1;
        let a = open_file::insert(&mut files, &mut next, description(A));
        let b = open_file::insert(&mut files, &mut next, description(B));
        let incoming = open_file::insert(&mut files, &mut next, description(NEW));
        let old_ino = fs.resolve_path(A).unwrap();
        for &step in &history.steps {
            match step {
                SameInodeRename | Replace | Unlink => {
                    let (source, dest) = match step {
                        SameInodeRename => (Some(A), B),
                        Replace => (Some(NEW), A),
                        _ => (None, B),
                    };
                    let plan = open_file::prepare(
                        &files,
                        dest,
                        || Ok((fs.lstat_path(dest)?, 0)),
                        |_| hardlink::surviving_link(&fs, dest, "", |_| true),
                        |_, size| fs.read_file(dest, 0, size),
                    )
                    .unwrap();
                    let changed = if let Some(src) = source {
                        fs.rename_changed(src, dest).unwrap()
                    } else {
                        fs.unlink(dest).unwrap();
                        true
                    };
                    if changed {
                        open_file::commit(&mut files, source, dest, plan);
                    }
                }
                Reuse => {
                    let ino = fs.create_file(B, 0o600).unwrap();
                    assert_eq!(ino, old_ino, "exercise actual inode reuse");
                    fs.write_file(B, 0, b"fresh").unwrap();
                }
                Dup => open_file::retain(&mut files, a),
                Close | CloseDup => open_file::close(&mut files, a),
                Write => {
                    let file = files.get_mut(&a).unwrap();
                    if let Some(data) = &file.unlinked_data {
                        assert_eq!(data.write(&mut file.offset, None, file.flags, b"O"), 1);
                    } else {
                        file.offset += fs.write_file(&file.path, file.offset, b"O").unwrap();
                    }
                }
            }
        }

        let (ns, fd) = history.progress();
        let expected = if fd >= 3 { b"Old" } else { b"old" };
        let mut identity = None;
        for id in [a, b] {
            let refs = if id == b { 1 } else { [1, 2, 1, 1, 0][fd] };
            if files.get(&id).map_or(0, |file| file.refs) != refs {
                return Err("descriptor reference count drifted".into());
            }
            let Some(file) = files.get(&id) else { continue };
            let (stat, bytes) = if let Some(data) = &file.unlinked_data {
                (data.stat(), data.bytes.borrow().clone())
            } else {
                (
                    fs.stat_path(&file.path).unwrap(),
                    fs.read_file(&file.path, 0, 16).unwrap(),
                )
            };
            if bytes != expected
                || stat.st_nlink != [2, 2, 1, 0, 0][ns]
                || file.offset != usize::from(id == a && fd >= 3)
                || file.private
                || stat.st_mode & 0o777 != 0o640
                || stat.st_size != 3
            {
                return Err(format!(
                    "incorrect bytes, offsets, or metadata for {id}: {stat:?} {bytes:?}"
                ));
            }
            if identity
                .replace(stat.st_ino)
                .is_some_and(|ino| ino != stat.st_ino)
                || (ns == 4 && stat.st_ino == fs.stat_path(B).unwrap().st_ino)
            {
                return Err("open descriptions split or aliased a reused inode".into());
            }
        }
        let replacement = &files[&incoming];
        if replacement.unlinked_data.is_some()
            || fs.read_file(&replacement.path, 0, 16).as_deref() != Ok(b"new")
            || (ns == 4 && fs.read_file(B, 0, 16).as_deref() != Ok(b"fresh"))
        {
            return Err("old write reached new file".into());
        }
        if self.is_valid_terminal(history) {
            let last = std::rc::Rc::downgrade(files[&b].unlinked_data.as_ref().unwrap());
            open_file::close(&mut files, b);
            open_file::close(&mut files, incoming);
            if !files.is_empty() || last.upgrade().is_some() {
                return Err("final close leaked the detached backing".into());
            }
        }
        Ok(())
    }
}

#[test]
fn replacement_unlink_reuse_and_last_close() {
    let stats = check_progress(&Descriptors(initial()), 512).unwrap();
    assert_eq!(stats.states_explored, 502);
    println!("{stats:?}");
}

#[test]
fn stale_mount_failed_snapshot_and_directory_reuse() {
    let mut files = BTreeMap::new();
    let mut next = 1;
    let current = open_file::insert(&mut files, &mut next, description(A));
    next = u32::MAX;
    let stale = open_file::insert(&mut files, &mut next, description(A));
    files.get_mut(&stale).unwrap().media_id = 1;
    let sibling = open_file::insert(&mut files, &mut next, description("/abc"));
    assert_eq!(sibling, 2, "wrapped id must skip the live description");
    let plan = |mode, size| {
        open_file::prepare(
            &files,
            A,
            || {
                Ok((
                    PosixStat {
                        st_mode: mode,
                        st_size: size,
                        ..Default::default()
                    },
                    0,
                ))
            },
            |_| unreachable!(),
            |_, _| Ok(vec![]),
        )
    };
    assert!(matches!(plan(S_IFREG, 1), Err(e) if e == -EIO));
    assert!(matches!(plan(S_IFREG, MAX_UNLINKED_BYTES as i64 + 1), Err(e) if e == -ENOSPC));
    let dir = plan(S_IFDIR, 4096).unwrap();
    assert!(files.values().all(|file| file.unlinked_data.is_none()));
    open_file::commit(&mut files, None, A, dir);
    open_file::commit(&mut files, Some(A), "/moved", None);
    assert!(files[&current].unlinked_data.as_ref().unwrap().is_dir());
    assert!(files[&stale].unlinked_data.is_none());
    assert_eq!(files[&sibling].path, "/abc");
}

#[test]
fn a_hidden_link_cannot_rebind_an_open_file() {
    let fs = ExtFs::mount(initial()).unwrap();
    assert_eq!(
        hardlink::surviving_link(&fs, A, "/mnt", |p| p != "/mnt/dir"),
        Err(-EBUSY)
    );
    assert_eq!(
        hardlink::surviving_link(&fs, A, "/mnt", |_| true).unwrap(),
        "/mnt/dir/b"
    );
}

#[test]
fn replacing_a_symlink_keeps_the_open_target() {
    let mut fs = ExtFs::mount(initial()).unwrap();
    fs.create_symlink("/through", A).unwrap();
    let mut files = BTreeMap::new();
    let resolve = |follow| {
        open_file::native_path("/", "/through", follow, |p| fs.readlink_path(p).ok()).unwrap()
    };
    let opened = resolve(true);
    let mut next = 1;
    let id = open_file::insert(&mut files, &mut next, description(&opened));
    let destination = &resolve(false);
    let plan = open_file::prepare(
        &files,
        destination,
        || Ok((fs.lstat_path(destination)?, 0)),
        |_| unreachable!(),
        |_, _| unreachable!(),
    )
    .unwrap();
    fs.rename(NEW, destination).unwrap();
    open_file::commit(&mut files, Some(NEW), destination, plan);
    assert_eq!(fs.read_file(&files[&id].path, 0, 10).unwrap(), b"old");
    assert_eq!(fs.read_file(destination, 0, 10).unwrap(), b"new");
}
