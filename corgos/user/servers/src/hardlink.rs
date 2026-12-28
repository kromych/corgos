//! Resolve a surviving ext hard link only when the removed name has an open
//! description. A path under another mount cannot serve as a replacement.

use alloc::collections::BTreeSet;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use corgos_abi::posix::{EBUSY, EIO, S_IFDIR, S_IFMT};
use corgos_fs::{ext4::EXT_ROOT_INO, BlockDevice, ExtFs};

pub fn surviving_link<D: BlockDevice>(
    fs: &ExtFs<D>,
    path: &str,
    mount: &str,
    visible: impl Fn(&str) -> bool,
) -> Result<String, i32> {
    let target = fs.resolve_path_nofollow(path)?;
    let (parent, name) = path.rsplit_once('/').ok_or(-EIO)?;
    let parent_ino = fs.resolve_path(parent)?;
    // Try the parent first. Bound the fallback search, including queued path
    // storage. Refuse the mutation if we cannot keep the descriptor attached.
    let mut pending = vec![
        (EXT_ROOT_INO, String::new()),
        (parent_ino, String::from(parent)),
    ];
    let mut seen = BTreeSet::new();
    let mut budget = 65_536usize;
    let mut path_budget = 4 * 1024 * 1024usize;
    while let Some((dir, prefix)) = pending.pop() {
        if !seen.insert(dir) {
            continue;
        }
        let mut alias = None;
        let mut error = None;
        fs.visit_dir_entries(dir, |ino, kind, child| {
            if alias.is_some() || error.is_some() || matches!(child, "." | "..") {
                return;
            }
            if budget == 0 {
                error = Some(-EBUSY);
                return;
            }
            budget -= 1;
            if child.contains(['/', '\0']) || (dir == parent_ino && child == name) {
                return;
            }
            if ino != target && kind != 2 && kind != 0 {
                return;
            }
            let sub = format!("{prefix}/{child}");
            let full = format!("{mount}{sub}");
            if full.len() > 4095 || !visible(&full) {
                return;
            }
            if ino == target {
                alias = Some((sub, full));
            } else if !seen.contains(&ino) {
                // Some ext volumes omit the file type in directory entries.
                match fs.read_inode(ino) {
                    Ok(inode) if inode.mode as u32 & S_IFMT == S_IFDIR => {
                        if sub.len() <= path_budget {
                            path_budget -= sub.len();
                            pending.push((ino, sub));
                        }
                    }
                    Ok(_) => {}
                    Err(e) => error = Some(e),
                }
            }
        })?;
        if let Some(e) = error {
            return Err(e);
        }
        if let Some((sub, full)) = alias {
            if fs.resolve_path_nofollow(&sub)? != target {
                return Err(-EIO);
            }
            return Ok(full);
        }
    }
    Err(-EBUSY)
}
