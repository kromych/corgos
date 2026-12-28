//! Clone results come from the checkout itself. Do not walk a new worktree
//! again to count bytes or discover gitlinks.
use super::{join, progress, Error, Fs, Oid, Repository, Result};
use alloc::{format, string::String, vec::Vec};

#[derive(Default)]
pub(crate) struct Outcome {
    pub refs: usize,
    pub files: usize,
    pub bytes: u64,
    pub network: u64,
    pub written: u64,
    pub links: Vec<(String, Oid)>,
    pub modules: Option<(u32, Oid)>,
}

/// Only the owner records the final installed pack and index lengths.
/// This works for both streamed transfers and forked receivers.
#[derive(Default)]
pub(crate) struct Io {
    network: core::cell::Cell<u64>,
    written: core::cell::Cell<u64>,
}
impl Io {
    pub fn received(&self, bytes: u64) {
        self.network.set(self.network.get() + bytes);
    }
    pub fn wrote(&self, bytes: u64) {
        self.written.set(self.written.get() + bytes);
    }
    pub fn finish(&self, mut result: Outcome, refs: usize) -> Outcome {
        result.network = self.network.get();
        result.written = self.written.get() + result.bytes;
        result.refs = refs;
        result
    }
}

pub(crate) type Remote<'a> = dyn FnMut(&str, &str, &[&str], Option<Oid>) -> Result<Outcome> + 'a;

pub(crate) fn run(
    fs: &impl Fs,
    root: &str,
    args: &[&str],
    output: &mut dyn FnMut(&[u8]) -> Result<()>,
    remote: &mut Remote<'_>,
) -> Result<()> {
    let ["clone", flags @ .., src, dest] = args else {
        return Err(Error::Invalid("clone arguments"));
    };
    let mut recurse = false;
    let mut options = Vec::new();
    for &flag in flags {
        if matches!(flag, "--recurse" | "--recurse-submodules") {
            if recurse {
                return Err(Error::Invalid("duplicate recursive clone option"));
            }
            recurse = true;
        } else {
            options.push(flag);
        }
    }
    if recurse && options.contains(&"--bare") {
        return Err(Error::Invalid("recursive clone requires a worktree"));
    }
    let path = join(root, dest);
    let terminal = fs.clone_summary();
    let start = terminal.map(|p| p.now_ms());
    let (source, mut result, message) = if crate::network::network_url(src) {
        let result = remote(src, &path, &options, None)?;
        (String::from(*src), result, format!("Cloned into {path}\n"))
    } else {
        let (packed, bare) = match options.as_slice() {
            [] => (false, false),
            ["--bare"] => (false, true),
            ["--packed"] => (true, false),
            ["--packed", "--bare"] | ["--bare", "--packed"] => (true, true),
            _ => return Err(Error::Invalid("local clone options")),
        };
        progress::announce(fs.clone_progress(), src);
        let source = join(root, src);
        let repo = Repository::open(fs, &source)?;
        let result = if packed {
            repo.packed_checkout(&path, bare, output)?
        } else {
            repo.local_checkout(&path, bare)?
        };
        (source, result, format!("Cloned {src} into {dest}\n"))
    };
    let count = if recurse {
        crate::submodule::populate(fs, &source, &path, &mut result, remote)?
    } else {
        0
    };
    output(message.as_bytes())?;
    if let (Some(tty), Some(start)) = (terminal, start) {
        let ms = tty.now_ms().saturating_sub(start);
        let suffix = |n: usize| if n == 1 { "" } else { "s" };
        let line = format!(
            "Clone stats: {}.{:03}s total, {} network (packs), {} written ({} checked out), {} file{}, {} ref{}, {} submodule{}\n",
            ms / 1000, ms % 1000, progress::size(result.network), progress::size(result.written),
            progress::size(result.bytes), result.files, suffix(result.files),
            result.refs, suffix(result.refs), count, suffix(count),
        );
        tty.write_status(line.as_bytes());
    }
    Ok(())
}
