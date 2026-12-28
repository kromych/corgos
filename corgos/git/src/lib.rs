//! Git SHA-1 repositories for CorgOS and the host command-line client.
//! All filesystem access goes through [`Fs`]. Transport I/O belongs to the caller.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;
#[cfg(any(
    target_os = "macos",
    all(target_os = "linux", any(target_env = "gnu", target_env = "musl"))
))]
extern crate std;

pub mod advertise;
mod batch;
mod checkout;
mod cli;
mod clone;
mod color;
mod commit;
mod config;
mod conflict;
mod diff;
mod dispatch;
mod history;
mod history_view;
mod ignore;
mod index;
mod management;
mod merge_lines;
pub mod network;
mod object;
mod pack;
mod packed_clone;
mod progress;
mod push;
mod reflog;
mod refs;
mod repository;
mod revision;
mod staging;
mod submodule;
mod transfer;
mod tree;
mod worktree;

use alloc::{boxed::Box, format, string::String, vec::Vec};
use core::fmt;

pub use batch::BatchReader;
pub use checkout::{CheckoutFile, CheckoutStamps};
pub use cli::USAGE;
use color::Colors;
pub use dispatch::{execute, execute_with_color, run};
pub use object::{Kind, Object, Oid, MAX_OBJECT};
pub use progress::Progress;
pub use push::PushPolicy;
pub use refs::Head;
pub use repository::Repository;

pub type Result<T> = core::result::Result<T, Error>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    NotFound,
    Exists,
    Io,
    IoDuring(&'static str),
    /// A local child can return text, never a reference into its own heap.
    Worker(String),
    HttpStatus(u16),
    /// The reader of the command's standard output closed its pipe.
    OutputClosed,
    Invalid(&'static str),
    Unsupported(&'static str),
    TooLarge,
    ResponseTooLarge(usize),
    OutOfMemory,
    FileSizeLimit(u64),
    Quota,
    NoSpace,
    IndexPending(Oid),
    IoAfterPush,
    Conflict(String),
}

impl Error {
    /// Keep specific storage and transport errors intact when adding context.
    pub(crate) fn during(self, stage: &'static str) -> Self {
        match self {
            Self::Io => Self::IoDuring(stage),
            other => other,
        }
    }

    /// A write can hit either a per-file limit or a storage quota. Only
    /// attribute it to the former when the failed request exceeds that limit.
    pub fn write_quota(offset: i64, bytes: usize, limit: u64) -> Self {
        if offset >= 0 && limit != 0 && (offset as u64).saturating_add(bytes as u64) > limit {
            Self::FileSizeLimit(limit)
        } else {
            Self::Quota
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::IoAfterPush => {
                f.write_str("push succeeded, but updating upstream configuration failed")
            }
            Self::NotFound => f.write_str("file, object or reference not found"),
            Self::Exists => f.write_str("destination or lock already exists"),
            Self::Io => f.write_str("I/O error"),
            Self::IoDuring(stage) => write!(f, "I/O error while {stage}"),
            Self::Worker(message) => f.write_str(message),
            Self::HttpStatus(code) => write!(f, "remote returned HTTP {code}"),
            Self::OutputClosed => f.write_str("standard output pipe closed"),
            Self::Invalid(what) => write!(f, "invalid {what}"),
            Self::Unsupported(what) => write!(f, "unsupported {what}"),
            Self::Conflict(path) => write!(f, "conflict at {path}"),
            Self::IndexPending(id) => write!(
                f,
                "HEAD is now {id}, index unchanged. Check .git/index.lock before continuing"
            ),
            Self::TooLarge => f.write_str("repository limit exceeded"),
            Self::OutOfMemory => f.write_str("cannot allocate memory"),
            Self::FileSizeLimit(limit) => {
                const MIB: u64 = 1024 * 1024;
                if limit.is_multiple_of(MIB) {
                    write!(
                        f,
                        "write would exceed the {} MiB file size limit",
                        limit / MIB
                    )
                } else {
                    write!(f, "write would exceed the file size limit of {limit} bytes")
                }
            }
            Self::Quota => f.write_str("storage quota exceeded"),
            Self::NoSpace => f.write_str("no space left on device"),
            Self::ResponseTooLarge(limit) => {
                write!(f, "remote response exceeds {limit} bytes")
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Entry {
    File,
    Directory,
    Other,
}

/// One working-tree lookup. Read links themselves, never their targets.
pub enum WorkingEntry {
    File { executable: bool, data: Vec<u8> },
    Directory,
    Link(String),
}

/// Exclusive file creation inside a freshly allocated worktree.
pub type CheckoutWriter<'a> = dyn FnMut(&str, &[u8], bool) -> Result<()> + 'a;

/// Like CheckoutWriter, with an optional stat measured on the exclusive
/// creation handle immediately after the write.
pub type IndexedWriter<'a> = dyn FnMut(&str, &[u8], bool) -> Result<Option<[u32; 10]>> + 'a;

/// Independent offset-delta families for process workers. Only the
/// parent updates the object table. Children share a work cursor and a
/// cumulative decode budget, and return results through a bounded sink.
pub trait DeltaJob {
    fn work(
        &self,
        file: &mut dyn PackReader,
        next: &core::sync::atomic::AtomicUsize,
        remaining: &core::sync::atomic::AtomicU64,
        send: &mut PackWriter<'_>,
    ) -> Result<()>;

    fn accept(&mut self, batch: &[u8]) -> Result<()>;
}

/// A regular file held open across lookups. A short read must fail.
pub trait PackReader: Send {
    /// Return false only if no work has begun. Join all workers before
    /// returning, including when the receiver rejects a result.
    fn resolve_deltas(&mut self, _job: &mut dyn DeltaJob, _budget: u64) -> Result<bool> {
        Ok(false)
    }

    /// A separate cursor over the same file for concurrent positional reads.
    fn fork(&self) -> Option<Box<dyn PackReader>> {
        None
    }
    fn len(&self) -> u64;
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<()>;
}

pub type PackWriter<'a> = dyn FnMut(&[u8]) -> Result<()> + 'a;

/// Two roles after splitting a growing pack across processes. The parent
/// retains ownership of the staging file and all publication decisions.
pub enum PackSplit {
    Receiving(Box<dyn PackProducer>),
    Scanning(Box<dyn PackConsumer>),
}

pub trait PackProducer {
    /// Publish only the end of a fully written block.
    fn advance(&self, written: usize) -> Result<()>;
    fn scanned(&self) -> usize;
    /// Signal success or failure to the parent and exit the child.
    fn finish(self: Box<Self>, written: usize, result: Result<()>) -> !;
}

pub trait PackConsumer {
    /// A nonblocking failure hint. Even a forked sibling may check this
    /// flag, so only the owner may reap the child via available().
    fn failed(&self) -> bool {
        false
    }
    /// Wait for the target byte count or a final result. The flag means
    /// the transfer has finished successfully. Failure returns an error.
    fn available(&self, target: usize) -> Result<(usize, bool)>;
    fn scanned(&self) -> &core::sync::atomic::AtomicUsize;
}

/// The caller chooses a local root it controls. Repositories must stay
/// quiescent except for cooperating writers using Git's lockfile protocol.
pub trait Fs {
    /// Present only for an interactive clone. Never mix progress into stdout.
    fn clone_progress(&self) -> Option<&dyn Progress> {
        None
    }

    /// A single plain line on stderr, even if live terminal updates are off.
    fn clone_summary(&self) -> Option<&dyn Progress> {
        self.clone_progress()
    }

    /// Optional ordered reader for buffered batches on large file-backed packs.
    fn batch_reader(&self, _repo: &Repository<'_, Self>) -> Option<Box<dyn BatchReader>>
    where
        Self: Sized,
    {
        None
    }
    /// Absolute local source path to remember in a clone made through the CLI.
    fn absolute(&self, _path: &str) -> Result<Option<String>> {
        Ok(None)
    }
    /// Like lstat. Symlinks and devices must return `Some(Entry::Other)`.
    fn kind(&self, path: &str) -> Result<Option<Entry>>;
    /// Refuse a file exceeding `limit` instead of returning a prefix.
    fn read(&self, path: &str, limit: usize) -> Result<Vec<u8>>;
    /// Adapters can reuse the same lstat for type, mode and size.
    fn working_entry(&self, path: &str, limit: usize) -> Result<Option<WorkingEntry>> {
        Ok(match self.kind(path)? {
            None => None,
            Some(Entry::Directory) => Some(WorkingEntry::Directory),
            Some(Entry::Other) => Some(WorkingEntry::Link(self.read_link(path)?)),
            Some(Entry::File) => Some(WorkingEntry::File {
                executable: self.executable(path)?,
                data: self.read(path, limit)?,
            }),
        })
    }
    /// Immediate names only, excluding "." and "..".
    fn list(&self, path: &str) -> Result<Vec<String>>;
    /// Reject metadata that cannot be represented in a subsequent listing.
    /// The final component also needs space for its lock suffix.
    fn check_metadata_path(&self, _rel: &str) -> Result<()> {
        Ok(())
    }
    /// Both directory and file creation are exclusive.
    fn mkdir(&self, path: &str) -> Result<()>;
    /// Write and flush a fresh regular file. Remove it on write failure.
    fn create(&self, path: &str, data: &[u8], executable: bool) -> Result<()>;
    /// Exclusively reserve a disposable, empty placeholder.
    fn reserve(&self, path: &str) -> Result<()> {
        self.create(path, &[], false)
    }
    fn symlink(&self, _target: &str, _path: &str) -> Result<()> {
        Err(Error::Unsupported("symbolic links"))
    }
    fn read_link(&self, _path: &str) -> Result<String> {
        Err(Error::Unsupported("symbolic links"))
    }
    fn open_pack(&self, _path: &str) -> Result<Box<dyn PackReader>> {
        Err(Error::Unsupported("pack streaming"))
    }
    /// Optional process split. None leaves the caller as the sole receiver.
    fn split_pack(&self) -> Option<PackSplit> {
        None
    }
    /// Independent cursor for a staging file that is still growing. Reads
    /// cover only bytes already accepted by the writer, even beyond the
    /// initial size. Other adapters scan the file after its final flush.
    fn growing_pack(&self, _path: &str) -> Option<Box<dyn PackReader>> {
        None
    }
    /// Exclusively create a pack or index. Flush on success and remove
    /// the incomplete file on any error, including a failed checksum.
    fn create_pack(
        &self,
        _path: &str,
        _populate: impl FnOnce(&mut PackWriter<'_>) -> Result<()>,
    ) -> Result<()>
    where
        Self: Sized,
    {
        Err(Error::Unsupported("pack streaming"))
    }
    /// Populate a new clone before publishing its index or refs. An adapter
    /// with a mount-wide barrier can group writes on the anchor's filesystem.
    /// Success must cover every created file, including a partial last batch.
    fn checkout_files<T>(
        &self,
        _anchor: &str,
        populate: impl FnOnce(&mut CheckoutWriter<'_>) -> Result<T>,
    ) -> Result<T>
    where
        Self: Sized,
    {
        populate(&mut |path, data, exec| self.create(path, data, exec))
    }
    /// Backends without precise creation stamps still use the ordinary
    /// checkout barrier. In that case readers must hash the working files.
    fn checkout_with_stats<T>(
        &self,
        anchor: &str,
        populate: impl FnOnce(&mut IndexedWriter<'_>) -> Result<T>,
    ) -> Result<T>
    where
        Self: Sized,
    {
        self.checkout_files(anchor, |create| {
            populate(&mut |path, data, exec| create(path, data, exec).map(|()| None))
        })
    }
    /// Write the verified tail of a filtered checkout and run the next
    /// transfer. An adapter may overlap these operations but must finish
    /// all accepted writes, including on transfer failure. The transfer
    /// polls the supplied writer failure flag between network reads. The
    /// owner always joins the writer and returns its specific error.
    fn checkout_during<T>(
        &self,
        files: &[CheckoutFile<'_>],
        next: impl FnOnce(&dyn Fn() -> bool) -> Result<T>,
    ) -> Result<(T, CheckoutStamps)>
    where
        Self: Sized,
    {
        for file in files {
            self.create(&file.path, &file.data, file.executable)?;
        }
        Ok((next(&|| false)?, alloc::vec![None; files.len()]))
    }
    /// Atomic same-directory rename. Return Unsupported if unavailable.
    /// A copy followed by unlink would expose a partial reference.
    fn rename(&self, from: &str, to: &str) -> Result<()>;
    fn remove_file(&self, path: &str) -> Result<()>;
    /// Only empty directories created by the current transaction may be removed.
    fn remove_dir(&self, _path: &str) -> Result<()> {
        Err(Error::Unsupported("removing directories"))
    }
    /// Optional Git v2 stat words from lstat for regular files. Return
    /// None without reliable subsecond ctime and mtime. Only advisory
    /// reads use the cache. Destructive edits always compare file bytes.
    fn index_stat(&self, _path: &str) -> Result<Option<[u32; 10]>> {
        Ok(None)
    }
    /// Use the owner's executable bit.
    fn executable(&self, _path: &str) -> Result<bool> {
        Err(Error::Unsupported("file mode"))
    }
    fn unix_seconds(&self) -> Result<u64> {
        Err(Error::Unsupported("wall clock"))
    }
}

fn join(root: &str, path: &str) -> String {
    if root == "." || path.starts_with('/') {
        path.into()
    } else {
        format!("{}/{path}", root.trim_end_matches('/'))
    }
}

fn text(bytes: &[u8]) -> Result<&str> {
    core::str::from_utf8(bytes).map_err(|_| Error::Invalid("UTF-8"))
}

fn require(fs: &impl Fs, path: &str, expected: Entry) -> Result<()> {
    match fs.kind(path)? {
        None => Err(Error::NotFound),
        Some(actual) if actual == expected => Ok(()),
        _ => Err(Error::Invalid("file type")),
    }
}
