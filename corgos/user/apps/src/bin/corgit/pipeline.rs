//! One child writes either incoming pack bytes or verified regular files.
//! Only progress counters and the final status cross the shared page.
//! The child never publishes refs, renames a lock, or starts another job.
use super::shared::{cancel_child, Page};
use alloc::{boxed::Box, string::ToString};
use core::{
    cell::Cell,
    sync::atomic::{AtomicU64, AtomicU8, AtomicUsize, Ordering},
};
use corgos_abi::posix::{ECHILD, EINTR, WNOHANG};
use corgos_git::{
    network::stream_seconds, CheckoutBatch, CheckoutResult, Error, Fs, PackConsumer, PackProducer,
    PackSplit, Result,
};
use libcorgo::sys;
use libposix as posix;

const SECOND: u64 = 1_000_000_000;
const FAILED: Error = Error::IoDuring("waiting for the pack receiver");

struct Shared {
    written: AtomicUsize,
    progress_ns: AtomicU64,
    scanned: AtomicUsize,
    complete: AtomicU8,
    argument: AtomicU64,
    message: [AtomicU8; 192],
}

// No pointers into the child heap can cross fork. Keep the specific
// storage failures and limits, and copy only local, static diagnostics.
const PENDING: u8 = 0;
const SUCCESS: u8 = 1;
const NO_SPACE: u8 = 2;
const QUOTA: u8 = 3;
const FILE_LIMIT: u8 = 4;
const OUT_OF_MEMORY: u8 = 5;
const TOO_LARGE: u8 = 6;
const RESPONSE_LIMIT: u8 = 7;
const DIAGNOSTIC: u8 = 8;
const IO: u8 = 9;
const EXISTS: u8 = 10;
const NOT_FOUND: u8 = 11;

impl Shared {
    fn failure(&self, error: Error) -> u8 {
        match error {
            Error::Exists => EXISTS,
            Error::NotFound => NOT_FOUND,
            Error::NoSpace => NO_SPACE,
            Error::Quota => QUOTA,
            Error::FileSizeLimit(limit) => {
                self.argument.store(limit, Ordering::Relaxed);
                FILE_LIMIT
            }
            Error::OutOfMemory => OUT_OF_MEMORY,
            Error::TooLarge => TOO_LARGE,
            Error::ResponseTooLarge(limit) => {
                self.argument.store(limit as u64, Ordering::Relaxed);
                RESPONSE_LIMIT
            }
            Error::IoDuring(_)
            | Error::Invalid(_)
            | Error::Unsupported(_)
            | Error::HttpStatus(_) => {
                for (dst, b) in self.message.iter().zip(error.to_string().bytes()) {
                    if !(b' '..=b'~').contains(&b) {
                        return IO;
                    }
                    dst.store(b, Ordering::Relaxed);
                }
                DIAGNOSTIC
            }
            _ => IO,
        }
    }

    fn result(&self) -> Result<(usize, bool)> {
        match self.complete.load(Ordering::Acquire) {
            SUCCESS => Ok((self.written.load(Ordering::Relaxed), true)),
            EXISTS => Err(Error::Exists),
            NOT_FOUND => Err(Error::NotFound),
            NO_SPACE => Err(Error::NoSpace),
            QUOTA => Err(Error::Quota),
            FILE_LIMIT => Err(Error::FileSizeLimit(self.argument.load(Ordering::Relaxed))),
            OUT_OF_MEMORY => Err(Error::OutOfMemory),
            TOO_LARGE => Err(Error::TooLarge),
            RESPONSE_LIMIT => Err(Error::ResponseTooLarge(
                self.argument.load(Ordering::Relaxed) as usize,
            )),
            DIAGNOSTIC => Err(Error::Worker(
                self.message
                    .iter()
                    .map(|b| b.load(Ordering::Relaxed))
                    .take_while(|b| (b' '..=b'~').contains(b))
                    .map(char::from)
                    .collect(),
            )),
            IO => Err(Error::IoDuring("receiving the pack")),
            _ => Err(FAILED),
        }
    }
}

struct Receiver {
    parent: u32,
    next_check: Cell<u64>,
    shared: Page<Shared>,
}

impl Receiver {
    fn check_owner(&self) -> Result<()> {
        // A killed owner cannot cancel us in Drop. Probe its liveness at
        // most once a second while the transport continues to make progress.
        let now = sys::clock_ns();
        if now >= self.next_check.get() {
            if posix::kill(self.parent, 0) != 0 {
                return Err(FAILED);
            }
            self.next_check.set(now.saturating_add(SECOND));
            self.shared.progress_ns.store(now, Ordering::Release);
        }
        Ok(())
    }
}

impl PackProducer for Receiver {
    fn advance(&self, written: usize) -> Result<()> {
        self.check_owner()?;
        self.shared.written.store(written, Ordering::Release);
        Ok(())
    }

    fn scanned(&self) -> usize {
        self.shared.scanned.load(Ordering::Relaxed)
    }

    fn finish(self: Box<Self>, written: usize, result: Result<()>) -> ! {
        let status = match result {
            Ok(()) => {
                self.shared.written.store(written, Ordering::Release);
                SUCCESS
            }
            Err(error) => self.shared.failure(error),
        };
        self.shared.complete.store(status, Ordering::Release);
        posix::exit(0)
    }
}

struct Scanner {
    pid: Cell<i32>,
    deadline: u64,
    checkout: bool,
    shared: Page<Shared>,
}

impl Scanner {
    // A full checkout batch can take longer than the old 120-second
    // suffix deadline on slow storage. Keep the stall bound and enforce
    // the same overall deadline as for an incoming pack.
    fn expired(&self, now: u64) -> bool {
        now >= self.deadline
            || (self.checkout
                && now.saturating_sub(self.shared.progress_ns.load(Ordering::Acquire))
                    >= 120 * SECOND)
    }

    fn wait(&self, target: usize, mut update: impl FnMut(usize)) -> Result<(usize, bool)> {
        let mut check = 0;
        loop {
            if self.pid.get() == 0 {
                return self.shared.result();
            }
            let finished = self.shared.complete.load(Ordering::Acquire) != PENDING;
            let written = self.shared.written.load(Ordering::Acquire);
            if !finished && written >= target {
                return Ok((written, false));
            }
            let now = sys::clock_ns();
            if finished || now >= check {
                if self.reap()? {
                    // Even a clean exit needs a published transport result.
                    return self.shared.result();
                }
                update(self.shared.scanned.load(Ordering::Relaxed));
                check = now.saturating_add(SECOND / 4);
            }
            if self.expired(now) {
                return Err(Error::IoDuring(
                    "waiting for the pack receiver (deadline exceeded)",
                ));
            }
            sys::thread_sleep_ns(1_000_000);
        }
    }

    fn reap(&self) -> Result<bool> {
        let pid = self.pid.get();
        loop {
            match posix::waitpid(pid, WNOHANG) {
                Ok((0, _)) => return Ok(false),
                Ok((child, status)) if child == pid as u32 => {
                    self.pid.set(0);
                    return if status == 0 { Ok(true) } else { Err(FAILED) };
                }
                Err(e) if e == -EINTR => continue,
                Err(e) if e == -ECHILD => {
                    self.pid.set(0);
                    return Err(FAILED);
                }
                _ => return Err(FAILED),
            }
        }
    }
}

impl PackConsumer for Scanner {
    fn failed(&self) -> bool {
        // The next pack's receiver may have forked. It can read this
        // page but has no authority to wait for or signal its sibling.
        match self.shared.complete.load(Ordering::Acquire) {
            PENDING => self.expired(sys::clock_ns()),
            SUCCESS => false,
            _ => true,
        }
    }

    fn available(&self, target: usize) -> Result<(usize, bool)> {
        self.wait(target, |_| {})
    }

    fn scanned(&self) -> &AtomicUsize {
        &self.shared.scanned
    }
}

impl Drop for Scanner {
    fn drop(&mut self) {
        if self.pid.get() != 0 {
            // Parser rejection or cancelled read. Stop the writer before
            // create_pack can close or remove its exclusive staging file.
            cancel_child(self.pid.get());
        }
    }
}

enum Worker {
    Child(Box<Receiver>),
    Parent(Box<Scanner>),
}

pub(super) fn split() -> Option<PackSplit> {
    Some(match spawn_worker(false)? {
        Worker::Child(child) => PackSplit::Receiving(child),
        Worker::Parent(parent) => PackSplit::Scanning(parent),
    })
}

/// A verified batch uses the same producer lifecycle as an incoming pack.
/// Only the parent writes terminal updates, after the transport has stopped.
pub(super) fn write_during<'a, T>(
    fs: &impl Fs,
    batch: &CheckoutBatch<'a, '_>,
    next: impl FnOnce(&dyn Fn() -> bool) -> Result<T>,
) -> Result<(T, CheckoutResult<'a>)> {
    let worker = (batch.file_count() >= 16)
        .then(|| spawn_worker(true))
        .flatten();
    match worker {
        Some(Worker::Child(worker)) => {
            let result = batch.write(fs, |count| {
                // This writer has no scanner. Reuse its progress word for
                // file counts, separate from the final byte count.
                worker.check_owner()?;
                worker.shared.scanned.store(count, Ordering::Relaxed);
                Ok(())
            });
            worker.finish(result.as_ref().map_or(0, |w| w.bytes), result.map(drop))
        }
        Some(Worker::Parent(worker)) => {
            if let Some(progress) = fs.clone_progress() {
                progress.write_status(b"Writing verified files during fetch...\n");
            }
            let result = next(&|| worker.failed());
            // Reap on both success and error, so no more files can appear
            // after the owner reports a failed transfer.
            let finished = if worker.shared.complete.load(Ordering::Acquire) == PENDING {
                batch.with_progress(fs, |update| worker.wait(usize::MAX, update))
            } else {
                worker.available(usize::MAX)
            };
            match finished {
                Ok((bytes, true)) => Ok((result?, CheckoutResult::without_stamps(bytes))),
                Err(e) if !matches!(e, Error::Io | Error::IoDuring(_)) => Err(e),
                _ => Err(Error::IoDuring("writing verified checkout files")),
            }
        }
        None => {
            let written = batch.write_serial(fs)?;
            Ok((next(&|| false)?, written))
        }
    }
}

fn spawn_worker(checkout: bool) -> Option<Worker> {
    let slots = if checkout { 4 } else { 2 };
    let seconds = stream_seconds("git-upload-pack") + 5;
    let info = sys::sysinfo().ok()?;
    let limits = posix::get_user_limits(posix::getuid()).ok()?;
    // A tight memory cap should go to the index and decoder, not to
    // copy-on-write faults from a second copy of the TLS client.
    const HEADROOM: u64 = 192 << 20;
    if info.online_cpus < 2
        || info.free_ram_bytes < HEADROOM
        || (limits.max_procs != 0 && limits.max_procs < slots)
        || (limits.max_mem_bytes != 0 && limits.max_mem_bytes < HEADROOM)
    {
        return None;
    }
    let parent = posix::getpid();
    if parent == 0 {
        return None;
    }
    let shared = Page::new(Shared {
        written: AtomicUsize::new(0),
        progress_ns: AtomicU64::new(sys::clock_ns()),
        scanned: AtomicUsize::new(0),
        complete: AtomicU8::new(PENDING),
        argument: AtomicU64::new(0),
        message: [const { AtomicU8::new(0) }; 192],
    })?;
    let deadline = sys::clock_ns().saturating_add(seconds * SECOND);
    match posix::fork() {
        0 => Some(Worker::Child(Box::new(Receiver {
            parent,
            next_check: Cell::new(0),
            shared,
        }))),
        pid if pid > 0 => Some(Worker::Parent(Box::new(Scanner {
            pid: Cell::new(pid),
            deadline,
            checkout,
            shared,
        }))),
        _ => None,
    }
}
