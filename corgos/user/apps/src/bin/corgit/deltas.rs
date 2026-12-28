//! Resolve independent delta families in forked readers. Only the parent
//! updates the index. Each worker owns one pipe and its private decoder.
use super::{
    shared::{cancel_child, Page},
    Reader,
};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use corgos_abi::posix::{
    PollFd, EAGAIN, ECHILD, EINTR, POLLERR, POLLHUP, POLLIN, POLLNVAL, POLLOUT,
};
use corgos_git::{DeltaJob, Error, Result};
use libcorgo::sys;
use libposix as posix;

const MAX_WORKERS: usize = 3;
const FRAME: usize = 16 * 1024;
const IDLE_MS: i32 = 120_000;
const PIPE: Error = Error::IoDuring("receiving delta worker results");
const READ_FAILED: i32 = 1;
const TOO_LARGE: i32 = 2;
const NO_MEMORY: i32 = 3;
const INVALID: i32 = 4;
const SEND_FAILED: i32 = 5;

struct Control {
    start: AtomicBool,
    next: AtomicUsize,
    remaining: AtomicU64,
}

fn worker_count() -> usize {
    let (Ok(info), Ok(limits)) = (sys::sysinfo(), posix::get_user_limits(posix::getuid())) else {
        return 0;
    };
    let mut count = MAX_WORKERS.min(info.online_cpus as usize);
    if limits.max_procs != 0 {
        count = count.min(limits.max_procs.saturating_sub(1) as usize);
    }
    // Leave room for the parent and copy-on-write faults. Allow each worker
    // 128 MiB of ancestors, two maximum-sized objects, the read cache and pipe.
    const PER_WORKER: u64 = (160 << 20) + 2 * corgos_git::MAX_OBJECT as u64;
    let mut memory = info.free_ram_bytes;
    if limits.max_mem_bytes != 0 {
        memory = memory.min(limits.max_mem_bytes);
    }
    count.min((memory.saturating_sub(128 << 20) / PER_WORKER) as usize)
}

// CorgOS pipe writes can short-write and then return EAGAIN. There is one
// writer per pipe, so even a split frame cannot interleave with another.
fn send(fd: i32, data: &[u8]) -> Result<()> {
    if data.is_empty() || data.len() > FRAME - 4 {
        return Err(PIPE);
    }
    let mut frame = [0; FRAME];
    frame[..4].copy_from_slice(&(data.len() as u32).to_le_bytes());
    frame[4..4 + data.len()].copy_from_slice(data);
    let mut rest = &frame[..4 + data.len()];
    while !rest.is_empty() {
        let n = posix::write(fd, rest);
        if n > 0 {
            rest = &rest[n as usize..];
        } else if n == -EAGAIN as isize {
            let mut poll = [PollFd {
                fd,
                events: POLLOUT,
                revents: 0,
            }];
            let ready = posix::poll_timeout(&mut poll, IDLE_MS);
            if ready == -EINTR {
                continue;
            }
            if ready <= 0 || poll[0].revents != POLLOUT {
                return Err(PIPE);
            }
        } else if n != -EINTR as isize {
            return Err(PIPE);
        }
    }
    Ok(())
}

// No worker may charge the shared allowance until at least two forks have
// succeeded. Bound the wait in case the owner itself dies during startup.
fn child(fd: i32, reader: &mut Reader, job: &dyn DeltaJob, control: &Control) -> ! {
    let deadline = sys::clock_ns().saturating_add(30_000_000_000);
    while !control.start.load(Ordering::Acquire) {
        if sys::clock_ns() >= deadline {
            posix::exit(127);
        }
        sys::thread_sleep_ns(1_000_000);
    }
    let result = job.work(reader, &control.next, &control.remaining, &mut |data| {
        send(fd, data)
    });
    // Exit closes the sole writer. The owner drains any queued rows before
    // checking this status, including signals and child initialization faults.
    posix::exit(match result {
        Ok(()) => 0,
        Err(Error::TooLarge) => TOO_LARGE,
        Err(Error::OutOfMemory) => NO_MEMORY,
        Err(Error::Invalid(_)) => INVALID,
        Err(PIPE) => SEND_FAILED,
        Err(_) => READ_FAILED,
    })
}

struct Worker {
    pid: i32,
    fd: i32,
    frame: [u8; FRAME],
    used: usize,
}

impl Worker {
    fn receive(&mut self, job: &mut dyn DeltaJob) -> Result<()> {
        let n = posix::read(self.fd, &mut self.frame[self.used..]);
        if n == -EINTR as isize {
            return Ok(());
        }
        if n <= 0 {
            return Err(PIPE);
        }
        self.used += n as usize;
        let mut pos = 0;
        while self.used - pos >= 4 {
            let len = u32::from_le_bytes(self.frame[pos..pos + 4].try_into().unwrap()) as usize;
            if !(1..=FRAME - 4).contains(&len) {
                return Err(PIPE);
            }
            let end = pos + 4 + len;
            if end > self.used {
                break;
            }
            job.accept(&self.frame[pos + 4..end])?;
            pos = end;
        }
        self.frame.copy_within(pos..self.used, 0);
        self.used -= pos;
        Ok(())
    }

    fn reap(&mut self) -> Result<()> {
        let status = loop {
            match posix::waitpid(self.pid, 0) {
                Ok((pid, status)) if pid == self.pid as u32 => break status,
                Err(e) if e == -EINTR => continue,
                Err(e) if e == -ECHILD => {
                    // Never signal an unowned PID on the error path.
                    self.pid = 0;
                    return Err(Error::IoDuring("waiting for delta worker"));
                }
                _ => return Err(Error::IoDuring("waiting for delta worker")),
            }
        };
        self.pid = 0;
        if status & 0xff != 0 {
            return Err(Error::IoDuring("running delta worker"));
        }
        match status >> 8 {
            0 if self.used == 0 => Ok(()),
            0 | SEND_FAILED => Err(PIPE),
            READ_FAILED => Err(Error::IoDuring("reading delta bases")),
            TOO_LARGE => Err(Error::TooLarge),
            NO_MEMORY => Err(Error::OutOfMemory),
            INVALID => Err(Error::Invalid("pack delta")),
            _ => Err(Error::IoDuring("running delta worker")),
        }
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        posix::close(self.fd);
        if self.pid != 0 {
            cancel_child(self.pid);
        }
    }
}

pub(super) fn run(reader: &mut Reader, job: &mut dyn DeltaJob, budget: u64) -> Result<bool> {
    let count = worker_count();
    if count < 2 || posix::pread(reader.fd, &mut [0], 0) != 1 {
        return Ok(false);
    }
    let Some(control) = Page::new(Control {
        start: AtomicBool::new(false),
        next: AtomicUsize::new(0),
        remaining: AtomicU64::new(budget),
    }) else {
        return Ok(false);
    };
    let mut workers: Vec<Worker> = Vec::new();
    if workers.try_reserve_exact(count).is_err() {
        return Ok(false);
    }
    for _ in 0..count {
        let Ok((fd, out)) = posix::pipe() else { break };
        let pid = posix::fork();
        if pid == 0 {
            posix::close(fd);
            for sibling in &workers {
                posix::close(sibling.fd);
            }
            child(out, reader, job, &control);
        }
        // Close before the next fork so no sibling holds a writer open.
        posix::close(out);
        if pid < 0 {
            posix::close(fd);
            break;
        }
        workers.push(Worker {
            pid,
            fd,
            frame: [0; FRAME],
            used: 0,
        });
    }
    if workers.len() < 2 {
        return Ok(false);
    }
    control.start.store(true, Ordering::Release);
    while !workers.is_empty() {
        let mut poll = [PollFd::default(); MAX_WORKERS];
        for (slot, worker) in poll.iter_mut().zip(&workers) {
            slot.fd = worker.fd;
            slot.events = POLLIN;
        }
        let ready = posix::poll_timeout(&mut poll[..workers.len()], IDLE_MS);
        if ready == -EINTR {
            continue;
        }
        if ready <= 0 {
            return Err(Error::IoDuring("waiting for delta worker results"));
        }
        for i in (0..workers.len()).rev() {
            let events = poll[i].revents;
            if events & (POLLERR | POLLNVAL) != 0 {
                return Err(PIPE);
            }
            if events & POLLIN != 0 {
                workers[i].receive(job)?;
            } else if events & POLLHUP != 0 {
                workers.swap_remove(i).reap()?;
            }
        }
    }
    Ok(true)
}
