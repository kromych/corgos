//! One authenticated operation at a time per client. A fresh fork inherits
//! the request, so credentials never travel in arguments, files or pipes.
//! The single return pipe carries only display state or a static error.
use alloc::{string::String, vec::Vec};
use corgos_abi::posix::{PollFd, POLLERR, POLLHUP, POLLIN, SIGKILL, WNOHANG};
use corgos_gfx::mail::{Mail, Reply, Request};
use libcorgo::sys;
use libposix as posix;

mod files;
mod frame;
mod operations;

type Result<T> = core::result::Result<T, &'static str>;
type Outcome = core::result::Result<Reply, String>;

fn child(fd: i32, mail: &Mail, request: Request, stage: Option<&files::Stage>) -> ! {
    // Native per-process table has 256 slots. Do not hold unrelated
    // terminal, compositor, network or pipeline descriptors alive.
    for other in 0..256 {
        if other != fd && !stage.is_some_and(|s| s.fd == other) {
            posix::close(other);
        }
    }
    let result = operations::perform(mail, request, stage);
    let data = frame::encode(result);
    let ok = crate::blocking_io::write_all(fd, &data).is_ok();
    posix::close(fd);
    posix::exit(i32::from(!ok))
}

struct Job {
    id: u64,
    request: Request,
    pid: i32,
    fd: i32,
    deadline: u64,
    data: Vec<u8>,
    stage: Option<files::Stage>,
    expected: usize,
}

impl Job {
    fn start(mail: &Mail, id: u64, request: Request) -> Result<Self> {
        let (stage, expected) = if request == Request::Save {
            let info = mail
                .letter
                .files
                .get(mail.part)
                .ok_or("Select an attachment")?;
            (Some(files::Stage::new(&mail.path)?), info.bytes)
        } else {
            (None, 0)
        };
        let (read, write) = posix::pipe().map_err(|_| "Cannot create mail pipe")?;
        let pid = posix::fork();
        if pid == 0 {
            child(write, mail, request, stage.as_ref());
        }
        posix::close(write);
        if pid < 0 {
            posix::close(read);
            return Err("Cannot start mail worker");
        }
        Ok(Self {
            id,
            request,
            pid,
            fd: read,
            stage,
            expected,
            data: Vec::new(),
            deadline: sys::clock_ns().saturating_add(120_000_000_000),
        })
    }

    fn interrupted(&self) -> Outcome {
        Err(if self.request == Request::Send {
            "Delivery unknown. Check the mailbox before resending"
        } else if sys::clock_ns() >= self.deadline {
            "Mail operation timed out"
        } else {
            "Mail worker interrupted"
        }
        .into())
    }

    fn read(&mut self) -> Option<Outcome> {
        if sys::clock_ns() >= self.deadline {
            return Some(self.interrupted());
        }
        let mut chunk = [0; 4096];
        for _ in 0..16 {
            let mut fds = [PollFd {
                fd: self.fd,
                events: POLLIN,
                revents: 0,
            }];
            match posix::poll_timeout(&mut fds, 0) {
                0 => return None,
                n if n < 0 => return Some(self.interrupted()),
                _ => (),
            }
            if fds[0].revents & POLLIN != 0 {
                let n = posix::read_private(self.fd, &mut chunk);
                if n < 0 || self.data.len() + n as usize > frame::LIMIT {
                    return Some(self.interrupted());
                }
                if n != 0 {
                    self.data.extend_from_slice(&chunk[..n as usize]);
                    continue;
                }
            } else if fds[0].revents & (POLLERR | POLLHUP) == 0 {
                return Some(self.interrupted());
            }
            let status = match posix::waitpid(self.pid, WNOHANG) {
                Ok((0, _)) => return None,
                Ok((_, status)) => status,
                Err(_) => -1,
            };
            self.pid = 0;
            if status != 0 {
                return Some(self.interrupted());
            }
            let outcome = frame::decode(&self.data, self.request);
            if let (Ok(Reply::Saved), Some(stage)) = (&outcome, &mut self.stage) {
                if let Err(reason) = stage.publish(self.expected) {
                    return Some(Err(reason.into()));
                }
            }
            return Some(outcome);
        }
        None
    }
}

impl Drop for Job {
    fn drop(&mut self) {
        posix::close(self.fd);
        if self.pid > 0 {
            posix::kill(self.pid as u32, SIGKILL);
            let _ = posix::waitpid(self.pid, WNOHANG);
        }
        self.data.fill(0);
        core::hint::black_box(&self.data);
    }
}

#[derive(Default)]
pub struct Loader(Option<Job>);

impl Loader {
    /// Call regularly while mail.busy(), and once after cancel or close.
    /// Dropping the loader also stops and reaps any outstanding request.
    pub fn poll(&mut self, mail: &mut Mail) -> bool {
        if self
            .0
            .as_ref()
            .is_some_and(|job| mail.pending() != Some((job.id, job.request)))
        {
            self.0 = None;
        }
        let Some((id, request)) = mail.pending() else {
            return false;
        };
        if self.0.is_none() {
            match Job::start(mail, id, request) {
                Ok(job) => self.0 = Some(job),
                Err(reason) => {
                    mail.complete(id, Err(reason.into()));
                    return true;
                }
            }
        }
        if let Some(result) = self.0.as_mut().and_then(Job::read) {
            self.0 = None;
            mail.complete(id, result);
            return true;
        }
        false
    }
}
