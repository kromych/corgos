//! One foreground child, one anonymous control pipe. Closing the writer
//! revokes playback. Even a blocked or killed parent cannot extend a lease.
use super::*;
use corgos_abi::posix::{PollFd, EINTR, POLLOUT, SIGKILL, WNOHANG};
use corgos_net::matrix::{MAX_FRAME, MAX_LEASE_MS};

const STOP: &str = "Snout receiver stopped";
pub(super) struct Worker {
    fd: i32,
    pid: i32,
    generation: u64,
    owner: u32,
}

impl Worker {
    pub(super) fn start(generation: u64) -> Result<Self> {
        foreground()?;
        let owner = posix::getpid();
        let (r, w) = posix::pipe().map_err(|_| "cannot create private Snout pipe")?;
        let pid = posix::fork_job(true);
        if pid == 0 {
            posix::close(w);
            if r != 3 {
                if posix::dup2(r, 3) < 0 {
                    posix::exit(127);
                }
                posix::close(r);
            }
            posix::execve("/bin/snout", &["snout", "--matrix-receive"]);
            posix::exit(127);
        }
        posix::close(r);
        if pid < 0 {
            posix::close(w);
            return Err("cannot start Snout");
        }
        Ok(Self {
            fd: w,
            pid,
            generation,
            owner,
        })
    }

    pub(super) fn running(&mut self) -> Result<bool> {
        if self.pid <= 0 {
            return Ok(false);
        }
        match posix::waitpid(self.pid, WNOHANG) {
            Ok((0, _)) => Ok(true),
            Err(e) if e == -EINTR => Ok(true),
            Ok((_, code)) => {
                self.pid = 0;
                if code == 0 {
                    Ok(false)
                } else {
                    Err(STOP)
                }
            }
            Err(_) => Err(STOP),
        }
    }

    pub(super) fn notify(
        &self,
        target: &Target,
        start: Option<(&str, &str)>,
        expires: u64,
    ) -> Result<()> {
        self.roster(target, start, None, expires)
    }

    pub(super) fn roster(
        &self,
        target: &Target,
        start: Option<(&str, &str)>,
        protected_room: Option<&str>,
        expires: u64,
    ) -> Result<()> {
        let clock = now();
        let expires = expires.min(clock + MAX_LEASE_MS);
        if expires <= clock {
            return Err("Matrix session expired");
        }
        let mut packet = Secret(String::with_capacity(MAX_FRAME + 1));
        let op = match (start, protected_room) {
            (Some(_), Some(_)) => "start-e2ee",
            (Some(_), None) => "start",
            (None, _) => "roster",
        };
        write!(
            packet.0,
            "{op}\0{}\0{}\0{expires}",
            self.owner, self.generation
        )
        .map_err(|_| LIMIT)?;
        let mut append = |field: &str| {
            if field.is_empty()
                || !field.bytes().all(|b| b.is_ascii_graphic())
                || packet.len() + 1 + field.len() > MAX_FRAME
            {
                return Err(LIMIT);
            }
            packet.0.push('\0');
            packet.0.push_str(field);
            Ok(())
        };
        if let Some((jwt, identity)) = start {
            append(&target.service.signal)?;
            append(jwt)?;
            append(identity)?;
            if let Some(room) = protected_room {
                append(room)?;
            }
        }
        for peer in target.peers.keys() {
            append(peer)?;
        }
        self.write(packet)
    }

    #[cfg(feature = "matrix-device")]
    pub(super) fn key(&self, fields: [&str; 9], expires: u64) -> Result<()> {
        if expires <= now() {
            return Err(STOP);
        }
        let mut packet = Secret(String::with_capacity(2049));
        write!(
            packet.0,
            "key-v1\0{}\0{}\0{expires}",
            self.owner, self.generation
        )
        .map_err(|_| LIMIT)?;
        for field in fields {
            if field.is_empty()
                || !field.bytes().all(|b| b.is_ascii_graphic())
                || packet.len() + field.len() + 1 > 2048
            {
                return Err(LIMIT);
            }
            packet.0.push('\0');
            packet.0.push_str(field);
        }
        self.write(packet)
    }

    fn write(&self, mut packet: Secret) -> Result<()> {
        packet.0.push('\n');
        let mut fds = [PollFd {
            fd: self.fd,
            events: POLLOUT,
            revents: 0,
        }];
        if posix::poll_timeout(&mut fds, 0) != 1
            || fds[0].revents != POLLOUT
            || posix::write_private(self.fd, packet.as_bytes()) != packet.len() as isize
        {
            return Err(STOP);
        }
        Ok(())
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        posix::close(self.fd);
        let stop = now() + 700;
        while self.pid > 0 && now() < stop && self.running() == Ok(true) {
            sys::thread_sleep_ns(20_000_000);
        }
        if self.pid > 0 && self.running() == Ok(true) {
            posix::kill(self.pid as u32, SIGKILL);
            let _ = posix::waitpid(self.pid, 0);
        }
        posix::set_fg_pid(0);
        if foreground().is_ok() {
            posix::set_tty_mode(0, true, true);
        }
    }
}
