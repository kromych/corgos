//! A named rendezvous lives on the daemon process itself. The waiting
//! descriptor pair moves to one peer atomically, without additional refs.
use super::*;

pub(super) struct Listener {
    name: String,
    link: Link,
}

enum Link {
    Pending(usize, usize),
    Attached,
    Retrying,
}

impl PosixProc {
    pub fn inherit_mux(&self, child: &mut Self) {
        if self.mux.is_some() {
            // tmuxd only forks to launch a shell. Keep its control channel
            // and all other windows out of the new executable.
            child.fd_cloexec[3..].fill(true);
            child.mux_window = child.pid;
        } else {
            child.mux_window = self.mux_window;
        }
    }
}

impl PosixState {
    pub fn tmux(
        &mut self,
        pid: u32,
        op: u64,
        len: u64,
        shm: CapId,
        reply: &mut IpcMsg,
    ) -> Result<(), i32> {
        let caller = self.procs.get(&pid).ok_or(-ESRCH)?;
        if caller.exited || caller.uid != caller.euid {
            return Err(-EPERM);
        }
        let visible = |p: &&PosixProc| {
            !p.exited
                && p.mux.is_some()
                && same_tmux_owner(p.creds(), p.jail_id, caller.creds(), caller.jail_id)
        };
        if op == TMUX_LIST {
            let mut list = String::new();
            for p in self.procs.values().filter(visible) {
                if let Some(ref mux) = p.mux {
                    let state = match mux.link {
                        Link::Pending(..) => "detached",
                        Link::Attached => "attached",
                        Link::Retrying => "retrying",
                    };
                    list.push_str(&format!("{}: {state} (pid {})\n", mux.name, p.pid));
                }
            }
            if self.write_client_bytes(shm, list.as_bytes()) != list.len() {
                return Err(-EIO);
            }
            reply.words[0] = list.len() as u64;
            return Ok(());
        }
        if !(1..=32).contains(&len) {
            return Err(-EINVAL);
        }
        let bytes = self.read_client_bytes(shm, len as usize);
        let name = core::str::from_utf8(&bytes).map_err(|_| -EINVAL)?;
        if !valid_tmux_name(name) {
            return Err(-EINVAL);
        }
        let owner = self
            .procs
            .values()
            .filter(visible)
            .find(|p| p.mux.as_ref().is_some_and(|m| m.name == name))
            .map(|p| p.pid);
        let (read, write) = match op {
            TMUX_LISTEN => {
                if caller.exe_path != "/bin/tmuxd" || caller.mux_window != 0 || pid <= 1 {
                    return Err(-EPERM);
                }
                if owner.is_some_and(|target| target != pid) {
                    return Err(-EEXIST);
                }
                let p = self.procs.get_mut(&pid).ok_or(-ESRCH)?;
                if let Some(mux) = &mut p.mux {
                    if mux.name != name || matches!(mux.link, Link::Pending(..)) {
                        return Err(-EBUSY);
                    }
                    mux.link = Link::Retrying;
                } else {
                    if !matches!(p.fds.get(1), Some(Some(FdKind::PipeWrite(_)))) {
                        return Err(-EINVAL);
                    }
                    // Retain only the startup handshake. Neither an SSH socket
                    // nor a console descriptor can survive detachment.
                    let mut old = Vec::new();
                    for (fd, slot) in p.fds.iter_mut().enumerate() {
                        if fd != 1 {
                            old.extend(slot.take());
                        }
                    }
                    p.fds[0] = Some(FdKind::NullDev);
                    p.fds[2] = Some(FdKind::NullDev);
                    p.console_session = 0;
                    p.controlling_tty = None;
                    p.ppid = 0;
                    for fd in old {
                        self.close_fd_kind(fd);
                    }
                }
                self.check_display_owner();
                self.mux_listen(pid, name)?
            }
            TMUX_ATTACH => {
                let daemon = owner.ok_or(-ENOENT)?;
                if daemon == pid || caller.mux_window != 0 {
                    return Err(-EPERM);
                }
                let mut free = caller.fds.iter().enumerate().filter(|(_, f)| f.is_none());
                let read = free.next().ok_or(-EMFILE)?.0;
                let write = free.next().ok_or(-EMFILE)?.0;
                let server = self.procs.get_mut(&daemon).ok_or(-ESRCH)?;
                let mux = server.mux.as_mut().ok_or(-ENOENT)?;
                let (r, w) = match mux.link {
                    Link::Pending(r, w) => (r, w),
                    Link::Attached => return Err(-EBUSY),
                    Link::Retrying => return Err(-EAGAIN),
                };
                if !matches!(server.fds[r], Some(FdKind::PipeRead(_)))
                    || !matches!(server.fds[w], Some(FdKind::PipeWrite(_)))
                {
                    return Err(-EIO);
                }
                mux.link = Link::Attached;
                let pair = (server.fds[r].take(), server.fds[w].take());
                let client = self.procs.get_mut(&pid).ok_or(-ESRCH)?;
                client.fds[read] = pair.0;
                client.fds[write] = pair.1;
                for fd in [read, write] {
                    client.fd_cloexec[fd] = true;
                    client.fd_nonblock[fd] = false;
                }
                (read as i32, write as i32)
            }
            TMUX_KILL => {
                let target = owner.ok_or(-ENOENT)?;
                if target == pid {
                    return Err(-EPERM);
                }
                reply.words[0] = self.kill_process(pid, target, SIGKILL) as u64;
                return Ok(());
            }
            _ => return Err(-EINVAL),
        };
        reply.words[1] = read as u64;
        reply.words[2] = write as u64;
        Ok(())
    }

    fn mux_listen(&mut self, pid: u32, name: &str) -> Result<(i32, i32), i32> {
        let p = self.procs.get(&pid).ok_or(-ESRCH)?;
        self.check_user_fd_limit(p.uid, 4)?;
        if self.pipes.len() + 2 > MAX_PIPES || p.fds.iter().filter(|s| s.is_none()).count() < 4 {
            return Err(-EMFILE);
        }
        let (input, client_write) = self.create_pipe(pid, true, false, |_, _| Ok(()))?;
        let (client_read, output) = self.create_pipe(pid, true, false, |_, _| Ok(()))?;
        let link = Link::Pending(client_read as usize, client_write as usize);
        let p = self.procs.get_mut(&pid).ok_or(-ESRCH)?;
        if let Some(mux) = &mut p.mux {
            mux.link = link;
        } else {
            p.mux = Some(Listener {
                name: String::from(name),
                link,
            });
        }
        Ok((input, output))
    }

    pub(super) fn cleanup_mux(&mut self, pid: u32) {
        let Some(p) = self.procs.get_mut(&pid) else {
            return;
        };
        let daemon = p.mux.take().is_some();
        if !daemon && (pid == 0 || p.mux_window != pid) {
            return;
        }
        // Two levels: daemon -> window leaders -> all jobs, including
        // grandchildren that have already outlived their immediate parent.
        let jobs: Vec<_> = self
            .procs
            .values()
            .filter(|child| {
                !child.exited
                    && child.pid != pid
                    && if daemon {
                        child.ppid == pid && child.mux_window == child.pid
                    } else {
                        child.mux_window == pid
                    }
            })
            .map(|p| p.pid)
            .collect();
        for child in jobs.into_iter().rev() {
            self.kill_process_with_reason(0, child, SIGKILL, "tmux window closed");
        }
    }
}
