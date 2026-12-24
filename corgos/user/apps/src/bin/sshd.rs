//! OpenSSH-compatible SSH-2 server daemon (`/bin/sshd`).
//!
//! Uses `corgos_net::ssh` (`ecdh-sha2-nistp256`, `ecdsa-sha2-nistp256`, and
//! `chacha20-poly1305@openssh.com`) over `libposix` TCP sockets without `unsafe`
//! code:
//! - Authenticates via `publickey` (`/etc/ssh/authorized_keys`, ECDSA-P256) or
//!   constant-time `password` (`/etc/ssh/password`, default `"corgos"` for `root`).
//! - Supports `exec` remote commands, interactive `shell` channels, legacy
//!   `scp -O` (via `/bin/scp`), and the SFTP v3 `sftp` subsystem (via
//!   `/bin/sftp_server`), bridged over event-driven blocking `poll_timeout()`.
//!
//! Known limitations:
//! - Handles one client session at a time sequentially (no concurrent sessions).
//! - Uses a fixed development host key seed (`[0xC0; 32]`); port forwarding and
//!   pseudo-terminal allocation are not implemented.

#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

extern crate alloc;

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use corgos_abi::posix::{
    AF_INET, EAGAIN, IPPROTO_TCP, POLLHUP, POLLIN, POLLOUT, PollFd, SOCK_STREAM,
};
use corgos_net::ssh::{SshEvent, SshServerConfig, SshServerSession};
use corgos_net::tls;
use libcorgo::sys;
use libposix::{self as posix, pprintln};

fn send_all(fd: i32, data: &[u8]) -> bool {
    let mut off = 0usize;
    while off < data.len() {
        let n = posix::write(fd, &data[off..]);
        if n > 0 {
            off += n as usize;
        } else if n == -EAGAIN as isize {
            let mut pfd = [PollFd {
                fd,
                events: POLLOUT,
                revents: 0,
            }];
            let _ = posix::poll_timeout(&mut pfd, 50);
        } else {
            return false;
        }
    }
    true
}

fn spawn_subsystem(name: &str) -> Option<(u32, i32, i32)> {
    if name != "sftp" {
        return None;
    }
    let (in_r, in_w) = posix::pipe().ok()?;
    let (out_r, out_w) = posix::pipe().ok()?;
    let pid = posix::fork();
    if pid == 0 {
        let _ = posix::dup2(in_r, 0);
        let _ = posix::dup2(out_w, 1);
        posix::close(in_r);
        posix::close(in_w);
        posix::close(out_r);
        posix::close(out_w);
        posix::execve("/bin/sftp_server", &["sftp-server"]);
        posix::exit(127);
    } else if pid > 0 {
        posix::close(in_r);
        posix::close(out_w);
        Some((pid as u32, in_w, out_r))
    } else {
        posix::close(in_r);
        posix::close(in_w);
        posix::close(out_r);
        posix::close(out_w);
        None
    }
}

fn spawn_remote_cmd(cmd: Option<&str>) -> Option<(u32, i32, i32)> {
    let (in_r, in_w) = posix::pipe().ok()?;
    let (out_r, out_w) = posix::pipe().ok()?;
    let pid = posix::fork();
    if pid == 0 {
        let _ = posix::dup2(in_r, 0);
        let _ = posix::dup2(out_w, 1);
        let _ = posix::dup2(out_w, 2);
        posix::close(in_r);
        posix::close(in_w);
        posix::close(out_r);
        posix::close(out_w);
        match cmd {
            Some(c) => {
                // Native CorgOS admin/profiler utilities (`perf`, `jail`, etc.) require native
                // CorgOS capabilities (`CAP_PERF_READER`), so run via `/bin/sh -c` when matched.
                let first = c.split_whitespace().next().unwrap_or("");
                let native_bin = alloc::format!("/bin/{first}");
                let is_native = !first.is_empty()
                    && !first.contains('/')
                    && posix::stat(&native_bin).is_ok();
                if !is_native && posix::stat("/linux/bin/sh").is_ok() {
                    posix::execve("/linux/bin/sh", &["/bin/sh", "-c", c]);
                }
                posix::execve("/bin/sh", &["sh", "-c", c]);
            }
            None => {
                posix::execve("/bin/sh", &["sh", "--no-rc"]);
            }
        }
        posix::exit(127);
    } else if pid > 0 {
        posix::close(in_r);
        posix::close(out_w);
        Some((pid as u32, in_w, out_r))
    } else {
        posix::close(in_r);
        posix::close(in_w);
        posix::close(out_r);
        posix::close(out_w);
        None
    }
}

fn handle_client(sock: i32, cfg: SshServerConfig) {
    let mut sess = SshServerSession::new(cfg);
    let init_tx = sess.take_tx();
    if !send_all(sock, &init_tx) {
        return;
    }

    let mut child: Option<(u32, i32, i32)> = None; // (pid, stdin_w, stdout_r)
    let mut rx_buf = vec![0u8; 32768];
    let mut pipe_buf = vec![0u8; 32768];

    while !sess.is_closed() {
        let mut pfds = Vec::with_capacity(2);
        pfds.push(PollFd {
            fd: sock,
            events: POLLIN,
            revents: 0,
        });
        let poll_child_out = child.is_some() && sess.can_send_channel_data();
        if poll_child_out {
            if let Some((_, _, out_r)) = child {
                pfds.push(PollFd {
                    fd: out_r,
                    events: POLLIN,
                    revents: 0,
                });
            }
        }
        let ready = posix::poll_timeout(&mut pfds, 250);
        if ready <= 0 {
            continue;
        }

        // 1. Drain encrypted client packets from TCP socket.
        if (pfds[0].revents & (POLLIN | POLLHUP)) != 0 {
            let n = posix::read(sock, &mut rx_buf);
            if n <= 0 {
                break;
            }
            sess.feed_rx(&rx_buf[..n as usize]);
            for ev in sess.take_events() {
                match ev {
                    SshEvent::Authenticated { username } => {
                        pprintln!("[sshd] Authenticated user '{username}' via SSH-2");
                    }
                    SshEvent::Exec { command, .. } => {
                        pprintln!("[sshd] exec: {command}");
                        if let Some(c) = spawn_remote_cmd(Some(&command)) {
                            child = Some(c);
                        } else {
                            sess.send_channel_data(b"sshd: failed to spawn command\n");
                            sess.send_exit_and_close(127);
                        }
                    }
                    SshEvent::Shell { .. } => {
                        pprintln!("[sshd] interactive shell started");
                        if let Some(c) = spawn_remote_cmd(None) {
                            child = Some(c);
                        } else {
                            sess.send_channel_data(b"sshd: failed to spawn shell\n");
                            sess.send_exit_and_close(127);
                        }
                    }
                    SshEvent::Subsystem { name, .. } => {
                        pprintln!("[sshd] subsystem: {name}");
                        if let Some(c) = spawn_subsystem(&name) {
                            child = Some(c);
                        } else {
                            sess.send_exit_and_close(127);
                        }
                    }
                    SshEvent::ChannelData { data, .. } => {
                        if let Some((_, in_w, _)) = child {
                            if in_w >= 0 {
                                let _ = send_all(in_w, &data);
                            }
                        }
                    }
                    SshEvent::ChannelEof { .. } => {
                        if let Some((pid, in_w, out_r)) = child {
                            if in_w >= 0 {
                                posix::close(in_w);
                                child = Some((pid, -1, out_r));
                            }
                        }
                    }
                    SshEvent::ChannelClose { .. } | SshEvent::Disconnected => {}
                }
            }
        }

        // 2. Drain stdout/stderr from running child process and encrypt into SSH channel.
        if poll_child_out && pfds.len() > 1 && (pfds[1].revents & (POLLIN | POLLHUP)) != 0 {
            if let Some((pid, in_w, out_r)) = child {
                let n = posix::read(out_r, &mut pipe_buf);
                if n > 0 {
                    sess.send_channel_data(&pipe_buf[..n as usize]);
                } else {
                    if in_w >= 0 {
                        posix::close(in_w);
                    }
                    posix::close(out_r);
                    let exit_code = match posix::waitpid(pid as i32, 0) {
                        Ok((_, st)) => ((st >> 8) & 0xFF) as u32,
                        Err(_) => 0,
                    };
                    child = None;
                    sess.send_exit_and_close(exit_code);
                }
            }
        }

        let tx = sess.take_tx();
        if !tx.is_empty() && !send_all(sock, &tx) {
            break;
        }
    }

    if let Some((pid, in_w, out_r)) = child {
        if in_w >= 0 {
            posix::close(in_w);
        }
        posix::close(out_r);
        let _ = posix::waitpid(pid as i32, 0);
    }
}

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(arg0: u64) -> ! {
    let args = posix::read_args(arg0);
    let mut port: u16 = 22;
    let mut once = false;
    let mut i = 1usize;
    while i < args.len() {
        if (args[i] == "-p" || args[i] == "--port") && i + 1 < args.len() {
            port = args[i + 1].parse::<u16>().unwrap_or(22);
            i += 2;
        } else if args[i] == "--once" {
            once = true;
            i += 1;
        } else {
            i += 1;
        }
    }

    tls::mix_entropy(&sys::clock_ns().to_le_bytes());

    // Fixed development P-256 host key seed, with optional `/etc/ssh/*` credential overrides.
    let mut cfg = SshServerConfig::default_dev([0xC0u8; 32]);
    if let Ok(pw) = posix::read_file_to_string("/etc/ssh/password") {
        let trimmed = pw.trim();
        if !trimmed.is_empty() {
            cfg.password = String::from(trimmed);
        }
    }
    let mut auth_keys = 0usize;
    if let Ok(ak) = posix::read_file_to_string("/etc/ssh/authorized_keys") {
        auth_keys += cfg.load_authorized_keys(&ak);
    }

    let lfd = posix::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if lfd < 0 {
        pprintln!("[sshd] socket() failed: {lfd}");
        posix::exit(1);
    }
    if posix::bind(lfd, 0, port) != 0 {
        pprintln!("[sshd] bind(0.0.0.0:{port}) failed");
        posix::close(lfd);
        posix::exit(2);
    }
    if posix::listen(lfd, 8) != 0 {
        pprintln!("[sshd] listen() failed");
        posix::close(lfd);
        posix::exit(3);
    }
    pprintln!(
        "[sshd] CorgOS SSH-2 server listening on 0.0.0.0:{port} (ecdh-sha2-nistp256, chacha20-poly1305@openssh.com, authorized_keys={auth_keys})"
    );

    loop {
        let client_fd = posix::accept(lfd);
        if client_fd < 0 {
            posix::nanosleep(10_000_000);
            continue;
        }
        handle_client(client_fd, cfg.clone());
        posix::close(client_fd);
        if once {
            break;
        }
    }
    posix::close(lfd);
    posix::exit(0);
}
