//! OpenSSH-compatible SSH-2 server daemon (`/bin/sshd`).
//!
//! Uses `corgos_net::ssh` (`ecdh-sha2-nistp256`, `ecdsa-sha2-nistp256`, and
//! `chacha20-poly1305@openssh.com`) over `libposix` TCP sockets without `unsafe`
//! code:
//! - Authenticates via `publickey` (`/etc/ssh/authorized_keys`, ECDSA-P256) or
//!   constant-time `password` (`/etc/ssh/password`, default `"corgos"` for `root`).
//! - Supports `exec` remote commands, interactive `shell` channels, legacy
//!   `scp -O` (direct `/bin/scp` exec without an intermediate shell), and the
//!   SFTP v3 `sftp` subsystem (`/bin/sftp_server`), bridged over a full-duplex
//!   non-blocking `poll_timeout()` event loop.
//!
//! Known limitations:
//! - Uses a fixed development host key seed (`[0xC0; 32]`); port forwarding and
//!   pseudo-terminal allocation are not implemented.

#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

extern crate alloc;

use alloc::collections::VecDeque;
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

fn send_all_sock(fd: i32, data: &[u8]) -> bool {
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

fn flush_sess_tx(sock: i32, sess: &mut SshServerSession) -> bool {
    while !sess.tx_pending().is_empty() {
        let pending = sess.tx_pending();
        let chunk = pending.len().min(262_144);
        let n = posix::write(sock, &pending[..chunk]);
        if n > 0 {
            sess.consume_tx(n as usize);
        } else if n == -EAGAIN as isize {
            return true; // Will continue flushing when socket becomes writable
        } else {
            return false;
        }
    }
    true
}

fn spawn_subsystem(name: &str, client_sock: i32) -> Option<(u32, i32, i32)> {
    if name != "sftp" {
        return None;
    }
    let (in_r, in_w) = posix::pipe().ok()?;
    let (out_r, out_w) = posix::pipe().ok()?;
    let pid = posix::fork();
    if pid == 0 {
        posix::close(client_sock);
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

fn spawn_remote_cmd(cmd: Option<&str>, client_sock: i32) -> Option<(u32, i32, i32)> {
    let (in_r, in_w) = posix::pipe().ok()?;
    let (out_r, out_w) = posix::pipe().ok()?;
    let pid = posix::fork();
    if pid == 0 {
        // Close the parent's TCP socket in the child so it never leaks an open socket ref.
        posix::close(client_sock);
        let _ = posix::dup2(in_r, 0);
        let _ = posix::dup2(out_w, 1);
        let _ = posix::dup2(out_w, 2);
        posix::close(in_r);
        posix::close(in_w);
        posix::close(out_r);
        posix::close(out_w);
        match cmd {
            Some(c) => {
                // Fast path: invoke `/bin/scp` directly without spawning an intermediate shell
                // when the command has no shell metacharacters.
                let trimmed = c.trim();
                let simple = !trimmed.contains(['|', ';', '&', '>', '<', '$', '`', '\'', '"']);
                if simple && (trimmed.starts_with("scp ") || trimmed.starts_with("/bin/scp ")) {
                    let argv: Vec<&str> = trimmed.split_whitespace().collect();
                    if !argv.is_empty() {
                        posix::execve("/bin/scp", &argv);
                    }
                }
                let first = trimmed.split_whitespace().next().unwrap_or("");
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

fn flush_child_stdin(
    in_w: i32,
    in_queue: &mut VecDeque<u8>,
    in_eof_pending: bool,
    child: &mut Option<(u32, i32, i32)>,
) {
    while in_w >= 0 && !in_queue.is_empty() {
        let (s1, _) = in_queue.as_slices();
        let chunk = s1.len().min(262_144);
        let n = posix::write(in_w, &s1[..chunk]);
        if n > 0 {
            in_queue.drain(..n as usize);
        } else if n == -EAGAIN as isize {
            break;
        } else {
            in_queue.clear();
            posix::close(in_w);
            if let Some((pid, _, out_r)) = *child {
                *child = Some((pid, -1, out_r));
            }
            return;
        }
    }
    if in_eof_pending && in_queue.is_empty() && in_w >= 0 {
        posix::close(in_w);
        if let Some((pid, _, out_r)) = *child {
            *child = Some((pid, -1, out_r));
        }
    }
}

fn handle_client(sock: i32, cfg: SshServerConfig, verbose: bool) {
    let mut sess = SshServerSession::new(cfg);
    let init_tx = sess.take_tx();
    if !send_all_sock(sock, &init_tx) {
        return;
    }

    let mut child: Option<(u32, i32, i32)> = None; // (pid, stdin_w, stdout_r)
    let mut in_queue: VecDeque<u8> = VecDeque::with_capacity(262_144);
    let mut in_eof_pending = false;
    let mut rx_buf = vec![0u8; 262_144];
    let mut pipe_buf = vec![0u8; 262_144];

    while !sess.is_closed() {
        // Flush any already-queued child stdin or SSH TX bytes before waiting in poll.
        if let Some((_, in_w, _)) = child {
            flush_child_stdin(in_w, &mut in_queue, in_eof_pending, &mut child);
        }
        if !flush_sess_tx(sock, &mut sess) {
            break;
        }

        let mut pfds = Vec::with_capacity(3);
        let mut sock_ev: i16 = 0;
        if in_queue.len() < 1024 * 1024 {
            sock_ev |= POLLIN;
        }
        if !sess.tx_pending().is_empty() {
            sock_ev |= POLLOUT;
        }
        pfds.push(PollFd {
            fd: sock,
            events: sock_ev,
            revents: 0,
        });

        let mut out_idx: Option<usize> = None;
        if child.is_some() && sess.can_send_channel_data() && sess.tx_pending().len() < 1024 * 1024 {
            if let Some((_, _, out_r)) = child {
                out_idx = Some(pfds.len());
                pfds.push(PollFd {
                    fd: out_r,
                    events: POLLIN,
                    revents: 0,
                });
            }
        }
        let mut in_idx: Option<usize> = None;
        if !in_queue.is_empty() {
            if let Some((_, in_w, _)) = child {
                if in_w >= 0 {
                    in_idx = Some(pfds.len());
                    pfds.push(PollFd {
                        fd: in_w,
                        events: POLLOUT,
                        revents: 0,
                    });
                }
            }
        }

        let ready = posix::poll_timeout(&mut pfds, 250);
        if ready <= 0 {
            continue;
        }

        // 1. Flush pending SSH TX bytes first if socket became writable.
        if (pfds[0].revents & POLLOUT) != 0 && !flush_sess_tx(sock, &mut sess) {
            break;
        }

        // 2. Drain encrypted client packets from TCP socket directly into the channel callback.
        if (pfds[0].revents & (POLLIN | POLLHUP)) != 0 {
            let n = posix::read(sock, &mut rx_buf);
            if n <= 0 {
                break;
            }
            sess.feed_rx_with(&rx_buf[..n as usize], |_ch, data| {
                if let Some((_, in_w, _)) = child {
                    if in_w >= 0 {
                        if in_queue.is_empty() {
                            let mut off = 0usize;
                            while off < data.len() {
                                let w = posix::write(in_w, &data[off..]);
                                if w > 0 {
                                    off += w as usize;
                                } else {
                                    if w == -EAGAIN as isize {
                                        in_queue.extend(&data[off..]);
                                    }
                                    break;
                                }
                            }
                        } else {
                            in_queue.extend(data);
                        }
                    }
                } else {
                    // Pipelined data arrived before `SshEvent::Exec` spawned `child`.
                    in_queue.extend(data);
                }
            });
            // Flush protocol replies (`WINDOW_ADJUST`, `CHANNEL_SUCCESS`, etc.) right away
            // before servicing child stdin pipe backpressure.
            if !flush_sess_tx(sock, &mut sess) {
                break;
            }
            for ev in sess.take_events() {
                match ev {
                    SshEvent::Authenticated { username } => {
                        if verbose {
                            pprintln!("[sshd] Authenticated user '{username}' via SSH-2");
                        }
                    }
                    SshEvent::Exec { command, .. } => {
                        if verbose {
                            pprintln!("[sshd] exec: {command}");
                        }
                        if let Some(c) = spawn_remote_cmd(Some(&command), sock) {
                            child = Some(c);
                        } else {
                            sess.send_channel_data(b"sshd: failed to spawn command\n");
                            sess.send_exit_and_close(127);
                        }
                    }
                    SshEvent::Shell { .. } => {
                        if verbose {
                            pprintln!("[sshd] interactive shell started");
                        }
                        if let Some(c) = spawn_remote_cmd(None, sock) {
                            child = Some(c);
                        } else {
                            sess.send_channel_data(b"sshd: failed to spawn shell\n");
                            sess.send_exit_and_close(127);
                        }
                    }
                    SshEvent::Subsystem { name, .. } => {
                        if verbose {
                            pprintln!("[sshd] subsystem: {name}");
                        }
                        if let Some(c) = spawn_subsystem(&name, sock) {
                            child = Some(c);
                        } else {
                            sess.send_exit_and_close(127);
                        }
                    }
                    SshEvent::ChannelData { data, .. } => {
                        if let Some((_, in_w, _)) = child {
                            if in_w >= 0 {
                                // Fast path: write straight to pipe if queue is empty.
                                if in_queue.is_empty() {
                                    let mut off = 0usize;
                                    while off < data.len() {
                                        let w = posix::write(in_w, &data[off..]);
                                        if w > 0 {
                                            off += w as usize;
                                        } else {
                                            if w == -EAGAIN as isize {
                                                in_queue.extend(&data[off..]);
                                            }
                                            break;
                                        }
                                    }
                                } else {
                                    in_queue.extend(&data);
                                }
                            }
                        }
                    }
                    SshEvent::ChannelEof { .. } => {
                        in_eof_pending = true;
                        if let Some((_, in_w, _)) = child {
                            flush_child_stdin(in_w, &mut in_queue, in_eof_pending, &mut child);
                        }
                    }
                    SshEvent::ChannelClose { .. } | SshEvent::Disconnected => {}
                }
            }
            if !in_queue.is_empty() {
                if let Some((_, in_w, _)) = child {
                    flush_child_stdin(in_w, &mut in_queue, in_eof_pending, &mut child);
                }
            }
        }

        // 3. Flush queued child stdin if pipe became writable.
        if let Some(idx) = in_idx {
            if (pfds[idx].revents & POLLOUT) != 0 {
                if let Some((_, in_w, _)) = child {
                    flush_child_stdin(in_w, &mut in_queue, in_eof_pending, &mut child);
                }
            }
        }

        // 4. Drain stdout/stderr from running child process in a burst and encrypt into SSH channel.
        if let Some(idx) = out_idx {
            if (pfds[idx].revents & (POLLIN | POLLHUP)) != 0 {
                if let Some((pid, in_w, out_r)) = child {
                    let mut burst_bytes = 0usize;
                    loop {
                        let n = posix::read(out_r, &mut pipe_buf);
                        if n > 0 {
                            sess.send_channel_data(&pipe_buf[..n as usize]);
                            burst_bytes += n as usize;
                            if burst_bytes >= 262_144 || !sess.can_send_channel_data() {
                                break;
                            }
                            let mut probe = [PollFd {
                                fd: out_r,
                                events: POLLIN,
                                revents: 0,
                            }];
                            if posix::poll(&mut probe) <= 0 || (probe[0].revents & POLLIN) == 0 {
                                break;
                            }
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
                            break;
                        }
                    }
                }
            }
        }

        if !flush_sess_tx(sock, &mut sess) {
            break;
        }
    }

    // Drain any final queued exit-status/EOF/close bytes before tearing down the socket.
    let final_tx = sess.take_tx();
    if !final_tx.is_empty() {
        let _ = send_all_sock(sock, &final_tx);
    }

    if let Some((pid, in_w, out_r)) = child {
        if in_w >= 0 {
            posix::close(in_w);
        }
        posix::close(out_r);
        let _ = posix::waitpid(pid as i32, 0);
    }
}

fn load_server_config() -> (SshServerConfig, usize) {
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
    (cfg, auth_keys)
}

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(arg0: u64) -> ! {
    let args = posix::read_args(arg0);
    let mut port: u16 = 22;
    let mut once = false;
    let mut verbose = false;
    let mut daemon = false;
    let mut i = 1usize;
    while i < args.len() {
        if (args[i] == "-p" || args[i] == "--port") && i + 1 < args.len() {
            port = args[i + 1].parse::<u16>().unwrap_or(22);
            i += 2;
        } else if args[i] == "--once" {
            once = true;
            i += 1;
        } else if args[i] == "--daemon" {
            daemon = true;
            i += 1;
        } else if args[i] == "-v" || args[i] == "--verbose" {
            verbose = true;
            i += 1;
        } else {
            i += 1;
        }
    }

    tls::mix_entropy(&sys::clock_ns().to_le_bytes());

    let (_cfg, auth_keys) = load_server_config();

    let lfd = posix::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if lfd < 0 {
        if daemon {
            libcorgo::uprintln!("[sshd] socket() failed: {lfd}");
        } else {
            pprintln!("[sshd] socket() failed: {lfd}");
        }
        posix::exit(1);
    }
    if posix::bind(lfd, 0, port) != 0 {
        if daemon {
            libcorgo::uprintln!("[sshd] bind(0.0.0.0:{port}) failed (already listening?)");
        } else {
            pprintln!("[sshd] bind(0.0.0.0:{port}) failed (already listening?)");
        }
        posix::close(lfd);
        posix::exit(2);
    }
    if posix::listen(lfd, 32) != 0 {
        if daemon {
            libcorgo::uprintln!("[sshd] listen() failed");
        } else {
            pprintln!("[sshd] listen() failed");
        }
        posix::close(lfd);
        posix::exit(3);
    }
    if daemon {
        libcorgo::uprintln!(
            "[sshd] CorgOS SSH-2 server listening on 0.0.0.0:{port} (concurrent fork, ecdh-sha2-nistp256, chacha20-poly1305@openssh.com, authorized_keys={auth_keys})"
        );
    } else {
        pprintln!(
            "[sshd] CorgOS SSH-2 server listening on 0.0.0.0:{port} (concurrent fork, ecdh-sha2-nistp256, chacha20-poly1305@openssh.com, authorized_keys={auth_keys})"
        );
    }

    let mut active_children: usize = 0;
    loop {
        while matches!(posix::waitpid(-1, 1), Ok((p, _)) if p > 0) {
            active_children = active_children.saturating_sub(1);
        }
        if active_children > 0 {
            let mut pfd = [PollFd {
                fd: lfd,
                events: POLLIN,
                revents: 0,
            }];
            let ready = posix::poll_timeout(&mut pfd, 250);
            if ready <= 0 || (pfd[0].revents & POLLIN) == 0 {
                continue;
            }
        }
        let client_fd = posix::accept(lfd);
        if client_fd < 0 {
            posix::nanosleep(10_000_000);
            continue;
        }
        while matches!(posix::waitpid(-1, 1), Ok((p, _)) if p > 0) {
            active_children = active_children.saturating_sub(1);
        }
        // Reload `/etc/ssh/authorized_keys` and `/etc/ssh/password` on each connection so key updates apply immediately.
        let (conn_cfg, _) = load_server_config();
        if once {
            handle_client(client_fd, conn_cfg, verbose);
            posix::close(client_fd);
            break;
        }
        let pid = posix::fork();
        if pid == 0 {
            posix::close(lfd);
            handle_client(client_fd, conn_cfg, verbose);
            posix::close(client_fd);
            posix::exit(0);
        } else if pid > 0 {
            active_children = active_children.saturating_add(1);
            posix::close(client_fd);
        } else {
            handle_client(client_fd, conn_cfg, verbose);
            posix::close(client_fd);
        }
    }
    posix::close(lfd);
    posix::exit(0);
}
