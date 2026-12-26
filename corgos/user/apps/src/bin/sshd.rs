//! OpenSSH-compatible SSH-2 server daemon (`/bin/sshd`).
//!
//! Uses `corgos_net::ssh` (`ecdh-sha2-nistp256`, `ecdsa-sha2-nistp256`, and
//! `chacha20-poly1305@openssh.com`) over `libposix` TCP sockets without `unsafe`
//! code:
//! - Generates and persists a per-host ECDSA P-256 private key at
//!   `/etc/ssh/ssh_host_ecdsa_key` (`0600 root:root`) and public key at
//!   `/etc/ssh/ssh_host_ecdsa_key.pub` (`0644 root:root`).
//! - Authenticates any local account via `publickey` (`StrictModes`-checked
//!   `~/.ssh/authorized_keys`) or constant-time PBKDF2 password verification.
//! - Supports `exec`, interactive PTY `shell` (`pty-req` / `window-change`),
//!   direct `/bin/scp`, and the SFTP v3 subsystem (`/bin/sftp_server`).
//!
//! Known limitations: port forwarding and Ed25519/RSA host keys are not
//! implemented.

#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

extern crate alloc;

use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use corgos_abi::posix::{
    AF_INET, EAGAIN, IPPROTO_TCP, O_CREAT, O_TRUNC, O_WRONLY, POLLHUP, POLLIN, POLLOUT, PollFd,
    SOCK_STREAM,
};
use corgos_elf_posix::auth::{find_user_by_name, parse_passwd, PasswdEntry};
use corgos_net::pki::{format_openssh_p256_pubkey, is_private_key_mode_safe};
use corgos_net::ssh::{
    parse_openssh_authorized_p256_line, SshEvent, SshServerConfig, SshServerSession, SshUserAccount,
};
use corgos_net::tls::{self, P256TlsSigningKey};
use libcorgo::sys;
use libposix::{self as posix, pprintln};

fn verify_password_via_posix(username: &str, password: &str) -> bool {
    posix::auth_verify(username, password).is_ok()
}

fn drop_privileges_or_exit(user: &PasswdEntry) {
    if posix::setgid(user.gid) < 0 || posix::setuid(user.uid) < 0 {
        posix::exit(126);
    }
    if posix::geteuid() != user.uid || posix::getegid() != user.gid {
        posix::exit(126);
    }
    // If `setuid` automatically confined a jailed-home user, `cwd` is already set to their
    // virtual home inside the jail; avoid overriding it unless chdir succeeds.
    if posix::chdir(&user.home) < 0 {
        let cur = posix::getcwd();
        if cur.is_empty() {
            let _ = posix::chdir("/");
        }
    }
}

fn lookup_user_account(username: &str) -> Option<PasswdEntry> {
    let text = posix::read_file_to_string("/etc/passwd").ok()?;
    let users = parse_passwd(&text);
    find_user_by_name(&users, username).cloned()
}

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

fn spawn_subsystem(name: &str, client_sock: i32, user: &PasswdEntry) -> Option<(u32, i32, i32)> {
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
        drop_privileges_or_exit(user);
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

fn spawn_remote_cmd(
    cmd: Option<&str>,
    client_sock: i32,
    pty_allocated: bool,
    pty_cols: u16,
    pty_rows: u16,
    user: &PasswdEntry,
) -> Option<(u32, i32, i32)> {
    let (in_r, in_w) = posix::pipe().ok()?;
    let (out_r, out_w) = posix::pipe().ok()?;
    if pty_allocated {
        let _ = posix::pty_set_size(in_w, pty_cols, pty_rows);
        let _ = posix::pty_set_size(out_r, pty_cols, pty_rows);
    }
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
        drop_privileges_or_exit(user);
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
                    && !first.starts_with('.')
                    && posix::stat(&native_bin).is_ok();
                if !is_native && user.uid == 0 && posix::stat("/linux/bin/sh").is_ok() {
                    posix::execve("/linux/bin/sh", &["/bin/sh", "-c", c]);
                }
                posix::execve("/bin/sh", &["sh", "-c", c]);
            }
            None => {
                let shell = if user.shell.is_empty() {
                    "/bin/sh"
                } else {
                    user.shell.as_str()
                };
                if pty_allocated {
                    posix::execve(shell, &["sh", "--no-rc", "--pty"]);
                } else {
                    posix::execve(shell, &["sh", "--no-rc"]);
                }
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

/// Translate bare `\n` (not preceded by `\r`) into `\r\n` (`ONLCR`) for PTY sessions
/// so raw remote terminals render command output without stair-stepping.
fn translate_onlcr(src: &[u8], prev_cr: &mut bool, dst: &mut Vec<u8>) {
    dst.clear();
    dst.reserve(src.len() + 32);
    for &b in src {
        if b == b'\n' && !*prev_cr {
            dst.push(b'\r');
        }
        dst.push(b);
        *prev_cr = b == b'\r';
    }
}

const MAX_CONCURRENT_SSH: usize = 16;
const PRE_AUTH_TIMEOUT_NS: u64 = 15_000_000_000; // 15 seconds pre-auth Slowloris limit
const MAX_IN_QUEUE_BYTES: usize = 2 * 1024 * 1024;

fn handle_client(sock: i32, cfg: SshServerConfig, verbose: bool) {
    // Re-seed per-connection CSPRNG after `fork()` so concurrent sessions never share KEX entropy.
    let start_ns = sys::clock_ns();
    tls::mix_entropy(&start_ns.to_le_bytes());
    tls::mix_entropy(&posix::getpid().to_le_bytes());

    let mut sess = SshServerSession::new(cfg);
    let init_tx = sess.take_tx();
    if !send_all_sock(sock, &init_tx) {
        return;
    }

    let mut child: Option<(u32, i32, i32)> = None; // (pid, stdin_w, stdout_r)
    let mut authed_user: Option<PasswdEntry> = None;
    let mut pty_allocated = false;
    let mut pty_cols: u16 = 80;
    let mut pty_rows: u16 = 24;
    let mut prev_out_cr = false;
    let mut onlcr_buf: Vec<u8> = Vec::new();
    let mut in_queue: VecDeque<u8> = VecDeque::with_capacity(262_144);
    let mut in_eof_pending = false;
    let mut rx_buf = vec![0u8; 262_144];
    let mut pipe_buf = vec![0u8; 262_144];

    while !sess.is_closed() {
        if !sess.is_authenticated() && sys::clock_ns().saturating_sub(start_ns) >= PRE_AUTH_TIMEOUT_NS {
            break;
        }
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
                        } else if in_queue.len().saturating_add(data.len()) <= MAX_IN_QUEUE_BYTES {
                            in_queue.extend(data);
                        }
                    }
                } else if in_queue.len().saturating_add(data.len()) <= MAX_IN_QUEUE_BYTES {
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
                        authed_user = lookup_user_account(&username);
                        if verbose {
                            pprintln!("[sshd] Authenticated user '{username}' via SSH-2");
                        }
                    }
                    SshEvent::PtyReq { cols, rows, .. } => {
                        pty_allocated = true;
                        pty_cols = if cols == 0 { 80 } else { (cols as u16).clamp(20, 320) };
                        pty_rows = if rows == 0 { 24 } else { (rows as u16).clamp(6, 120) };
                    }
                    SshEvent::WindowChange { cols, rows, .. } => {
                        pty_cols = if cols == 0 { 80 } else { (cols as u16).clamp(20, 320) };
                        pty_rows = if rows == 0 { 24 } else { (rows as u16).clamp(6, 120) };
                        if let Some((_, in_w, out_r)) = child {
                            if in_w >= 0 {
                                let _ = posix::pty_set_size(in_w, pty_cols, pty_rows);
                            }
                            let _ = posix::pty_set_size(out_r, pty_cols, pty_rows);
                        }
                    }
                    SshEvent::Exec { command, .. } => {
                        if verbose {
                            pprintln!("[sshd] exec: {command}");
                        }
                        if let Some(ref user) = authed_user {
                            if let Some(c) = spawn_remote_cmd(
                                Some(&command),
                                sock,
                                pty_allocated,
                                pty_cols,
                                pty_rows,
                                user,
                            ) {
                                child = Some(c);
                            } else {
                                sess.send_channel_data(b"sshd: failed to spawn command\n");
                                sess.send_exit_and_close(127);
                            }
                        } else {
                            sess.send_exit_and_close(126);
                        }
                    }
                    SshEvent::Shell { .. } => {
                        if verbose {
                            pprintln!("[sshd] interactive shell started");
                        }
                        if let Some(ref user) = authed_user {
                            if let Some(c) =
                                spawn_remote_cmd(None, sock, pty_allocated, pty_cols, pty_rows, user)
                            {
                                child = Some(c);
                            } else {
                                sess.send_channel_data(b"sshd: failed to spawn shell\n");
                                sess.send_exit_and_close(127);
                            }
                        } else {
                            sess.send_exit_and_close(126);
                        }
                    }
                    SshEvent::Subsystem { name, .. } => {
                        if verbose {
                            pprintln!("[sshd] subsystem: {name}");
                        }
                        if let Some(ref user) = authed_user {
                            if let Some(c) = spawn_subsystem(&name, sock, user) {
                                child = Some(c);
                            } else {
                                sess.send_exit_and_close(127);
                            }
                        } else {
                            sess.send_exit_and_close(126);
                        }
                    }
                    SshEvent::Signal { signal_name, .. } => {
                        if let Some((pid, in_w, _)) = child {
                            if signal_name == "INT" && pty_allocated && in_w >= 0 {
                                let _ = posix::write(in_w, &[0x03]);
                            } else if let Some(sig) = corgos_abi::posix::parse_signal(&signal_name) {
                                let _ = posix::kill(pid, sig);
                            }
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
                            let slice = &pipe_buf[..n as usize];
                            if pty_allocated {
                                translate_onlcr(slice, &mut prev_out_cr, &mut onlcr_buf);
                                sess.send_channel_data(&onlcr_buf);
                            } else {
                                sess.send_channel_data(slice);
                            }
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

fn parse_hex_key32(text: &str) -> Option<[u8; 32]> {
    let hex = text.trim().as_bytes();
    if hex.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, chunk) in hex.as_chunks::<2>().0.iter().enumerate() {
        let hi = (chunk[0] as char).to_digit(16)? as u8;
        let lo = (chunk[1] as char).to_digit(16)? as u8;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

fn load_or_generate_host_key() -> P256TlsSigningKey {
    const PRIV_PATH: &str = "/etc/ssh/ssh_host_ecdsa_key";
    const PUB_PATH: &str = "/etc/ssh/ssh_host_ecdsa_key.pub";

    if let Ok(st) = posix::lstat(PRIV_PATH) {
        if is_private_key_mode_safe(st.st_mode, st.st_uid, 0) {
            if let Ok(text) = posix::read_file_to_string(PRIV_PATH) {
                if let Some(seed) = parse_hex_key32(&text) {
                    if let Ok(key) = P256TlsSigningKey::from_raw_bytes(&seed) {
                        return key;
                    }
                }
            }
        }
    }

    // Generate a fresh host-unique ECDSA P-256 key using CSPRNG mixed with system telemetry.
    tls::mix_entropy(&sys::clock_ns().to_le_bytes());
    tls::mix_entropy(&sys::clock_realtime_ns().to_le_bytes());
    tls::mix_entropy(&posix::getpid().to_le_bytes());
    let host = posix::gethostname();
    tls::mix_entropy(host.as_bytes());
    let mut seed = [0u8; 32];
    let key = loop {
        tls::fill_random(&mut seed);
        if let Ok(k) = P256TlsSigningKey::from_raw_bytes(&seed) {
            break k;
        }
    };

    let _ = posix::mkdir("/etc/ssh", 0o700);
    let _ = posix::chmod("/etc/ssh", 0o700);
    let mut hex = alloc::string::String::with_capacity(65);
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for &b in &seed {
        hex.push(HEX[(b >> 4) as usize] as char);
        hex.push(HEX[(b & 0xF) as usize] as char);
    }
    hex.push('\n');
    let fd = posix::open(PRIV_PATH, O_WRONLY | O_CREAT | O_TRUNC, 0o600);
    if fd >= 0 {
        let _ = posix::write(fd, hex.as_bytes());
        posix::close(fd);
        let _ = posix::chmod(PRIV_PATH, 0o600);
    }
    let pub_line = format_openssh_p256_pubkey(&key.verifying_key_sec1(), &alloc::format!("root@{host}"));
    let pfd = posix::open(PUB_PATH, O_WRONLY | O_CREAT | O_TRUNC, 0o644);
    if pfd >= 0 {
        let _ = posix::write(pfd, pub_line.as_bytes());
        posix::close(pfd);
        let _ = posix::chmod(PUB_PATH, 0o644);
    }
    key
}

fn load_server_config() -> (SshServerConfig, usize) {
    let mut cfg = SshServerConfig::default_dev([0xC0u8; 32]);
    cfg.host_key = load_or_generate_host_key();
    cfg.password_verifier = Some(verify_password_via_posix);
    let mut auth_keys = 0usize;
    let root_global_ak = posix::read_file_to_string("/etc/ssh/authorized_keys").ok();
    let pw_text = posix::read_file_to_string("/etc/passwd")
        .unwrap_or_else(|_| String::from("root:x:0:0:root:/root:/bin/sh\n"));
    for user in parse_passwd(&pw_text) {
        let mut keys = Vec::new();
        if user.uid == 0 {
            if let Some(ref ak) = root_global_ak {
                for line in ak.lines() {
                    if let Some(sec1) = parse_openssh_authorized_p256_line(line) {
                        keys.push(sec1);
                    }
                }
            }
        }
        let ssh_dir = alloc::format!("{}/.ssh", user.home);
        let user_ak_path = alloc::format!("{ssh_dir}/authorized_keys");
        let dir_safe = |p: &str| {
            posix::lstat(p).is_ok_and(|st| {
                (st.st_mode & corgos_abi::posix::S_IFMT) == corgos_abi::posix::S_IFDIR
                    && (st.st_uid == user.uid || st.st_uid == 0)
                    && (st.st_mode & 0o022) == 0
            })
        };
        if dir_safe(&user.home) && dir_safe(&ssh_dir) {
            if let Ok(st) = posix::lstat(&user_ak_path) {
                // OpenSSH StrictModes: regular file (no symlink), owned by user or root, not group/world writable.
                if (st.st_mode & corgos_abi::posix::S_IFMT) == corgos_abi::posix::S_IFREG
                    && (st.st_uid == user.uid || st.st_uid == 0)
                    && (st.st_mode & 0o022) == 0
                {
                    if let Ok(ak) = posix::read_file_to_string(&user_ak_path) {
                        for line in ak.lines() {
                            if let Some(sec1) = parse_openssh_authorized_p256_line(line) {
                                keys.push(sec1);
                            }
                        }
                    }
                }
            }
        }
        auth_keys += keys.len();
        cfg.users.push(SshUserAccount {
            username: user.name,
            authorized_p256_keys: keys,
        });
    }
    (cfg, auth_keys)
}

fn pidfile_path(port: u16) -> String {
    if port == 22 {
        String::from("/var/run/sshd.pid")
    } else {
        alloc::format!("/var/run/sshd-{port}.pid")
    }
}

fn check_existing_instance(pid_path: &str, my_pid: u32) -> Option<u32> {
    let text = posix::read_file_to_string(pid_path).ok()?;
    let pid = text.trim().parse::<u32>().ok()?;
    if pid > 1 && pid != my_pid && posix::kill(pid, 0) == 0 {
        Some(pid)
    } else {
        None
    }
}

fn write_pidfile(pid_path: &str, pid: u32) {
    let _ = posix::mkdir("/var", 0o755);
    let _ = posix::mkdir("/var/run", 0o755);
    let fd = posix::open(pid_path, O_WRONLY | O_CREAT | O_TRUNC, 0o644);
    if fd >= 0 {
        let line = alloc::format!("{pid}\n");
        let _ = posix::write(fd, line.as_bytes());
        posix::close(fd);
    }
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

    if posix::geteuid() != 0 {
        if daemon {
            libcorgo::uprintln!("[sshd] permission denied: root privileges required");
        } else {
            pprintln!("[sshd] permission denied: root privileges required");
        }
        posix::exit(126);
    }

    let my_pid = posix::getpid();
    let pid_path = pidfile_path(port);
    if let Some(existing_pid) = check_existing_instance(&pid_path, my_pid) {
        if daemon {
            libcorgo::uprintln!(
                "[sshd] already running on port {port} (pid {existing_pid})"
            );
        } else {
            pprintln!("[sshd] already running on port {port} (pid {existing_pid})");
        }
        posix::exit(2);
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
            libcorgo::uprintln!(
                "[sshd] bind(0.0.0.0:{port}) failed: port already in use"
            );
        } else {
            pprintln!("[sshd] bind(0.0.0.0:{port}) failed: port already in use");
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
    write_pidfile(&pid_path, my_pid);
    if daemon {
        libcorgo::uprintln!(
            "[sshd] CorgOS SSH-2 server listening on 0.0.0.0:{port} (pid={my_pid}, concurrent fork, ecdh-sha2-nistp256, chacha20-poly1305@openssh.com, authorized_keys={auth_keys})"
        );
    } else {
        pprintln!(
            "[sshd] CorgOS SSH-2 server listening on 0.0.0.0:{port} (pid={my_pid}, concurrent fork, ecdh-sha2-nistp256, chacha20-poly1305@openssh.com, authorized_keys={auth_keys})"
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
        if !once && active_children >= MAX_CONCURRENT_SSH {
            // Bound concurrent sessions to defeat connection-flood / fork-bomb DoS.
            posix::close(client_fd);
            continue;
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
            // Never block the main listener inline on fork failure; drop the excess socket.
            posix::close(client_fd);
        }
    }
    let _ = posix::unlink(&pid_path);
    posix::close(lfd);
    posix::exit(0);
}
