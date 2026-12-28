//! OpenSSH-compatible SSH-2 client (`/bin/ssh`).
//!
//! Connects to remote SSH-2 servers (OpenSSH, CorgOS `sshd`, etc.) using
//! `corgos_net::ssh_client` (`ecdh-sha2-nistp256`, `ecdsa-sha2-nistp256` /
//! `rsa-sha2-256` / `rsa-sha2-512` host key verification, and
//! `chacha20-poly1305@openssh.com`). Supports interactive TTY shells (`pty-req` +
//! raw mode + `~.` escape), non-interactive remote command execution (`exec`),
//! ECDSA P-256 `publickey` authentication (`-i <keyfile>`), and `password`
//! authentication.

#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

extern crate alloc;

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use corgos_abi::cap::CAP_PERF_READER;
use corgos_abi::posix::{
    AF_INET, EAGAIN, IPPROTO_TCP, O_RDONLY, POLLERR, POLLHUP, POLLIN, POLLOUT, PollFd, SOCK_STREAM,
};
use corgos_net::pki::is_private_key_mode_safe;
use corgos_net::ssh_client::{
    parse_openssh_p256_private_key, SshClientAuth, SshClientConfig, SshClientEvent,
    SshClientSession,
};
use corgos_net::tls;
use libcorgo::sys;
use libposix::{self as posix, pprint, pprintln};

fn parse_ipv4(s: &str) -> Option<u32> {
    let mut parts = s.split('.');
    let a: u8 = parts.next()?.parse().ok()?;
    let b: u8 = parts.next()?.parse().ok()?;
    let c: u8 = parts.next()?.parse().ok()?;
    let d: u8 = parts.next()?.parse().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some(u32::from_be_bytes([a, b, c, d]))
}

fn read_file_to_string(path: &str) -> Option<String> {
    let fd = posix::open(path, O_RDONLY, 0);
    if fd < 0 {
        return None;
    }
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let n = posix::read(fd, &mut buf);
        if n <= 0 {
            break;
        }
        out.extend_from_slice(&buf[..n as usize]);
        if out.len() >= 65536 {
            break;
        }
    }
    posix::close(fd);
    String::from_utf8(out).ok()
}

fn prompt_password(user: &str, host: &str) -> String {
    let is_tty = posix::isatty(0);
    pprint!("{user}@{host}'s password: ");
    if is_tty {
        let _ = posix::set_tty_mode(0, true, false);
    }
    let mut line = Vec::new();
    let mut ch = [0u8; 1];
    loop {
        let n = posix::read(0, &mut ch);
        if n <= 0 {
            break;
        }
        if ch[0] == b'\n' || ch[0] == b'\r' {
            break;
        }
        if ch[0] == 0x7F || ch[0] == 0x08 {
            line.pop();
        } else if line.len() < 256 {
            line.push(ch[0]);
        }
    }
    if is_tty {
        let _ = posix::set_tty_mode(0, true, true);
        pprintln!("");
    }
    String::from(core::str::from_utf8(&line).unwrap_or(""))
}

fn flush_tx(sock: i32, sess: &mut SshClientSession) -> bool {
    while !sess.tx_pending().is_empty() {
        let pending = sess.tx_pending();
        let chunk = pending.len().min(262_144);
        let n = posix::write(sock, &pending[..chunk]);
        if n > 0 {
            sess.consume_tx(n as usize);
        } else {
            return n == -EAGAIN as isize;
        }
    }
    true
}

fn usage() {
    pprintln!("usage: ssh [-p port] [-l user] [-i keyfile] [-w password] [-t|-T] [user@]host [command...]");
}

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(arg0: u64) -> ! {
    let args = posix::read_args(arg0);
    let mut port: u16 = 22;
    let mut user_opt: Option<String> = None;
    let mut key_path: Option<String> = None;
    let mut pass_opt: Option<String> = None;
    let mut force_pty = false;
    let mut disable_pty = false;
    let mut target: Option<String> = None;
    let mut cmd_parts: Vec<String> = Vec::new();

    let mut i = 1usize;
    while i < args.len() {
        let a = args[i].as_str();
        if target.is_none() {
            match a {
                "-h" | "--help" => {
                    usage();
                    posix::exit(0);
                }
                "-p" if i + 1 < args.len() => {
                    port = args[i + 1].parse::<u16>().unwrap_or(22);
                    i += 2;
                    continue;
                }
                "-l" if i + 1 < args.len() => {
                    user_opt = Some(args[i + 1].clone());
                    i += 2;
                    continue;
                }
                "-i" if i + 1 < args.len() => {
                    key_path = Some(args[i + 1].clone());
                    i += 2;
                    continue;
                }
                "-w" if i + 1 < args.len() => {
                    pass_opt = Some(args[i + 1].clone());
                    i += 2;
                    continue;
                }
                "-t" => {
                    force_pty = true;
                    i += 1;
                    continue;
                }
                "-T" => {
                    disable_pty = true;
                    i += 1;
                    continue;
                }
                _ if a.starts_with('-') => {
                    pprintln!("ssh: unknown option '{a}'");
                    usage();
                    posix::exit(2);
                }
                _ => {
                    target = Some(args[i].clone());
                    i += 1;
                    continue;
                }
            }
        } else {
            cmd_parts.push(args[i].clone());
            i += 1;
        }
    }

    let Some(target_str) = target else {
        usage();
        posix::exit(2);
    };

    let (parsed_user, host) = match target_str.split_once('@') {
        Some((u, h)) => (Some(String::from(u)), String::from(h)),
        None => (None, target_str),
    };
    let username = user_opt
        .or(parsed_user)
        .unwrap_or_else(|| String::from("root"));
    let command = if cmd_parts.is_empty() {
        None
    } else {
        Some(cmd_parts.join(" "))
    };

    // Seed CSPRNG with monotonic time + realtime + PID before ECDH keygen.
    let mut seed = [0u8; 32];
    seed[0..8].copy_from_slice(&sys::clock_ns().to_le_bytes());
    seed[8..16].copy_from_slice(&sys::clock_realtime_ns().to_le_bytes());
    seed[16..20].copy_from_slice(&posix::getpid().to_le_bytes());
    seed[20..28].copy_from_slice(&sys::clock_ns().wrapping_mul(0x9E37_79B9_7F4A_7C15).to_le_bytes());
    tls::mix_entropy(&seed);

    let euid = posix::geteuid();
    let key_opt = if let Some(ref kp) = key_path {
        match posix::lstat(kp) {
            Ok(st) if is_private_key_mode_safe(st.st_mode, st.st_uid, euid) => {}
            Ok(_) => {
                pprintln!("ssh: UNPROTECTED PRIVATE KEY FILE '{kp}' (must be regular file, mode 0600)");
                posix::exit(1);
            }
            Err(_) => {
                pprintln!("ssh: cannot stat identity file '{kp}'");
                posix::exit(1);
            }
        }
        let Some(pem) = read_file_to_string(kp) else {
            pprintln!("ssh: cannot read identity file '{kp}'");
            posix::exit(1);
        };
        let Some(k) = parse_openssh_p256_private_key(&pem) else {
            pprintln!("ssh: '{kp}' is not an unencrypted OpenSSH ecdsa-sha2-nistp256 private key");
            posix::exit(1);
        };
        Some(k)
    } else {
        posix::lstat("/etc/ssh/id_ecdsa")
            .ok()
            .filter(|st| is_private_key_mode_safe(st.st_mode, st.st_uid, euid))
            .and_then(|_| read_file_to_string("/etc/ssh/id_ecdsa"))
            .and_then(|pem| parse_openssh_p256_private_key(&pem))
    };

    let auth = match (key_opt, pass_opt) {
        (Some(k), Some(pw)) => SshClientAuth::PublicKeyOrPassword(k, pw),
        (Some(k), None) => SshClientAuth::PublicKeyP256(k),
        (None, Some(pw)) => SshClientAuth::Password(pw),
        (None, None) => SshClientAuth::Password(prompt_password(&username, &host)),
    };

    let ip_be = if let Some(ip) = parse_ipv4(&host) {
        ip
    } else {
        match posix::dns_resolve(&host) {
            Ok(ip) => ip,
            Err(_) => {
                pprintln!("ssh: could not resolve hostname '{host}'");
                posix::exit(255);
            }
        }
    };

    let sock = posix::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if sock < 0 {
        pprintln!("ssh: socket() failed ({sock})");
        posix::exit(255);
    }
    let rc = posix::connect(sock, ip_be, port);
    if rc < 0 {
        pprintln!("ssh: connect to {host}:{port} failed ({rc})");
        posix::close(sock);
        posix::exit(255);
    }

    let stdin_tty = posix::isatty(0);
    let interactive = command.is_none() && !disable_pty && (stdin_tty || force_pty);
    let (cols, rows) = sys::fb_console_size(CAP_PERF_READER)
        .map_or((80u32, 24u32), |(c, r)| (c as u32, r as u32));

    let cfg = SshClientConfig {
        username,
        auth,
        command,
        request_pty: interactive,
        term: String::from("xterm-256color"),
        cols,
        rows,
        expected_host_sha256: None,
    };
    let mut sess = SshClientSession::new(cfg);

    let mut raw_active = false;
    let mut rx_buf = vec![0u8; 65536];
    let mut stdin_buf = [0u8; 1024];
    let mut stdin_eof = false;
    let mut exit_code: i32 = 0;
    let mut at_line_start = true;
    let mut tilde_pending = false;

    loop {
        if let Err(reason) = sess.poll_rekey(sys::clock_ns()) {
            pprintln!("ssh: {reason}");
            exit_code = 255;
            break;
        }
        if !flush_tx(sock, &mut sess) {
            break;
        }
        if sess.is_closed() && sess.tx_pending().is_empty() {
            break;
        }

        let mut sock_ev = POLLIN;
        if !sess.tx_pending().is_empty() {
            sock_ev |= POLLOUT;
        }
        let mut pfds = [
            PollFd {
                fd: sock,
                events: sock_ev,
                revents: 0,
            },
            PollFd {
                fd: if sess.send_capacity() > 0 && !stdin_eof {
                    0
                } else {
                    -1
                },
                events: POLLIN,
                revents: 0,
            },
        ];
        let _ = posix::poll_timeout(&mut pfds, 25);

        if (pfds[0].revents & (POLLIN | POLLHUP | POLLERR)) != 0 {
            let n = posix::read(sock, &mut rx_buf);
            if n > 0 {
                sess.feed_rx(&rx_buf[..n as usize]);
            } else if n == 0 || n != -EAGAIN as isize {
                break;
            }
        }

        for ev in sess.take_events() {
            match ev {
                SshClientEvent::HostKey { .. } => {}
                SshClientEvent::SessionReady => {
                    if interactive && stdin_tty && !raw_active {
                        let _ = posix::set_tty_mode(0, false, false);
                        raw_active = true;
                    }
                }
                SshClientEvent::Stdout(data) => {
                    let _ = posix::write(1, &data);
                }
                SshClientEvent::Stderr(data) => {
                    let _ = posix::write(2, &data);
                }
                SshClientEvent::ExitStatus(code) => {
                    exit_code = code as i32;
                }
                SshClientEvent::Eof => {}
                SshClientEvent::Error(msg) => {
                    if raw_active {
                        let _ = posix::set_tty_mode(0, true, true);
                        raw_active = false;
                    }
                    pprintln!("ssh: {msg}");
                    exit_code = 255;
                }
                SshClientEvent::Closed => {}
            }
        }

        if (pfds[1].revents & (POLLIN | POLLHUP)) != 0 && sess.send_capacity() > 0 && !stdin_eof {
            let limit = sess.send_capacity().min(stdin_buf.len());
            let n = posix::read(0, &mut stdin_buf[..limit]);
            if n > 0 {
                let mut forward = Vec::with_capacity(n as usize);
                let mut escape_quit = false;
                for &b in &stdin_buf[..n as usize] {
                    if interactive && tilde_pending {
                        tilde_pending = false;
                        if b == b'.' {
                            escape_quit = true;
                            break;
                        } else if b == b'~' {
                            forward.push(b'~');
                            at_line_start = false;
                            continue;
                        } else {
                            forward.push(b'~');
                        }
                    }
                    if interactive && at_line_start && b == b'~' {
                        tilde_pending = true;
                        at_line_start = false;
                        continue;
                    }
                    at_line_start = b == b'\r' || b == b'\n';
                    forward.push(b);
                }
                if !forward.is_empty() {
                    sess.send_channel_data(&forward);
                }
                if escape_quit {
                    sess.close_session();
                    let _ = flush_tx(sock, &mut sess);
                    break;
                }
            } else if n == 0 {
                stdin_eof = true;
                sess.send_eof();
            }
        }
    }

    if raw_active {
        let _ = posix::set_tty_mode(0, true, true);
    }
    posix::close(sock);
    posix::exit(exit_code);
}
