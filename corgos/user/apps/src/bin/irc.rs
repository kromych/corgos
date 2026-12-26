//! Interactive IRC over verified implicit TLS.
#![no_std]
#![no_main]
extern crate alloc;
use alloc::{format, string::String, vec::Vec};
use corgos_abi::posix::{PollFd, POLLIN};
use corgos_apps::net_client::{connect_tls, TlsStream};
use corgos_net::http::HttpStream;
use libposix::{self as posix, pprintln};
#[path = "social/input.rs"]
mod input;
#[path = "irc/protocol.rs"]
mod irc;
#[path = "social/lines.rs"]
mod lines;
#[path = "social/text.rs"]
mod text;
use irc::{Action, Registration};
use libcorgo::sys;

const HELP: &str = "usage: irc HOST[:PORT] NICK ['#room']\nTLS only, default port 6697";

fn act(stream: &mut TlsStream, action: Action) -> Result<bool, &'static str> {
    let cmd = match action {
        Action::Display(text) => {
            pprintln!("{text}");
            return Ok(true);
        }
        Action::Quit => {
            let _ = stream.write_all(b"QUIT :leaving\r\n");
            return Ok(false);
        }
        Action::Send(cmd) => cmd,
    };
    stream
        .write_all(format!("{cmd}\r\n").as_bytes())
        .map_err(|_| "send failed")?;
    Ok(true)
}

fn run(authority: &str, nick: &str, pending: Option<&str>) -> Result<(), &'static str> {
    let (host, port) = text::server(authority, 6697)?;
    let hello = irc::register(nick, pending)?;
    let mut stream = connect_tls(host, port)
        .map_err(|_| "TLS connection failed (check clock and trust store)")?;
    stream
        .write_all(hello.as_bytes())
        .map_err(|_| "registration failed")?;
    pprintln!("Connected to {host} over TLS. {}", irc::COMMANDS);
    let mut current = String::from(pending.unwrap_or(""));
    let mut registration = Registration {
        ready: false,
        initial: pending,
    };
    let deadline = sys::clock_ns().saturating_add(30_000_000_000);
    let interactive = posix::isatty(0);
    let mut input = input::Input::new();
    let mut incoming = lines::Lines::default();
    let mut buf = [0u8; 2048];
    loop {
        let mut fds = [
            PollFd {
                fd: stream.inner().fd(),
                events: POLLIN,
                revents: 0,
            },
            PollFd {
                fd: 0,
                events: POLLIN,
                revents: 0,
            },
        ];
        let buffered = stream.has_buffered_data();
        // A piped command sequence can already be readable before the server
        // welcomes this nick. Let terminal users fix a nick collision meanwhile.
        if !registration.ready && sys::clock_ns() >= deadline {
            return Err("registration timed out");
        }
        let nfds = if registration.ready || interactive {
            2
        } else {
            1
        };
        let timeout = if buffered {
            0
        } else if registration.ready {
            -1
        } else {
            1000
        };
        if posix::poll_timeout(&mut fds[..nfds], timeout) < 0 {
            return Err("poll failed");
        }
        if buffered || fds[0].revents != 0 {
            let n = stream.read(&mut buf).map_err(|_| "receive failed")?;
            if n == 0 {
                return Err("server disconnected");
            }
            for &b in &buf[..n] {
                if let Some(line) = incoming.push(b) {
                    match line {
                        Ok(line) => {
                            act(&mut stream, irc::incoming(&line, &mut registration))?;
                        }
                        Err(e) => pprintln!("irc: {e}"),
                    }
                }
            }
        }
        if fds[1].revents != 0 {
            let n = posix::read(0, &mut buf);
            if n < 0 {
                return Err("stdin read failed");
            }
            if n == 0 {
                act(&mut stream, Action::Quit)?;
                return Ok(());
            }
            for &b in &buf[..n as usize] {
                if let Some(line) = input.push(b) {
                    let line = line?;
                    if line.is_empty() {
                        continue;
                    }
                    if !registration.ready
                        && !matches!(line.as_str(), "/quit" | "/help")
                        && !line.starts_with("/nick ")
                    {
                        pprintln!("irc: waiting for registration");
                        continue;
                    }
                    match irc::input(&line, &mut current) {
                        Ok(action) => {
                            if !act(&mut stream, action)? {
                                return Ok(());
                            }
                        }
                        Err(e) => pprintln!("irc: {e}"),
                    }
                }
            }
        }
    }
}

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(arg0: u64) -> ! {
    let argv = posix::read_args(arg0);
    let args: Vec<_> = argv.iter().skip(1).map(String::as_str).collect();
    let result = match args.as_slice() {
        ["-h" | "--help"] => {
            pprintln!("{HELP}\n{}", irc::COMMANDS);
            Ok(())
        }
        [host, nick] => run(host, nick, None),
        [host, nick, room] => run(host, nick, Some(room)),
        _ => Err(HELP),
    };
    if let Err(e) = result {
        pprintln!("irc: {e}");
        posix::exit(1);
    }
    posix::exit(0)
}
