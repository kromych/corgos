//! PawPost offers interactive mail or a single implicit-TLS request.
#![no_std]
#![no_main]
#![forbid(unsafe_op_in_unsafe_fn)]

extern crate alloc;

#[path = "mail/protocol.rs"]
mod protocol;
#[path = "mail/text.rs"]
mod text;
#[path = "mail/tui.rs"]
mod tui;

use alloc::string::String;
use alloc::vec;
use corgos_abi::posix::{O_RDONLY, S_IFMT, S_IFREG};
use corgos_abi::time::CivilTime;
use corgos_apps::net_client::{connect_tls, unix_seconds};
use libposix::{self as posix, pprintln};
use protocol::{Result, Session, MAX_MESSAGE};

fn usage() {
    pprintln!("Usage: pawpost tui");
    pprintln!("       pawpost list HOST[:PORT] USER [COUNT]");
    pprintln!("       pawpost read HOST[:PORT] USER UID");
    pprintln!("       pawpost send HOST[:PORT] USER FROM TO SUBJECT FILE");
    pprintln!("For the PawPost window, run desktop --pawpost.");
    pprintln!("In the terminal, ^P cycles profiles, ^A attaches files and ^S reviews a draft.");
    pprintln!("IMAP 993 and SMTP 465 use TLS. Interactive mode also supports SMTP STARTTLS.");
    pprintln!("Enter passwords at the prompt. They are never command arguments.");
    pprintln!("List the newest 1-50 messages (default 10). Read by UID without marking seen.");
    pprintln!("Send one UTF-8 text file up to 256 KiB. Quote a multi-word subject.");
}

fn body_file(path: &str) -> Result<String> {
    let st = posix::lstat(path).map_err(|_| "cannot stat message file")?;
    if st.st_mode & S_IFMT != S_IFREG || !(0..=MAX_MESSAGE as i64).contains(&st.st_size) {
        return Err("expected a regular text file up to 256 KiB");
    }
    let fd = posix::open(path, O_RDONLY, 0);
    if fd < 0 {
        return Err("cannot open message file");
    }
    let mut bytes = vec![0; st.st_size as usize + 1];
    let mut offset = 0;
    loop {
        let n = posix::read(fd, &mut bytes[offset..]);
        if n <= 0 {
            let closed = posix::close(fd);
            if n < 0 || closed != 0 || offset != st.st_size as usize {
                return Err("could not read complete message file");
            }
            break;
        }
        offset += n as usize;
    }
    bytes.truncate(offset);
    String::from_utf8(bytes).map_err(|_| "message file must contain UTF-8 text")
}

fn run(args: &[String]) -> Result<()> {
    posix::disable_core().map_err(|_| "cannot protect mail credentials from core dumps")?;
    if matches!(args, [mode] if mode == "tui") {
        return tui::run();
    }
    let [action, endpoint, user, params @ ..] = args else {
        usage();
        return Err("missing arguments");
    };
    let mut count = 10;
    let mut uid = None;
    let mut outgoing = None;
    match (action.as_str(), params) {
        ("list", []) => {}
        ("list", [n]) => {
            count = n
                .parse()
                .ok()
                .filter(|n| (1..=50).contains(n))
                .ok_or("expected count 1-50")?;
        }
        ("read", [id]) => {
            uid = Some(
                id.parse()
                    .ok()
                    .filter(|n| *n != 0)
                    .ok_or("expected a positive message UID")?,
            );
            count = 1;
        }
        ("send", [from, to, subject, path]) => {
            let body = body_file(path)?;
            let now = CivilTime::from_unix(posix::clock_snapshot().unix_sec, 0);
            let data = text::compose(from, to, subject, &body, now)?;
            outgoing = Some((from, to, data));
        }
        _ => {
            usage();
            return Err("invalid arguments");
        }
    }
    let (host, port) = match endpoint.split_once(':') {
        Some((host, value)) => (host, value.parse().map_err(|_| "invalid port")?),
        None => (
            endpoint.as_str(),
            if outgoing.is_some() { 465 } else { 993 },
        ),
    };
    if !posix::isatty(0) {
        return Err("password input requires a terminal");
    }
    unix_seconds().map_err(|_| "set the system clock before using TLS")?;
    let tls = connect_tls(host, port).map_err(|_| "connection or TLS verification failed")?;
    let mut session = Session::new(tls);
    let smtp = outgoing.is_some();
    if smtp {
        session.smtp_greeting()?;
    } else {
        session.imap_greeting()?;
    }
    // libposix restores echo and scrubs the password on success and error.
    posix::prompt_auth(false, |_, password| {
        Ok(if smtp {
            session.smtp_login(user, password)
        } else {
            session.imap_login(user, password)
        })
    })
    .map_err(|_| "password entry cancelled or unavailable")??;
    if let Some((from, to, data)) = outgoing {
        session.submit(from, to, &data)?;
        pprintln!("Message accepted for delivery.");
    } else {
        let messages = session.inbox(uid, count)?;
        if messages.is_empty() {
            pprintln!("Inbox is empty.");
        } else if uid.is_none() {
            pprintln!("     UID  Date  From  Subject");
        }
        for (id, bytes) in messages {
            pprintln!("{}", text::render(id, &bytes, uid.is_some()));
        }
    }
    Ok(())
}

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(arg0: u64) -> ! {
    let args = posix::read_args(arg0);
    if args.len() <= 1 || matches!(args[1].as_str(), "-h" | "--help") {
        usage();
        posix::exit(0);
    }
    if let Err(error) = run(&args[1..]) {
        pprintln!("pawpost: {error}");
        posix::exit(1);
    }
    posix::exit(0)
}
