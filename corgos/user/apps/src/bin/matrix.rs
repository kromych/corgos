//! Text client for Matrix homeservers with v3 APIs.
#![no_std]
#![no_main]
extern crate alloc;
use alloc::{format, string::String, vec::Vec};
use corgos_apps::net_client::connect_tls;
use corgos_net::http::HttpStream;
use libcorgo::sys;
use libposix::{self as posix, pprint, pprintln};

#[path = "social/auth.rs"]
mod auth;
#[path = "social/input.rs"]
mod input;
#[path = "social/json.rs"]
mod json;
#[path = "social/lines.rs"]
mod lines;
#[path = "matrix/protocol.rs"]
mod matrix;
#[path = "social/request.rs"]
mod request;
#[path = "matrix/rtc.rs"]
mod rtc;
#[path = "social/text.rs"]
mod text;

const HELP: &str = "usage: matrix HOST[:PORT] --token FILE rooms | read ROOM_ID | send ROOM_ID
       matrix HOST --token FILE calls|join|wait|start ROOM_ID
       matrix --file FILE [calls ROOM_ID]
Use a private token file. Send reads one text line for an unencrypted room.
Calls lists an unencrypted snapshot without joining. Join on the local console.
Wait for a call or start one with the other user in a two-person room.
Camera off and mic muted at entry. T toggles a generated chart. Q hangs up.
No redirects or homeserver discovery.";

fn read_message() -> Result<String, &'static str> {
    let mut input = input::Input::new();
    let mut buf = [0u8; 512];
    loop {
        let n = posix::read_private(0, &mut buf);
        if n < 0 {
            return Err("stdin read failed");
        }
        if n == 0 {
            return input.push(b'\n').ok_or("missing message")?;
        }
        for &b in &buf[..n as usize] {
            if let Some(line) = input.push(b) {
                return line;
            }
        }
    }
}

fn send(authority: &str, room: &str, auth: &str) -> Result<String, &'static str> {
    let (host, port) = text::server(authority, 443)?;
    let path = matrix::room_path(room)?;
    if posix::isatty(0) && posix::isatty(2) {
        posix::write(2, b"Plaintext message> ");
    }
    let body = matrix::message(&read_message()?)?;
    let state = request::get(&format!("https://{authority}{path}/state"), Some(auth))?;
    matrix::check_state(&state, room)?;
    let mut stream = connect_tls(host, port).map_err(|_| "TLS connection failed")?;
    let req = auth::Secret(matrix::put(
        authority,
        &path,
        sys::random_word(),
        auth,
        &body,
    ));
    stream
        .write_all(req.as_bytes())
        .map_err(|_| "send failed, delivery unknown")?;
    matrix::receipt(&mut stream)?;
    Ok(String::from("server accepted message\n"))
}

fn run(args: &[&str]) -> Result<String, &'static str> {
    if let ["--file", path] = args {
        return matrix::show(&request::file(path)?);
    }
    if let ["--file", path, "calls", id] = args {
        return rtc::saved(id, &request::file(path)?);
    }
    #[cfg(feature = "matrix-device")]
    if let [server, "device", dir, cmd @ ..] = args {
        return rtc::join::device::dedicated(server, dir, cmd);
    }
    let [server, "--token", file, cmd @ ..] = args else {
        return Err(HELP);
    };
    text::server(server, 443)?;
    #[cfg(feature = "matrix-device")]
    let auth = rtc::join::device::bearer(server, file)?;
    #[cfg(not(feature = "matrix-device"))]
    let auth = auth::authorization(request::token_file(file)?)?;
    let path = match cmd {
        #[cfg(feature = "matrix-device")]
        ["device", dir, action @ ..] => {
            return rtc::join::device::provision(server, &auth, dir, action);
        }
        #[cfg(feature = "matrix-device")]
        [mode @ ("join-secure" | "start-secure" | "wait-secure"), dir, id] => {
            return rtc::join::secure::run(server, id, &auth, dir, mode)
        }
        ["rooms"] => String::from("/_matrix/client/v3/joined_rooms"),
        ["read", id] => format!("{}/messages?dir=b&limit=20", matrix::room_path(id)?),
        ["send", id] => return send(server, id, &auth),
        [mode @ ("join" | "wait" | "start"), id] => return rtc::join::run(server, id, &auth, mode),
        ["calls", id] => {
            let deadline = (sys::clock_ns() / 1_000_000).saturating_add(rtc::BUDGET_MS);
            return rtc::discover(
                server,
                id,
                |url, private| request::get_until(url, private.then_some(&auth), deadline),
                || sys::clock_ns() / 1_000_000,
            );
        }
        _ => return Err(HELP),
    };
    matrix::show(&request::get(
        &format!("https://{server}{path}"),
        Some(&auth),
    )?)
}

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(arg0: u64) -> ! {
    let argv = posix::read_args(arg0);
    let args: Vec<_> = argv.iter().skip(1).map(String::as_str).collect();
    match args.as_slice() {
        ["-h" | "--help"] => {
            pprintln!("{HELP}");
            #[cfg(feature = "matrix-device")]
            pprintln!("{}", rtc::join::device::HELP);
        }
        _ => match run(&args) {
            Ok(output) => pprint!("{output}"),
            Err(e) => {
                pprintln!("matrix: {e}");
                posix::exit(1);
            }
        },
    }
    posix::exit(0)
}
