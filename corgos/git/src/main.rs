//! Host adapter. The command parser and Git storage are shared with CorgOS.
#![deny(unsafe_code)]

mod host;
mod host_transport;
use corgos_abi::posix::SIGPIPE;
use corgos_git::Error;
use host::{err, Host};
use std::{
    io::{self, IsTerminal, Read, Write},
    process::ExitCode,
};

fn stdout_error(e: io::Error) -> Error {
    match e.kind() {
        io::ErrorKind::BrokenPipe => Error::OutputClosed,
        _ => err(e),
    }
}

fn main() -> ExitCode {
    let args = std::env::args_os().skip(1).collect::<Vec<_>>();
    let Some(args) = args.iter().map(|s| s.to_str()).collect::<Option<Vec<_>>>() else {
        eprintln!("corgit: expected UTF-8 arguments");
        return ExitCode::FAILURE;
    };
    let buffered =
        args.ends_with(&["--batch", "--buffer"]) || args.ends_with(&["--batch-check", "--buffer"]);
    let auto_color = io::stdout().is_terminal()
        && std::env::var("TERM").is_ok_and(|term| !term.is_empty() && term != "dumb")
        && std::env::var_os("NO_COLOR").is_none_or(|s| s.is_empty());
    let mut stdout =
        io::BufWriter::with_capacity(if buffered { 64 * 1024 } else { 0 }, io::stdout().lock());
    let (auth, argv) = match args.as_slice() {
        ["--auth-file", path, rest @ ..] => (Some(*path), rest),
        args => (None, args),
    };
    let mut peer = host_transport::Peer::new(auth);
    let mut emit = |data: &[u8]| stdout.write_all(data).map_err(stdout_error);
    match corgos_git::execute_with_color(
        &Host,
        argv,
        &mut peer,
        auth.is_some(),
        auto_color,
        &mut |buf| io::stdin().lock().read(buf).map_err(err),
        &mut emit,
    )
    .and_then(|_| stdout.flush().map_err(stdout_error))
    {
        Ok(()) => ExitCode::SUCCESS,
        // Let the command unwind normally and preserve the shell's SIGPIPE status.
        Err(Error::OutputClosed) => ExitCode::from(128 + SIGPIPE as u8),
        Err(e) => {
            eprintln!("corgit: {e}");
            ExitCode::FAILURE
        }
    }
}
