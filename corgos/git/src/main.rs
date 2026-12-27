//! Host adapter. The command parser and Git storage are shared with CorgOS.
#![forbid(unsafe_code)]

mod host;
mod host_transport;
use host::{err, Host};
use std::{
    io::{self, Write},
    process::ExitCode,
};

fn main() -> ExitCode {
    let args = std::env::args_os().skip(1).collect::<Vec<_>>();
    let Some(args) = args.iter().map(|s| s.to_str()).collect::<Option<Vec<_>>>() else {
        eprintln!("corgit: expected UTF-8 arguments");
        return ExitCode::FAILURE;
    };
    let mut stdout = io::stdout().lock();
    let (auth, argv) = match args.as_slice() {
        ["--auth-file", path, rest @ ..] => (Some(*path), rest),
        args => (None, args),
    };
    let mut peer = host_transport::Peer::new(auth);
    let mut emit = |data: &[u8]| stdout.write_all(data).map_err(err);
    match corgos_git::network::run(&Host, argv, &mut peer, &mut emit)
        .unwrap_or_else(|| {
            if auth.is_some() {
                return Err(corgos_git::Error::Invalid(
                    "--auth-file requires an HTTPS remote",
                ));
            }
            corgos_git::run(&Host, argv, &mut emit)
        })
        .and_then(|_| stdout.flush().map_err(err))
    {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("corgit: {e}");
            ExitCode::FAILURE
        }
    }
}
