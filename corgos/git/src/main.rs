//! Host adapter. The command parser and Git storage are shared with CorgOS.
#![forbid(unsafe_code)]

mod host;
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
    match corgos_git::run(&Host, &args, &mut |data| {
        stdout.write_all(data).map_err(err)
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
