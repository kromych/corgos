//! Host adapter. The command parser and Git storage are shared with CorgOS.
#![forbid(unsafe_code)]

use corgos_git::{Entry, Error, Fs, Result};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    process::ExitCode,
};

struct Host;

fn err(e: io::Error) -> Error {
    match e.kind() {
        io::ErrorKind::NotFound => Error::NotFound,
        io::ErrorKind::AlreadyExists => Error::Exists,
        _ => Error::Io,
    }
}

impl Fs for Host {
    fn kind(&self, path: &str) -> Result<Option<Entry>> {
        match fs::symlink_metadata(path) {
            Ok(m) if m.is_file() => Ok(Some(Entry::File)),
            Ok(m) if m.is_dir() => Ok(Some(Entry::Directory)),
            Ok(_) => Ok(Some(Entry::Other)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(err(e)),
        }
    }

    fn read(&self, path: &str, limit: usize) -> Result<Vec<u8>> {
        let file = File::open(path).map_err(err)?;
        let mut buf = Vec::new();
        file.take(limit as u64 + 1)
            .read_to_end(&mut buf)
            .map_err(err)?;
        if buf.len() > limit {
            return Err(Error::TooLarge);
        }
        Ok(buf)
    }

    fn list(&self, path: &str) -> Result<Vec<String>> {
        let mut entries = Vec::new();
        for entry in fs::read_dir(path).map_err(err)? {
            if entries.len() == 16_384 {
                return Err(Error::TooLarge);
            }
            entries.push(
                entry
                    .map_err(err)?
                    .file_name()
                    .into_string()
                    .map_err(|_| Error::Invalid("filename"))?,
            );
        }
        Ok(entries)
    }

    fn mkdir(&self, path: &str) -> Result<()> {
        fs::create_dir(path).map_err(err)
    }

    fn create(&self, path: &str, data: &[u8], executable: bool) -> Result<()> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(if executable { 0o755 } else { 0o644 });
        }
        #[cfg(not(unix))]
        if executable {
            return Err(Error::Unsupported("executable files"));
        }
        let mut file = opts.open(path).map_err(err)?;
        if let Err(e) = file.write_all(data).and_then(|_| file.sync_all()) {
            drop(file);
            self.remove_file(path)?;
            return Err(err(e));
        }
        Ok(())
    }

    fn rename(&self, from: &str, to: &str) -> Result<()> {
        fs::rename(from, to).map_err(err)
    }

    fn remove_file(&self, path: &str) -> Result<()> {
        fs::remove_file(path).map_err(err)
    }
}

fn main() -> ExitCode {
    let args = std::env::args_os().skip(1).collect::<Vec<_>>();
    let Some(args) = args.iter().map(|s| s.to_str()).collect::<Option<Vec<_>>>() else {
        eprintln!("corgit: expected UTF-8 arguments");
        return ExitCode::FAILURE;
    };
    let mut stdout = io::stdout().lock();
    match corgos_git::run(&Host, &args, &mut |data| {
        stdout.write_all(data).map_err(err)
    }) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("corgit: {e}");
            ExitCode::FAILURE
        }
    }
}
