//! Bounded reads for feeds and Matrix. Never print the URL, token or raw HTTP errors.
use crate::auth::{self, Once, Secret};
use alloc::{string::String, vec::Vec};
use corgos_abi::posix::{O_RDONLY, S_IFMT, S_IFREG};
use corgos_apps::{
    load_system_trust_store,
    net_client::{unix_seconds, Connector, TcpStream},
};
use corgos_net::http::{http_get_stream_with_headers, HttpConnector, HttpError, HttpStream};
use libcorgo::sys;
use libposix as posix;

pub const MAX_BODY: usize = 512 * 1024;

pub fn file(path: &str) -> Result<String, &'static str> {
    let stat = posix::lstat(path).map_err(|_| "cannot stat file")?;
    if stat.st_mode & S_IFMT != S_IFREG || !(0..=MAX_BODY as i64).contains(&stat.st_size) {
        return Err("not a regular file or file too large");
    }
    let fd = posix::open(path, O_RDONLY, 0);
    if fd < 0 {
        return Err("cannot open file");
    }
    let size = stat.st_size as usize;
    let mut bytes = alloc::vec![0; size + 1];
    let mut used = 0;
    let n = loop {
        let n = posix::read(fd, &mut bytes[used..]);
        if n <= 0 {
            break n;
        }
        used += n as usize;
    };
    if posix::close(fd) != 0 || n != 0 || used != size {
        return Err("file changed or read failed");
    }
    bytes.truncate(used);
    String::from_utf8(bytes).map_err(|_| "expected UTF-8")
}

pub fn bearer(path: &str) -> Result<Secret, &'static str> {
    let data = posix::read_private_text(path)
        .map_err(|_| "expected a private token file owned by you (mode 0400 or 0600)")?;
    auth::authorization(Secret(data))
}

pub fn get(url: &str, auth: Option<&str>) -> Result<String, &'static str> {
    get_until(url, auth, u64::MAX)
}

// Check the same absolute deadline underneath TLS, including handshake
// and partial HTTP headers. A peer cannot buy more time by dripping bytes.
pub(crate) struct Deadline<T>(pub T, pub u64);

impl<T> Deadline<T> {
    fn expired(&self) -> bool {
        self.1 != u64::MAX && sys::clock_ns() / 1_000_000 >= self.1
    }
}

impl HttpConnector for Deadline<Connector> {
    type Stream = Deadline<TcpStream>;

    fn connect(&mut self, host: &str, port: u16) -> Result<Self::Stream, HttpError> {
        if self.expired() {
            return Err(HttpError::IoError);
        }
        Ok(Deadline(self.0.connect(host, port)?, self.1))
    }
}

impl HttpStream for Deadline<TcpStream> {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, HttpError> {
        if self.1 == u64::MAX {
            return self.0.read(buf);
        }
        let wait = self.1.saturating_sub(sys::clock_ns() / 1_000_000).min(15_000);
        if wait == 0 {
            return Err(HttpError::IoError);
        }
        self.0.read_timeout(buf, wait as i32)?.ok_or(HttpError::IoError)
    }

    fn write_all(&mut self, buf: &[u8]) -> Result<(), HttpError> {
        if self.expired() {
            return Err(HttpError::IoError);
        }
        self.0.write_all(buf)
    }
}

pub fn get_until(url: &str, auth: Option<&str>, deadline_ms: u64) -> Result<String, &'static str> {
    auth::https(url)?;
    let headers = [("Authorization", auth.unwrap_or_default())];
    let mut body = Vec::new();
    http_get_stream_with_headers(
        &mut Once(Some(Deadline(Connector, deadline_ms))),
        url,
        unix_seconds().map_err(|_| "set the system clock first")?,
        Some(&load_system_trust_store()),
        0,
        &headers[..usize::from(auth.is_some())],
        |_, len, _| {
            if len.is_some_and(|n| n > MAX_BODY as u64) {
                Err(HttpError::CallbackFailed)
            } else {
                Ok(())
            }
        },
        |chunk| {
            if chunk.len() > MAX_BODY - body.len() {
                return Err(HttpError::CallbackFailed);
            }
            body.extend_from_slice(chunk);
            Ok(())
        },
    )
    .map_err(|err| match err {
        HttpError::HttpStatus(401 | 403) => "access denied (check account and API access)",
        HttpError::HttpStatus(429) => "rate limited",
        HttpError::HttpStatus(404) => "not found",
        HttpError::TlsError(_) => "TLS verification or handshake failed",
        HttpError::TooManyRedirects => "redirect refused, supply final HTTPS URL",
        HttpError::CallbackFailed => "response exceeds 512 KiB",
        _ => "HTTPS request failed",
    })?;
    String::from_utf8(body).map_err(|_| "expected UTF-8")
}
