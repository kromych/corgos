//! Bounded reads for feeds and Matrix. Never print the URL, token or raw HTTP errors.
use crate::auth::{self, Once, Secret};
use alloc::{string::String, vec::Vec};
use corgos_abi::posix::{O_RDONLY, S_IFMT, S_IFREG};
use corgos_apps::{
    load_system_trust_store,
    net_client::{unix_seconds, Connector},
};
use corgos_net::http::{http_get_stream_with_headers, HttpError};
use libposix as posix;

pub const MAX_BODY: usize = 512 * 1024;

fn read(path: &str, limit: usize, private: bool) -> Result<String, &'static str> {
    let stat = posix::lstat(path).map_err(|_| "cannot stat file")?;
    if stat.st_mode & S_IFMT != S_IFREG || stat.st_size < 0 || stat.st_size as usize > limit {
        return Err("not a regular file or file too large");
    }
    if private
        && (stat.st_uid != posix::geteuid()
            || stat.st_nlink != 1
            || !matches!(stat.st_mode & 0o7777, 0o400 | 0o600))
    {
        return Err("expected a private token file owned by you (mode 0400 or 0600)");
    }
    let fd = posix::open(path, O_RDONLY, 0);
    if fd < 0 {
        return Err("cannot open file");
    }
    // A byte beyond the stat size detects growth without ever reallocating
    // a buffer containing an access token.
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
    let close = posix::close(fd);
    let result = (|| {
        if n != 0 || close != 0 || used != size {
            return Err("file changed or read failed");
        }
        if !private {
            bytes.truncate(used);
            return String::from_utf8(core::mem::take(&mut bytes)).map_err(|_| "expected UTF-8");
        }
        let after = posix::lstat(path).map_err(|_| "file changed")?;
        if after.st_dev != stat.st_dev
            || after.st_ino != stat.st_ino
            || after.st_mode != stat.st_mode
            || after.st_uid != stat.st_uid
            || after.st_nlink != 1
            || after.st_size != stat.st_size
            || after.st_mtime != stat.st_mtime
            || after.st_ctime != stat.st_ctime
        {
            return Err("token file changed");
        }
        core::str::from_utf8(&bytes[..used])
            .map(String::from)
            .map_err(|_| "expected UTF-8")
    })();
    if private {
        bytes.fill(0);
        core::hint::black_box(&bytes);
    }
    result
}

pub fn file(path: &str) -> Result<String, &'static str> {
    read(path, MAX_BODY, false)
}

pub fn bearer(path: &str) -> Result<Secret, &'static str> {
    auth::authorization(Secret(read(path, 4096, true)?))
}

pub fn get(url: &str, auth: Option<&str>) -> Result<String, &'static str> {
    auth::https(url)?;
    let headers = [("Authorization", auth.unwrap_or_default())];
    let mut body = Vec::new();
    http_get_stream_with_headers(
        &mut Once(Some(Connector)),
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
