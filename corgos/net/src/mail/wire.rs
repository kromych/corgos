use super::{Error, Result};
use crate::{http::HttpStream, pki::encode_base64};
use alloc::{string::String, vec, vec::Vec};

pub(super) struct Secret(pub Vec<u8>);

impl Drop for Secret {
    fn drop(&mut self) {
        self.0.fill(0);
        core::hint::black_box(&self.0);
    }
}

pub(super) fn credentials(user: &str, password: &str) -> Result<()> {
    for field in [user, password] {
        if !(1..=256).contains(&field.len()) || !field.bytes().all(|b| (32..=126).contains(&b)) {
            return Err(Error::InvalidCredentials);
        }
    }
    Ok(())
}

pub(super) fn plain(user: &str, password: &str) -> Secret {
    let mut raw = Secret(Vec::with_capacity(user.len() + password.len() + 2));
    raw.0.push(0);
    raw.0.extend_from_slice(user.as_bytes());
    raw.0.push(0);
    raw.0.extend_from_slice(password.as_bytes());
    Secret(encode_base64(&raw.0).into_bytes())
}

pub(super) struct Wire<S> {
    pub stream: S,
    buf: Vec<u8>,
    pos: usize,
    end: usize,
    budget: usize,
}

impl<S: HttpStream> Wire<S> {
    pub fn new(stream: S, budget: usize) -> Self {
        Self {
            stream,
            buf: vec![0; 8192],
            pos: 0,
            end: 0,
            budget,
        }
    }

    pub fn send(&mut self, bytes: &[u8]) -> Result<()> {
        self.stream.write_all(bytes).map_err(|_| Error::Io)
    }

    // Responses may not acknowledge a command that has not yet been sent.
    pub fn boundary(&self) -> Result<()> {
        if self.pos != self.end {
            return Err(Error::Protocol);
        }
        Ok(())
    }

    fn fill(&mut self) -> Result<()> {
        if self.pos == self.end {
            self.end = self.stream.read(&mut self.buf).map_err(|_| Error::Io)?;
            if self.end == 0 || self.end > self.buf.len() {
                return Err(Error::Io);
            }
            self.budget = self.budget.checked_sub(self.end).ok_or(Error::TooLarge)?;
            self.pos = 0;
        }
        Ok(())
    }

    pub fn literal(&mut self, size: usize, keep: bool) -> Result<Vec<u8>> {
        if size.saturating_sub(self.end - self.pos) > self.budget {
            return Err(Error::TooLarge);
        }
        let mut bytes = Vec::new();
        if keep {
            bytes.try_reserve_exact(size).map_err(|_| Error::TooLarge)?;
        }
        let mut remaining = size;
        while remaining > 0 {
            self.fill()?;
            let n = (self.end - self.pos).min(remaining);
            if keep {
                bytes.extend_from_slice(&self.buf[self.pos..self.pos + n]);
            }
            self.pos += n;
            remaining -= n;
        }
        Ok(bytes)
    }

    pub fn line(&mut self) -> Result<String> {
        let mut bytes = Vec::new();
        while bytes.len() < 8192 {
            self.fill()?;
            let b = self.buf[self.pos];
            self.pos += 1;
            match b {
                b'\r' => {
                    self.fill()?;
                    if self.buf[self.pos] != b'\n' {
                        return Err(Error::Protocol);
                    }
                    self.pos += 1;
                    return String::from_utf8(bytes).map_err(|_| Error::Protocol);
                }
                b' '..=b'~' | b'\t' | 128..=255 => bytes.push(b),
                _ => return Err(Error::Protocol),
            }
        }
        Err(Error::TooLarge)
    }
}
