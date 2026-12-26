//! HTTPS request policy shared by Matrix and X.
use alloc::{format, string::String};
use corgos_net::http::{HttpConnector, HttpError};

pub struct Secret(pub String);
impl core::ops::Deref for Secret {
    type Target = str;
    fn deref(&self) -> &str {
        &self.0
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        let mut raw = core::mem::take(&mut self.0).into_bytes();
        raw.fill(0);
        core::hint::black_box(&raw);
    }
}

pub fn authorization(data: Secret) -> Result<Secret, &'static str> {
    let token = data.trim_end_matches(['\r', '\n']);
    if token.is_empty() || !token.bytes().all(|b| b.is_ascii_graphic()) {
        return Err("invalid token file");
    }
    Ok(Secret(format!("Bearer {token}")))
}

pub fn https(url: &str) -> Result<(), &'static str> {
    let rest = url.strip_prefix("https://").ok_or("HTTPS required")?;
    crate::text::server(rest.split('/').next().unwrap_or(""), 443)?;
    if url.len() > 4096 || !url.bytes().all(|b| b.is_ascii_graphic()) || url.contains(['#', '\\']) {
        return Err("invalid URL");
    }
    Ok(())
}

// A redirect must not forward credentials, even if it only changes the scheme.
pub struct Once<C>(pub Option<C>);
impl<C: HttpConnector> HttpConnector for Once<C> {
    type Stream = C::Stream;
    fn connect(&mut self, host: &str, port: u16) -> Result<Self::Stream, HttpError> {
        self.0
            .take()
            .ok_or(HttpError::TooManyRedirects)?
            .connect(host, port)
    }
}
