//! Public, read-only Git discovery. The extra Accept header also keeps
//! the HTTP library's redirect policy restricted to the same HTTPS origin.
use alloc::{format, vec::Vec};
use corgos_apps::{load_system_trust_store, net_client};
use corgos_git::{
    advertise::{advertised_refs, discovery_url, MAX_ADVERTISEMENT},
    Error, Result,
};
use corgos_net::http::{http_get_stream_with_headers, HttpError};

pub(super) fn list(remote: &str) -> Result<()> {
    let url = discovery_url(remote)?;
    let mut body = Vec::new();
    let now = net_client::unix_seconds().map_err(|_| Error::Invalid("system time"))?;
    http_get_stream_with_headers(
        &mut net_client::Connector,
        &url,
        now,
        Some(&load_system_trust_store()),
        0,
        &[("Accept", "application/x-git-upload-pack-advertisement")],
        |_, size, _| {
            if size.is_some_and(|n| n > MAX_ADVERTISEMENT as u64) {
                return Err(HttpError::BadResponse);
            }
            Ok(())
        },
        |chunk| {
            if chunk.len() > MAX_ADVERTISEMENT - body.len() {
                return Err(HttpError::BadResponse);
            }
            body.extend_from_slice(chunk);
            Ok(())
        },
    )
    .map_err(|e| match e {
        HttpError::InvalidUrl => Error::Invalid("repository URL or redirect"),
        HttpError::HttpStatus(401 | 403) => Error::Unsupported("authenticated remote"),
        HttpError::HttpStatus(404) => Error::NotFound,
        HttpError::TlsError(_) => Error::Invalid("TLS session"),
        _ => Error::Io,
    })?;
    for (name, id) in advertised_refs(&body)? {
        super::write(1, format!("{id}\t{name}\n").as_bytes())?;
    }
    Ok(())
}
