//! `no_std + alloc` streaming HTTP/1.1 and HTTPS (TLS 1.3 via `rustls`) client.
//!
//! Parameterized over [`HttpConnector`] and [`HttpStream`] so the same implementation runs
//! on the host under `cargo test` (`std::net::TcpStream`) and inside CorgOS (`/bin/pkgget`)
//! over `libposix` BSD sockets.
//!
//! Follows redirects for `GET` (up to `MAX_REDIRECTS`). Fixed-length streaming
//! `POST` requests are never replayed. Responses may use `Content-Length`,
//! `Transfer-Encoding: chunked` or close delimiting. No connection pooling.

use crate::pki::{TlsVerifyMode, TrustStore};
use crate::tls::{
    build_default_tls_client_config, build_tls_client_config_with_mode,
};
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use rustls::client::UnbufferedClientConnection;
use rustls::pki_types::ServerName;
use rustls::unbuffered::{ConnectionState, EncodeError, UnbufferedStatus};

pub mod download;

pub const MAX_REDIRECTS: usize = 8;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpError {
    InvalidUrl,
    ConnectFailed,
    TlsError(String),
    IoError,
    BadResponse,
    HttpStatus(u16),
    TooManyRedirects,
    CallbackFailed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedUrl {
    pub https: bool,
    pub host: String,
    pub port: u16,
    pub path: String,
}

#[derive(Debug, Clone)]
pub struct HttpResponseMeta {
    pub status: u16,
    pub content_type: Option<String>,
    pub content_length: Option<u64>,
    pub total_bytes: u64,
    pub final_url: String,
}

/// Transport stream trait (implemented by `libposix` TCP sockets in CorgOS and `TcpStream` on host).
pub trait HttpStream {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, HttpError>;
    fn write_all(&mut self, buf: &[u8]) -> Result<(), HttpError>;
}

/// Transport connector trait resolving `host` and opening a TCP stream to `(host, port)`.
pub trait HttpConnector {
    type Stream: HttpStream;
    fn connect(&mut self, host: &str, port: u16) -> Result<Self::Stream, HttpError>;
}

/// Parse an `http://` or `https://` URL into `(https, host, port, path_and_query)`.
pub fn parse_url(url: &str) -> Result<ParsedUrl, HttpError> {
    if url.bytes().any(|b| b.is_ascii_control() || b == b' ') {
        return Err(HttpError::InvalidUrl);
    }
    let (https, rest) = if let Some(r) = url.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = url.strip_prefix("http://") {
        (false, r)
    } else {
        return Err(HttpError::InvalidUrl);
    };
    let rest = rest.split_once('#').map_or(rest, |(url, _)| url);
    let (authority, path) = rest.split_at(rest.find(['/', '?']).unwrap_or(rest.len()));
    if authority.is_empty() {
        return Err(HttpError::InvalidUrl);
    }
    let default_port = if https { 443 } else { 80 };
    let (host, port) = match authority.rfind(':') {
        Some(colon) => {
            let p = authority[colon + 1..]
                .parse::<u16>()
                .map_err(|_| HttpError::InvalidUrl)?;
            (&authority[..colon], p)
        }
        None => (authority, default_port),
    };
    if host.is_empty() || port == 0 || host.contains('@') {
        return Err(HttpError::InvalidUrl);
    }
    Ok(ParsedUrl {
        https,
        host: String::from(host),
        port,
        path: if path.starts_with('/') { String::from(path) } else { format!("/{path}") },
    })
}

fn resolve_redirect(base: &ParsedUrl, location: &str) -> Result<String, HttpError> {
    if location.starts_with("http://") || location.starts_with("https://") {
        return Ok(String::from(location));
    }
    let scheme = if base.https { "https" } else { "http" };
    let default_port = if base.https { 443 } else { 80 };
    let host_part = if base.port == default_port {
        base.host.clone()
    } else {
        format!("{}:{}", base.host, base.port)
    };
    if location.starts_with("//") {
        return Ok(format!("{scheme}:{location}"));
    }
    if location.starts_with('/') {
        return Ok(format!("{scheme}://{host_part}{location}"));
    }
    let path = base.path.split_once('?').map_or(base.path.as_str(), |(path, _)| path);
    if location.starts_with('?') {
        return Ok(format!("{scheme}://{host_part}{path}{location}"));
    }
    let dir = match path.rfind('/') {
        Some(idx) => &base.path[..=idx],
        None => "/",
    };
    Ok(format!("{scheme}://{host_part}{dir}{location}"))
}

/// `no_std` wrapper driving a `rustls::client::UnbufferedClientConnection` over an [`HttpStream`].
/// Reuses fixed-capacity buffers across reads to avoid per-record heap churn during multi-GiB transfers.
pub struct TlsHttpStream<S: HttpStream> {
    inner: S,
    tls: UnbufferedClientConnection,
    net_in: Vec<u8>,
    net_in_pos: usize,
    net_out: Vec<u8>,
    plain_in: Vec<u8>,
    plain_pos: usize,
    out_scratch: Vec<u8>,
    net_tmp: Vec<u8>,
    closed: bool,
}

impl<S: HttpStream> TlsHttpStream<S> {
    /// Implicit TLS for line protocols. Require an authenticated server and
    /// complete the handshake before the caller can send credentials.
    pub fn connect_strict(
        inner: S,
        host: &str,
        unix_secs: u64,
        store: &TrustStore,
    ) -> Result<Self, HttpError> {
        Self::connect_with_options(inner, host, unix_secs, Some(store), TlsVerifyMode::Strict)
    }

    pub fn inner(&self) -> &S {
        &self.inner
    }

    /// Poll users must also drain data already read off the transport.
    pub fn has_buffered_data(&self) -> bool {
        self.plain_pos < self.plain_in.len() || self.net_in_pos < self.net_in.len()
    }

    fn connect_with_options(
        inner: S,
        host: &str,
        unix_secs: u64,
        store: Option<&TrustStore>,
        verify_mode: TlsVerifyMode,
    ) -> Result<Self, HttpError> {
        let cfg = match (store, verify_mode) {
            (Some(st), mode) => build_tls_client_config_with_mode(st, unix_secs, mode),
            (None, TlsVerifyMode::Strict) => build_default_tls_client_config(unix_secs),
            (None, TlsVerifyMode::InsecureNoVerify) => build_tls_client_config_with_mode(
                &TrustStore::empty(),
                unix_secs,
                TlsVerifyMode::InsecureNoVerify,
            ),
        }
        .map_err(|e| HttpError::TlsError(format!("{e}")))?;
        let server_name =
            ServerName::try_from(String::from(host)).map_err(|_| HttpError::InvalidUrl)?;
        let tls = UnbufferedClientConnection::new(cfg, server_name)
            .map_err(|e| HttpError::TlsError(format!("{e}")))?;

        let mut s = Self {
            inner,
            tls,
            net_in: Vec::with_capacity(65536),
            net_in_pos: 0,
            net_out: Vec::with_capacity(65536),
            plain_in: Vec::with_capacity(65536),
            plain_pos: 0,
            out_scratch: vec![0u8; 20480],
            net_tmp: vec![0u8; 65536],
            closed: false,
        };
        s.drive(true, &[])?;
        if s.closed {
            return Err(HttpError::TlsError(String::from("peer closed during handshake")));
        }
        Ok(s)
    }

    #[inline]
    fn compact_net_in(&mut self) {
        if self.net_in_pos == 0 {
            return;
        }
        if self.net_in_pos >= self.net_in.len() {
            self.net_in.clear();
            self.net_in_pos = 0;
        } else if self.net_in_pos >= 32768 {
            let rem = self.net_in.len() - self.net_in_pos;
            self.net_in.copy_within(self.net_in_pos.., 0);
            self.net_in.truncate(rem);
            self.net_in_pos = 0;
        }
    }

    // Borrow outgoing plaintext only for this synchronous write. In particular
    // passwords and bearer tokens never enter a reusable staging allocation.
    fn drive(&mut self, handshake_only: bool, mut pending: &[u8]) -> Result<(), HttpError> {
        loop {
            let UnbufferedStatus { mut discard, state } =
                self.tls.process_tls_records(&mut self.net_in[self.net_in_pos..]);
            let mut need_read = false;
            let mut done_step = false;

            match state.map_err(|e| HttpError::TlsError(format!("{e}")))? {
                ConnectionState::EncodeTlsData(mut enc) => match enc.encode(&mut self.out_scratch) {
                    Ok(n) => self.net_out.extend_from_slice(&self.out_scratch[..n]),
                    Err(EncodeError::InsufficientSize(e)) => {
                        self.out_scratch.resize(e.required_size, 0);
                        let n = enc
                            .encode(&mut self.out_scratch)
                            .map_err(|e| HttpError::TlsError(format!("{e:?}")))?;
                        self.net_out.extend_from_slice(&self.out_scratch[..n]);
                    }
                    Err(e) => return Err(HttpError::TlsError(format!("{e:?}"))),
                },
                ConnectionState::TransmitTlsData(st) => {
                    if !self.net_out.is_empty() {
                        self.inner.write_all(&self.net_out)?;
                        self.net_out.clear();
                    }
                    st.done();
                }
                ConnectionState::BlockedHandshake => {
                    need_read = true;
                }
                ConnectionState::WriteTraffic(mut wt) => {
                    if handshake_only {
                        done_step = true;
                    } else if !pending.is_empty() {
                        // Batch up to four TLS records per underlying write.
                        self.net_out.clear();
                        while !pending.is_empty() && self.net_out.len() < 65536 {
                            let (record, rest) = pending.split_at(pending.len().min(16384));
                            let n = wt
                                .encrypt(record, &mut self.out_scratch)
                                .map_err(|e| HttpError::TlsError(format!("{e:?}")))?;
                            self.net_out.extend_from_slice(&self.out_scratch[..n]);
                            pending = rest;
                        }
                        self.inner.write_all(&self.net_out)?;
                        self.net_out.clear();
                        done_step = pending.is_empty();
                    } else if self.plain_pos < self.plain_in.len() {
                        done_step = true;
                    } else {
                        need_read = true;
                    }
                }
                ConnectionState::ReadTraffic(mut rt) => {
                    if self.plain_pos >= self.plain_in.len() {
                        self.plain_in.clear();
                        self.plain_pos = 0;
                    }
                    while let Some(rec) = rt.next_record() {
                        let r = rec.map_err(|e| HttpError::TlsError(format!("{e}")))?;
                        discard += r.discard;
                        self.plain_in.extend_from_slice(r.payload);
                    }
                    if !handshake_only && pending.is_empty() && self.plain_pos < self.plain_in.len() {
                        done_step = true;
                    }
                }
                ConnectionState::PeerClosed | ConnectionState::Closed => {
                    self.closed = true;
                    done_step = true;
                }
                _ => {
                    need_read = true;
                }
            }

            if discard > 0 {
                self.net_in_pos += discard;
                self.compact_net_in();
            }
            if done_step {
                return Ok(());
            }
            if need_read {
                self.compact_net_in();
                let n = self.inner.read(&mut self.net_tmp)?;
                if n == 0 {
                    self.closed = true;
                    if handshake_only {
                        return Err(HttpError::TlsError(String::from(
                            "unexpected EOF in TLS handshake",
                        )));
                    }
                    return Ok(());
                }
                self.net_in.extend_from_slice(&self.net_tmp[..n]);
            }
        }
    }
}

impl<S: HttpStream> HttpStream for TlsHttpStream<S> {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, HttpError> {
        if buf.is_empty() {
            return Ok(0);
        }
        while self.plain_pos >= self.plain_in.len() && !self.closed {
            self.plain_in.clear();
            self.plain_pos = 0;
            self.drive(false, &[])?;
        }
        let avail = self.plain_in.len().saturating_sub(self.plain_pos);
        let n = buf.len().min(avail);
        if n > 0 {
            buf[..n].copy_from_slice(&self.plain_in[self.plain_pos..self.plain_pos + n]);
            self.plain_pos += n;
            if self.plain_pos >= self.plain_in.len() {
                self.plain_in.clear();
                self.plain_pos = 0;
            }
        }
        Ok(n)
    }

    fn write_all(&mut self, buf: &[u8]) -> Result<(), HttpError> {
        if self.closed {
            return Err(HttpError::IoError);
        }
        if buf.is_empty() {
            return Ok(());
        }
        if let Err(e) = self.drive(false, buf) {
            self.closed = true;
            return Err(e);
        }
        if self.closed {
            return Err(HttpError::IoError);
        }
        Ok(())
    }
}

enum AnyStream<S: HttpStream> {
    Plain(S),
    Tls(alloc::boxed::Box<TlsHttpStream<S>>),
}

impl<S: HttpStream> HttpStream for AnyStream<S> {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, HttpError> {
        match self {
            Self::Plain(s) => s.read(buf),
            Self::Tls(s) => s.read(buf),
        }
    }
    fn write_all(&mut self, buf: &[u8]) -> Result<(), HttpError> {
        match self {
            Self::Plain(s) => s.write_all(buf),
            Self::Tls(s) => s.write_all(buf),
        }
    }
}

struct ParsedHeaders {
    status: u16,
    content_type: Option<String>,
    content_length: Option<u64>,
    etag: Option<String>,
    content_range: Option<(u64, u64)>, // (start, total)
    chunked: bool,
    location: Option<String>,
}

/// Parse RFC 9110 `Content-Range: bytes <start>-<end>/<total>` into `(start, total)`.
fn parse_content_range(val: &str) -> Option<(u64, u64)> {
    let rest = val.trim().strip_prefix("bytes ")?.trim();
    let (range_part, total_part) = rest.split_once('/')?;
    let (start_s, end_s) = range_part.split_once('-')?;
    let start = start_s.trim().parse::<u64>().ok()?;
    let end = end_s.trim().parse::<u64>().ok()?;
    let total = total_part.trim().parse::<u64>().ok()?;
    // Our sole range request is open-ended. A shortened range must not
    // mark an incomplete file as a finished resume.
    (start <= end && end.checked_add(1)? == total).then_some((start, total))
}

fn parse_response_headers(raw: &[u8]) -> Result<ParsedHeaders, HttpError> {
    let text = core::str::from_utf8(raw).map_err(|_| HttpError::BadResponse)?;
    let mut lines = text.split("\r\n");
    let status_line = lines.next().ok_or(HttpError::BadResponse)?;
    let mut parts = status_line.split_whitespace();
    let _http_ver = parts.next().ok_or(HttpError::BadResponse)?;
    let status = parts
        .next()
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or(HttpError::BadResponse)?;

    let mut content_length = None;
    let mut content_type = None;
    let mut etag = None;
    let mut content_range = None;
    let mut chunked = false;
    let mut location = None;

    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim();
            let val = v.trim();
            if key.eq_ignore_ascii_case("content-length") {
                let len = val.parse::<u64>().map_err(|_| HttpError::BadResponse)?;
                if content_length.is_some_and(|prev| prev != len) {
                    return Err(HttpError::BadResponse);
                }
                content_length = Some(len);
            } else if key.eq_ignore_ascii_case("content-type") {
                content_type = Some(String::from(val));
            } else if key.eq_ignore_ascii_case("etag") {
                if etag.replace(String::from(val)).is_some() {
                    return Err(HttpError::BadResponse);
                }
            } else if key.eq_ignore_ascii_case("content-range") && status == 206 {
                if content_range.is_some() {
                    return Err(HttpError::BadResponse);
                }
                content_range = Some(parse_content_range(val).ok_or(HttpError::BadResponse)?);
            } else if key.eq_ignore_ascii_case("transfer-encoding") {
                if chunked || !val.eq_ignore_ascii_case("chunked") {
                    return Err(HttpError::BadResponse);
                }
                chunked = true;
            } else if key.eq_ignore_ascii_case("location") {
                location = Some(String::from(val));
            }
        }
    }
    if chunked && content_length.is_some() {
        return Err(HttpError::BadResponse);
    }
    Ok(ParsedHeaders {
        status,
        content_type,
        content_length,
        content_range,
        etag,
        chunked,
        location,
    })
}

fn read_headers(stream: &mut impl HttpStream, tmp: &mut [u8]) -> Result<(ParsedHeaders, Vec<u8>, usize), HttpError> {
    const MAX: usize = 65536;
    let mut buf = Vec::with_capacity(4096);
    while buf.len() < MAX {
        let from = buf.len().saturating_sub(3);
        let want = tmp.len().min(MAX - buf.len());
        let n = stream.read(&mut tmp[..want])?;
        if n == 0 {
            return Err(HttpError::BadResponse);
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf[from..].windows(4).position(|w| w == b"\r\n\r\n") {
            let end = from + pos;
            return Ok((parse_response_headers(&buf[..end])?, buf, end + 4));
        }
    }
    Err(HttpError::BadResponse)
}

fn stream_chunked_body<S: HttpStream, F>(
    stream: &mut S,
    mut leftover: Vec<u8>,
    on_chunk: &mut F,
) -> Result<(), HttpError>
where
    F: FnMut(&[u8]) -> Result<(), HttpError>,
{
    let mut tmp = vec![0u8; 16384];
    let mut trailers = false;
    let mut trailer_bytes = 0;

    loop {
        // Ensure we have the chunk-size line ending in `\r\n`.
        let crlf = loop {
            const MAX_CHUNK_LINE: usize = 8192;
            if let Some(pos) = leftover.windows(2).position(|w| w == b"\r\n") {
                if pos > MAX_CHUNK_LINE {
                    return Err(HttpError::BadResponse);
                }
                break pos;
            }
            if leftover.len() > MAX_CHUNK_LINE + 1 {
                return Err(HttpError::BadResponse);
            }
            let n = stream.read(&mut tmp)?;
            if n == 0 {
                return Err(HttpError::BadResponse);
            }
            leftover.extend_from_slice(&tmp[..n]);
        };
        if trailers {
            if crlf == 0 {
                return Ok(());
            }
            trailer_bytes += crlf + 2;
            if trailer_bytes > 65536 || !leftover[..crlf].contains(&b':') {
                return Err(HttpError::BadResponse);
            }
            leftover.drain(..crlf + 2);
            continue;
        }
        let size_line = core::str::from_utf8(&leftover[..crlf])
            .map_err(|_| HttpError::BadResponse)?;
        let hex_part = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(hex_part, 16).map_err(|_| HttpError::BadResponse)?;
        leftover.drain(..crlf + 2);

        if chunk_len == 0 {
            trailers = true;
            continue;
        }

        let mut remaining = chunk_len;
        while remaining > 0 {
            if !leftover.is_empty() {
                let take = remaining.min(leftover.len());
                on_chunk(&leftover[..take])?;
                leftover.drain(..take);
                remaining -= take;
                continue;
            }
            let want = remaining.min(tmp.len());
            let n = stream.read(&mut tmp[..want])?;
            if n == 0 {
                return Err(HttpError::IoError);
            }
            on_chunk(&tmp[..n])?;
            remaining -= n;
        }

        // Consume trailing `\r\n` after chunk payload.
        while leftover.len() < 2 {
            let n = stream.read(&mut tmp)?;
            if n == 0 {
                return Err(HttpError::BadResponse);
            }
            leftover.extend_from_slice(&tmp[..n]);
        }
        if &leftover[..2] != b"\r\n" {
            return Err(HttpError::BadResponse);
        }
        leftover.drain(..2);
    }
}

/// Perform an HTTP/1.1 or verified HTTPS (TLS 1.3) `GET` request with redirect following,
/// streaming response body chunks directly to `on_chunk`.
pub fn http_get_stream<C, F>(
    connector: &mut C,
    initial_url: &str,
    unix_secs: u64,
    on_chunk: F,
) -> Result<HttpResponseMeta, HttpError>
where
    C: HttpConnector,
    F: FnMut(&[u8]) -> Result<(), HttpError>,
{
    http_get_stream_with_range(connector, initial_url, unix_secs, 0, |_, _, _| Ok(()), on_chunk)
}

/// Perform a streaming HTTP/HTTPS `GET` with optional `Range: bytes=<resume_offset>-` resume.
///
/// Invokes `on_headers(status, total_file_size, resumed_206)` once final headers arrive and
/// before streaming body chunks to `on_chunk`. When `resume_offset > 0` and the server replies
/// `206 Partial Content` matching `resume_offset`, `resumed_206` is `true`; if the server
/// ignores `Range` and replies `200 OK`, `resumed_206` is `false` so callers can rewind to 0.
pub fn http_get_stream_with_range<C, H, F>(
    connector: &mut C,
    initial_url: &str,
    unix_secs: u64,
    resume_offset: u64,
    on_headers: H,
    on_chunk: F,
) -> Result<HttpResponseMeta, HttpError>
where
    C: HttpConnector,
    H: FnMut(u16, Option<u64>, bool) -> Result<(), HttpError>,
    F: FnMut(&[u8]) -> Result<(), HttpError>,
{
    http_get_stream_with_store(
        connector,
        initial_url,
        unix_secs,
        None,
        resume_offset,
        on_headers,
        on_chunk,
    )
}

/// Streaming HTTP/HTTPS `GET` with optional custom [`TrustStore`] and byte-range resume.
pub fn http_get_stream_with_store<C, H, F>(
    connector: &mut C,
    initial_url: &str,
    unix_secs: u64,
    trust_store: Option<&TrustStore>,
    resume_offset: u64,
    on_headers: H,
    on_chunk: F,
) -> Result<HttpResponseMeta, HttpError>
where
    C: HttpConnector,
    H: FnMut(u16, Option<u64>, bool) -> Result<(), HttpError>,
    F: FnMut(&[u8]) -> Result<(), HttpError>,
{
    http_get_stream_with_headers(
        connector,
        initial_url,
        unix_secs,
        trust_store,
        resume_offset,
        &[],
        on_headers,
        on_chunk,
    )
}

/// Streaming HTTP/HTTPS `GET` with optional custom [`TrustStore`], extra request headers
/// (e.g., `Authorization`), and byte-range resume. Uses strict TLS verification.
#[allow(clippy::too_many_arguments)]
pub fn http_get_stream_with_headers<C, H, F>(
    connector: &mut C,
    initial_url: &str,
    unix_secs: u64,
    trust_store: Option<&TrustStore>,
    resume_offset: u64,
    extra_headers: &[(&str, &str)],
    on_headers: H,
    on_chunk: F,
) -> Result<HttpResponseMeta, HttpError>
where
    C: HttpConnector,
    H: FnMut(u16, Option<u64>, bool) -> Result<(), HttpError>,
    F: FnMut(&[u8]) -> Result<(), HttpError>,
{
    http_get_stream_with_options(
        connector,
        initial_url,
        unix_secs,
        trust_store,
        TlsVerifyMode::Strict,
        resume_offset,
        extra_headers,
        on_headers,
        on_chunk,
    )
}

/// Streaming HTTP/HTTPS `GET` with optional custom [`TrustStore`], explicit [`TlsVerifyMode`],
/// extra request headers, and byte-range resume. Redirects cannot downgrade
/// HTTPS or send caller-supplied headers to a different origin.
#[allow(clippy::too_many_arguments)]
pub fn http_get_stream_with_options<C, H, F>(
    connector: &mut C,
    initial_url: &str,
    unix_secs: u64,
    trust_store: Option<&TrustStore>,
    verify_mode: TlsVerifyMode,
    resume_offset: u64,
    extra_headers: &[(&str, &str)],
    on_headers: H,
    on_chunk: F,
) -> Result<HttpResponseMeta, HttpError>
where
    C: HttpConnector,
    H: FnMut(u16, Option<u64>, bool) -> Result<(), HttpError>,
    F: FnMut(&[u8]) -> Result<(), HttpError>,
{
    request_stream(
        connector, initial_url, unix_secs, trust_store, verify_mode, resume_offset,
        extra_headers, None, Resource::Normal, callbacks(on_headers, on_chunk),
    )
}

enum Resource {
    Normal,
    Static,
    Page(PageOptions),
}

#[derive(Clone, Copy)]
pub struct PageOptions {
    pub resolve: fn(&str, &str) -> Option<String>,
    pub mobile: bool,
}

/// An anonymous browser GET. Validate each Location as a browser link before
/// connecting. There is deliberately no input for cookies or custom headers.
pub fn https_get_page<C, H, F>(
    connector: &mut C,
    url: &str,
    unix_secs: u64,
    trust_store: &TrustStore,
    options: PageOptions,
    on_headers: H,
    on_chunk: F,
) -> Result<HttpResponseMeta, HttpError>
where
    C: HttpConnector,
    H: FnMut(u16, Option<u64>, bool) -> Result<(), HttpError>,
    F: FnMut(&[u8]) -> Result<(), HttpError>,
{
    if !parse_url(url)?.https {
        return Err(HttpError::InvalidUrl);
    }
    request_stream(
        connector, url, unix_secs, Some(trust_store), TlsVerifyMode::Strict, 0,
        &[], None, Resource::Page(options), callbacks(on_headers, on_chunk),
    )
}

/// Send a fixed-length request over verified HTTPS and stream the response,
/// including chunked responses. Never redirect or replay a POST.
#[allow(clippy::too_many_arguments)]
pub fn https_post_stream_response<C, H, F>(
    connector: &mut C,
    url: &str,
    unix_secs: u64,
    trust_store: &TrustStore,
    extra_headers: &[(&str, &str)],
    body: &[u8],
    on_headers: H,
    on_chunk: F,
) -> Result<HttpResponseMeta, HttpError>
where
    C: HttpConnector,
    H: FnMut(u16, Option<u64>, bool) -> Result<(), HttpError>,
    F: FnMut(&[u8]) -> Result<(), HttpError>,
{
    let mut data = body;
    https_post_stream_with_reader(
        connector, url, unix_secs, trust_store, extra_headers, data.len() as u64,
        |buf| {
            let n = buf.len().min(data.len());
            buf[..n].copy_from_slice(&data[..n]);
            data = &data[n..];
            Ok(n)
        },
        on_headers, on_chunk,
    )
}

struct PostBody<'a> {
    len: u64,
    read: &'a mut dyn FnMut(&mut [u8]) -> Result<usize, HttpError>,
}

/// A verified HTTPS POST with a fixed-length, single-use request reader.
/// Reject a short source and never redirect or replay the request.
#[allow(clippy::too_many_arguments)]
pub fn https_post_stream_with_reader<C, R, H, F>(
    connector: &mut C,
    url: &str,
    unix_secs: u64,
    trust_store: &TrustStore,
    extra_headers: &[(&str, &str)],
    length: u64,
    mut read: R,
    on_headers: H,
    on_chunk: F,
) -> Result<HttpResponseMeta, HttpError>
where
    C: HttpConnector,
    R: FnMut(&mut [u8]) -> Result<usize, HttpError>,
    H: FnMut(u16, Option<u64>, bool) -> Result<(), HttpError>,
    F: FnMut(&[u8]) -> Result<(), HttpError>,
{
    if !parse_url(url)?.https || extra_headers.iter().any(|(name, _)| {
        ["Content-Length", "Transfer-Encoding", "Connection", "Host"].iter().any(|key| name.eq_ignore_ascii_case(key))
    }) {
        return Err(HttpError::InvalidUrl);
    }
    request_stream(
        connector, url, unix_secs, Some(trust_store), TlsVerifyMode::Strict, 0,
        extra_headers, Some(PostBody { len: length, read: &mut read }), Resource::Normal, callbacks(on_headers, on_chunk),
    )
}

/// Retrieve one static resource over verified HTTPS. No redirects. Deliver
/// the response head including the blank line before the body so the caller
/// can check its exact ETag, range and length before appending any bytes.
pub fn https_get_static<C, F>(
    connector: &mut C,
    url: &str,
    unix_secs: u64,
    trust_store: &TrustStore,
    resume: Option<(u64, &str)>,
    on_chunk: F,
) -> Result<HttpResponseMeta, HttpError>
where
    C: HttpConnector,
    F: FnMut(&[u8]) -> Result<(), HttpError>,
{
    if !parse_url(url)?.https {
        return Err(HttpError::InvalidUrl);
    }
    let mut headers = vec![("Accept-Encoding", "identity")];
    if let Some((_, tag)) = resume {
        headers.push(("If-Range", tag));
    }
    request_stream(
        connector, url, unix_secs, Some(trust_store), TlsVerifyMode::Strict,
        resume.map_or(0, |(offset, _)| offset), &headers, None, Resource::Static,
        callbacks(|_, _, _| Ok(()), on_chunk),
    )
}

enum Part<'a> {
    Headers { status: u16, total: Option<u64>, resumed: bool, url: &'a str, etag: Option<&'a str> },
    Data(&'a [u8]),
}

fn callbacks(
    mut head: impl FnMut(u16, Option<u64>, bool) -> Result<(), HttpError>,
    mut body: impl FnMut(&[u8]) -> Result<(), HttpError>,
) -> impl FnMut(Part<'_>) -> Result<(), HttpError> {
    move |event| match event {
        Part::Headers { status, total, resumed, .. } => head(status, total, resumed),
        Part::Data(bytes) => body(bytes),
    }
}

#[allow(clippy::too_many_arguments)]
fn request_stream<C, F>(
    connector: &mut C,
    initial_url: &str,
    unix_secs: u64,
    trust_store: Option<&TrustStore>,
    verify_mode: TlsVerifyMode,
    resume_offset: u64,
    extra_headers: &[(&str, &str)],
    mut body: Option<PostBody<'_>>,
    resource: Resource,
    mut emit: F,
) -> Result<HttpResponseMeta, HttpError>
where
    C: HttpConnector,
    F: FnMut(Part<'_>) -> Result<(), HttpError>,
{
    for &(key, value) in extra_headers {
        if key.is_empty()
            || !key.bytes().all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
            || value.bytes().any(|b| b.is_ascii_control() && b != b'\t')
        {
            return Err(HttpError::BadResponse);
        }
    }
    let mut current_url = String::from(initial_url);

    for _hop in 0..=MAX_REDIRECTS {
        let parsed = parse_url(&current_url)?;
        let tcp = connector.connect(&parsed.host, parsed.port)?;
        let mut stream = if parsed.https {
            AnyStream::Tls(alloc::boxed::Box::new(TlsHttpStream::connect_with_options(
                tcp,
                &parsed.host,
                unix_secs,
                trust_store,
                verify_mode,
            )?))
        } else {
            AnyStream::Plain(tcp)
        };

        let host_hdr = if (parsed.https && parsed.port == 443) || (!parsed.https && parsed.port == 80)
        {
            parsed.host.clone()
        } else {
            format!("{}:{}", parsed.host, parsed.port)
        };
        let method = if body.is_some() { "POST" } else { "GET" };
        let version = corgos_abi::build_info::VERSION;
        let mut req = format!(
            "{method} {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: CorgOS/{version}",
            parsed.path, host_hdr
        );
        if matches!(resource, Resource::Page(PageOptions { mobile: true, .. })) {
            req.push_str(&format!(" (Mobile) Sniff/{version}\r\nSec-CH-UA-Mobile: ?1"));
        }
        req.push_str("\r\n");
        if matches!(resource, Resource::Page(_)) {
            req.push_str("Accept: text/html, text/plain\r\nAccept-Encoding: identity\r\n");
        } else if !extra_headers.iter().any(|(key, _)| key.eq_ignore_ascii_case("Accept")) {
            req.push_str("Accept: */*\r\n");
        }
        if let Some(data) = &body {
            req.push_str(&format!("Content-Length: {}\r\n", data.len));
        }
        if resume_offset > 0 {
            req.push_str(&format!("Range: bytes={resume_offset}-\r\n"));
        }
        // Reserve before appending any credentials to avoid intermediate
        // allocations containing their values, and clear on failed sends too.
        const END: &str = "Connection: close\r\n\r\n";
        let extra: usize = extra_headers.iter().map(|(k, v)| k.len() + v.len() + 4).sum();
        req.reserve(extra + END.len());
        for &(k, v) in extra_headers {
            req.push_str(k);
            req.push_str(": ");
            req.push_str(v);
            req.push_str("\r\n");
        }
        req.push_str(END);
        let mut bytes = req.into_bytes();
        let result = stream.write_all(&bytes);
        bytes.fill(0);
        core::hint::black_box(&bytes);
        result?;
        let mut tmp = vec![0u8; 65536];
        if let Some(data) = &mut body {
            write_body(&mut stream, data.len, &mut tmp, &mut data.read)?;
        }

        let (headers, hdr_buf, hdr_end) = read_headers(&mut stream, &mut tmp)?;
        let leftover = hdr_buf[hdr_end..].to_vec();

        if matches!(headers.status, 301 | 302 | 303 | 307 | 308) {
            if body.is_some() || matches!(resource, Resource::Static) {
                return Err(HttpError::HttpStatus(headers.status));
            }
            let loc = headers.location.ok_or(HttpError::BadResponse)?;
            current_url = match resource {
                Resource::Page(options) => (options.resolve)(&current_url, &loc).ok_or(HttpError::InvalidUrl)?,
                _ => resolve_redirect(&parsed, &loc)?,
            };
            let next = parse_url(&current_url)?;
            if (parsed.https && !next.https)
                || (!extra_headers.is_empty()
                    && (parsed.https != next.https
                        || parsed.port != next.port
                        || !parsed.host.eq_ignore_ascii_case(&next.host)))
            {
                return Err(HttpError::InvalidUrl);
            }
            continue;
        }
        let resumed = resume_offset > 0 && headers.status == 206;
        let full_size = if resumed {
            let (start, total) = headers.content_range.ok_or(HttpError::BadResponse)?;
            if start != resume_offset || headers.content_length.is_some_and(|n| n != total - start) {
                return Err(HttpError::BadResponse);
            }
            Some(total)
        } else if headers.status == 200 {
            headers.content_length
        } else {
            return Err(HttpError::HttpStatus(headers.status));
        };
        if matches!(resource, Resource::Static) {
            if headers.chunked || headers.content_length.is_none() {
                return Err(HttpError::BadResponse);
            }
            emit(Part::Data(&hdr_buf[..hdr_end]))?;
        }
        emit(Part::Headers {
            status: headers.status, total: full_size, resumed,
            url: &current_url, etag: headers.etag.as_deref(),
        })?;

        // A resumed transfer has an exact size even with chunked or
        // close-delimited framing. Enforce it before writing to the caller.
        let expected = full_size.map(|len| if resumed { len - resume_offset } else { len });
        let mut total_bytes = 0u64;
        let mut deliver = |bytes: &[u8]| {
            total_bytes = total_bytes.checked_add(bytes.len() as u64).ok_or(HttpError::BadResponse)?;
            if expected.is_some_and(|limit| total_bytes > limit) {
                return Err(HttpError::BadResponse);
            }
            emit(Part::Data(bytes))
        };
        if headers.chunked {
            stream_chunked_body(&mut stream, leftover, &mut deliver)?;
        } else {
            let mut left = headers.content_length.unwrap_or(u64::MAX);
            let take = left.min(leftover.len() as u64) as usize;
            if take > 0 {
                deliver(&leftover[..take])?;
                left -= take as u64;
            }
            while left > 0 {
                let want = left.min(tmp.len() as u64) as usize;
                let n = stream.read(&mut tmp[..want])?;
                if n == 0 {
                    break;
                }
                deliver(&tmp[..n])?;
                left -= n as u64;
            }
        }
        if expected.is_some_and(|size| size != total_bytes) {
            return Err(HttpError::IoError);
        }
        return Ok(HttpResponseMeta {
            status: headers.status,
            content_type: headers.content_type,
            content_length: full_size,
            total_bytes,
            final_url: current_url,
        });
    }

    Err(HttpError::TooManyRedirects)
}

fn write_body(
    stream: &mut impl HttpStream,
    mut remaining: u64,
    buf: &mut [u8],
    mut read: impl FnMut(&mut [u8]) -> Result<usize, HttpError>,
) -> Result<(), HttpError> {
    while remaining > 0 {
        let want = remaining.min(buf.len() as u64) as usize;
        let n = read(&mut buf[..want])?;
        if n == 0 || n > want {
            return Err(HttpError::IoError);
        }
        stream.write_all(&buf[..n])?;
        remaining -= n as u64;
    }
    Ok(())
}

/// Perform an HTTP/1.1 or verified HTTPS (TLS 1.3) streaming `POST` upload, sourcing
/// body chunks from `read_body` (total `content_length` bytes) and returning the status
/// and response body bytes (up to 64 KiB, content-length or close delimited).
pub fn http_post_stream_with_store<C, R>(
    connector: &mut C,
    url: &str,
    unix_secs: u64,
    trust_store: Option<&TrustStore>,
    content_length: u64,
    read_body: R,
) -> Result<(u16, Vec<u8>), HttpError>
where
    C: HttpConnector,
    R: FnMut(&mut [u8]) -> Result<usize, HttpError>,
{
    let parsed = parse_url(url)?;
    let tcp = connector.connect(&parsed.host, parsed.port)?;
    let mut stream = if parsed.https {
        AnyStream::Tls(alloc::boxed::Box::new(TlsHttpStream::connect_with_options(
            tcp,
            &parsed.host,
            unix_secs,
            trust_store,
            TlsVerifyMode::Strict,
        )?))
    } else {
        AnyStream::Plain(tcp)
    };

    let host_hdr = if (parsed.https && parsed.port == 443) || (!parsed.https && parsed.port == 80) {
        parsed.host.clone()
    } else {
        format!("{}:{}", parsed.host, parsed.port)
    };
    let req = format!(
        "POST {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: CorgOS-stress/{}\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        parsed.path, host_hdr, corgos_abi::build_info::VERSION, content_length
    );
    stream.write_all(req.as_bytes())?;

    let mut buf = vec![0u8; 65536];
    write_body(&mut stream, content_length, &mut buf, read_body)?;

    let (headers, hdr_buf, hdr_end) = read_headers(&mut stream, &mut buf)?;
    // Many uploads may finish at once. Keep a fixed bound on each worker's
    // acknowledgement, even if the peer omits Content-Length and never closes.
    const MAX_ACK: usize = 64 * 1024;
    if headers.chunked || headers.content_length.is_some_and(|n| n > MAX_ACK as u64) {
        return Err(HttpError::BadResponse);
    }
    let mut resp_body = hdr_buf[hdr_end..].to_vec();
    let target = headers.content_length.map(|n| n as usize);
    if resp_body.len() > target.unwrap_or(MAX_ACK) {
        return Err(HttpError::BadResponse);
    }
    while target != Some(resp_body.len()) {
        let want = (target.unwrap_or(MAX_ACK + 1) - resp_body.len()).min(buf.len());
        let n = stream.read(&mut buf[..want])?;
        if n == 0 {
            if target.is_some() {
                return Err(HttpError::IoError);
            }
            break;
        }
        if resp_body.len() + n > MAX_ACK {
            return Err(HttpError::BadResponse);
        }
        resp_body.extend_from_slice(&buf[..n]);
    }
    Ok((headers.status, resp_body))
}
