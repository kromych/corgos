//! `no_std + alloc` streaming HTTP/1.1 and HTTPS (TLS 1.3 via `rustls`) client.
//!
//! Parameterized over [`HttpConnector`] and [`HttpStream`] so the same implementation runs
//! on the host under `cargo test` (`std::net::TcpStream`) and inside CorgOS (`/bin/pkgget`)
//! over `libposix` BSD sockets.
//!
//! Limitations: supports `GET` requests with redirect following (up to `MAX_REDIRECTS`),
//! `Content-Length`, `Transfer-Encoding: chunked`, and close-delimited bodies; does not pool
//! keep-alive connections across requests or support other HTTP methods or request bodies.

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
    let (https, rest) = if let Some(r) = url.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = url.strip_prefix("http://") {
        (false, r)
    } else {
        return Err(HttpError::InvalidUrl);
    };
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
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
    if host.is_empty() {
        return Err(HttpError::InvalidUrl);
    }
    Ok(ParsedUrl {
        https,
        host: String::from(host),
        port,
        path: String::from(path),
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
    let dir = match base.path.rfind('/') {
        Some(idx) => &base.path[..=idx],
        None => "/",
    };
    Ok(format!("{scheme}://{host_part}{dir}{location}"))
}

/// `no_std` wrapper driving a `rustls::client::UnbufferedClientConnection` over an [`HttpStream`].
/// Reuses fixed-capacity buffers across reads to avoid per-record heap churn during multi-GiB transfers.
struct TlsHttpStream<S: HttpStream> {
    inner: S,
    tls: UnbufferedClientConnection,
    net_in: Vec<u8>,
    net_in_pos: usize,
    net_out: Vec<u8>,
    plain_in: Vec<u8>,
    plain_pos: usize,
    plain_out: Vec<u8>,
    plain_out_pos: usize,
    out_scratch: Vec<u8>,
    net_tmp: Vec<u8>,
    closed: bool,
}

impl<S: HttpStream> TlsHttpStream<S> {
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
            plain_out: Vec::with_capacity(65536),
            plain_out_pos: 0,
            out_scratch: vec![0u8; 20480],
            net_tmp: vec![0u8; 65536],
            closed: false,
        };
        s.drive(true)?;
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

    fn drive(&mut self, handshake_only: bool) -> Result<(), HttpError> {
        loop {
            let UnbufferedStatus { discard, state } =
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
                ConnectionState::TransmitTlsData(mut st) => {
                    if self.plain_out_pos < self.plain_out.len() {
                        if let Some(mut enc) = st.may_encrypt_app_data() {
                            let avail = self.plain_out.len() - self.plain_out_pos;
                            let take = avail.min(16384);
                            let slice = &self.plain_out[self.plain_out_pos..self.plain_out_pos + take];
                            let n = enc
                                .encrypt(slice, &mut self.out_scratch)
                                .map_err(|e| HttpError::TlsError(format!("{e:?}")))?;
                            self.plain_out_pos += take;
                            if self.plain_out_pos >= self.plain_out.len() {
                                self.plain_out.clear();
                                self.plain_out_pos = 0;
                            }
                            self.net_out.extend_from_slice(&self.out_scratch[..n]);
                        }
                    }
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
                    } else if self.plain_out_pos < self.plain_out.len() {
                        // Batch up to 4 TLS records (~64 KiB) per underlying TCP write call.
                        self.net_out.clear();
                        while self.plain_out_pos < self.plain_out.len()
                            && self.net_out.len() < 65536
                        {
                            let avail = self.plain_out.len() - self.plain_out_pos;
                            let take = avail.min(16384);
                            let slice =
                                &self.plain_out[self.plain_out_pos..self.plain_out_pos + take];
                            let n = wt
                                .encrypt(slice, &mut self.out_scratch)
                                .map_err(|e| HttpError::TlsError(format!("{e:?}")))?;
                            self.net_out.extend_from_slice(&self.out_scratch[..n]);
                            self.plain_out_pos += take;
                        }
                        if !self.net_out.is_empty() {
                            self.inner.write_all(&self.net_out)?;
                            self.net_out.clear();
                        }
                        if self.plain_out_pos >= self.plain_out.len() {
                            self.plain_out.clear();
                            self.plain_out_pos = 0;
                            done_step = true;
                        }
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
                        self.plain_in.extend_from_slice(r.payload);
                    }
                    if !handshake_only && self.plain_pos < self.plain_in.len() {
                        done_step = true;
                    }
                }
                ConnectionState::Closed => {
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
        while self.plain_pos >= self.plain_in.len() && !self.closed {
            self.plain_in.clear();
            self.plain_pos = 0;
            self.drive(false)?;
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
        self.plain_out.extend_from_slice(buf);
        while self.plain_out_pos < self.plain_out.len() {
            if self.closed {
                return Err(HttpError::IoError);
            }
            self.drive(false)?;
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
    content_length: Option<u64>,
    content_range: Option<(u64, u64)>, // (start, total)
    chunked: bool,
    location: Option<String>,
}

/// Parse RFC 9110 `Content-Range: bytes <start>-<end>/<total>` into `(start, total)`.
fn parse_content_range(val: &str) -> Option<(u64, u64)> {
    let rest = val.trim().strip_prefix("bytes ")?.trim();
    let (range_part, total_part) = rest.split_once('/')?;
    let (start_s, _end_s) = range_part.split_once('-')?;
    let start = start_s.trim().parse::<u64>().ok()?;
    let total = total_part.trim().parse::<u64>().ok()?;
    Some((start, total))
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
    let mut content_range = None;
    let mut chunked = false;
    let mut location = None;

    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim();
            let val = v.trim();
            if key.eq_ignore_ascii_case("content-length") {
                content_length = val.parse::<u64>().ok();
            } else if key.eq_ignore_ascii_case("content-range") {
                content_range = parse_content_range(val);
            } else if key.eq_ignore_ascii_case("transfer-encoding")
                && val.to_ascii_lowercase().contains("chunked")
            {
                chunked = true;
            } else if key.eq_ignore_ascii_case("location") {
                location = Some(String::from(val));
            }
        }
    }
    Ok(ParsedHeaders {
        status,
        content_length,
        content_range,
        chunked,
        location,
    })
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|p| p + 4)
}

fn stream_chunked_body<S: HttpStream, F>(
    stream: &mut S,
    mut leftover: Vec<u8>,
    on_chunk: &mut F,
) -> Result<u64, HttpError>
where
    F: FnMut(&[u8]) -> Result<(), HttpError>,
{
    let mut tmp = vec![0u8; 16384];
    let mut total = 0u64;

    loop {
        // Ensure we have the chunk-size line ending in `\r\n`.
        let crlf = loop {
            if let Some(pos) = leftover.windows(2).position(|w| w == b"\r\n") {
                break pos;
            }
            let n = stream.read(&mut tmp)?;
            if n == 0 {
                return Err(HttpError::BadResponse);
            }
            leftover.extend_from_slice(&tmp[..n]);
        };
        let size_line = core::str::from_utf8(&leftover[..crlf])
            .map_err(|_| HttpError::BadResponse)?;
        let hex_part = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(hex_part, 16).map_err(|_| HttpError::BadResponse)?;
        leftover.drain(..crlf + 2);

        if chunk_len == 0 {
            return Ok(total);
        }

        let mut remaining = chunk_len;
        while remaining > 0 {
            if !leftover.is_empty() {
                let take = remaining.min(leftover.len());
                on_chunk(&leftover[..take])?;
                leftover.drain(..take);
                remaining -= take;
                total += take as u64;
                continue;
            }
            let want = remaining.min(tmp.len());
            let n = stream.read(&mut tmp[..want])?;
            if n == 0 {
                return Err(HttpError::IoError);
            }
            on_chunk(&tmp[..n])?;
            remaining -= n;
            total += n as u64;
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
/// extra request headers, and byte-range resume.
#[allow(clippy::too_many_arguments)]
pub fn http_get_stream_with_options<C, H, F>(
    connector: &mut C,
    initial_url: &str,
    unix_secs: u64,
    trust_store: Option<&TrustStore>,
    verify_mode: TlsVerifyMode,
    resume_offset: u64,
    extra_headers: &[(&str, &str)],
    mut on_headers: H,
    mut on_chunk: F,
) -> Result<HttpResponseMeta, HttpError>
where
    C: HttpConnector,
    H: FnMut(u16, Option<u64>, bool) -> Result<(), HttpError>,
    F: FnMut(&[u8]) -> Result<(), HttpError>,
{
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
        let mut req = format!(
            "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: CorgOS/0.1\r\nAccept: */*\r\n",
            parsed.path, host_hdr
        );
        if resume_offset > 0 {
            req.push_str(&format!("Range: bytes={resume_offset}-\r\n"));
        }
        for &(k, v) in extra_headers {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        req.push_str("Connection: close\r\n\r\n");
        stream.write_all(req.as_bytes())?;

        // Read until end of HTTP response headers (`\r\n\r\n`).
        let mut hdr_buf = Vec::with_capacity(4096);
        let mut tmp = vec![0u8; 65536];
        let hdr_end = loop {
            if let Some(pos) = find_header_end(&hdr_buf) {
                break pos;
            }
            if hdr_buf.len() > 65536 {
                return Err(HttpError::BadResponse);
            }
            let n = stream.read(&mut tmp)?;
            if n == 0 {
                return Err(HttpError::BadResponse);
            }
            hdr_buf.extend_from_slice(&tmp[..n]);
        };

        let headers = parse_response_headers(&hdr_buf[..hdr_end - 4])?;
        let leftover = hdr_buf[hdr_end..].to_vec();

        if matches!(headers.status, 301 | 302 | 303 | 307 | 308) {
            let loc = headers.location.ok_or(HttpError::BadResponse)?;
            current_url = resolve_redirect(&parsed, &loc)?;
            continue;
        }
        let resumed = if resume_offset > 0 && headers.status == 206 {
            match headers.content_range {
                Some((start, _total)) if start == resume_offset => true,
                _ => return Err(HttpError::BadResponse),
            }
        } else if headers.status == 200 {
            false
        } else {
            return Err(HttpError::HttpStatus(headers.status));
        };

        let full_size = if resumed {
            headers
                .content_range
                .map(|(_, total)| total)
                .or_else(|| headers.content_length.map(|cl| cl.saturating_add(resume_offset)))
        } else {
            headers.content_length
        };
        on_headers(headers.status, full_size, resumed)?;

        let total_bytes = if headers.chunked {
            stream_chunked_body(&mut stream, leftover, &mut on_chunk)?
        } else if let Some(cl) = headers.content_length {
            let mut got = 0u64;
            if !leftover.is_empty() {
                let take = (cl as usize).min(leftover.len());
                on_chunk(&leftover[..take])?;
                got += take as u64;
            }
            while got < cl {
                let want = ((cl - got) as usize).min(tmp.len());
                let n = stream.read(&mut tmp[..want])?;
                if n == 0 {
                    return Err(HttpError::IoError);
                }
                on_chunk(&tmp[..n])?;
                got += n as u64;
            }
            got
        } else {
            let mut got = 0u64;
            if !leftover.is_empty() {
                on_chunk(&leftover)?;
                got += leftover.len() as u64;
            }
            loop {
                let n = stream.read(&mut tmp)?;
                if n == 0 {
                    break;
                }
                on_chunk(&tmp[..n])?;
                got += n as u64;
            }
            got
        };

        return Ok(HttpResponseMeta {
            status: headers.status,
            content_length: full_size,
            total_bytes,
            final_url: current_url,
        });
    }

    Err(HttpError::TooManyRedirects)
}

/// Perform an HTTP/1.1 or verified HTTPS (TLS 1.3) streaming `POST` upload, sourcing
/// body chunks from `read_body` (total `content_length` bytes) and returning the status
/// and response body bytes.
pub fn http_post_stream_with_store<C, R>(
    connector: &mut C,
    url: &str,
    unix_secs: u64,
    trust_store: Option<&TrustStore>,
    content_length: u64,
    mut read_body: R,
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
        "POST {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: CorgOS-stress/0.1\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        parsed.path, host_hdr, content_length
    );
    stream.write_all(req.as_bytes())?;

    let mut buf = vec![0u8; 65536];
    let mut sent = 0u64;
    while sent < content_length {
        let want = ((content_length - sent) as usize).min(buf.len());
        let n = read_body(&mut buf[..want])?;
        if n == 0 {
            return Err(HttpError::IoError);
        }
        stream.write_all(&buf[..n])?;
        sent += n as u64;
    }

    let mut hdr_buf = Vec::with_capacity(4096);
    let hdr_end = loop {
        if let Some(pos) = find_header_end(&hdr_buf) {
            break pos;
        }
        if hdr_buf.len() > 65536 {
            return Err(HttpError::BadResponse);
        }
        let n = stream.read(&mut buf)?;
        if n == 0 {
            return Err(HttpError::BadResponse);
        }
        hdr_buf.extend_from_slice(&buf[..n]);
    };
    let headers = parse_response_headers(&hdr_buf[..hdr_end - 4])?;
    let mut resp_body = hdr_buf[hdr_end..].to_vec();
    if let Some(cl) = headers.content_length {
        let target = cl as usize;
        while resp_body.len() < target {
            let n = stream.read(&mut buf)?;
            if n == 0 {
                break;
            }
            resp_body.extend_from_slice(&buf[..n]);
        }
        resp_body.truncate(target);
    } else {
        loop {
            let n = stream.read(&mut buf)?;
            if n == 0 {
                break;
            }
            resp_body.extend_from_slice(&buf[..n]);
        }
    }
    Ok((headers.status, resp_body))
}
