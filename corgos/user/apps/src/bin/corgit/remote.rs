//! Native smart HTTP and SSH adapters for CorgOS.
use super::ssh::Ssh;
use alloc::{format, vec, vec::Vec};
use corgos_apps::{load_system_trust_store, net_client};
use corgos_git::{
    advertise::MAX_ADVERTISEMENT,
    network::{authorization, service_url, Transport},
    Error, Result,
};
use corgos_net::http::{
    http_get_stream_with_headers, https_post_stream_response, HttpConnector, HttpError, HttpStream,
};
use libcorgo::sys;

// The ordinary client bounds each idle wait. Also bound a peer that makes
// just enough progress to avoid the idle timeout across many TLS records.
struct Timed<T>(T, u64);

impl<T> Timed<T> {
    fn check(&self) -> core::result::Result<(), HttpError> {
        if sys::clock_ns() >= self.1 {
            Err(HttpError::IoError)
        } else {
            Ok(())
        }
    }
}

impl HttpConnector for Timed<net_client::Connector> {
    type Stream = Timed<net_client::TcpStream>;
    fn connect(&mut self, host: &str, port: u16) -> core::result::Result<Self::Stream, HttpError> {
        self.check()?;
        Ok(Timed(self.0.connect(host, port)?, self.1))
    }
}

impl HttpStream for Timed<net_client::TcpStream> {
    fn read(&mut self, buf: &mut [u8]) -> core::result::Result<usize, HttpError> {
        self.check()?;
        self.0.read(buf)
    }
    fn write_all(&mut self, buf: &[u8]) -> core::result::Result<(), HttpError> {
        self.check()?;
        self.0.write_all(buf)
    }
}

struct Secret(Vec<u8>);

impl Drop for Secret {
    fn drop(&mut self) {
        self.0.fill(0);
        core::hint::black_box(&self.0);
    }
}

pub(super) struct Peer<'a> {
    auth: Option<&'a str>,
    ssh: Ssh,
}

impl<'a> Peer<'a> {
    pub(super) fn new(auth: Option<&'a str>) -> Self {
        Self {
            auth,
            ssh: Ssh::default(),
        }
    }

    fn https(
        &self,
        remote: &str,
        service: &str,
        request: Option<&[u8]>,
        limit: usize,
    ) -> Result<Vec<u8>> {
        let url = service_url(remote, service, request.is_none())?;
        let kind = if request.is_none() {
            "advertisement"
        } else {
            "result"
        };
        let accept = format!("application/x-{service}-{kind}");
        let mime = format!("application/x-{service}-request");
        let mut headers = vec![("Accept", accept.as_str())];
        let secret;
        if let Some(path) = self.auth {
            secret = Secret(
                libposix::read_private_text(path)
                    .map_err(|_| Error::Invalid("private HTTPS authorization file"))?
                    .into_bytes(),
            );
            headers.push(("Authorization", authorization(&secret.0)?));
        }
        let now = net_client::unix_seconds().map_err(|_| Error::Invalid("system time"))?;
        let store = load_system_trust_store();
        let budget = if request.is_some() { 300 } else { 45 };
        let mut connector = Timed(
            net_client::Connector,
            sys::clock_ns().saturating_add(budget * 1_000_000_000),
        );
        let mut response = Vec::new();
        let size = |_: u16, n: Option<u64>, _: bool| {
            if n.is_some_and(|n| n > limit as u64) {
                return Err(HttpError::CallbackFailed);
            }
            Ok(())
        };
        let collect = |chunk: &[u8]| {
            if chunk.len() > limit - response.len() {
                return Err(HttpError::CallbackFailed);
            }
            response.extend_from_slice(chunk);
            Ok(())
        };
        if let Some(data) = request {
            headers.push(("Content-Type", &mime));
            https_post_stream_response(
                &mut connector,
                &url,
                now,
                &store,
                &headers,
                data,
                size,
                collect,
            )
        } else {
            http_get_stream_with_headers(
                &mut connector,
                &url,
                now,
                Some(&store),
                0,
                &headers,
                size,
                collect,
            )
        }
        .map_err(|e| match e {
            // Both callbacks refuse only responses beyond this operation's budget.
            HttpError::CallbackFailed => Error::ResponseTooLarge(limit),
            HttpError::InvalidUrl => Error::Invalid("repository URL or redirect"),
            HttpError::HttpStatus(401 | 403) => Error::Invalid("remote authorization"),
            HttpError::HttpStatus(404) => Error::NotFound,
            HttpError::TlsError(_) => Error::Invalid("TLS session"),
            _ => Error::Io,
        })?;
        Ok(response)
    }
}

impl Transport for Peer<'_> {
    fn advertise(&mut self, url: &str, service: &str) -> Result<Vec<u8>> {
        if url.starts_with("https://") {
            self.https(url, service, None, MAX_ADVERTISEMENT)
        } else if self.auth.is_some() {
            Err(Error::Invalid("--auth-file requires an HTTPS remote"))
        } else {
            self.ssh.advertise(url, service)
        }
    }

    fn exchange(
        &mut self,
        url: &str,
        service: &str,
        request: &[u8],
        limit: usize,
    ) -> Result<Vec<u8>> {
        if url.starts_with("https://") {
            self.https(url, service, Some(request), limit)
        } else {
            self.ssh.exchange(url, service, request, limit)
        }
    }
}
