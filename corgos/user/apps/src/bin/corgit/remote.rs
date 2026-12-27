//! Native smart HTTP and SSH adapters for CorgOS.
use super::ssh::Ssh;
use alloc::{format, vec, vec::Vec};
use corgos_apps::{load_system_trust_store, net_client};
use corgos_git::{
    advertise::MAX_ADVERTISEMENT,
    network::{
        authorization, bounded_response, collect_response, service_url, stream_seconds, Request,
        Transport, EXCHANGE_SECONDS,
    },
    Error, PackWriter, Result,
};
use corgos_net::http::{
    http_get_stream_with_headers, https_post_stream_with_reader, HttpConnector, HttpError,
    HttpStream,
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
        request: Option<&mut Request<'_>>,
        limit: usize,
        seconds: u64,
        write: &mut PackWriter<'_>,
    ) -> Result<()> {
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
        let mut connector = Timed(
            net_client::Connector,
            sys::clock_ns().saturating_add(seconds * 1_000_000_000),
        );
        let mut failure = None;
        let mut source_error = None;
        let size = |_: u16, n: Option<u64>, _: bool| {
            if n.is_some_and(|n| n > limit as u64) {
                return Err(HttpError::CallbackFailed);
            }
            Ok(())
        };
        let receive = |chunk: &[u8]| {
            write(chunk).map_err(|e| {
                failure = Some(e);
                HttpError::CallbackFailed
            })
        };
        if let Some(data) = request {
            headers.push(("Content-Type", &mime));
            https_post_stream_with_reader(
                &mut connector,
                &url,
                now,
                &store,
                &headers,
                data.remaining(),
                |buf| {
                    data.read(buf).map_err(|err| {
                        source_error = Some(err);
                        HttpError::CallbackFailed
                    })
                },
                size,
                receive,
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
                receive,
            )
        }
        .map_err(|e| match e {
            // Only the Content-Length check has no underlying writer error.
            HttpError::CallbackFailed => failure
                .or(source_error)
                .unwrap_or(Error::ResponseTooLarge(limit)),
            HttpError::InvalidUrl => Error::Invalid("repository URL or redirect"),
            HttpError::HttpStatus(401 | 403) => Error::Invalid("remote authorization"),
            HttpError::HttpStatus(404) => Error::NotFound,
            HttpError::TlsError(_) => Error::Invalid("TLS session"),
            _ => Error::Io,
        })?;
        Ok(())
    }

    fn request(
        &mut self,
        url: &str,
        service: &str,
        request: &mut Request<'_>,
        limit: usize,
        seconds: u64,
        write: &mut PackWriter<'_>,
    ) -> Result<()> {
        if url.starts_with("https://") {
            self.https(url, service, Some(request), limit, seconds, write)
        } else {
            self.ssh
                .exchange_stream(url, service, request, seconds, write)
        }
    }
}

impl Transport for Peer<'_> {
    fn advertise(&mut self, url: &str, service: &str) -> Result<Vec<u8>> {
        if url.starts_with("https://") {
            collect_response(MAX_ADVERTISEMENT, |write| {
                self.https(url, service, None, MAX_ADVERTISEMENT, 45, write)
            })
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
        collect_response(limit, |write| {
            self.request(
                url,
                service,
                &mut Request::bytes(request),
                limit,
                EXCHANGE_SECONDS,
                write,
            )
        })
    }

    fn upload(&mut self, url: &str, request: &mut Request<'_>, limit: usize) -> Result<Vec<u8>> {
        collect_response(limit, |write| {
            self.request(
                url,
                "git-receive-pack",
                request,
                limit,
                EXCHANGE_SECONDS,
                write,
            )
        })
    }

    fn exchange_stream(
        &mut self,
        url: &str,
        service: &str,
        request: &[u8],
        limit: usize,
        write: &mut PackWriter<'_>,
    ) -> Result<()> {
        self.request(
            url,
            service,
            &mut Request::bytes(request),
            limit,
            stream_seconds(service),
            &mut bounded_response(limit, write),
        )
    }
}
