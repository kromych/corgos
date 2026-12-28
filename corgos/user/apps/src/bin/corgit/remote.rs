//! Native smart HTTP and SSH adapters for CorgOS.
use super::ssh::Ssh;
use alloc::{format, vec, vec::Vec};
use core::cell::Cell;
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
use libposix as posix;

// Large upload-pack requests can spend tens of seconds preparing the
// first byte. Keep the whole-exchange deadline as well as an idle limit.
struct Wait {
    deadline: u64,
    pack: bool,
    terminal: bool,
    failure: Cell<Option<&'static str>>,
}

struct Timed<'a, T>(T, &'a Wait);

impl<T> Timed<'_, T> {
    fn check(&self) -> core::result::Result<(), HttpError> {
        if sys::clock_ns() >= self.1.deadline {
            Err(HttpError::IoError)
        } else {
            Ok(())
        }
    }
}

impl<'a> HttpConnector for Timed<'a, net_client::Connector> {
    type Stream = Timed<'a, net_client::TcpStream>;
    fn connect(&mut self, host: &str, port: u16) -> core::result::Result<Self::Stream, HttpError> {
        self.check()?;
        Ok(Timed(self.0.connect(host, port)?, self.1))
    }
}

impl HttpStream for Timed<'_, net_client::TcpStream> {
    fn read(&mut self, buf: &mut [u8]) -> core::result::Result<usize, HttpError> {
        let start = sys::clock_ns();
        let idle_ns = if self.1.pack {
            120_000_000_000
        } else {
            15_000_000_000
        };
        let deadline = self.1.deadline.min(start.saturating_add(idle_ns));
        let mut now = start;
        let mut displayed = false;
        let result = loop {
            if now >= deadline {
                self.1
                    .failure
                    .set(Some("waiting for HTTPS data (idle timeout)"));
                break Err(HttpError::IoError);
            }
            let mut ms = (deadline - now).div_ceil(1_000_000) as i32;
            if self.1.terminal {
                ms = ms.min(1_000);
            }
            match self.0.read_timeout(buf, ms) {
                Ok(Some(n)) => break Ok(n),
                Err(e) => {
                    self.1.failure.set(Some("reading the HTTPS socket"));
                    break Err(e);
                }
                Ok(None) => {
                    now = sys::clock_ns();
                    if self.1.terminal && now < deadline {
                        let elapsed = now.saturating_sub(start) / 1_000_000_000;
                        let line = format!("\rWaiting for HTTPS pack data  {elapsed:3}s\x1b[K");
                        displayed = posix::write(2, line.as_bytes()) > 0;
                    }
                }
            }
        };
        if displayed {
            let _ = posix::write(2, b"\r\x1b[K");
        }
        result
    }

    fn write_all(&mut self, buf: &[u8]) -> core::result::Result<(), HttpError> {
        self.check()?;
        self.0.write_all(buf).inspect_err(|_| {
            self.1.failure.set(Some("writing the HTTPS socket"));
        })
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
    v2: bool,
    static_deadline: Option<u64>,
}

impl<'a> Peer<'a> {
    pub(super) fn new(auth: Option<&'a str>) -> Self {
        Self {
            auth,
            ssh: Ssh::default(),
            v2: false,
            static_deadline: None,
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
        if self.v2 {
            headers.push(("Git-Protocol", "version=2"));
        }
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
        let pack = request.is_some() && service == "git-upload-pack";
        let wait = Wait {
            deadline: sys::clock_ns().saturating_add(seconds * 1_000_000_000),
            pack,
            terminal: pack && posix::isatty(1) && posix::isatty(2),
            failure: Cell::new(None),
        };
        let mut connector = Timed(net_client::Connector, &wait);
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
            HttpError::HttpStatus(code) => Error::HttpStatus(code),
            HttpError::TlsError(_) => Error::Invalid("TLS session"),
            HttpError::ConnectFailed => Error::IoDuring("connecting to the HTTPS server"),
            HttpError::BadResponse => Error::Invalid("HTTPS response (malformed or truncated)"),
            HttpError::TooManyRedirects => Error::Unsupported("HTTPS redirect"),
            HttpError::IoError if sys::clock_ns() >= wait.deadline => {
                Error::IoDuring("waiting for HTTPS (deadline exceeded)")
            }
            HttpError::IoError => Error::IoDuring(
                wait.failure
                    .get()
                    .unwrap_or("transferring HTTPS data (incomplete response)"),
            ),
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
    fn protocol_v2(&mut self, enabled: bool) {
        self.v2 = enabled;
    }

    fn anonymous_https(&self) -> bool {
        self.auth.is_none()
    }

    fn packfile_uris(&self) -> bool {
        self.auth.is_none()
    }

    fn download_pack(
        &mut self,
        request: corgos_git::network::static_pack::Request<'_>,
        write: &mut PackWriter<'_>,
    ) -> Result<()> {
        let now = net_client::unix_seconds().map_err(|_| Error::Invalid("system time"))?;
        let start = sys::clock_ns();
        let deadline = *self.static_deadline.get_or_insert_with(||
            start.saturating_add(stream_seconds("git-upload-pack") * 1_000_000_000));
        if start >= deadline {
            return Err(Error::IoDuring("static pack deadline exceeded"));
        }
        let wait = Wait {
            deadline,
            pack: true,
            terminal: posix::isatty(1) && posix::isatty(2),
            failure: Cell::new(None),
        };
        let mut failure = None;
        corgos_net::http::https_get_static(
            &mut Timed(net_client::Connector, &wait),
            request.uri(),
            now,
            &load_system_trust_store(),
            request.resume(),
            |chunk| {
                write(chunk).map_err(|error| {
                    failure = Some(error);
                    HttpError::CallbackFailed
                })
            },
        )
        .map_err(|e| match e {
            HttpError::CallbackFailed => failure.unwrap_or(Error::Invalid("static pack response")),
            HttpError::HttpStatus(code) => Error::HttpStatus(code),
            HttpError::IoError => Error::Io,
            HttpError::TlsError(_) => Error::Invalid("TLS session"),
            HttpError::ConnectFailed => Error::IoDuring("connecting to the static pack server"),
            _ => Error::Invalid("static pack response"),
        })?;
        Ok(())
    }

    fn advertise(&mut self, url: &str, service: &str) -> Result<Vec<u8>> {
        self.static_deadline = None;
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
