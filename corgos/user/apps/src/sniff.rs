//! One cancellable page fetch per browser. All network waits live in the
//! child. A parent frame drains a bounded amount of data and never waits
//! for DNS, TLS, a full pipe or a remote peer that keeps sending bytes.
use crate::{load_system_trust_store, net_client};
use alloc::{string::String, vec::Vec};
use corgos_abi::posix::{PollFd, POLLERR, POLLHUP, POLLIN, SIGKILL, WNOHANG};
use corgos_gfx::browser::{resolve, Browser, MAX_BODY, MAX_URL};
use corgos_net::http::{https_get_page, HttpError, PageOptions};
use libcorgo::sys;
use libposix as posix;

type Reply = Result<(String, String), &'static str>;
const ERRORS: &[&str] = &[
    "Page transfer failed",
    "Set the system clock before browsing",
    "Could not connect to site",
    "TLS verification or handshake failed",
    "Page exceeds 2 MiB",
    "Expected UTF-8 text",
    "Page not found",
    "Redirect refused or invalid URL",
    "Access denied",
];

fn get(url: &str, mobile: bool) -> Result<(String, Vec<u8>), usize> {
    let mut body = Vec::new();
    let meta = https_get_page(
        &mut net_client::Connector,
        url,
        net_client::unix_seconds().map_err(|_| 1usize)?,
        &load_system_trust_store(),
        PageOptions { resolve, mobile },
        |_, len, _| {
            if len.is_some_and(|n| n > MAX_BODY as u64) {
                return Err(HttpError::CallbackFailed);
            }
            Ok(())
        },
        |chunk| {
            if chunk.len() > MAX_BODY - body.len() {
                return Err(HttpError::CallbackFailed);
            }
            body.extend_from_slice(chunk);
            Ok(())
        },
    )
    .map_err(|e| match e {
        HttpError::ConnectFailed => 2usize,
        HttpError::TlsError(_) => 3,
        HttpError::CallbackFailed => 4,
        HttpError::HttpStatus(404) => 6,
        HttpError::TooManyRedirects | HttpError::InvalidUrl => 7,
        HttpError::HttpStatus(401 | 403) => 8,
        _ => 0,
    })?;
    // Some sites still return Latin-1 to text browsers. Preserve non-ASCII
    // characters until link validation and keep the same pipe size limit.
    if meta.content_type.as_deref().is_some_and(|ty| {
        ty.split(';').skip(1).filter_map(|p| p.split_once('=')).any(|(k, v)| {
            k.trim().eq_ignore_ascii_case("charset")
                && v.trim().trim_matches('"').eq_ignore_ascii_case("iso-8859-1")
        })
    }) && !body.is_ascii() {
        let size = body.len() + body.iter().filter(|b| !b.is_ascii()).count();
        if size > MAX_BODY {
            return Err(4);
        }
        let mut decoded = String::with_capacity(size);
        decoded.extend(body.into_iter().map(char::from));
        body = decoded.into_bytes();
    }
    Ok((meta.final_url, body))
}

fn worker(fd: i32, url: &str, mobile: bool) -> ! {
    let result = match get(url, mobile) {
        Ok((url, body)) => {
            let ok = [url.as_bytes(), b"\n", &body]
                .into_iter()
                .all(|data| crate::blocking_io::write_all(fd, data).is_ok());
            i32::from(!ok)
        }
        Err(index) => index as i32 + 1,
    };
    posix::close(fd);
    posix::exit(result)
}

struct Fetch {
    pid: i32,
    fd: i32,
    url: String,
    mobile: bool,
    deadline: u64,
    data: Vec<u8>,
}

impl Fetch {
    fn start(url: &str, mobile: bool) -> Result<Self, &'static str> {
        let (read, write) = posix::pipe().map_err(|_| "Cannot open page pipe")?;
        let pid = posix::fork();
        if pid == 0 {
            posix::close(read);
            worker(write, url, mobile);
        }
        posix::close(write);
        if pid < 0 {
            posix::close(read);
            return Err("Cannot start page fetch");
        }
        Ok(Self {
            pid,
            fd: read,
            url: url.into(),
            mobile,
            deadline: sys::clock_ns().saturating_add(30_000_000_000),
            data: Vec::new(),
        })
    }

    fn read(&mut self) -> Option<Reply> {
        if sys::clock_ns() >= self.deadline {
            return Some(Err("Page timed out"));
        }
        let mut chunk = [0u8; 4096];
        for _ in 0..16 {
            let mut fds = [PollFd {
                fd: self.fd,
                events: POLLIN,
                revents: 0,
            }];
            match posix::poll_timeout(&mut fds, 0) {
                0 => return None,
                n if n < 0 => return Some(Err(ERRORS[0])),
                _ => (),
            }
            if fds[0].revents & POLLIN != 0 {
                let n = posix::read(self.fd, &mut chunk);
                if n > 0 {
                    if self.data.len() + n as usize > MAX_BODY + MAX_URL + 1 {
                        return Some(Err(ERRORS[4]));
                    }
                    self.data.extend_from_slice(&chunk[..n as usize]);
                    continue;
                }
                if n < 0 {
                    return Some(Err(ERRORS[0]));
                }
            } else if fds[0].revents & (POLLHUP | POLLERR) == 0 {
                return Some(Err(ERRORS[0]));
            }
            let status = match posix::waitpid(self.pid, WNOHANG) {
                Ok((0, _)) => return None,
                Ok((_, status)) => status,
                Err(_) => -1,
            };
            self.pid = 0;
            if status != 0 {
                let index = ((status >> 8) as usize).saturating_sub(1);
                return Some(Err(ERRORS.get(index).copied().unwrap_or(ERRORS[0])));
            }
            let Ok(mut data) = String::from_utf8(core::mem::take(&mut self.data)) else {
                return Some(Err(ERRORS[5]));
            };
            let Some(i) = data.find('\n') else {
                return Some(Err(ERRORS[0]));
            };
            let body = data.split_off(i + 1);
            data.truncate(i);
            return Some(Ok((data, body)));
        }
        None
    }
}

impl Drop for Fetch {
    fn drop(&mut self) {
        posix::close(self.fd);
        if self.pid > 0 {
            posix::kill(self.pid as u32, SIGKILL);
            // CorgOS marks a process exited before returning from SIGKILL.
            let _ = posix::waitpid(self.pid, WNOHANG);
        }
    }
}

#[derive(Default)]
pub struct Loader(Option<Fetch>);

impl Loader {
    pub fn poll(&mut self, browser: &mut Browser) -> bool {
        if self
            .0
            .as_ref()
            .is_some_and(|job| Some(job.url.as_str()) != browser.pending() || job.mobile != browser.mobile())
        {
            self.0 = None;
        }
        let Some(url) = browser.pending() else {
            return false;
        };
        if self.0.is_none() {
            match Fetch::start(url, browser.mobile()) {
                Ok(job) => self.0 = Some(job),
                Err(e) => {
                    browser.complete(Err(e));
                    return true;
                }
            }
        }
        if let Some(result) = self.0.as_mut().and_then(Fetch::read) {
            self.0 = None;
            browser.complete(result);
            return true;
        }
        false
    }
}
