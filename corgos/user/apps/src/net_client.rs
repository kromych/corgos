//! Shared TCP connector and implicit TLS for line-oriented clients.
use alloc::string::String;
use corgos_abi::posix::{PollFd, AF_INET, IPPROTO_TCP, POLLIN, POLLOUT, SOCK_STREAM};
use corgos_abi::time::{ClockSource, MIN_VALID_RTC_SECS};
use corgos_net::http::{HttpConnector, HttpError, HttpStream, TlsHttpStream};
use corgos_net::tls;
use libcorgo::sys;
use libposix as posix;

pub struct Connector;
pub struct TcpStream(i32);
pub type TlsStream = TlsHttpStream<TcpStream>;

impl TcpStream {
    /// Accept a ready listener and own the resulting descriptor.
    pub fn accept(listener: i32) -> Result<Self, HttpError> {
        let fd = posix::accept(listener);
        if fd < 0 {
            return Err(HttpError::IoError);
        }
        Ok(Self(fd))
    }

    pub fn fd(&self) -> i32 {
        self.0
    }

    fn ready(&self, events: i16, ms: i32) -> Result<bool, HttpError> {
        let mut fds = [PollFd {
            fd: self.0,
            events,
            revents: 0,
        }];
        match posix::poll_timeout(&mut fds, ms) {
            0 => Ok(false),
            n if n > 0 && fds[0].revents & events != 0 => Ok(true),
            _ => Err(HttpError::IoError),
        }
    }

    fn remaining_ms(deadline_ms: u64) -> Result<i32, HttpError> {
        let left = deadline_ms
            .saturating_sub(sys::clock_ns() / 1_000_000)
            .min(15_000);
        if left == 0 {
            return Err(HttpError::IoError);
        }
        Ok(left as i32)
    }

    /// Poll and attempt a single nonblocking transfer. A stale readiness
    /// indication must not convert a deadline into a deferred IPC.
    pub fn read_until(&self, buf: &mut [u8], deadline_ms: u64) -> Result<usize, HttpError> {
        if buf.is_empty() {
            return Ok(0);
        }
        self.read_timeout(buf, Self::remaining_ms(deadline_ms)?)?.ok_or(HttpError::IoError)
    }

    /// Read one complete field, including fragmented TCP replies, without
    /// extending the caller's deadline on each partial read.
    pub fn read_exact_until(&self, mut buf: &mut [u8], deadline_ms: u64) -> Result<(), HttpError> {
        while !buf.is_empty() {
            let n = self.read_until(buf, deadline_ms)?;
            if n == 0 {
                return Err(HttpError::IoError);
            }
            buf = &mut buf[n..];
        }
        Ok(())
    }

    pub fn write_until(&self, mut buf: &[u8], deadline_ms: u64) -> Result<(), HttpError> {
        while !buf.is_empty() {
            if !self.ready(POLLOUT, Self::remaining_ms(deadline_ms)?)? {
                return Err(HttpError::IoError);
            }
            let n = posix::try_send(self.0, buf);
            if n == -(corgos_abi::posix::EAGAIN as isize) {
                continue;
            }
            if n <= 0 || n as usize > buf.len() {
                return Err(HttpError::IoError);
            }
            buf = &buf[n as usize..];
        }
        Ok(())
    }

    /// A quiet socket returns None. EOF and socket errors end the transfer.
    pub fn read_timeout(&self, buf: &mut [u8], mut ms: i32) -> Result<Option<usize>, HttpError> {
        if buf.is_empty() {
            return Ok(Some(0));
        }
        let deadline = sys::clock_ns() / 1_000_000 + ms.max(0) as u64;
        while self.ready(POLLIN, ms)? {
            match posix::try_recv(self.0, buf) {
                Ok(n) => return Ok(Some(n)),
                Err(e) if e == -corgos_abi::posix::EAGAIN => {}
                Err(_) => return Err(HttpError::IoError),
            }
            if ms >= 0 {
                ms = deadline.saturating_sub(sys::clock_ns() / 1_000_000) as i32;
                if ms == 0 {
                    break;
                }
            }
        }
        Ok(None)
    }
}

impl Drop for TcpStream {
    fn drop(&mut self) {
        posix::close(self.0);
    }
}

impl HttpStream for TcpStream {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, HttpError> {
        self.read_timeout(buf, 15_000)?.ok_or(HttpError::IoError)
    }

    fn write_all(&mut self, buf: &[u8]) -> Result<(), HttpError> {
        self.write_until(buf, sys::clock_ns() / 1_000_000 + 15_000)
    }
}

impl HttpConnector for Connector {
    type Stream = TcpStream;

    fn connect(&mut self, host: &str, port: u16) -> Result<TcpStream, HttpError> {
        self.connect_until(host, port, u64::MAX)
    }
}

impl Connector {
    pub fn connect_until(
        &mut self,
        host: &str,
        port: u16,
        deadline_ms: u64,
    ) -> Result<TcpStream, HttpError> {
        let deadline_ns = deadline_ms.saturating_mul(1_000_000);
        if sys::clock_ns() >= deadline_ns {
            return Err(HttpError::ConnectFailed);
        }
        if host.is_empty()
            || host.len() > 253
            || port == 0
            || !host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
        {
            return Err(HttpError::InvalidUrl);
        }
        let mut entropy = [0u8; 32];
        sys::random_bytes(&mut entropy);
        tls::mix_entropy(&entropy);
        entropy.fill(0);
        core::hint::black_box(&entropy);
        let ip =
            posix::dns_resolve_until(host, deadline_ns).map_err(|_| HttpError::ConnectFailed)?;
        let fd = posix::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if fd < 0 {
            return Err(HttpError::ConnectFailed);
        }
        let stream = TcpStream(fd);
        if posix::connect_until(fd, ip, port, deadline_ns) != 0 || sys::clock_ns() >= deadline_ns {
            return Err(HttpError::ConnectFailed);
        }
        Ok(stream)
    }
}

pub fn unix_seconds() -> Result<u64, HttpError> {
    let clock = posix::clock_snapshot();
    if ClockSource::from_u32(clock.source) == ClockSource::FallbackEpoch
        || clock.unix_sec < MIN_VALID_RTC_SECS as i64
    {
        return Err(HttpError::TlsError(String::from(
            "set the system clock first",
        )));
    }
    Ok(clock.unix_sec as u64)
}

pub fn connect_tls(host: &str, port: u16) -> Result<TlsStream, HttpError> {
    let now = unix_seconds()?;
    let store = crate::load_system_trust_store();
    let tcp = Connector.connect(host, port)?;
    TlsStream::connect_strict(tcp, host, now, &store)
}
