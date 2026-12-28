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

    /// A quiet socket returns None. EOF and socket errors end the transfer.
    pub fn read_timeout(&self, buf: &mut [u8], ms: i32) -> Result<Option<usize>, HttpError> {
        if buf.is_empty() {
            return Ok(Some(0));
        }
        if !self.ready(POLLIN, ms)? {
            return Ok(None);
        }
        usize::try_from(posix::read(self.0, buf)).map(Some).map_err(|_| HttpError::IoError)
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

    fn write_all(&mut self, mut buf: &[u8]) -> Result<(), HttpError> {
        while !buf.is_empty() {
            if !self.ready(POLLOUT, 15_000)? {
                return Err(HttpError::IoError);
            }
            // One IPC per readiness check. write() retries partial sends internally.
            let n = posix::sendto(self.0, buf, 0, 0);
            if n <= 0 || n as usize > buf.len() {
                return Err(HttpError::IoError);
            }
            buf = &buf[n as usize..];
        }
        Ok(())
    }
}

impl HttpConnector for Connector {
    type Stream = TcpStream;

    fn connect(&mut self, host: &str, port: u16) -> Result<TcpStream, HttpError> {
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
        let ip = posix::dns_resolve(host).map_err(|_| HttpError::ConnectFailed)?;
        let fd = posix::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if fd < 0 {
            return Err(HttpError::ConnectFailed);
        }
        let stream = TcpStream(fd);
        if posix::connect(fd, ip, port) != 0 {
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
