//! Shared bounded TCP transport and pinned key files for calls and synthetic tests.
use super::{check_destination, posix, save, sys, PrivateBytes};
use alloc::vec;
use core::net::Ipv4Addr;
use corgos_abi::posix::{
    PollFd, AF_INET, ENOENT, IPPROTO_TCP, POLLERR, POLLHUP, POLLIN, POLLNVAL, POLLOUT, SOCK_STREAM,
};
use corgos_net::snout::{Identity, Wire};

type Result<T> = core::result::Result<T, &'static str>;
pub(super) const END: &str = "call ended";
pub(super) const MS: u64 = 1_000_000;

pub(super) fn hex(bytes: &[u8; 32]) -> [u8; 64] {
    let digits = b"0123456789abcdef";
    core::array::from_fn(|i| {
        let byte = bytes[i / 2];
        digits[if i % 2 == 0 { byte >> 4 } else { byte & 15 } as usize]
    })
}

fn decode(text: &[u8], bytes: &mut [u8; 32]) -> bool {
    if text.len() != 64 || !text.iter().all(u8::is_ascii_hexdigit) {
        return false;
    }
    for (out, pair) in bytes.iter_mut().zip(text.as_chunks::<2>().0) {
        let digit = |b: u8| (b as char).to_digit(16).unwrap() as u8;
        *out = (digit(pair[0]) << 4) | digit(pair[1]);
    }
    true
}

pub(super) fn key(path: &str, tag: &[u8], create: bool) -> Result<Identity> {
    let mut secret = [0; 32];
    let result = (|| {
        let new = create && matches!(posix::lstat(path), Err(e) if e == -ENOENT);
        let mut expected = None;
        if new {
            check_destination(path)?;
            sys::random_bytes(&mut secret);
            expected = Some(Identity::from_secret(&secret)?.fingerprint());
            let mut data = PrivateBytes(vec![0; tag.len() + 65]);
            data.0[..tag.len()].copy_from_slice(tag);
            let mut text = hex(&secret);
            data.0[tag.len()..][..64].copy_from_slice(&text);
            text.fill(0);
            core::hint::black_box(&text);
            data.0[tag.len() + 64] = b'\n';
            save(path, &data.0)?;
        }
        // Verify a newly saved key through the same owner-only read used for
        // later calls before displaying a fingerprint for pairing.
        let file = posix::read_private_text(path)
            .map_err(|_| "need a private Snout key, use --identity FILE")?;
        let data = PrivateBytes(file.into_bytes());
        let valid = data
            .0
            .strip_prefix(tag)
            .and_then(|s| s.strip_suffix(b"\n"))
            .is_some_and(|s| decode(s, &mut secret));
        if !valid {
            return Err("invalid Snout key file");
        }
        let id = Identity::from_secret(&secret)?;
        if expected.is_some_and(|pin| pin != id.fingerprint()) {
            return Err("Snout key changed while saving");
        }
        Ok(id)
    })();
    secret.fill(0);
    core::hint::black_box(&secret);
    result
}

pub(super) fn setup(
    viewer: bool,
    address: &str,
    path: &str,
    pin: &str,
    tag: &[u8],
) -> Result<(Option<Ipv4Addr>, u16, Identity, [u8; 32])> {
    let (ip, port) = if viewer {
        (None, address)
    } else {
        let (addr, port) = address.split_once(':').ok_or("expected IPv4:PORT")?;
        let ip = addr
            .parse::<Ipv4Addr>()
            .ok()
            .filter(Ipv4Addr::is_private)
            .ok_or("expected a private LAN IPv4 address")?;
        (Some(ip), port)
    };
    let port = port
        .parse::<u16>()
        .ok()
        .filter(|&p| p >= 1024)
        .ok_or("expected port 1024-65535")?;
    let mut peer = [0; 32];
    if !decode(pin.as_bytes(), &mut peer) {
        return Err("expected the other device's 64-digit hex fingerprint");
    }
    let id = key(path, tag, false)?;
    if id.fingerprint() == peer {
        return Err("supply the other device's fingerprint");
    }
    let mut entropy = [0; 32];
    sys::random_bytes(&mut entropy);
    corgos_net::tls::mix_entropy(&entropy);
    entropy.fill(0);
    core::hint::black_box(&entropy);
    Ok((ip, port, id, peer))
}

pub(super) struct Socket {
    pub(super) interrupt: Option<fn() -> Result<()>>,
    pub(super) fd: i32,
    pub(crate) deadline: u64,
    pub(crate) expires: u64,
}

impl Drop for Socket {
    fn drop(&mut self) {
        posix::close(self.fd);
    }
}

impl Socket {
    pub(super) fn open(
        ip: Option<Ipv4Addr>,
        port: u16,
        interrupt: Option<fn() -> Result<()>>,
        status: impl FnOnce(bool) -> Result<()>,
    ) -> Result<Self> {
        let fd = posix::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if fd < 0 {
            return Err("cannot create socket");
        }
        let socket = Self {
            fd,
            deadline: sys::clock_ns() + 30_000 * MS,
            expires: u64::MAX,
            interrupt,
        };
        if let Some(ip) = ip {
            status(false)?;
            if posix::connect(fd, u32::from_be_bytes(ip.octets()), port) != 0 {
                return Err("cannot connect to viewer");
            }
            return Ok(socket);
        }
        if posix::bind(fd, 0, port) != 0 || posix::listen(fd, 1) != 0 {
            return Err("cannot listen on this port");
        }
        status(true)?;
        socket.wait(POLLIN)?;
        let client = posix::accept(fd);
        if client < 0 {
            return Err("cannot accept call");
        }
        // Drop the listener before handling any TLS or application traffic.
        Ok(Self {
            fd: client,
            deadline: socket.deadline,
            expires: u64::MAX,
            interrupt,
        })
    }

    fn wait(&self, events: i16) -> Result<()> {
        loop {
            if let Some(check) = self.interrupt {
                check()?;
            }
            let left = self.deadline.saturating_sub(sys::clock_ns());
            if left == 0 {
                return Err(if sys::clock_ns() >= self.expires {
                    END
                } else {
                    "call timed out"
                });
            }
            let mut fds = [PollFd {
                fd: self.fd,
                events,
                revents: 0,
            }];
            let n = posix::poll_timeout(&mut fds, left.div_ceil(MS).min(100) as i32);
            let ready = fds[0].revents;
            if n < 0 || ready & (POLLERR | POLLHUP | POLLNVAL) != 0 {
                return Err("peer disconnected");
            }
            if ready & events != 0 && sys::clock_ns() < self.deadline {
                if let Some(check) = self.interrupt {
                    check()?;
                }
                return Ok(());
            }
        }
    }
}

impl Wire for Socket {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
        self.wait(POLLIN)?;
        usize::try_from(posix::read(self.fd, buf)).map_err(|_| "socket read failed")
    }

    fn write_all(&mut self, mut buf: &[u8]) -> Result<()> {
        while !buf.is_empty() {
            self.wait(POLLOUT)?;
            // sendto on a connected stream performs just one IPC write. Poll
            // again before any remaining bytes, even after a short write.
            let n = posix::sendto(self.fd, buf, 0, 0);
            if n <= 0 || n as usize > buf.len() {
                return Err("socket write failed");
            }
            buf = &buf[n as usize..];
        }
        Ok(())
    }
}
