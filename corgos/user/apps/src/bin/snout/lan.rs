//! A single, explicitly authorized point-to-point video call.
mod video;

use super::{
    check_destination, photo::PrivateBytes, posix, preview, save, sys, write_frame, Format, Photo,
};
use alloc::{format, vec};
use core::net::Ipv4Addr;
use corgos_abi::posix::{
    PollFd, AF_INET, ENOENT, IPPROTO_TCP, POLLERR, POLLHUP, POLLIN, POLLNVAL, POLLOUT, SOCK_STREAM,
};
use corgos_gfx::picture::Picture;
use corgos_net::snout::{Call, Frame, Identity, Wire, LIMIT_MS, MAX_FRAMES, MAX_JPEG};

type Result<T> = core::result::Result<T, &'static str>;

const LOCAL: &str = "calling requires the active local console in the foreground";
const END: &str = "call ended";
const MS: u64 = 1_000_000;
const KEY_TAG: &[u8] = b"snout-key-v1 ";

fn console() -> Result<()> {
    posix::console_idle_timeout().map(|_| ()).ok_or(LOCAL)
}

fn display(text: &str) -> Result<()> {
    write_frame(text.as_bytes())
        .then_some(())
        .ok_or("cannot show call status")
}

fn hex(bytes: &[u8; 32]) -> [u8; 64] {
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

fn key(path: &str, create: bool) -> Result<Identity> {
    let mut secret = [0; 32];
    let result = (|| {
        let new = create && matches!(posix::lstat(path), Err(e) if e == -ENOENT);
        let mut expected = None;
        if new {
            check_destination(path)?;
            sys::random_bytes(&mut secret);
            expected = Some(Identity::from_secret(&secret)?.fingerprint());
            let mut data = PrivateBytes(vec![0; KEY_TAG.len() + 65]);
            data.0[..KEY_TAG.len()].copy_from_slice(KEY_TAG);
            let mut text = hex(&secret);
            data.0[KEY_TAG.len()..][..64].copy_from_slice(&text);
            text.fill(0);
            core::hint::black_box(&text);
            data.0[KEY_TAG.len() + 64] = b'\n';
            save(path, &data.0)?;
        }
        // Verify a newly saved key through the same owner-only read used for
        // later calls before displaying a fingerprint for pairing.
        let file = posix::read_private_text(path)
            .map_err(|_| "need a private Snout key, use --identity FILE")?;
        let data = PrivateBytes(file.into_bytes());
        let valid = data
            .0
            .strip_prefix(KEY_TAG)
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

pub(super) fn identity(path: &str) -> Result<()> {
    console()?;
    let pin = hex(&key(path, true)?.fingerprint());
    display(&format!(
        "Snout SHA-256 fingerprint (share only this value)\n{}\n",
        core::str::from_utf8(&pin).unwrap()
    ))
}

fn check() -> Result<()> {
    console()?;
    if preview::key(0)? == Some(b'q') {
        return Err(END);
    }
    Ok(())
}

struct Socket {
    fd: i32,
    deadline: u64,
    expires: u64,
}

impl Drop for Socket {
    fn drop(&mut self) {
        posix::close(self.fd);
    }
}

impl Socket {
    fn open(ip: Option<Ipv4Addr>, port: u16) -> Result<Self> {
        let fd = posix::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if fd < 0 {
            return Err("cannot create socket");
        }
        let socket = Self {
            fd,
            deadline: sys::clock_ns() + 30_000 * MS,
            expires: u64::MAX,
        };
        if let Some(ip) = ip {
            display("Connecting...   [Q] Cancel\n")?;
            if posix::connect(fd, u32::from_be_bytes(ip.octets()), port) != 0 {
                return Err("cannot connect to viewer");
            }
            return Ok(socket);
        }
        if posix::bind(fd, 0, port) != 0 || posix::listen(fd, 1) != 0 {
            return Err("cannot listen on this port");
        }
        display("Listening for one sender for 30 seconds...   [Q] Cancel\n")?;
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
        })
    }

    fn wait(&self, events: i16) -> Result<()> {
        loop {
            check()?;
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
                check()?;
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

fn stream(mut call: Call<Socket>, camera: (u8, u8), viewer: bool) -> Result<()> {
    let mut screen = preview::Screen::default();
    let start = sys::clock_ns();
    let end = start + u64::from(LIMIT_MS) * MS;
    call.wire.expires = end;
    if viewer {
        display("Peer verified. Waiting for video...   [Q] Hang up\n")?;
    }
    for seq in 0..MAX_FRAMES {
        check()?;
        let now = sys::clock_ns();
        if now >= end {
            break;
        }
        call.wire.deadline = end.min(now + 8_000 * MS);
        if viewer {
            let mut data = PrivateBytes(vec![0; MAX_JPEG + Picture::CAMERA_JPEG_EXTRA]);
            let f = call.receive(&mut data.0)?;
            let photo = Photo::from_jpeg(data, f.len, f.width.into(), f.height.into())?;
            check()?;
            screen.draw(&photo, preview::View::Receive)?;
        } else {
            call.await_request()?;
            check()?;
            if seq == 0 {
                display("\x1b[1;31mCamera sharing ON\x1b[0m   60 seconds   [Q] Hang up\n")?;
            }
            if sys::clock_ns() >= end {
                break;
            }
            let photo = Photo::take(camera, Some(Format::Mjpeg))?;
            check()?;
            let elapsed = sys::clock_ns().saturating_sub(start) / MS;
            if elapsed >= LIMIT_MS.into() {
                break;
            }
            let jpeg = photo.jpeg().ok_or("expected MJPEG")?;
            if jpeg.len() > MAX_JPEG {
                return Err("standalone JPEG exceeds the 256 KiB call limit");
            }
            call.send(
                Frame {
                    elapsed_ms: elapsed as u32,
                    width: photo.picture.width as u16,
                    height: photo.picture.height as u16,
                    len: jpeg.len(),
                },
                jpeg,
            )?;
        }
        // Independently pace both peers. A fast viewer cannot force a faster
        // capture cadence, nor can a fast sender flood the display.
        let next = end.min(sys::clock_ns() + 500 * MS);
        while sys::clock_ns() < next {
            console()?;
            let ms = next.saturating_sub(sys::clock_ns()).div_ceil(MS).min(100);
            if preview::key(ms as i32)? == Some(b'q') {
                return Ok(());
            }
        }
    }
    Ok(())
}

#[derive(Clone, Copy)]
pub(super) enum Mode {
    Send,
    Receive,
    Call,
    Answer,
}

pub(super) fn run(
    camera: (u8, u8),
    mode: Mode,
    address: &str,
    path: &str,
    pin: &str,
) -> Result<()> {
    console()?;
    let viewer = matches!(mode, Mode::Receive | Mode::Answer);
    let duplex = matches!(mode, Mode::Call | Mode::Answer);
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
    let id = key(path, false)?;
    if id.fingerprint() == peer {
        return Err("supply the other device's fingerprint");
    }
    let mut entropy = [0; 32];
    sys::random_bytes(&mut entropy);
    corgos_net::tls::mix_entropy(&entropy);
    entropy.fill(0);
    core::hint::black_box(&entropy);
    let result = preview::with_console(|| {
        if preview::key(0)?.is_some() {
            return Err("pending console input, start the call again");
        }
        let action = match (ip, duplex) {
            (Some(ip), true) => format!("Share your camera and receive video from {ip}:{port}"),
            (None, true) => {
                format!("Share your camera and receive video on port {port} (all interfaces)")
            }
            (Some(ip), false) => format!("Share your camera with {ip}:{port}"),
            (None, false) => format!("Receive video only on port {port} (all interfaces)"),
        };
        display(&format!(
            "{action} for up to 60 seconds?\nPeer SHA-256\n{pin}\n[Y] Confirm   [Q] Cancel\n"
        ))?;
        let until = sys::clock_ns() + 30_000 * MS;
        loop {
            console()?;
            if sys::clock_ns() >= until {
                return Err("confirmation timed out");
            }
            match preview::key(100)? {
                None => continue,
                Some(b'y') => break,
                _ => return Ok(()),
            }
        }
        check()?;
        let mut socket = Socket::open(ip, port)?;
        check()?;
        display("Verifying peer...   [Q] Cancel\n")?;
        socket.deadline = sys::clock_ns() + 10_000 * MS;
        if duplex {
            video::run(Call::open_duplex(socket, viewer, id, peer)?, camera)
        } else {
            stream(Call::open(socket, viewer, id, peer)?, camera, viewer)
        }
    });
    if matches!(result, Ok(()) | Err(END)) {
        display("snout: call ended\n")
    } else {
        result
    }
}
