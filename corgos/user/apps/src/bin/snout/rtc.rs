//! Foreground MatrixRTC session. The media task never opens a
//! camera or microphone. It receives only a scoped SFU grant on a private pipe.
use super::{
    posix,
    screen::{Screen, View},
    session::Session,
    sys, write_frame, PrivateBytes,
};
use alloc::vec;
use core::cell::Cell;
use corgos_abi::posix::{PollFd, EAGAIN, EMSGSIZE, POLLERR, POLLHUP, POLLIN, POLLNVAL, POLLOUT};
use corgos_apps::{
    load_system_trust_store,
    net_client::{self, Connector, TcpStream},
};
use corgos_gfx::picture::Picture;
use corgos_net::http::{HttpConnector, HttpError, HttpStream, TlsHttpStream};
use corgos_rtc::{ws::Endpoint, Datagram, Output, Receiver, Result};

fn now() -> u64 {
    sys::clock_ns() / 1_000_000
}
const CLOSED: &str = "LiveKit signaling connection closed";
struct Deadline {
    tcp: TcpStream,
    until: Cell<u64>,
}
impl Deadline {
    fn wait(&self) -> core::result::Result<i32, HttpError> {
        let left = self.until.get().saturating_sub(now());
        if left == 0 {
            return Err(HttpError::IoError);
        }
        Ok(left.min(5000) as i32)
    }
}
impl HttpStream for Deadline {
    fn read(&mut self, buf: &mut [u8]) -> core::result::Result<usize, HttpError> {
        self.tcp
            .read_timeout(buf, self.wait()?)?
            .ok_or(HttpError::IoError)
    }
    fn write_all(&mut self, mut buf: &[u8]) -> core::result::Result<(), HttpError> {
        let fd = self.tcp.fd();
        let mut fds = [PollFd {
            fd,
            events: POLLOUT,
            revents: 0,
        }];
        while !buf.is_empty() {
            if posix::poll_timeout(&mut fds, self.wait()?) <= 0 || fds[0].revents & POLLOUT == 0 {
                return Err(HttpError::IoError);
            }
            let n = posix::sendto(fd, buf, 0, 0);
            if n <= 0 || n as usize > buf.len() {
                return Err(HttpError::IoError);
            }
            buf = &buf[n as usize..];
        }
        Ok(())
    }
}

struct Pipes {
    tls: TlsHttpStream<Deadline>,
    udp: posix::UdpSocket,
    publisher: Option<posix::UdpSocket>,
}
impl Output for Pipes {
    fn signal(&mut self, wire: &[u8]) -> Result<()> {
        self.tls.inner().until.set(now() + 250);
        self.tls.write_all(wire).map_err(|_| CLOSED)
    }
    fn publish(&mut self, ip: u32, port: u16, data: &[u8]) -> Result<()> {
        let sock = self.publisher.as_mut().ok_or("missing publisher socket")?;
        match sock.try_send_to(data, ip, port) {
            Ok(_) => Ok(()),
            Err(e) if e == -EAGAIN => Ok(()),
            _ => Err("publisher send failed"),
        }
    }
    fn media(&mut self, ip: u32, port: u16, data: &[u8]) -> Result<()> {
        match self.udp.try_send_to(data, ip, port) {
            Ok(_) => Ok(()),
            Err(e) if e == -EAGAIN => Ok(()), // let ICE / DTLS retry on its own timer
            _ => Err("media send failed"),
        }
    }
}

fn show(rx: &mut Receiver, screen: &mut Screen, sending: bool) -> Result<()> {
    let size = posix::tty_size(1).ok_or("cannot read console size")?;
    let (width, height) = rx.last_size.ok_or("missing video frame")?;
    let mut pic = Picture {
        width,
        height,
        pixels: core::mem::take(&mut rx.pixels),
    };
    let result = screen.draw(
        &pic,
        "Snout  Matrix  VP8",
        size,
        &sys::sysinfo().unwrap_or_default(),
        View::Matrix {
            chart: rx.can_publish().then_some(sending),
        },
        write_frame,
    );
    rx.pixels = core::mem::take(&mut pic.pixels);
    result
}

#[derive(Default)]
pub(super) struct Summary {
    decoded: u32,
    shown: u32,
    loss: u32,
    duplicates: u32,
    audio_frames: u64,
    underruns: u64,
}
impl Summary {
    pub(super) fn report(self) {
        posix::pprintln!("snout: Matrix call ended  decoded={} displayed={} dropped={} duplicates={} audio_frames={} underruns={}",
            self.decoded,self.shown,self.loss,self.duplicates,self.audio_frames,self.underruns);
    }
}

fn watch(session: &mut Session, rx: &mut Receiver, pipes: &mut Pipes) -> Result<Summary> {
    let mut chart: Option<Chart> = None;
    let mut speaker = super::speaker::Speaker::default();
    let mut due: Option<u64> = None;
    let mut screen = Screen::default();
    let mut bytes = PrivateBytes(vec![0; 16384]);
    let mut udp = Datagram([0; 4096]);
    let mut fds = [
        PollFd {
            fd: pipes.tls.inner().tcp.fd(),
            events: POLLIN,
            revents: 0,
        },
        PollFd {
            fd: pipes.udp.fd(),
            events: POLLIN,
            revents: 0,
        },
    ];
    let mut shown = 0;
    let mut stage = "";
    let mut warned = false;
    let mut last = now();
    while session.active() {
        if rx.selected().is_some_and(|id| !session.allows(id)) {
            return Err("Matrix participant left");
        }
        if rx.decoded == 0 && rx.stage() != stage {
            stage = rx.stage();
            posix::pprintln!("snout: {stage}");
        }
        if rx.unrecognized() && !warned {
            posix::pprintln!("snout: ignoring an unrecognized LiveKit participant");
            warned = true;
        }
        if rx.decoded > 0 && now().saturating_sub(last) > 5000 {
            return Err("video stalled");
        }
        if session.chart_request() && rx.can_publish() && rx.decoded > 0 {
            if let Some(c) = &mut chart {
                if rx.can_pause() {
                    rx.pause_chart(c.sending, pipes)?;
                    c.sending = !c.sending;
                    due = Some(now());
                }
            } else {
                chart = Some(Chart::start(rx, pipes)?);
                due = Some(now());
            }
        }
        if let Some(c) = &mut chart {
            c.drive(rx, pipes, &mut udp)?;
        }
        speaker.update(rx, now());
        rx.tick(now(), pipes)?;
        let buffered = pipes.tls.has_buffered_data();
        if posix::poll_timeout(
            &mut fds,
            if buffered {
                0
            } else {
                due.map_or(10, |t| t.saturating_sub(now()).min(10) as i32)
            },
        ) < 0
            || fds
                .iter()
                .any(|f| f.revents & (POLLERR | POLLHUP | POLLNVAL) != 0)
        {
            return Err(CLOSED);
        }
        if buffered || fds[0].revents & POLLIN != 0 {
            pipes.tls.inner().until.set(now() + 250);
            let n = pipes.tls.read(&mut bytes.0).map_err(|_| CLOSED)?;
            if n == 0 {
                return Err(CLOSED);
            }
            rx.signaling(
                &bytes.0[..n],
                now(),
                session.identity(),
                session.participants(),
                pipes,
            )?;
            bytes.0[..n].fill(0);
        }
        if fds[1].revents & POLLIN != 0 {
            let mut redraw = false;
            let start = now();
            for _ in 0..32 {
                match pipes.udp.try_recv_from(&mut udp.0) {
                    Ok((n, ip, port)) => {
                        redraw |= rx.packet((ip, port), &mut udp.0[..n], now(), pipes)?;
                    }
                    Err(e) if e == -EAGAIN => break,
                    Err(e) if e == -EMSGSIZE => continue,
                    Err(_) => return Err("media receive failed"),
                }
                if now().saturating_sub(start) >= 15 {
                    break;
                }
            }
            if redraw {
                let ms = now();
                // One waiting display slot. Continue decoding references even
                // when the previous picture is replaced before presentation.
                let delay = speaker.delay(rx, ms);
                due = Some(due.unwrap_or(u64::MAX).min(ms + delay));
            }
        }
        if due.is_some_and(|t| now() >= t) {
            if !session.active() || !rx.selected().is_some_and(|id| session.allows(id)) {
                break;
            }
            show(rx, &mut screen, chart.as_ref().is_some_and(|c| c.sending))?;
            due = None;
            shown += 1;
            last = now();
        }
    }
    let (loss, duplicates) = rx.drops();
    Ok(Summary {
        decoded: rx.decoded,
        shown,
        loss,
        duplicates,
        audio_frames: speaker.frames,
        underruns: speaker.underruns,
    })
}

pub(super) fn run(session: &mut Session) -> Result<Summary> {
    let ep = Endpoint::parse(session.url())?;
    let clock = net_client::unix_seconds().map_err(|_| "set the system clock before joining")?;
    let store = load_system_trust_store();
    let tcp = Connector
        .connect(ep.host, ep.port)
        .map_err(|_| "cannot connect to LiveKit")?;
    let (_, _, remote) = posix::socket_ipv4(tcp.fd()).map_err(|_| "unknown LiveKit address")?;
    let udp =
        posix::UdpSocket::bind_for_tcp(tcp.fd(), 0).map_err(|_| "cannot bind media socket")?;
    let local = udp
        .local_addr()
        .map_err(|_| "cannot identify media socket")?;
    let wire = Deadline {
        tcp,
        until: Cell::new(now() + 5000),
    };
    let tls = TlsHttpStream::connect_strict(wire, ep.host, clock, &store)
        .map_err(|_| "LiveKit TLS verification failed")?;
    let mut nonce = [0; 16];
    sys::random_bytes(&mut nonce);
    let (request, ws) = ep.upgrade(&nonce, session.jwt())?;
    let request = PrivateBytes(request);
    if !session.active() {
        return Ok(Summary::default());
    }
    let mut pipes = Pipes {
        tls,
        udp,
        publisher: None,
    };
    pipes.signal(&request.0)?;
    drop(request);
    let mut rx = Receiver::new(ws, local, remote, now(), sys::random_bytes)?;
    let result = watch(session, &mut rx, &mut pipes);
    write_frame(b"\x1b[0m\x1b[H\x1b[2J");
    let _ = rx.leave(&mut pipes);
    result
}

// libSRTP treats a failed power-on self-test as fatal. Never continue with
// unverified media after a failed provider initialization.
#[no_mangle]
extern "C" fn exit(status: i32) -> ! {
    posix::exit(status)
}

// The chart is generated from scratch. The publisher has no reference to
// camera pixels, received pictures or application display buffers.
struct Chart {
    encoder: corgos_rtc::encode::Encoder,
    pixels: alloc::vec::Vec<u32>,
    data: alloc::vec::Vec<u8>,
    sending: bool,
    due: u64,
    count: usize,
}
impl Chart {
    fn start(rx: &mut Receiver, pipes: &mut Pipes) -> Result<Self> {
        let sock = posix::UdpSocket::bind_for_tcp(pipes.tls.inner().tcp.fd(), 0)
            .map_err(|_| "cannot bind publisher socket")?;
        let local = sock
            .local_addr()
            .map_err(|_| "cannot query publisher address")?;
        let encoder = corgos_rtc::encode::Encoder::new(320, 240, 15, 240)?;
        pipes.publisher = Some(sock);
        rx.start_chart(local, now(), pipes)?;
        Ok(Self {
            encoder,
            pixels: vec![0; 320 * 240],
            data: alloc::vec::Vec::new(),
            sending: true,
            due: 0,
            count: 0,
        })
    }
    fn drive(&mut self, rx: &mut Receiver, pipes: &mut Pipes, packet: &mut Datagram) -> Result<()> {
        for _ in 0..8 {
            let sock = pipes.publisher.as_mut().ok_or("missing publisher socket")?;
            match sock.try_recv_from(&mut packet.0) {
                Ok((n, ip, port)) => {
                    rx.publisher_packet((ip, port), &mut packet.0[..n], now(), pipes)?
                }
                Err(e) if e == -EAGAIN => break,
                Err(e) if e == -EMSGSIZE => continue,
                Err(_) => return Err("publisher receive failed"),
            }
        }
        let ms = now();
        if !self.sending || ms < self.due {
            return Ok(());
        }
        let Some(force) = rx.request_frame() else {
            return Ok(());
        };
        let phase = (self.count / 6) % 3;
        self.pixels.fill([0xdd0000, 0x00dd00, 0x0000dd][phase]);
        let x = self.count * 4 % 300;
        for row in self.pixels.as_chunks_mut::<320>().0.iter_mut().skip(192) {
            row[x..x + 16].fill(0x00ffffff);
        }
        self.encoder.encode(
            &self.pixels,
            force || self.count.is_multiple_of(30),
            &mut self.data,
        )?;
        if !self.data.is_empty() {
            rx.queue_chart(&self.data, ms)?;
        }
        self.count = self.count.wrapping_add(1);
        self.due = ms + 67;
        Ok(())
    }
}
