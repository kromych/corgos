//! Foreground MatrixRTC session. The control worker lends a scoped SFU
//! grant and authenticated roster on a private pipe. Media stays local.
#[path = "outgoing.rs"]
mod outgoing;
use super::{
    posix,
    screen::{Screen, View},
    session::Session,
    sys, write_frame, PrivateBytes,
};
use alloc::vec;
use core::cell::Cell;
use corgos_abi::posix::{PollFd, EAGAIN, EMSGSIZE, POLLERR, POLLHUP, POLLIN, POLLNVAL};
use corgos_apps::{
    load_system_trust_store,
    net_client::{self, Connector, TcpStream},
};
use corgos_gfx::picture::Picture;
use corgos_net::http::{HttpError, HttpStream, TlsHttpStream};
use corgos_rtc::{ws::Endpoint, Datagram, Output, Receiver, Result};

fn now() -> u64 {
    sys::clock_ns() / 1_000_000
}
const CLOSED: &str = "LiveKit signaling connection closed";
struct Deadline {
    tcp: TcpStream,
    until: Cell<u64>,
}
impl HttpStream for Deadline {
    fn read(&mut self, buf: &mut [u8]) -> core::result::Result<usize, HttpError> {
        self.tcp.read_until(buf, self.until.get())
    }
    fn write_all(&mut self, buf: &[u8]) -> core::result::Result<(), HttpError> {
        self.tcp.write_until(buf, self.until.get())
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
            Err(e) if transient(e) => Ok(()),
            Err(e) => Err(udp_error(e, "publisher send failed")),
        }
    }
    fn media(&mut self, ip: u32, port: u16, data: &[u8]) -> Result<()> {
        match self.udp.try_send_to(data, ip, port) {
            Ok(_) => Ok(()),
            Err(e) if transient(e) => Ok(()), // let ICE / DTLS retry on its own timer
            Err(e) => Err(udp_error(e, "media send failed")),
        }
    }
}

fn transient(e: i32) -> bool {
    // ETIMEDOUT means the service rejected an expired request before use.
    // IPC failures with uncertain completion return EIO and retire the page.
    e == -EAGAIN || e == -corgos_abi::posix::ETIMEDOUT
}

fn udp_error(e: i32, fallback: &'static str) -> &'static str {
    use corgos_abi::posix::{EIO, ENODEV};
    match -e {
        EMSGSIZE => "media datagram too large",
        ENODEV => "media interface or address changed",
        EIO => "media socket transfer failed or timed out",
        _ => fallback,
    }
}

fn show(rx: &mut Receiver, screen: &mut Screen, view: View) -> Result<()> {
    let size = posix::tty_size(1).ok_or("cannot read console size")?;
    let Some((width, height)) = rx.last_size else {
        return screen.listen(size, view, write_frame);
    };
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
        view,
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
    duplex_frames: u64,
    underruns: u64,
    dtx: u64,
    drains: u64,
    sent: u32,
    blocks: u32,
    rejected: u32,
}
impl Summary {
    pub(super) fn report(self) {
        posix::pprintln!("snout: Matrix call ended  decoded={} displayed={} dropped={} duplicates={} audio_frames={} underruns={} dtx={} drains={} video_sent={} voice_blocks={} rejected={} duplex_frames={}",
            self.decoded,self.shown,self.loss,self.duplicates,self.audio_frames,self.underruns,self.dtx,self.drains,self.sent,self.blocks,self.rejected,self.duplex_frames);
    }
}

fn watch(session: &mut Session, rx: &mut Receiver, pipes: &mut Pipes) -> Result<Summary> {
    let mut outgoing = outgoing::Outgoing::default();
    let mut speaker = super::speaker::Speaker::default();
    let mut duplex_frames = 0;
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
    let mut displayed = None;
    while session.active() {
        session.deliver_keys(rx)?;
        if rx.selected().is_some_and(|id| !session.allows(id)) {
            return Err("Matrix participant left");
        }
        if displayed.is_none() && !outgoing.prompting() && rx.stage() != stage {
            stage = rx.stage();
            posix::pprintln!("snout: {stage}");
        }
        if rx.unrecognized() && !warned {
            posix::pprintln!("snout: ignoring an unrecognized LiveKit participant");
            warned = true;
        }
        outgoing.input(session.command(), rx, pipes)?;
        rx.tick(now(), pipes)?;
        // Keep the receive clock advancing during the local consent prompt
        // and capture. The HDA capture and output streams use separate DMA.
        let before = speaker.frames;
        let poll_ms = now();
        speaker.update(rx.playout(poll_ms), poll_ms);
        if outgoing.mic_active() {
            duplex_frames += speaker.frames - before;
        }
        let video = rx.last_size.is_some();
        if !video {
            due = None;
            if speaker.failed() && !rx.awaiting_video() {
                return Err("no audio output or video");
            }
        }
        if outgoing.prompting() {
            // seriald exclusively owns the one-shot physical challenge.
            due = None;
            if displayed.take().is_some() {
                screen = Screen::default();
            }
        } else if !rx.receiving(now()) {
            if displayed.take().is_some() {
                screen = Screen::default();
                write_frame(b"\x1b[0m\x1b[H\x1b[2J");
            }
        } else {
            let controls = outgoing.controls(rx);
            let view = if rx.protected() {
                View::Protected(controls)
            } else {
                View::Matrix {
                    chart: rx.can_publish().then_some(controls.chart),
                }
            };
            if displayed != Some((video, view)) || due.is_some_and(|t| now() >= t) {
                if !session.active() || !rx.selected().is_some_and(|id| session.allows(id)) {
                    break;
                }
                show(rx, &mut screen, view)?;
                displayed = Some((video, view));
                if video && due.take().is_some() {
                    shown += 1;
                }
            }
        }
        outgoing.drive(session, rx, pipes, &mut udp)?;
        // A capture callback may have observed Q, foreground loss or a
        // roster change. Do not drain a pending burst after cancellation.
        if session.stop_requested() {
            if !session.active() {
                break;
            }
            continue;
        }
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
                    Err(e) if transient(e) => break,
                    Err(e) if e == -EMSGSIZE => continue,
                    Err(e) => return Err(udp_error(e, "media receive failed")),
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
    }
    let (loss, duplicates) = rx.drops();
    Ok(Summary {
        decoded: rx.decoded,
        shown,
        loss,
        duplicates,
        audio_frames: speaker.frames,
        duplex_frames,
        underruns: speaker.underruns,
        dtx: speaker.dtx,
        drains: speaker.drains,
        sent: outgoing.sent,
        blocks: outgoing.blocks,
        rejected: rx.rejected,
    })
}

pub(super) fn run(session: &mut Session) -> Result<Summary> {
    let ep = Endpoint::parse(session.url())?;
    let clock = net_client::unix_seconds().map_err(|_| "set the system clock before joining")?;
    let store = load_system_trust_store();
    let deadline = now() + 5000;
    let tcp = Connector
        .connect_until(ep.host, ep.port, deadline)
        .map_err(|_| "cannot connect to LiveKit")?;
    let (_, _, remote) = posix::socket_ipv4(tcp.fd()).map_err(|_| "unknown LiveKit address")?;
    let udp =
        posix::UdpSocket::bind_for_tcp(tcp.fd(), 0).map_err(|_| "cannot bind media socket")?;
    let local = udp
        .local_addr()
        .map_err(|_| "cannot identify media socket")?;
    let wire = Deadline {
        tcp,
        until: Cell::new(deadline),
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
    if session.protected() {
        rx.protect(
            session.identity(),
            session
                .participants()
                .first()
                .ok_or("expected protected participant")?,
        )?;
    }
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
