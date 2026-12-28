//! Host-only loopback adapter for the disposable LiveKit test. This is the
//! same packet/timer state machine as the guest. The guest always uses TLS.
use corgos_rtc::{ws::Endpoint, Datagram, Output, Receiver, Result};
use std::{
    io::{ErrorKind, Read, Write},
    net::{Ipv4Addr, SocketAddr, TcpStream, UdpSocket},
    time::{Duration, Instant},
};
const HOST: Ipv4Addr = Ipv4Addr::LOCALHOST;
fn random(b: &mut [u8]) {
    std::fs::File::open("/dev/urandom")
        .unwrap()
        .read_exact(b)
        .unwrap();
}
struct Pipes {
    tcp: TcpStream,
    udp: UdpSocket,
}
impl Output for Pipes {
    fn signal(&mut self, data: &[u8]) -> Result<()> {
        self.tcp.write_all(data).map_err(|_| "TCP write")
    }
    fn media(&mut self, ip: u32, port: u16, data: &[u8]) -> Result<()> {
        if Ipv4Addr::from(ip) != HOST {
            return Err("nonlocal media");
        }
        self.udp
            .send_to(data, (HOST, port))
            .map_err(|_| "UDP write")?;
        Ok(())
    }
}

fn main() -> Result<()> {
    let port = std::env::args().nth(1).unwrap().parse::<u16>().unwrap();
    let mut token = String::new();
    std::io::stdin()
        .take(8193)
        .read_to_string(&mut token)
        .unwrap();
    let tcp = TcpStream::connect((HOST, port)).map_err(|_| "TCP connect")?;
    let udp = UdpSocket::bind((HOST, 0)).map_err(|_| "UDP bind")?;
    tcp.set_nonblocking(true).unwrap();
    udp.set_nonblocking(true).unwrap();
    let mut pipes = Pipes { tcp, udp };
    let mut nonce = [0; 16];
    random(&mut nonce);
    let (head, ws) =
        Endpoint::parse(&format!("wss://127.0.0.1:{port}"))?.upgrade(&nonce, &token)?;
    pipes.signal(&head)?;
    let mut rx = Receiver::new(
        ws,
        (HOST.into(), pipes.udp.local_addr().unwrap().port()),
        HOST.into(),
        0,
        random,
    )?;
    let start = Instant::now();
    let allow = ["sender".into()];
    let mut stage = "";
    let mut rgb = 0;
    while start.elapsed() < Duration::from_secs(17) {
        let now = start.elapsed().as_millis() as u64;
        let mut buf = [0; 16384];
        match pipes.tcp.read(&mut buf) {
            Ok(0) => return Err("EOF"),
            Ok(n) => rx.signaling(&buf[..n], now, "viewer", &allow, &mut pipes)?,
            Err(e) if e.kind() == ErrorKind::WouldBlock => {}
            Err(_) => return Err("TCP read"),
        }
        rx.tick(now, &mut pipes)?;
        if rx.stage() != stage {
            stage = rx.stage();
            println!("{now} ms {stage}");
        }
        let mut datagram = Datagram([0; 4096]);
        for _ in 0..32 {
            let Ok((n, SocketAddr::V4(src))) = pipes.udp.recv_from(&mut datagram.0) else {
                break;
            };
            if rx.packet(
                ((*src.ip()).into(), src.port()),
                &mut datagram.0[..n],
                now,
                &mut pipes,
            )? {
                let (w, h) = rx.last_size.unwrap();
                let [_, r, g, b] = rx.pixels[h / 2 * w + w / 2].to_be_bytes();
                let p = [r, g, b];
                if p[rgb] > 180 && p[(rgb + 1) % 3] < 60 && p[(rgb + 2) % 3] < 60 {
                    println!("{now} ms VP8 {w}x{h} phase {rgb}");
                    rgb += 1;
                    if rgb == 3 {
                        rx.leave(&mut pipes)?;
                        println!(
                            "decoded={} loss={:?} auth_rejected={}",
                            rx.decoded,
                            rx.drops(),
                            rx.rejected
                        );
                        return Ok(());
                    }
                }
            }
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    Err("synthetic sequence missing")
}
