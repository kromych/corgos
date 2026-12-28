//! Single-stream iperf3 TCP throughput tests. The control connection
//! carries state bytes and length-prefixed JSON, separate from bulk data.
#![no_std]
#![no_main]
extern crate alloc;

use alloc::{string::String, vec};
use core::net::Ipv4Addr;
use corgos_abi::posix::*;
use corgos_apps::net_client::{Connector, TcpStream};
use libcorgo::sys;
use libposix::{self as posix, pprintln};
use serde_json::{json, Value};

type Result<T> = core::result::Result<T, &'static str>;
const PARAM_EXCHANGE: u8 = 9;
const CREATE_STREAMS: u8 = 10;
const TEST_START: u8 = 1;
const TEST_RUNNING: u8 = 2;
const TEST_END: u8 = 4;
const EXCHANGE_RESULTS: u8 = 13;
const DISPLAY_RESULTS: u8 = 14;
const DONE: u8 = 16;
const BLOCK: usize = 65536;
const MAX_SECONDS: u64 = 3600;
const IO: &str = "control connection failed or timed out";

fn ms() -> u64 {
    sys::clock_ns() / 1_000_000
}

fn send(s: &TcpStream, data: &[u8]) -> Result<()> {
    s.write_until(data, ms() + 10000).map_err(|_| IO)
}

fn read(s: &TcpStream, data: &mut [u8]) -> Result<()> {
    s.read_exact_until(data, ms() + 10000).map_err(|_| IO)
}

fn expect(s: &TcpStream, state: u8) -> Result<()> {
    let mut b = [0];
    read(s, &mut b)?;
    match b[0] {
        v if v == state => Ok(()),
        255 => Err("server busy or access denied"),
        254 => Err("server rejected test parameters"),
        _ => Err("unexpected iperf3 state"),
    }
}

fn send_json(s: &TcpStream, obj: Value) -> Result<()> {
    let data = serde_json::to_vec(&obj).map_err(|_| IO)?;
    send(s, &(data.len() as u32).to_be_bytes())?;
    send(s, &data)
}

fn read_json(s: &TcpStream) -> Result<Value> {
    let mut size = [0; 4];
    read(s, &mut size)?;
    let len = u32::from_be_bytes(size) as usize;
    if !(2..=65536).contains(&len) {
        return Err("invalid iperf3 control message length");
    }
    let mut data = vec![0; len];
    read(s, &mut data)?;
    serde_json::from_slice(&data).map_err(|_| "invalid iperf3 JSON")
}

struct Test {
    seconds: u64,
    reverse: bool,
}

impl Test {
    fn parameters(&self) -> Value {
        let mut p = json!({"tcp":true,"omit":0,"time":self.seconds,"num":0,"blockcount":0,
            "parallel":1,"len":BLOCK,"client_version":"3.0-CorgOS"});
        // Older iperf3 servers select reverse mode by key presence.
        if self.reverse {
            p["reverse"] = Value::Bool(true);
        }
        p
    }

    fn parse(p: Value) -> Result<Self> {
        let seconds = p["time"].as_u64().unwrap_or(0);
        if p["tcp"] != true
            || !(1..=MAX_SECONDS).contains(&seconds)
            || p["parallel"] != 1
            || ["udp", "sctp", "bidirectional", "mptcp"]
                .iter()
                .any(|k| p[*k] == true)
            || ["num", "blockcount", "omit", "bandwidth", "fqrate"]
                .iter()
                .any(|k| !p[*k].is_null() && p[*k] != 0)
        {
            return Err("only timed single-stream TCP tests are supported");
        }
        Ok(Self {
            seconds,
            reverse: p["reverse"] == true,
        })
    }
}

struct Measurement {
    bytes: u64,
    elapsed: u64,
}
impl Measurement {
    fn report(&self, sender: bool) {
        let role = if sender { "sender" } else { "receiver" };
        let rate = self.bytes as f64 * 8. / (self.elapsed.max(1) as f64 * 1000.);
        pprintln!(
            "{role}  {} bytes in {} ms  {rate:.2} Mbits/sec",
            self.bytes,
            self.elapsed
        );
    }

    fn result(&self, sender: bool) -> Value {
        json!({"cpu_util_total":0,"cpu_util_user":0,"cpu_util_system":0,
            "sender_has_retransmits":if sender {0} else {-1},
            "streams":[{"id":1,"bytes":self.bytes,"retransmits":-1,"jitter":0,
                "errors":0,"omitted_errors":0,"packets":0,"omitted_packets":0,
                "start_time":0,"end_time":self.elapsed as f64/1000.}]})
    }

    fn parse(v: Value) -> Result<Self> {
        let stream = &v["streams"][0];
        if stream["id"] != 1 {
            return Err("missing stream result");
        }
        let bytes = stream["bytes"].as_u64().ok_or("invalid byte count")?;
        let duration =
            stream["end_time"].as_f64().unwrap_or(0.) - stream["start_time"].as_f64().unwrap_or(0.);
        if duration <= 0. || duration > (MAX_SECONDS + 60) as f64 {
            return Err("invalid test duration");
        }
        Ok(Self {
            bytes,
            elapsed: (duration * 1000. + 0.5) as u64,
        })
    }
}

fn transfer(ctrl: &TcpStream, data: &TcpStream, test: &Test, client: bool) -> Result<Measurement> {
    let sender = client != test.reverse;
    let mut buf = vec![0u8; BLOCK];
    if sender {
        sys::random_bytes(&mut buf);
    }
    let start = ms();
    let target = start + test.seconds * 1000;
    let mut bytes = 0u64;
    let mut next = start + 1000;
    let mut previous = 0;
    let mut poll = [
        PollFd {
            fd: ctrl.fd(),
            events: POLLIN,
            revents: 0,
        },
        PollFd {
            fd: data.fd(),
            events: if sender { POLLOUT } else { POLLIN },
            revents: 0,
        },
    ];
    loop {
        let now = ms();
        if client && now >= target {
            break;
        }
        if now >= target + 10000 {
            return Err("client did not finish the test");
        }
        if now >= next {
            let rate = (bytes - previous) as f64 * 8. / ((now + 1000 - next) as f64 * 1000.);
            pprintln!("{} s  {rate:.2} Mbits/sec", (now - start) / 1000);
            next = now + 1000;
            previous = bytes;
        }
        let wait = if client { (target - now).min(100) } else { 100 };
        let ready = posix::poll_timeout(&mut poll, wait as i32);
        if ready < 0 {
            return Err("poll failed");
        }
        if ready == 0 {
            continue;
        }
        if poll[0].revents != 0 {
            if client {
                return Err("server stopped the test");
            }
            expect(ctrl, TEST_END)?;
            break;
        }
        let n = if sender {
            let sent = posix::try_send(data.fd(), &buf);
            if sent < 0 {
                Err(sent as i32)
            } else {
                Ok(sent as usize)
            }
        } else {
            posix::try_recv(data.fd(), &mut buf)
        };
        match n {
            Ok(0) => return Err("data connection closed"),
            Ok(n) => bytes += n as u64,
            Err(e) if e == -EAGAIN => continue,
            Err(_) => return Err("data transfer failed"),
        }
    }
    Ok(Measurement {
        bytes,
        elapsed: ms().saturating_sub(start).max(1),
    })
}

fn client(host: &str, port: u16, test: Test) -> Result<()> {
    let mut cookie = [0u8; 37];
    sys::random_bytes(&mut cookie[..36]);
    for c in &mut cookie[..36] {
        *c = b"abcdefghijklmnopqrstuvwxyz234567"[(*c & 31) as usize];
    }
    let ctrl = Connector
        .connect_until(host, port, ms() + 10000)
        .map_err(|_| "cannot connect to server")?;
    let peer = expect_peer(&ctrl, None)?;
    send(&ctrl, &cookie)?;
    expect(&ctrl, PARAM_EXCHANGE)?;
    send_json(&ctrl, test.parameters())?;
    expect(&ctrl, CREATE_STREAMS)?;
    let address = alloc::format!("{}", Ipv4Addr::from(peer));
    let data = Connector
        .connect_until(&address, port, ms() + 10000)
        .map_err(|_| "cannot open data connection")?;
    expect_peer(&data, Some(peer))?;
    send(&data, &cookie)?;
    expect(&ctrl, TEST_START)?;
    expect(&ctrl, TEST_RUNNING)?;
    pprintln!(
        "TCP test to {address}:{port} for {} s{}",
        test.seconds,
        if test.reverse { " (reverse)" } else { "" }
    );
    let local = transfer(&ctrl, &data, &test, true)?;
    send(&ctrl, &[TEST_END])?;
    expect(&ctrl, EXCHANGE_RESULTS)?;
    send_json(&ctrl, local.result(!test.reverse))?;
    let remote = Measurement::parse(read_json(&ctrl)?)?;
    expect(&ctrl, DISPLAY_RESULTS)?;
    send(&ctrl, &[DONE])?;
    local.report(!test.reverse);
    remote.report(test.reverse);
    Ok(())
}

struct Listener(i32);
impl Drop for Listener {
    fn drop(&mut self) {
        posix::close(self.0);
    }
}
impl Listener {
    fn accept(&self, timeout: i32) -> Result<TcpStream> {
        let mut fds = [PollFd {
            fd: self.0,
            events: POLLIN,
            revents: 0,
        }];
        if posix::poll_timeout(&mut fds, timeout) <= 0 || fds[0].revents & POLLIN == 0 {
            return Err("timed out waiting for connection");
        }
        TcpStream::accept(self.0).map_err(|_| "accept failed")
    }
}

fn expect_peer(socket: &TcpStream, expected: Option<u32>) -> Result<u32> {
    let (_, _, peer) = posix::socket_ipv4(socket.fd()).map_err(|_| "cannot identify peer")?;
    if expected.is_some_and(|ip| ip != peer) {
        return Err("data peer does not match control peer");
    }
    Ok(peer)
}

fn serve(listener: &Listener, ctrl: TcpStream) -> Result<()> {
    let peer = expect_peer(&ctrl, None)?;
    let mut cookie = [0u8; 37];
    read(&ctrl, &mut cookie)?;
    send(&ctrl, &[PARAM_EXCHANGE])?;
    let test = Test::parse(read_json(&ctrl)?)?;
    send(&ctrl, &[CREATE_STREAMS])?;
    let data = listener.accept(10000)?;
    expect_peer(&data, Some(peer))?;
    let mut confirm = [0u8; 37];
    read(&data, &mut confirm)?;
    if cookie != confirm {
        return Err("data connection cookie mismatch");
    }
    pprintln!(
        "Connected to {} for {} s",
        Ipv4Addr::from(peer),
        test.seconds
    );
    send(&ctrl, &[TEST_START, TEST_RUNNING])?;
    let local = transfer(&ctrl, &data, &test, false)?;
    send(&ctrl, &[EXCHANGE_RESULTS])?;
    let remote = Measurement::parse(read_json(&ctrl)?)?;
    send_json(&ctrl, local.result(test.reverse))?;
    send(&ctrl, &[DISPLAY_RESULTS])?;
    expect(&ctrl, DONE)?;
    local.report(test.reverse);
    remote.report(!test.reverse);
    Ok(())
}

fn server(port: u16, once: bool) -> Result<()> {
    let fd = posix::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if fd < 0 {
        return Err("cannot create socket");
    }
    let listener = Listener(fd);
    if posix::bind(fd, 0, port) != 0 || posix::listen(fd, 2) != 0 {
        return Err("cannot listen on this port");
    }
    loop {
        pprintln!("iperf: server listening on TCP port {port}");
        let ctrl = listener.accept(300000)?;
        // Failure of one test must not take down a persistent listener.
        let result = serve(&listener, ctrl);
        if once {
            return result;
        }
        if let Err(reason) = result {
            pprintln!("iperf: {reason}");
        }
    }
}

fn usage() {
    pprintln!("Usage: iperf -c HOST [-p PORT] [-t SECONDS] [-R]");
    pprintln!("       iperf -s [-p PORT] [-1]");
    pprintln!("iperf3 TCP, one stream, default port 5201, 10 s. -R reverses direction.");
    pprintln!("-1 exits after one test. The listener times out after 5 minutes idle.");
}

fn run(args: &[String]) -> Result<()> {
    let mut host = None;
    let mut listen = false;
    let mut once = false;
    let mut reverse = false;
    let mut port = 5201u16;
    let mut seconds = None;
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "-c" | "--client" if host.is_none() => host = Some(it.next().ok_or("missing host")?),
            "-p" | "--port" => {
                port = it
                    .next()
                    .and_then(|p| p.parse().ok())
                    .filter(|&p| p > 0)
                    .ok_or("invalid port")?
            }
            "-t" | "--time" => {
                seconds = Some(
                    it.next()
                        .and_then(|t| t.parse().ok())
                        .filter(|t| (1..=MAX_SECONDS).contains(t))
                        .ok_or("duration must be 1..3600 s")?,
                )
            }
            "-1" | "--one-off" => once = true,
            "-s" | "--server" => listen = true,
            "-R" | "--reverse" => reverse = true,
            "-h" | "--help" => {
                usage();
                return Ok(());
            }
            _ => return Err("unknown option, see iperf --help"),
        }
    }
    match host {
        Some(h) if !listen && !once => client(
            h,
            port,
            Test {
                seconds: seconds.unwrap_or(10),
                reverse,
            },
        ),
        None if listen && !reverse && seconds.is_none() => server(port, once),
        _ => {
            usage();
            Err("choose client or server mode")
        }
    }
}

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(sp: u64) -> ! {
    let args = posix::read_args(sp);
    if let Err(e) = run(args.get(1..).unwrap_or_default()) {
        pprintln!("iperf: {e}");
        posix::exit(1);
    }
    posix::exit(0);
}
