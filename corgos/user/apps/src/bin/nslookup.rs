//! Query the configured DNS server or an explicit IPv4 nameserver.
#![no_std]
#![no_main]
extern crate alloc;

use alloc::{
    format,
    string::{String, ToString},
    vec,
};
use core::net::Ipv4Addr;
use corgos_apps::net_client::Connector;
use corgos_net::lookup::{question, response, Reply};
use libcorgo::sys;
use libposix::{self as posix, pprintln, UdpSocket};

type Result<T> = core::result::Result<T, &'static str>;

fn usage() {
    pprintln!("Usage: nslookup [-type=A|AAAA|CNAME|NS|MX|TXT|PTR] NAME [SERVER]");
    pprintln!("An IPv4 address requests a reverse lookup. SERVER is IPv4[:PORT].");
}

fn tcp(server: Ipv4Addr, port: u16, query: &[u8]) -> Result<Reply> {
    const IO: &str = "DNS over TCP failed";
    let end = sys::clock_ns() / 1_000_000 + 5000;
    let stream = Connector
        .connect_until(&server.to_string(), port, end)
        .map_err(|_| IO)?;
    stream
        .write_until(&(query.len() as u16).to_be_bytes(), end)
        .map_err(|_| IO)?;
    stream.write_until(query, end).map_err(|_| IO)?;
    let mut len = [0u8; 2];
    stream.read_exact_until(&mut len, end).map_err(|_| IO)?;
    let mut answer = vec![0; u16::from_be_bytes(len) as usize];
    stream.read_exact_until(&mut answer, end).map_err(|_| IO)?;
    response(query, &answer)
}

fn run(args: &[String]) -> Result<()> {
    let (kind, rest) = match args {
        [flag, rest @ ..] if flag.starts_with("-type=") => (Some(&flag[6..]), rest),
        [flag, kind, rest @ ..] if flag == "-type" || flag == "-q" => (Some(kind.as_str()), rest),
        [flag, ..] if flag.starts_with('-') => return Err("invalid option, see nslookup --help"),
        _ => (None, args),
    };
    let (name, server, port) = match rest {
        [name] => (name, Ipv4Addr::from(posix::net_dns()), 53),
        [name, server] => {
            let (ip, port) = server.split_once(':').unwrap_or((server, "53"));
            let port = port
                .parse::<u16>()
                .ok()
                .filter(|&v| v > 0)
                .ok_or("invalid DNS port")?;
            (
                name,
                ip.parse().map_err(|_| "invalid IPv4 nameserver")?,
                port,
            )
        }
        _ => {
            usage();
            return Err("expected a name and optional server");
        }
    };
    let reverse;
    let (host, kind) = match (name.parse::<Ipv4Addr>(), kind) {
        (Ok(ip), ty) if ty.is_none_or(|t| t.eq_ignore_ascii_case("PTR")) => {
            let [a, b, c, d] = ip.octets();
            reverse = format!("{d}.{c}.{b}.{a}.in-addr.arpa");
            (reverse.as_str(), "PTR")
        }
        _ => (name.as_str(), kind.unwrap_or("A")),
    };
    let mut id = [0; 2];
    sys::random_bytes(&mut id);
    let query = question(u16::from_be_bytes(id), host, kind)?;
    if server.is_unspecified() || server.is_multicast() || server.is_broadcast() {
        return Err("no usable DNS server, specify an IPv4 server");
    }
    let mut s = UdpSocket::bind(posix::net_info().0, 0).map_err(|_| "no active IPv4 interface")?;
    pprintln!("Server: {server}:{port}");
    let end = sys::clock_ns() + 5_000_000_000;
    s.send_to_until(&query, server.into(), port, end, || false)
        .map_err(|_| "cannot send DNS query")?;
    let mut packet = [0u8; 1500];
    loop {
        let (n, addr, remote_port) = s
            .recv_from_until(&mut packet, end, || false)
            .map_err(|_| "DNS receive failed or timed out")?;
        if remote_port != port || addr != u32::from(server) {
            continue;
        }
        let answer = match response(&query, &packet[..n])? {
            Reply::Ignore => continue,
            Reply::Truncated => tcp(server, port, &query)?,
            answer => answer,
        };
        let Reply::Answers(records) = answer else {
            return Err("invalid TCP reply");
        };
        for record in records {
            pprintln!("{record}");
        }
        return Ok(());
    }
}

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(sp: u64) -> ! {
    let args = posix::read_args(sp);
    let args = args.get(1..).unwrap_or_default();
    if matches!(args, [flag] if matches!(flag.as_str(), "-h" | "--help")) {
        usage();
    } else if let Err(e) = run(args) {
        pprintln!("nslookup: {e}");
        posix::exit(1);
    }
    posix::exit(0);
}
