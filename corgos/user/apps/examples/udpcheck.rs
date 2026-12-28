//! Isolated two-NIC guest check for tools/test_udp.py.
#![no_std]
#![no_main]

use corgos_abi::posix::*;
use libcorgo::sys;
use libposix::{self as posix, pprintln, UdpSocket};

const SERVER: u32 = u32::from_be_bytes([192, 168, 100, 1]);
const CLIENT: u32 = u32::from_be_bytes([192, 168, 100, 2]);
const PORT: u16 = 4501;

macro_rules! check {
    ($expr:expr) => {
        if !$expr {
            pprintln!("udpcheck line {} failed", line!());
            return Err(-EIO);
        }
    };
}

fn deadline() -> u64 {
    sys::clock_ns().saturating_add(5_000_000_000)
}

fn ready(sock: &UdpSocket, events: i16, wait_ms: i32) -> Result<i16, i32> {
    let mut pfd = [PollFd {
        fd: sock.fd(),
        events,
        revents: 0,
    }];
    let n = posix::poll_timeout(&mut pfd, wait_ms);
    if n < 0 {
        return Err(n);
    }
    check!(n == i32::from(pfd[0].revents != 0));
    Ok(pfd[0].revents)
}

fn serve() -> Result<(), i32> {
    let listener = posix::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    check!(listener >= 0);
    check!(posix::bind(listener, 0, PORT) == 0);
    check!(posix::listen(listener, 1) == 0);
    let sockets = [
        UdpSocket::bind_interface("eth0", SERVER, PORT)?,
        UdpSocket::bind_interface("eth1", SERVER, PORT)?,
    ];
    pprintln!("udpcheck listening");
    let conn = posix::accept(listener);
    check!(conn >= 0);
    for (index, mut sock) in sockets.into_iter().enumerate() {
        let mut dst = [0; 32];
        let (n, ip, port) = sock.recv_from_until(&mut dst, deadline(), || false)?;
        check!(n == 3 && ip == CLIENT && dst[0] == index as u8);
        check!(u16::from_be_bytes([dst[1], dst[2]]) == port);
        for packet in [&b"too long"[..], b"ok", b""] {
            check!(sock.send_to_until(packet, ip, port, deadline(), || false)? == packet.len());
        }
    }
    posix::close(conn);
    posix::close(listener);
    Ok(())
}

fn client() -> Result<(), i32> {
    // The two links intentionally have identical prefixes and IPs.
    check!(UdpSocket::bind(CLIENT, 0).err() == Some(-EINVAL));
    check!(UdpSocket::bind_interface("eth0", CLIENT, 53).err() == Some(-EACCES));
    check!(UdpSocket::bind_interface("missing", CLIENT, 0).err() == Some(-ENODEV));
    let tcp = posix::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    check!(tcp >= 0);
    posix::bind_interface(tcp, "eth1", CLIENT)?;
    check!(posix::dns_resolve_until("localhost", 1) == Err(-ETIMEDOUT));
    check!(
        posix::dns_resolve_until("localhost", deadline())? == u32::from_be_bytes([127, 0, 0, 1])
    );
    check!(posix::connect_until(tcp, SERVER, PORT, 1) == -ETIMEDOUT);
    check!(posix::connect_until(tcp, SERVER, PORT, deadline()) == 0);
    // No data yet. A stale readiness indication must never make this wait.
    check!(posix::try_recv(tcp, &mut [0; 1]) == Err(-EAGAIN));
    let sockets = [
        UdpSocket::bind_interface("eth0", CLIENT, 0)?,
        UdpSocket::bind_for_tcp(tcp, 0)?,
    ];
    let mut replacements = [None, None];
    for (index, mut sock) in sockets.into_iter().enumerate() {
        let (ip, port) = sock.local_addr()?;
        check!(ip == CLIENT && port >= 1024);
        let nic = ["eth0", "eth1"][index];
        check!(UdpSocket::bind_interface(nic, CLIENT, port).err() == Some(-EADDRINUSE));
        check!(ready(&sock, POLLIN | POLLOUT, 0)? == POLLOUT);
        let mut dst = [0; 2];
        check!(sock.try_recv_from(&mut dst) == Err(-EAGAIN));
        check!(sock.try_send_to(&[0; UDP_MAX_PAYLOAD + 1], SERVER, PORT) == Err(-EMSGSIZE));
        let [hi, lo] = port.to_be_bytes();
        check!(sock.try_send_to(&[index as u8, hi, lo], SERVER, PORT)? == 3);
        check!(ready(&sock, POLLIN, 5000)? == POLLIN);
        check!(sock.try_recv_from(&mut dst) == Err(-EMSGSIZE));
        check!(dst == [0; 2]);
        check!(sock.recv_from_until(&mut dst, deadline(), || false)? == (2, SERVER, PORT));
        check!(&dst == b"ok");
        check!(sock.recv_from_until(&mut [], deadline(), || false)? == (0, SERVER, PORT));
        check!(ready(&sock, POLLIN, 0)? == 0);
        let fd = sock.fd();
        drop(sock);
        let mut replacement = UdpSocket::bind_interface(nic, CLIENT, port)?;
        check!(replacement.fd() == fd);
        check!(replacement.try_recv_from(&mut dst) == Err(-EAGAIN));
        replacements[index] = Some(replacement);
        pprintln!("udpcheck {nic} received from advertised port {port}");
    }
    posix::close(tcp);
    Ok(())
}

fn timeouts() -> Result<(), i32> {
    // This isolated link has no host at .99. A pending connect must wake
    // on the client's deadline even if the network posts no more events.
    let tcp = posix::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    check!(tcp >= 0);
    let silent = u32::from_be_bytes([192, 168, 100, 99]);
    let end = sys::clock_ns() + 80_000_000;
    check!(posix::connect_until(tcp, silent, PORT, end) == -ETIMEDOUT);
    check!((end..end + 500_000_000).contains(&sys::clock_ns()));
    posix::close(tcp);
    let mut sock = UdpSocket::bind(CLIENT, 0)?;
    let mut dst = [0; 32];
    check!(sock.send_to_until(b"x", SERVER, PORT, 0, || false) == Err(-ETIMEDOUT));
    check!(sock.send_to_until(b"x", SERVER, PORT, deadline(), || true) == Err(-EINTR));
    let start = sys::clock_ns();
    let end = start + 30_000_000;
    check!(sock.recv_from_until(&mut dst, end, || false) == Err(-ETIMEDOUT));
    check!(sys::clock_ns() >= end);
    let mut checks = 0;
    let start = sys::clock_ns();
    let result = sock.recv_from_until(&mut dst, deadline(), || {
        checks += 1;
        checks == 2
    });
    check!(result == Err(-EINTR) && sys::clock_ns() - start < 500_000_000);
    check!(sock.try_recv_from(&mut dst) == Err(-EAGAIN));
    for _ in 0..128 {
        let mut temporary = UdpSocket::bind(CLIENT, PORT)?;
        check!(temporary.try_recv_from(&mut dst) == Err(-EAGAIN));
    }
    Ok(())
}

fn readdress() -> Result<(), i32> {
    let mut sock = UdpSocket::bind_interface("eth1", CLIENT, 0)?;
    posix::net_ctl("addr add eth1 192.168.100.3/25")?;
    check!(sock.local_addr() == Err(-ENODEV));
    check!(sock.try_recv_from(&mut [0; 32]) == Err(-ENODEV));
    check!(sock.try_send_to(b"x", SERVER, PORT) == Err(-ENODEV));
    check!(ready(&sock, POLLIN | POLLOUT, 0)? & POLLERR != 0);
    Ok(())
}

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(sp: u64) -> ! {
    let args = posix::read_args(sp);
    let result = match args.get(1).map(|s| s.as_str()) {
        Some("timeouts") => timeouts(),
        Some("serve") => serve(),
        Some("client") => client(),
        Some("readdress") => readdress(),
        _ => Err(-EINVAL),
    };
    match result {
        Ok(()) => {
            pprintln!("udpcheck passed");
            posix::exit(0);
        }
        Err(err) => {
            pprintln!("udpcheck failed {err}");
            posix::exit(1);
        }
    }
}
