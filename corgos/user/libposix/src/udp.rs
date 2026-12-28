//! Datagram I/O with no deferred send or receive. A caller can advance
//! transport timers after EAGAIN or wait with a cancellable deadline.

use super::*;

const SERVER_GUARD_NS: u64 = 150_000_000;
const _: () = assert!(UDP_MAX_PAYLOAD <= 4096);

fn call(req: &IpcMsg) -> Result<IpcMsg, i32> {
    let r = sys::ipc_call_timeout(CAP_POSIX_ENDPOINT, req, SERVER_GUARD_NS).map_err(|_| -EIO)?;
    if (r.words[0] as i64) < 0 {
        return Err(r.words[0] as i32);
    }
    Ok(r)
}

/// A UDP endpoint pinned to one active interface. Addresses have the same
/// byte order as connect(). All failures are negative errno values.
pub struct UdpSocket {
    fd: i32,
    window: TransferWindow<1>,
    usable: bool,
}

impl UdpSocket {
    /// The address must select exactly one active NIC. Port zero assigns
    /// an ephemeral port before the first send.
    pub fn bind(ip_be: u32, port: u16) -> Result<Self, i32> {
        Self::bind_key([0; 2], ip_be, port)
    }

    pub fn bind_interface(name: &str, ip_be: u32, port: u16) -> Result<Self, i32> {
        Self::bind_key(nic_binding_key(name).ok_or(-EINVAL)?, ip_be, port)
    }

    /// Use the connected TCP socket's NIC even when another interface has
    /// the same IPv4 address. No fallback to a default route.
    pub fn bind_for_tcp(tcp_fd: i32, port: u16) -> Result<Self, i32> {
        let mut req = posix_msg(PosixOp::SocketIpv4);
        req.words[0] = tcp_fd as u64;
        let [_, local, _, peer, lo, hi] = call(&req)?.words;
        if lo == 0 && hi == 0 || local == 0 || peer == 0 {
            return Err(-EOPNOTSUPP);
        }
        Self::bind_key([lo, hi], local as u32, port)
    }

    fn bind_key(key: [u64; 2], ip: u32, port: u16) -> Result<Self, i32> {
        let fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        if fd < 0 {
            return Err(fd);
        }
        let result = Self::open(fd, key, ip, port);
        if result.is_err() {
            close(fd);
        }
        result
    }

    fn open(fd: i32, key: [u64; 2], ip: u32, port: u16) -> Result<Self, i32> {
        let mut req = posix_msg(PosixOp::UdpBind);
        let deadline = sys::clock_ns().saturating_add(SERVER_GUARD_NS);
        req.words = [fd as u64, ip as u64, port as u64, key[0], key[1], deadline];
        let [_, local, bound, ..] = call(&req)?.words;
        if local != ip as u64 || !(1..=65535).contains(&bound) || port != 0 && bound != port as u64
        {
            return Err(-EIO);
        }
        Ok(Self {
            fd,
            window: TransferWindow::new()?,
            usable: true,
        })
    }

    /// Borrow this descriptor for poll. The socket owns it until dropped.
    pub fn fd(&self) -> i32 {
        self.fd
    }

    /// Query the live endpoint. A lost interface or changed address fails
    /// with ENODEV instead of advertising a stale candidate.
    pub fn local_addr(&self) -> Result<(u32, u16), i32> {
        let mut req = posix_msg(PosixOp::UdpLocal);
        req.words[0] = self.fd as u64;
        req.words[5] = sys::clock_ns().saturating_add(SERVER_GUARD_NS);
        let [_, ip, port, ..] = call(&req)?.words;
        Ok((ip as u32, port as u16))
    }

    // The private page keeps poll and transfers independent of the process
    // scratch mutex. Never reuse it after an uncertain IPC completion.
    fn transfer(&mut self, mut req: IpcMsg) -> Result<IpcMsg, i32> {
        req.caps[0] = self.window.cap;
        req.cap_count = 1;
        let reply = call(&req);
        if matches!(reply, Err(e) if e == -EIO) {
            self.usable = false;
        }
        reply
    }

    /// EAGAIN on queue pressure, EMSGSIZE if fragmentation would be needed.
    pub fn try_send_to(&mut self, bytes: &[u8], ip_be: u32, port: u16) -> Result<usize, i32> {
        self.send(bytes, ip_be, port, u64::MAX)
    }

    fn send(&mut self, bytes: &[u8], ip: u32, port: u16, deadline: u64) -> Result<usize, i32> {
        if !self.usable {
            return Err(-EIO);
        }
        if bytes.len() > UDP_MAX_PAYLOAD {
            return Err(-EMSGSIZE);
        }
        // SAFETY: This socket exclusively owns its mapped page between
        // completed transfers. The checked payload fits within one page.
        unsafe {
            core::ptr::copy_nonoverlapping(bytes.as_ptr(), self.window.va as *mut u8, bytes.len())
        };
        let mut req = posix_msg(PosixOp::UdpTrySend);
        let until = deadline.min(sys::clock_ns().saturating_add(SERVER_GUARD_NS));
        req.words = [
            self.fd as u64,
            bytes.len() as u64,
            ip as u64,
            port as u64,
            0,
            until,
        ];
        let n = self.transfer(req)?.words[0] as usize;
        if n != bytes.len() {
            return Err(-EIO);
        }
        Ok(n)
    }

    /// Return (length, source IPv4, source port). EAGAIN if empty.
    /// EMSGSIZE consumes the whole datagram and leaves dst unchanged.
    pub fn try_recv_from(&mut self, dst: &mut [u8]) -> Result<(usize, u32, u16), i32> {
        self.recv(dst, u64::MAX)
    }

    fn recv(&mut self, dst: &mut [u8], deadline: u64) -> Result<(usize, u32, u16), i32> {
        if !self.usable {
            return Err(-EIO);
        }
        let mut req = posix_msg(PosixOp::UdpTryRecv);
        let max = dst.len().min(UDP_MAX_PAYLOAD);
        req.words[0] = self.fd as u64;
        req.words[1] = max as u64;
        req.words[5] = deadline.min(sys::clock_ns().saturating_add(SERVER_GUARD_NS));
        let [n, ip, port, ..] = self.transfer(req)?.words;
        if n > max as u64 {
            return Err(-EIO);
        }
        // SAFETY: The server completed its write to the private page and
        // the returned length fits both the page and the destination.
        unsafe {
            core::ptr::copy_nonoverlapping(
                self.window.va as *const u8,
                dst.as_mut_ptr(),
                n as usize,
            )
        };
        Ok((n as usize, ip as u32, port as u16))
    }

    /// Absolute monotonic deadline, in nanoseconds. Cancellation returns
    /// EINTR. A full TX queue may have room for smaller packets, so avoid
    /// spinning on POLLOUT while waiting for enough space for this packet.
    pub fn send_to_until(
        &mut self,
        bytes: &[u8],
        ip_be: u32,
        port: u16,
        deadline_ns: u64,
        cancelled: impl FnMut() -> bool,
    ) -> Result<usize, i32> {
        self.until(deadline_ns, cancelled, false, |s| {
            s.send(bytes, ip_be, port, deadline_ns)
        })
    }

    /// As for send_to_until. Poll waits are sliced to check cancellation
    /// even if there is no traffic.
    pub fn recv_from_until(
        &mut self,
        dst: &mut [u8],
        deadline_ns: u64,
        cancelled: impl FnMut() -> bool,
    ) -> Result<(usize, u32, u16), i32> {
        self.until(deadline_ns, cancelled, true, |s| s.recv(dst, deadline_ns))
    }

    fn until<T>(
        &mut self,
        deadline: u64,
        mut cancelled: impl FnMut() -> bool,
        receive: bool,
        mut attempt: impl FnMut(&mut Self) -> Result<T, i32>,
    ) -> Result<T, i32> {
        loop {
            if cancelled() {
                return Err(-EINTR);
            }
            if sys::clock_ns() >= deadline {
                return Err(-ETIMEDOUT);
            }
            match attempt(self) {
                Err(e) if e == -EAGAIN => {}
                other => return other,
            }
            let left = deadline.saturating_sub(sys::clock_ns());
            if left == 0 {
                return Err(-ETIMEDOUT);
            }
            if !receive || left < 1_000_000 {
                sys::thread_sleep_ns(left.min(1_000_000));
                continue;
            }
            let pfd = PollFd {
                fd: self.fd,
                events: POLLIN,
                revents: 0,
            };
            // SAFETY: EAGAIN completed without retaining the aligned
            // private page. One PollFd fits in that mapping.
            unsafe { (self.window.va as *mut PollFd).write(pfd) };
            let mut req = posix_msg(PosixOp::Poll);
            req.words[0] = 1;
            req.words[1] = (left / 1_000_000).min(20);
            self.transfer(req)?;
        }
    }
}

impl Drop for UdpSocket {
    fn drop(&mut self) {
        close(self.fd);
    }
}
