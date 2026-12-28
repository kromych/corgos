//! Git's two phases share a single SSH exec channel. Keep stdout binary,
//! discard progress on stderr and never start a PTY or prompt for a password.
use alloc::{format, string::String, vec, vec::Vec};
use corgos_abi::posix::{PollFd, EAGAIN, POLLERR, POLLHUP, POLLIN, POLLOUT, S_IFDIR, S_IFMT};
use corgos_apps::{
    account_home,
    net_client::{Connector, TcpStream},
};
use corgos_git::{
    advertise::MAX_ADVERTISEMENT,
    network::{ssh_target, Request},
    Error, PackWriter, Result,
};
use corgos_net::{
    http::HttpConnector,
    pki::decode_base64,
    ssh_client::{
        parse_openssh_p256_private_key, SshClientAuth, SshClientConfig, SshClientEvent as Event,
        SshClientSession,
    },
};
use libcorgo::sys;
use libposix as posix;

const PIN: Error = Error::Invalid("SSH host key in ~/.ssh/corgit_known_hosts");
const KEY: Error = Error::Invalid("OpenSSH P-256 identity in ~/.ssh/id_ecdsa");
const FAILED: Error = Error::Invalid("SSH session or Git service");
const CHUNK: usize = 32 * 1024;

// A dedicated owner-only file accepts only exact OpenSSH host names and
// [host]:port entries. Reject duplicate or unsupported records, including
// revoked entries, rather than accidentally accepting a stale pin.
fn host_pin(records: &str, host: &str, port: u16) -> Result<[u8; 32]> {
    let name = if port == 22 {
        String::from(host)
    } else {
        format!("[{host}]:{port}")
    };
    let mut pin = None;
    for line in records.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut words = line.split_ascii_whitespace();
        let names = words.next().ok_or(PIN)?;
        if names.starts_with(['@', '|']) {
            return Err(PIN);
        }
        if !names.split(',').any(|n| n.eq_ignore_ascii_case(&name)) {
            continue;
        }
        if pin.is_some() || words.next() != Some("ecdsa-sha2-nistp256") {
            return Err(PIN);
        }
        let blob = decode_base64(words.next().ok_or(PIN)?).ok_or(PIN)?;
        if blob.len() != 104
            || !blob.starts_with(b"\0\0\0\x13ecdsa-sha2-nistp256\0\0\0\x08nistp256\0\0\0\x41\x04")
        {
            return Err(PIN);
        }
        pin = Some(corgos_elf_posix::auth::sha256(&blob));
    }
    pin.ok_or(PIN)
}

fn directory(path: &str, uid: u32) -> Result<()> {
    let st = posix::lstat(path).map_err(|_| KEY)?;
    if st.st_uid != uid || st.st_mode & (S_IFMT | 0o022) != S_IFDIR {
        return Err(KEY);
    }
    Ok(())
}

struct Channel {
    stream: TcpStream,
    session: SshClientSession,
    url: String,
    service: String,
}

impl Channel {
    fn open(url: &str, service: &str) -> Result<Self> {
        if !matches!(service, "git-upload-pack" | "git-receive-pack") {
            return Err(FAILED);
        }
        let target = ssh_target(url)?;
        let uid = posix::geteuid();
        let (_, home) = account_home(uid);
        if !home.starts_with('/') || home == "/tmp" || posix::getuid() != uid {
            return Err(KEY);
        }
        directory(&home, uid)?;
        let ssh = format!("{home}/.ssh");
        directory(&ssh, uid)?;
        let known =
            posix::read_private_text(&format!("{ssh}/corgit_known_hosts")).map_err(|_| PIN)?;
        let expected = host_pin(&known, target.host, target.port)?;
        let pem = posix::read_private_text(&format!("{ssh}/id_ecdsa")).map_err(|_| KEY)?;
        let key = parse_openssh_p256_private_key(&pem);
        let mut bytes = pem.into_bytes();
        bytes.fill(0);
        core::hint::black_box(&bytes);
        let auth = SshClientAuth::PublicKeyP256(key.ok_or(KEY)?);
        let stream = Connector
            .connect(target.host, target.port)
            .map_err(|_| Error::Io)?;
        // ssh_target checked every path component before we build the exec request.
        let session = SshClientSession::new(SshClientConfig {
            username: target.user.into(),
            auth,
            command: Some(format!("{service} '{}'", target.path)),
            request_pty: false,
            term: String::new(),
            cols: 0,
            rows: 0,
            expected_host_sha256: Some(expected),
        });
        Ok(Self {
            stream,
            session,
            url: url.into(),
            service: service.into(),
        })
    }

    // Only the advertisement ends at a pkt-line flush. For a pack or
    // status report wait for the remote service to exit and close.
    fn transfer(
        &mut self,
        mut request: Option<&mut Request<'_>>,
        seconds: u64,
        mut receive: impl FnMut(&[u8]) -> Result<bool>,
    ) -> Result<()> {
        let fd = self.stream.fd();
        let ssh = &mut self.session;
        let mut sent_eof = false;
        let mut status = None;
        let mut eof = false;
        let mut advertised = false;
        let mut buf = vec![0; CHUNK];
        let deadline = sys::clock_ns().saturating_add(seconds * 1_000_000_000);
        loop {
            let now = sys::clock_ns();
            if now >= deadline {
                return Err(Error::Io);
            }
            ssh.poll_rekey(now).map_err(|_| Error::IoDuring("exchanging SSH keys"))?;
            if let Some(input) = request
                .as_mut()
                .filter(|_| !sent_eof && ssh.tx_pending().is_empty())
            {
                let capacity = CHUNK.min(ssh.send_capacity());
                let n = input.read(&mut buf[..capacity])?;
                if n > 0 {
                    ssh.send_channel_data(&buf[..n]);
                }
                if input.remaining() == 0 {
                    ssh.send_eof();
                    sent_eof = true;
                }
            }
            let events = POLLIN
                | if ssh.tx_pending().is_empty() {
                    0
                } else {
                    POLLOUT
                };
            let mut poll = [PollFd {
                fd,
                events,
                revents: 0,
            }];
            if posix::poll_timeout(&mut poll, 15_000) <= 0 {
                return Err(Error::Io);
            }
            let ready = poll[0].revents;
            if ready & POLLOUT != 0 && !ssh.tx_pending().is_empty() {
                let data = ssh.tx_pending();
                let n = posix::sendto(fd, &data[..data.len().min(CHUNK)], 0, 0);
                if n > 0 {
                    ssh.consume_tx(n as usize);
                } else if n != -(EAGAIN as isize) {
                    return Err(Error::Io);
                }
            }
            if ready & (POLLIN | POLLHUP | POLLERR) == 0 {
                continue;
            }
            let n = posix::read(fd, &mut buf);
            if n == -(EAGAIN as isize) && ready & (POLLHUP | POLLERR) == 0 {
                continue;
            }
            if n <= 0 {
                return Err(Error::Io);
            }
            ssh.feed_rx(&buf[..n as usize]);
            for event in ssh.take_events() {
                match event {
                    Event::Stdout(data) => {
                        if eof || advertised {
                            return Err(FAILED);
                        }
                        advertised = receive(&data)?;
                    }
                    Event::ExitStatus(code) if status.is_none() => status = Some(code),
                    Event::Error(_) | Event::ExitStatus(_) => return Err(FAILED),
                    Event::Eof => eof = true,
                    Event::HostKey { .. }
                    | Event::SessionReady
                    | Event::Stderr(_)
                    | Event::Closed => {}
                }
            }
            if ssh.is_closed() {
                if sent_eof && status == Some(0) {
                    return Ok(());
                }
                return Err(FAILED);
            }
            if advertised {
                if !ssh.is_session_active() || eof {
                    return Err(FAILED);
                }
                return Ok(());
            }
        }
    }
}

// Advance each complete packet once. An object ID can contain "0000".
fn advertisement_done(data: &[u8], cursor: &mut usize) -> Result<bool> {
    while data.len() - *cursor >= 4 {
        let header = &data[*cursor..*cursor + 4];
        if !header.iter().all(u8::is_ascii_hexdigit) {
            return Err(FAILED);
        }
        let n = usize::from_str_radix(core::str::from_utf8(header).map_err(|_| FAILED)?, 16)
            .map_err(|_| FAILED)?;
        if n == 0 {
            if *cursor + 4 != data.len() {
                return Err(FAILED);
            }
            return Ok(true);
        }
        if !(4..=65520).contains(&n) {
            return Err(FAILED);
        }
        if data.len() - *cursor < n {
            break;
        }
        *cursor += n;
    }
    Ok(false)
}

#[derive(Default)]
pub struct Ssh(Option<Channel>);

impl Ssh {
    pub(super) fn advertise(&mut self, url: &str, service: &str) -> Result<Vec<u8>> {
        self.0 = None;
        let mut channel = Channel::open(url, service)?;
        let mut result = Vec::new();
        let mut cursor = 0;
        channel.transfer(None, 45, |data| {
            if data.len() > MAX_ADVERTISEMENT - result.len() {
                return Err(Error::ResponseTooLarge(MAX_ADVERTISEMENT));
            }
            result.extend_from_slice(data);
            advertisement_done(&result, &mut cursor)
        })?;
        self.0 = Some(channel);
        Ok(result)
    }

    pub(super) fn exchange_stream(
        &mut self,
        url: &str,
        service: &str,
        request: &mut Request<'_>,
        seconds: u64,
        write: &mut PackWriter<'_>,
    ) -> Result<()> {
        let mut channel = self.0.take().ok_or(FAILED)?;
        if channel.url != url || channel.service != service {
            return Err(FAILED);
        }
        channel.transfer(Some(request), seconds, |data| {
            write(data)?;
            Ok(false)
        })
    }
}
