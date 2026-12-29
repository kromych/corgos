//! Optional compatibility checks against documented provider endpoints.
//! No credentials, recipients or message data. Kept off the offline gate.
#![cfg(feature = "tls")]

use corgos_net::http::{HttpError, HttpStream, TlsHttpStream};
use corgos_net::{mail, pki::TrustStore, tls};
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

struct Socket(TcpStream);
impl HttpStream for Socket {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, HttpError> {
        self.0.read(buf).map_err(|_| HttpError::IoError)
    }
    fn write_all(&mut self, buf: &[u8]) -> Result<(), HttpError> {
        self.0.write_all(buf).map_err(|_| HttpError::IoError)
    }
}

fn greet(host: &str, port: u16) -> Result<(), &'static str> {
    let timeout = Duration::from_secs(10);
    let address = (host, port)
        .to_socket_addrs()
        .map_err(|_| "DNS")?
        .find(|a| a.is_ipv4())
        .ok_or("no IPv4 address")?;
    let socket = TcpStream::connect_timeout(&address, timeout).map_err(|_| "TCP")?;
    socket
        .set_read_timeout(Some(timeout))
        .map_err(|_| "read deadline")?;
    socket
        .set_write_timeout(Some(timeout))
        .map_err(|_| "write deadline")?;
    let mut tcp = Socket(socket);
    if port == 587 {
        tcp = mail::smtp_starttls(tcp).map_err(mail::Error::message)?;
    }
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "clock")?
        .as_secs();
    let mut stream =
        TlsHttpStream::connect_strict(tcp, host, now, &TrustStore::with_mozilla_roots())
            .map_err(|_| "verified TLS handshake")?;
    if port == 587 {
        stream
            .write_all(b"EHLO corgos.local\r\n")
            .map_err(|_| "EHLO")?;
    }
    let expected: &[u8] = match port {
        993 => b"* OK",
        587 => b"250",
        _ => b"220",
    };
    let mut buffer = [0; 4];
    let mut n = 0;
    while n < expected.len() {
        let got = stream.read(&mut buffer[n..]).map_err(|_| "greeting")?;
        if got == 0 {
            return Err("early close");
        }
        n += got;
    }
    if !buffer.starts_with(expected) {
        return Err("provider greeting refused");
    }
    Ok(())
}

#[cfg(unix)]
#[test]
#[ignore = "explicit public mail interoperability check, no authentication or delivery"]
fn provider_greetings() {
    let mut seed = [0; 32];
    std::fs::File::open("/dev/urandom")
        .unwrap()
        .read_exact(&mut seed)
        .unwrap();
    tls::mix_entropy(&seed);
    seed.fill(0);
    std::hint::black_box(&seed);
    let mut failures = 0;
    for (host, port) in [
        ("imap.mailbox.org", 993),
        ("smtp.mailbox.org", 465),
        ("imap.gmail.com", 993),
        ("smtp.gmail.com", 465),
        ("imap.mail.me.com", 993),
        ("smtp.mail.me.com", 587),
    ] {
        let result = greet(host, port);
        println!("{host}:{port} {result:?}");
        failures += usize::from(result.is_err());
    }
    assert_eq!(failures, 0);
}
