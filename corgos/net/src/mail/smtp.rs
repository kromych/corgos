use super::{
    compose::Prepared,
    wire::{credentials, plain, Secret, Wire},
    Draft, Error, Result,
};
use crate::{http::HttpStream, pki::encode_base64};
use alloc::format;

#[derive(Default)]
struct Capabilities {
    starttls: bool,
    plain: bool,
    login: bool,
    size: Option<u64>,
}

impl Capabilities {
    fn add(&mut self, extension: &str) -> Result<()> {
        let upper = extension.to_ascii_uppercase();
        let mut params = upper.split_ascii_whitespace();
        match params.next() {
            Some("STARTTLS") if params.next().is_none() => self.starttls = true,
            Some("AUTH") => {
                for mechanism in params {
                    self.plain |= mechanism == "PLAIN";
                    self.login |= mechanism == "LOGIN";
                }
            }
            Some("SIZE") => {
                let limit = params
                    .next()
                    .unwrap_or("0")
                    .parse::<u64>()
                    .map_err(|_| Error::Protocol)?;
                if self.size.is_some() || params.next().is_some() {
                    return Err(Error::Protocol);
                }
                self.size = Some(limit);
            }
            _ => {}
        }
        Ok(())
    }
}

fn reply(wire: &mut Wire<impl HttpStream>, mut caps: Option<&mut Capabilities>) -> Result<u16> {
    let mut code = None;
    for i in 0..64 {
        let line = wire.line()?;
        let prefix = line.get(..3).ok_or(Error::Protocol)?;
        if !prefix.bytes().all(|b| b.is_ascii_digit()) {
            return Err(Error::Protocol);
        }
        let current: u16 = prefix.parse().map_err(|_| Error::Protocol)?;
        if code
            .replace(current)
            .is_some_and(|previous| current != previous)
        {
            return Err(Error::Protocol);
        }
        // The first 250 line is the server's greeting, not an extension.
        if i != 0 && current == 250 {
            if let Some(c) = caps.as_deref_mut() {
                c.add(line.get(4..).unwrap_or(""))?;
            }
        }
        match line.as_bytes().get(3) {
            Some(b'-') => {}
            Some(b' ') | None => return Ok(current),
            _ => return Err(Error::Protocol),
        }
    }
    Err(Error::TooLarge)
}

fn expect(wire: &mut Wire<impl HttpStream>, codes: &[u16], error: Error) -> Result<()> {
    let code = reply(wire, None)?;
    if !codes.contains(&code) {
        return Err(error);
    }
    wire.boundary()
}

fn hello(wire: &mut Wire<impl HttpStream>, greeting: bool) -> Result<Capabilities> {
    if greeting {
        expect(wire, &[220], Error::Rejected)?;
    }
    wire.send(b"EHLO corgos.local\r\n")?;
    let mut caps = Capabilities::default();
    if reply(wire, Some(&mut caps))? != 250 {
        return Err(Error::Rejected);
    }
    wire.boundary()?;
    Ok(caps)
}

pub(super) fn starttls<S: HttpStream>(raw: S) -> Result<S> {
    let mut wire = Wire::new(raw, 512 * 1024);
    if !hello(&mut wire, true)?.starttls {
        return Err(Error::StartTls);
    }
    wire.send(b"STARTTLS\r\n")?;
    expect(&mut wire, &[220], Error::StartTls)?;
    Ok(wire.stream)
}

fn authenticate(
    wire: &mut Wire<impl HttpStream>,
    caps: &Capabilities,
    user: &str,
    password: &str,
) -> Result<()> {
    if caps.plain {
        let token = plain(user, password);
        if token.0.len() + b"AUTH PLAIN \r\n".len() > 512 {
            wire.send(b"AUTH PLAIN\r\n")?;
            expect(wire, &[334], Error::Authentication)?;
        } else {
            wire.send(b"AUTH PLAIN ")?;
        }
        wire.send(&token.0)?;
        wire.send(b"\r\n")?;
    } else if caps.login {
        wire.send(b"AUTH LOGIN\r\n")?;
        for value in [user, password] {
            expect(wire, &[334], Error::Authentication)?;
            let encoded = Secret(encode_base64(value.as_bytes()).into_bytes());
            wire.send(&encoded.0)?;
            wire.send(b"\r\n")?;
        }
    } else {
        return Err(Error::UnsupportedAuth);
    }
    expect(wire, &[235], Error::Authentication)
}

pub(super) fn send(
    stream: impl HttpStream,
    upgraded: bool,
    user: &str,
    password: &str,
    draft: &Draft<'_>,
) -> Result<()> {
    credentials(user, password)?;
    let prepared = Prepared::new(draft)?;
    let mut wire = Wire::new(stream, 1024 * 1024);
    let caps = hello(&mut wire, !upgraded)?;
    let mut sender = format!("MAIL FROM:<{}>", draft.from);
    if let Some(max) = caps.size {
        if max != 0 && prepared.size as u64 > max {
            return Err(Error::TooLarge);
        }
        sender.push_str(&format!(" SIZE={}", prepared.size));
    }
    authenticate(&mut wire, &caps, user, password)?;
    sender.push_str("\r\n");
    wire.send(sender.as_bytes())?;
    expect(&mut wire, &[250], Error::Rejected)?;
    wire.send(format!("RCPT TO:<{}>\r\n", draft.to).as_bytes())?;
    expect(&mut wire, &[250, 251], Error::Rejected)?;
    wire.send(b"DATA\r\n")?;
    expect(&mut wire, &[354], Error::Rejected)?;
    prepared.emit(|block| wire.send(block))?;

    // A failed write of the terminator may have had effects. Once it has
    // been attempted, only an explicit SMTP rejection makes retry safe.
    wire.send(b".\r\n").map_err(|_| Error::DeliveryUnknown)?;
    match reply(&mut wire, None) {
        Ok(250) => {
            let _ = wire.send(b"QUIT\r\n");
            Ok(())
        }
        Ok(400..=599) => Err(Error::Rejected),
        _ => Err(Error::DeliveryUnknown),
    }
}
