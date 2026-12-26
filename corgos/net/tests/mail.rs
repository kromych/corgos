//! Synthetic duplex streams only. No DNS, sockets, real accounts or message delivery.
#![cfg(feature = "tls")]

extern crate alloc;
use corgos_abi::time::CivilTime;
use corgos_net::http::{HttpError, HttpStream, TlsHttpStream};
use corgos_net::pki::{encode_base64, TrustStore};
use std::cell::RefCell;
use std::rc::Rc;

#[path = "../../user/apps/src/bin/mail/protocol.rs"]
mod protocol;
#[path = "../../user/apps/src/bin/mail/text.rs"]
mod text;

#[derive(Default)]
struct Fixture {
    input: Vec<u8>,
    offset: usize,
    written: Rc<RefCell<Vec<u8>>>,
}

impl Fixture {
    fn new(input: &str) -> Self {
        Self {
            input: input.as_bytes().to_vec(),
            ..Self::default()
        }
    }
}

impl HttpStream for Fixture {
    fn read(&mut self, out: &mut [u8]) -> Result<usize, HttpError> {
        let n = out.len().min(7).min(self.input.len() - self.offset);
        out[..n].copy_from_slice(&self.input[self.offset..self.offset + n]);
        self.offset += n;
        Ok(n)
    }
    fn write_all(&mut self, data: &[u8]) -> Result<(), HttpError> {
        self.written.borrow_mut().extend_from_slice(data);
        Ok(())
    }
}

#[test]
fn plain_greeting_cannot_replace_the_tls_handshake() {
    for input in ["* OK IMAP4rev1\r\n", "220 SMTP\r\n", ""] {
        let wire = Fixture::new(input);
        let out = wire.written.clone();
        assert!(TlsHttpStream::connect_strict(
            wire,
            "mail.test",
            1_800_000_000,
            &TrustStore::with_mozilla_roots()
        )
        .is_err());
        assert!(!out.borrow().is_empty());
    }
}

#[test]
fn smtp_acceptance_is_required_and_plain_text_round_trips() {
    let greeting = "220 ready\r\n250-local\r\n250-AUTH LOGIN PLAIN\r\n250 SIZE 500000\r\n";
    let from = "sender@example.test";
    let to = "dest+folder@example.test";
    let date = CivilTime::from_unix(0, 0);
    let subject = "A UTF-8 test subject '".to_owned() + &"ü".repeat(30) + "'";
    let data = text::compose(from, to, &subject, "First\n.\r\nLast\n", date).unwrap();
    assert!(data.starts_with("Date: Thu, 01 Jan 1970 00:00:00 +0000\r\n"));
    assert!(!data.contains("\r\n.\r\n"));
    let view = text::render(42, data.as_bytes(), true);
    assert!(view.contains(&subject) && view.ends_with("First\n.\nLast\n"));
    for (response, accepted) in [
        ("250 queued\r\n", true),
        ("550 rejected\r\n", false),
        ("", false),
    ] {
        let wire = Fixture::new(&format!(
            "{greeting}235 ok\r\n250 sender\r\n251 forward\r\n354 data\r\n{response}"
        ));
        let out = wire.written.clone();
        let mut s = protocol::Session::new(wire);
        s.smtp_greeting().unwrap();
        s.smtp_login("user", "fixture").unwrap();
        assert_eq!(s.submit(from, to, &data).is_ok(), accepted);
        let sent = String::from_utf8(out.borrow().clone()).unwrap();
        let auth = encode_base64(b"\0user\0fixture");
        let quit = if accepted { "QUIT\r\n" } else { "" };
        assert_eq!(sent, format!("EHLO corgos.local\r\nAUTH PLAIN {auth}\r\nMAIL FROM:<{from}>\r\nRCPT TO:<{to}>\r\nDATA\r\n{data}.\r\n{quit}"));
    }
}

#[test]
fn rejects_malformed_commands_auth_and_header_injection() {
    for greeting in [
        "220 ok\r\n250 AUTH LOGIN\r\n",
        "220 ok\r\n250-AUTH PLAIN\r\n550 refusal\r\n",
        "220 ok\n",
        "220 ok\r\n250-AUTH PLAIN\r\n",
    ] {
        let wire = Fixture::new(greeting);
        let out = wire.written.clone();
        assert!(protocol::Session::new(wire).smtp_greeting().is_err());
        assert!(!out.borrow().windows(4).any(|s| s == b"AUTH"));
    }
    let wire = Fixture::default();
    let out = wire.written.clone();
    let mut s = protocol::Session::new(wire);
    assert!(s.imap_login("abc\r\n", "fixture").is_err());
    assert!(s.smtp_login("abc", "fixture\0suffix").is_err());
    assert!(s
        .submit("a@example.test", "b@example.test>\r\nDATA", "")
        .is_err());
    assert!(out.borrow().is_empty());
    let date = CivilTime::from_unix(0, 0);
    assert!(text::compose("a@test", "b@test", "topic\nBcc: x@test", "", date).is_err());
    assert!(text::compose("a@test", "b@test", "", "bad\0", date).is_err());
}

#[test]
fn imap_lists_by_uid_and_reads_exact_literals_without_marking_seen() {
    let h = "Subject: =?UTF-8?Q?A_small=20test?=\r\nFrom: X\r\n\r\n";
    let greeting = "* OK ready\r\n* CAPABILITY IMAP4rev1\r\nA1 OK yes\r\n* 14 EXISTS\r\nA2 OK [READ-ONLY] ready\r\n";
    let fetch = format!("* 13 FETCH (UID 77 BODY[HEADER.FIELDS (FROM SUBJECT DATE)] {{{}}}\r\n{h})\r\n\
                         * 14 FETCH (BODY[HEADER.FIELDS (FROM SUBJECT DATE)] {{{}}}\r\n{h} UID 81)\r\n", h.len(), h.len());
    let wire = Fixture::new(&format!("{greeting}{fetch}A3 OK done\r\n"));
    let out = wire.written.clone();
    let mut s = protocol::Session::new(wire);
    s.imap_greeting().unwrap();
    s.imap_login("user", "a\"b\\c").unwrap();
    let messages = s.inbox(None, 2).unwrap();
    assert_eq!(
        messages,
        [(81, h.as_bytes().to_vec()), (77, h.as_bytes().to_vec())]
    );
    assert!(text::render(81, &messages[0].1, false).ends_with("A small test"));
    assert_eq!(*out.borrow(), b"A1 LOGIN \"user\" \"a\\\"b\\\\c\"\r\nA2 EXAMINE INBOX\r\nA3 FETCH 13:14 (UID BODY.PEEK[HEADER.FIELDS (FROM SUBJECT DATE)])\r\nA4 LOGOUT\r\n");
    let body = format!("{h}data\r\nA3 OK fake\r\n");
    let wire = Fixture::new(&format!("* 14 EXISTS\r\nA2 OK yes\r\n* 13 FETCH (UID 77 BODY[]<0> {{{}}}\r\n{body})\r\nA3 OK done\r\n", body.len()));
    let out = wire.written.clone();
    let result = protocol::Session::new(wire).inbox(Some(77), 1).unwrap();
    assert_eq!(result[0].1, body.as_bytes());
    assert_eq!(
        *out.borrow(),
        b"A2 EXAMINE INBOX\r\nA3 UID FETCH 77 (UID BODY.PEEK[]<0.262145>)\r\nA4 LOGOUT\r\n"
    );
}

#[test]
fn imap_rejects_truncation_oversize_wrong_uid_and_denials() {
    for response in [
        "* 1 FETCH (UID 1 BODY[] {262145}\r\n",
        "* 1 FETCH (UID 1 BODY[] {42}\r\nshort\r\n",
        "* 1 FETCH (UID 2 BODY[] {3}\r\nabc)\r\nA3 OK wrong\r\n",
        "* 1 FETCH (UID 1 BODY[] {3}\r\nabc)\r\nA3 NO denied\r\n",
        "A3 OK absent\r\n",
    ] {
        let wire = Fixture::new(&format!("* 1 EXISTS\r\nA2 OK selected\r\n{response}"));
        assert!(protocol::Session::new(wire).inbox(Some(1), 1).is_err());
    }
    let wire = Fixture::new(&format!("* OK {}\r\n", "x".repeat(8193)));
    assert!(protocol::Session::new(wire).imap_greeting().is_err());
    let wire = Fixture::new("A1 NO sensitive text from server\r\n");
    assert_eq!(
        protocol::Session::new(wire).imap_login("user", "fixture"),
        Err("authentication failed")
    );
}

#[test]
fn mime_selects_inline_text_and_removes_terminal_and_bidi_controls() {
    let message = "Subject: test\x1b[31m\u{202e}\r\nContent-Type: multipart/mixed;\r\n boundary=\"part\"\r\n\r\n\
        --part\r\nContent-Type: text/plain\r\nContent-Disposition: attachment\r\n\r\nHIDDEN\r\n\
        --part\r\nContent-Type: text/html\r\n\r\n<h1>HIDDEN</h1>\r\n\
        --part\r\nContent-Type: text/plain\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\nHello=20=\r\nworld=1B=07\r\n--part--\r\n";
    let result = text::render(2, message.as_bytes(), true);
    assert!(result.contains("Hello world"));
    assert!(!result.contains("HIDDEN") && !result.contains(['\x1b', '\u{202e}', '\x07']));
    let html = b"Content-Type: text/html\r\n\r\n<img src='HIDDEN'>";
    assert!(!text::render(3, html, true).contains("HIDDEN"));
}

#[test]
fn long_smtp_credentials_require_a_challenge_before_sending_the_response() {
    let user = "u".repeat(256);
    let pass = "p".repeat(190);
    let wire = Fixture::new("334 \r\n235 accepted\r\n");
    let sent = wire.written.clone();
    protocol::Session::new(wire)
        .smtp_login(&user, &pass)
        .unwrap();
    let auth = encode_base64(format!("\0{user}\0{pass}").as_bytes());
    assert_eq!(
        *sent.borrow(),
        format!("AUTH PLAIN\r\n{auth}\r\n").as_bytes()
    );

    let wire = Fixture::new("504 Unrecognized authentication type\r\n");
    let sent = wire.written.clone();
    assert!(protocol::Session::new(wire)
        .smtp_login(&user, &pass)
        .is_err());
    assert_eq!(*sent.borrow(), b"AUTH PLAIN\r\n");
}

#[test]
fn imap_respects_disabled_login_and_session_termination() {
    let wire = Fixture::new("* OK [CAPABILITY IMAP4rev1 LoginDisabled] Hello\r\n");
    let sent = wire.written.clone();
    assert!(protocol::Session::new(wire).imap_greeting().is_err());
    assert!(sent.borrow().is_empty());
    let wire = Fixture::new("* OK [CAPABILITY IMAP4rev1] Hello\r\n* BYE closed\r\nA1 OK stale\r\n");
    let mut session = protocol::Session::new(wire);
    session.imap_greeting().unwrap();
    assert!(session.imap_login("user", "fixture").is_err());
}

#[test]
fn mime_part_without_headers_defaults_to_plain_text() {
    let msg = b"Content-Type: multipart/mixed; boundary=p\r\n\r\n--p\r\n\r\nFirst\r\n\r\nSecond\r\n--p--\r\n";
    let rendered = text::render(1, msg, true);
    assert!(rendered.contains("First\n\nSecond"));
}
