//! Private wire engines on scripted transports. Only the production API
//! accepts credentials from applications and it requires TlsHttpStream.
#![cfg(feature = "tls")]

extern crate alloc;

use corgos_abi::time::CivilTime;
use corgos_net::{http, mail::*, pki, tls};
use http::{HttpError, HttpStream};
use std::{cell::RefCell, collections::VecDeque, rc::Rc};

#[path = "../src/mail/compose.rs"]
mod compose;
#[path = "../src/mail/headers.rs"]
mod headers;
#[path = "../src/mail/imap.rs"]
mod imap;
#[path = "../src/mail/mime.rs"]
mod mime;
#[path = "../src/mail/smtp.rs"]
mod smtp;
#[path = "../src/mail/wire.rs"]
mod wire;

use mime::parse_message;

#[derive(Clone)]
struct Replay {
    packets: VecDeque<VecDeque<u8>>,
    output: Rc<RefCell<Vec<u8>>>,
    chunk: usize,
    fail: Option<&'static [u8]>,
}

impl Replay {
    fn new(lines: &[&str]) -> Self {
        Self {
            packets: lines.iter().map(|s| s.as_bytes().to_vec().into()).collect(),
            output: Rc::default(),
            chunk: 7,
            fail: None,
        }
    }

    fn sent(&self) -> String {
        String::from_utf8(self.output.borrow().clone()).unwrap()
    }
}

impl HttpStream for Replay {
    fn read(&mut self, buf: &mut [u8]) -> ResultStream<usize> {
        let Some(packet) = self.packets.front_mut() else {
            return Ok(0);
        };
        let size = packet.len().min(buf.len()).min(self.chunk);
        for dest in &mut buf[..size] {
            *dest = packet.pop_front().unwrap();
        }
        if packet.is_empty() {
            self.packets.pop_front();
        }
        Ok(size)
    }

    fn write_all(&mut self, buf: &[u8]) -> ResultStream<()> {
        if self.fail == Some(buf) {
            return Err(HttpError::IoError);
        }
        self.output.borrow_mut().extend_from_slice(buf);
        Ok(())
    }
}
type ResultStream<T> = std::result::Result<T, HttpError>;

fn draft() -> Draft<'static> {
    Draft {
        from: "source@example.test",
        to: "dest@example.test",
        subject: "hello",
        body: ".\nBody",
        date: CivilTime::from_unix(1_800_000_000, 0),
        attachments: &[],
    }
}

const HELLO: &str = "220 ready\r\n";
const AUTH: &str = "250-peer\r\n250-AUTH PLAIN\r\n250 SIZE 0\r\n";

fn envelope(final_reply: &str) -> Replay {
    Replay::new(&[
        HELLO,
        AUTH,
        "235 auth\r\n",
        "250 sender\r\n",
        "251 forward\r\n",
        "354 start\r\n",
        final_reply,
    ])
}

#[test]
fn starttls_discards_plain_capabilities_and_rejects_read_ahead() {
    let offered = "250-test\r\n250-AUTH PLAIN\r\n250 STARTTLS\r\n";
    let mut plain = Replay::new(&[HELLO, offered, "220 go\r\n250 injected\r\n"]);
    plain.chunk = 8192;
    assert!(smtp_starttls(plain.clone()).is_err());
    assert_eq!(plain.sent(), "EHLO corgos.local\r\nSTARTTLS\r\n");
    for replies in [
        vec![HELLO, AUTH],
        vec![HELLO, offered, "454 TLS unavailable\r\n"],
        vec![HELLO, "250-first\r\n550 STARTTLS\r\n"],
        vec![HELLO, "250 STARTTLS\r\n"],
        vec![HELLO, "250-first\r\n250 STARTTLS X\r\n"],
    ] {
        let wire = Replay::new(&replies);
        assert!(smtp_starttls(wire.clone()).is_err());
        assert!(!wire.sent().contains("AUTH"));
    }
    let plain = Replay::new(&[HELLO, offered, "220 ready\r\n"]);
    smtp::starttls(plain.clone()).unwrap();
    let inside = Replay::new(&["250-test\r\n250 SIZE 1000\r\n"]);
    assert_eq!(
        smtp::send(inside.clone(), true, "u", "p", &draft()),
        Err(Error::UnsupportedAuth)
    );
    assert_eq!(inside.sent(), "EHLO corgos.local\r\n");
    let mut accepted = envelope("250 ok\r\n");
    accepted.packets.pop_front();
    smtp::send(accepted.clone(), true, "u", "p", &draft()).unwrap();
    assert!(accepted
        .sent()
        .starts_with("EHLO corgos.local\r\nAUTH PLAIN "));
}

#[test]
fn smtp_announces_exact_size_and_requires_a_final_decision() {
    for (response, expected) in [
        ("250 accepted\r\n", Ok(())),
        ("550 refused\r\n", Err(Error::Rejected)),
        ("451 busy\r\n", Err(Error::Rejected)),
        ("", Err(Error::DeliveryUnknown)),
        ("250-unfinished\r\n", Err(Error::DeliveryUnknown)),
        ("garbled\r\n", Err(Error::DeliveryUnknown)),
        ("354 again\r\n", Err(Error::DeliveryUnknown)),
    ] {
        let mut wire = envelope(response);
        wire.chunk = 1;
        assert_eq!(
            smtp::send(wire.clone(), false, "user", "test", &draft()),
            expected
        );
        let sent = wire.sent();
        let encoded = sent
            .split_once(" SIZE=")
            .unwrap()
            .1
            .split_once("\r\n")
            .unwrap()
            .0;
        let data = sent
            .split_once("DATA\r\n")
            .unwrap()
            .1
            .split_once("\r\n.\r\n")
            .unwrap()
            .0;
        assert_eq!(encoded.parse::<usize>().unwrap(), data.len() + 2);
        assert_eq!(sent.ends_with("QUIT\r\n"), expected.is_ok());
        assert_eq!(sent.matches("\r\n.\r\n").count(), 1);
    }
    for (write, expected) in [
        (&b".\r\n"[..], Err(Error::DeliveryUnknown)),
        (b"QUIT\r\n", Ok(())),
        (b"DATA\r\n", Err(Error::Io)),
    ] {
        let mut wire = envelope("250 ok\r\n");
        wire.fail = Some(write);
        assert_eq!(smtp::send(wire, false, "u", "p", &draft()), expected);
    }
}

#[test]
fn negotiated_auth_and_server_size_cap() {
    let small = Replay::new(&[HELLO, "250-test\r\n250-AUTH PLAIN\r\n250 SIZE 2\r\n"]);
    assert_eq!(
        smtp::send(small.clone(), false, "u", "p", &draft()),
        Err(Error::TooLarge)
    );
    assert_eq!(small.sent(), "EHLO corgos.local\r\n");
    let long = Replay::new(&[HELLO, AUTH, "535 secret-server-challenge\r\n"]);
    let e = smtp::send(
        long.clone(),
        false,
        &"a".repeat(256),
        &"b".repeat(160),
        &draft(),
    )
    .unwrap_err();
    assert_eq!(e, Error::Authentication);
    assert!(!e.message().contains("secret"));
    assert_eq!(long.sent(), "EHLO corgos.local\r\nAUTH PLAIN\r\n");
    let login = Replay::new(&[
        HELLO,
        "250-test\r\n250 AUTH LOGIN\r\n",
        "334 challenge\r\n",
        "535 no\r\n",
    ]);
    assert_eq!(
        smtp::send(login.clone(), false, "u", "p", &draft()),
        Err(Error::Authentication)
    );
    assert_eq!(login.sent(), "EHLO corgos.local\r\nAUTH LOGIN\r\ndQ==\r\n");
    let invalid = envelope("250 ok\r\n");
    assert_eq!(
        smtp::send(invalid.clone(), false, "u", "p\r\n", &draft()),
        Err(Error::InvalidCredentials)
    );
    assert!(invalid.sent().is_empty());
}

const GREETING: &str = "* OK [CAPABILITY IMAP4rev1] ready\r\n";
const LOGIN: &str = "A1 OK signed in\r\n";
const SELECT: &str = "* 8 EXISTS\r\n* OK [UIDVALIDITY 21] good\r\nA2 OK selected\r\n";

#[test]
fn imap_capabilities_authentication_and_mailbox_generation() {
    let no_login = Replay::new(&[
        "* OK greeting\r\n",
        "* CAPABILITY IMAP4rev1 LOGINDISABLED\r\nA0 OK done\r\n",
    ]);
    assert_eq!(
        imap::list(no_login.clone(), "u", "p", 2),
        Err(Error::UnsupportedAuth)
    );
    assert_eq!(no_login.sent(), "A0 CAPABILITY\r\n");
    let sasl = Replay::new(&[
        "* OK [CAPABILITY IMAP4rev1 LOGINDISABLED AUTH=PLAIN] ready\r\n",
        "+ \r\n",
        LOGIN,
        "* 0 EXISTS\r\nA2 OK [UIDVALIDITY 5] empty\r\n",
    ]);
    assert_eq!(
        imap::list(sasl.clone(), "u", "p", 5).unwrap(),
        Inbox {
            uid_validity: 5,
            messages: vec![]
        }
    );
    assert_eq!(
        sasl.sent(),
        "A1 AUTHENTICATE PLAIN\r\nAHUAcA==\r\nA2 EXAMINE INBOX\r\nA4 LOGOUT\r\n"
    );
    for select in [SELECT, "* 1 EXISTS\r\nA2 OK selected\r\n"] {
        let stale = Replay::new(&[GREETING, LOGIN, select]);
        assert_eq!(
            imap::read(stale.clone(), "u", "p", 22, 9),
            Err(Error::MailboxChanged)
        );
        assert!(!stale.sent().contains("FETCH"));
    }
    let bye = Replay::new(&[GREETING, "* BYE bye\r\nA1 OK stale\r\n"]);
    assert_eq!(imap::list(bye, "u", "p", 2), Err(Error::Io));
}

#[test]
fn imap_summaries_have_stable_uids_and_safe_display_text() {
    let h = "Subject: =?UTF-8?Q?A_small=20test?=\r\nFrom: Name\x1b\r\nDate: Now\r\n\r\n";
    let response = format!("* 7 FETCH (UID 12 BODY[HEADER.FIELDS (DATE FROM SUBJECT)] {{{0}}}\r\n{h})\r\n\
        * 8 FETCH (BODY[HEADER.FIELDS (From Subject Date)] {{{0}}}\r\n{h} FLAGS (\\Seen) UID 52)\r\nA3 OK done\r\n", h.len());
    let wire = Replay::new(&[GREETING, LOGIN, SELECT, &response]);
    let inbox = imap::list(wire.clone(), "u", "a\"b\\c", 2).unwrap();
    assert_eq!(inbox.uid_validity, 21);
    assert_eq!(inbox.messages.len(), 2);
    assert_eq!(inbox.messages[0].uid, 52);
    assert_eq!(inbox.messages[0].subject, "A small test");
    assert_eq!(inbox.messages[0].from, "Name");
    assert_eq!(wire.sent(), "A1 LOGIN \"u\" \"a\\\"b\\\\c\"\r\nA2 EXAMINE INBOX\r\nA3 FETCH 7:8 (UID BODY.PEEK[HEADER.FIELDS (FROM SUBJECT DATE)])\r\nA4 LOGOUT\r\n");
}

#[test]
fn imap_bad_headers_do_not_hide_other_messages_or_bypass_fetch_checks() {
    let section = "BODY[HEADER.FIELDS (FROM SUBJECT DATE)]";
    let good = "Subject: Still visible\r\n\r\n";
    for bad in [
        "Not a header\r\n\r\n".to_owned(),
        format!("Subject: {}\r\n\r\n", "x".repeat(8192)),
        "x".repeat(65537),
    ] {
        let response = format!(
            "* 7 FETCH ({section} {{{}}}\r\n{bad} UID 12)\r\n\
             * 8 FETCH (UID 13 {section} {{{}}}\r\n{good})\r\nA3 OK done\r\n",
            bad.len(),
            good.len()
        );
        let wire = Replay::new(&[GREETING, LOGIN, SELECT, &response]);
        let inbox = imap::list(wire, "u", "p", 2).unwrap();
        assert_eq!(inbox.uid_validity, 21);
        assert_eq!(inbox.messages.len(), 2);
        assert_eq!(inbox.messages[0].uid, 13);
        assert_eq!(inbox.messages[0].subject, "Still visible");
        assert_eq!(inbox.messages[1].uid, 12);
        assert_eq!(inbox.messages[1].subject, "[Unreadable headers]");
    }
    let bad = "x".repeat(65537);
    for (tail, error) in [
        (")\r\nA3 OK done\r\n", Error::Protocol),
        (" UID 12 UID 12)\r\nA3 OK done\r\n", Error::Protocol),
        (" UID 12)\r\nA3 NO denied\r\n", Error::Rejected),
        (
            " UID 12)\r\n* OK [UIDVALIDITY 22] changed\r\n",
            Error::MailboxChanged,
        ),
    ] {
        let response = format!("* 8 FETCH ({section} {{65537}}\r\n{bad}{tail}");
        let wire = Replay::new(&[GREETING, LOGIN, SELECT, &response]);
        assert_eq!(imap::list(wire, "u", "p", 1), Err(error));
    }
    let oversized = format!("* 8 FETCH (UID 12 {section} {{4194304}}\r\n");
    let wire = Replay::new(&[GREETING, LOGIN, SELECT, &oversized]);
    assert_eq!(imap::list(wire, "u", "p", 1), Err(Error::TooLarge));
}

#[test]
fn imap_complete_binary_literal_precedes_tag_and_size_checks() {
    let files = [Attachment {
        name: "bytes.dat".into(),
        data: vec![0, 255, 13, 10],
    }];
    let bytes = compose::compose(&Draft {
        attachments: &files,
        ..draft()
    })
    .unwrap();
    let mut wire = Replay::new(&[GREETING, LOGIN, SELECT]);
    let mut fetch = format!(
        "* 5 FETCH (RFC822.SIZE {} BODY[]<0> {{{}}}\r\n",
        bytes.len(),
        bytes.len()
    )
    .into_bytes();
    fetch.extend_from_slice(&bytes);
    fetch.extend_from_slice(b" UID 37)\r\nA3 OK done\r\n");
    wire.packets.push_back(fetch.into());
    wire.chunk = 1;
    let message = imap::read(wire.clone(), "u", "p", 21, 37).unwrap();
    assert_eq!(message.attachments, files);
    assert!(wire
        .sent()
        .contains("UID FETCH 37 (UID RFC822.SIZE BODY.PEEK[]<0.16777217>)"));
    for response in [
        "* 1 FETCH (UID 36 RFC822.SIZE 2 BODY[]<0> {2}\r\n\r\n)\r\nA3 OK done\r\n",
        "* 1 FETCH (UID 37 RFC822.SIZE 4 BODY[]<0> {2}\r\n\r\n)\r\nA3 OK done\r\n",
        "* 1 FETCH (UID 37 RFC822.SIZE 2 BODY[]<8> {2}\r\n\r\n)\r\nA3 OK done\r\n",
        "* 1 FETCH (FLAGS (UID 37) RFC822.SIZE 2 BODY[]<0> {2}\r\n\r\n)\r\nA3 OK done\r\n",
        "* 1 FETCH (UID 37 UID 37 RFC822.SIZE 2 BODY[]<0> {2}\r\n\r\n)\r\nA3 OK done\r\n",
        "* 1 FETCH (UID 37 RFC822.SIZE 2 BODY[]<0> {2}\r\n\r\n)\r\nA3 NO refused\r\n",
        "* 1 FETCH (UID 37 RFC822.SIZE 2 BODY[]<0> {16777217}\r\n",
        "* 1 FETCH (UID 37 RFC822.SIZE 90 BODY[]<0> {90}\r\ntruncated",
        "* OK [UIDVALIDITY 44] changed\r\nA3 OK done\r\n",
        "A3 OK no such message\r\n",
    ] {
        let bad = Replay::new(&[GREETING, LOGIN, SELECT, response]);
        assert!(imap::read(bad, "u", "p", 21, 37).is_err());
    }
}
