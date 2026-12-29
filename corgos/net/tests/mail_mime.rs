#![cfg(feature = "tls")]

use corgos_abi::time::CivilTime;
use corgos_net::mail::*;

fn draft() -> Draft<'static> {
    Draft {
        from: "user@example.test",
        to: "dest@example.test",
        subject: "Confidential subject",
        body: "Private content\n.\nLast line\n",
        date: CivilTime::from_unix(1_800_000_000, 0),
        attachments: &[],
    }
}

#[test]
fn multipart_round_trip_preserves_every_byte_and_splits_encoded_lines() {
    let original: Vec<u8> = (0..=255).cycle().take(31_017).collect();
    let files = [
        Attachment {
            name: "data ; set.bin".into(),
            data: original,
        },
        Attachment {
            name: "résumé 🐾.bin".into(),
            data: vec![],
        },
        Attachment {
            name: "zero.bin".into(),
            data: vec![0, 0, 0],
        },
    ];
    let subject = "γ".repeat(88);
    let outgoing = Draft {
        attachments: &files,
        subject: &subject,
        ..draft()
    };
    let raw = compose(&outgoing).unwrap();
    let wire = std::str::from_utf8(&raw).unwrap();
    assert!(wire.contains("filename*=UTF-8''r%C3%A9sum%C3%A9"));
    assert!(wire.contains("Message-ID: <"));
    assert!(!wire.contains("\r\n.\r\n"));
    assert!(wire.lines().all(|l| l.len() <= 998));
    let received = parse_message(14, &raw).unwrap();
    assert_eq!(received.summary.uid, 14);
    assert_eq!(received.summary.subject, subject);
    assert_eq!(received.body, outgoing.body);
    assert_eq!(received.attachments, files);
    assert_eq!(received.reply_to, outgoing.from);
    for private in [
        format!("{received:?}"),
        format!("{outgoing:?}"),
        format!("{files:?}"),
    ] {
        assert!(private.contains("private"));
        assert!(!private.contains("data ; set"));
        assert!(!private.contains("Private content"));
        assert!(!private.contains("example.test"));
    }
}

#[test]
fn raw_binary_part_may_contain_non_utf8_nul_and_protocol_delimiters() {
    let file = b"\xff\0\r\nA3 OK done\r\n--xNO\r\n.\r\n\r\n";
    let mut raw = b"Content-Type: multipart/mixed; boundary=x\r\nReply-To: Other <other@example.test>\r\n\r\n\
        --x\r\nContent-Type: text/plain\r\n\r\nHello\r\n\
        --x\r\nContent-Type: application/octet-stream\r\nContent-Transfer-Encoding: binary\r\n\
        Content-Disposition: attachment; filename*=utf-8''%2e%2e%2fevil\r\n\r\n".to_vec();
    raw.extend_from_slice(file);
    raw.extend_from_slice(b"\r\n--x--\r\n");
    let message = parse_message(1, &raw).unwrap();
    assert_eq!(message.reply_to, "other@example.test");
    assert_eq!(message.body, "Hello");
    assert_eq!(message.attachments[0].name, "attachment-1.bin");
    assert_eq!(message.attachments[0].data, file);
}

#[test]
fn plain_alternative_reply_filtering_and_continued_filename() {
    let raw = "From: From <sender@example.test>\r\nReply-To: a@example.test, b@example.test\r\n\
        Subject: =?UTF-8?Q?hello=1B?=\r\n =?UTF-8?B?d29ybGQ=?=\r\n\
        Content-Type: multipart/mixed; boundary=\"a;b\"\r\n\r\n\
        --a;b\r\nContent-Type: multipart/alternative; boundary=z\r\n\r\n\
        --z\r\nContent-Type: text/html\r\n\r\n<img src=HIDDEN>\r\n\
        --z\r\nContent-Type: text/plain\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n\
        A=20soft=\r\nbreak=07=1B=E2=80=AE\r\n--z--\r\n\
        --a;b\r\nContent-Type: text/plain\r\nContent-Disposition: attachment;\r\n\
        \tfilename*0*=utf-8''caf%C3; filename*1*=%A9.txt\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n\
        =FF=00\r\n--a;b--\r\n";
    let message = parse_message(7, raw.as_bytes()).unwrap();
    assert!(message.reply_to.is_empty());
    assert_eq!(message.summary.subject, "helloworld");
    assert_eq!(message.body, "A softbreak");
    assert_eq!(message.attachments[0].name, "café.txt");
    assert_eq!(message.attachments[0].data, [255, 0]);
    let html = parse_message(1, b"Content-Type: text/html\r\n\r\n<img src=HIDDEN>").unwrap();
    assert!(!html.body.contains("HIDDEN"));
}

#[test]
fn unsafe_names_addresses_headers_and_lengths_are_rejected() {
    for name in [
        "",
        "/a",
        "../bad",
        "x\\y",
        ".",
        "..",
        ".hidden",
        "-f",
        "bad\u{202e}txt",
        "a\0",
        "f\r\n",
        " bad",
        "x.",
        "a:b",
    ] {
        assert!(!safe_filename(name));
        let files = [Attachment {
            name: name.into(),
            data: vec![],
        }];
        assert_eq!(
            validate_draft(&Draft {
                attachments: &files,
                ..draft()
            }),
            Err(Error::UnsafeName)
        );
    }
    for address in [
        "",
        "bad",
        "a@-b",
        "a@b@c",
        "b@example.test>\r\nBcc: a@test",
        "a..b@example.test",
    ] {
        assert!(!mailbox(address));
        assert_eq!(
            validate_draft(&Draft {
                to: address,
                ..draft()
            }),
            Err(Error::InvalidAddress)
        );
    }
    assert_eq!(
        validate_draft(&Draft {
            subject: "a\nBcc: b@test",
            ..draft()
        }),
        Err(Error::InvalidDraft)
    );
    assert_eq!(
        validate_draft(&Draft {
            body: &"X".repeat(MAX_BODY + 1),
            ..draft()
        }),
        Err(Error::TooLarge)
    );
    let extra = vec![
        Attachment {
            name: "a".into(),
            data: vec![]
        };
        MAX_ATTACHMENTS + 1
    ];
    assert_eq!(
        validate_draft(&Draft {
            attachments: &extra,
            ..draft()
        }),
        Err(Error::TooLarge)
    );
    let huge = [Attachment {
        name: "a".into(),
        data: vec![0; MAX_FILES_BYTES + 1],
    }];
    assert_eq!(
        validate_draft(&Draft {
            attachments: &huge,
            ..draft()
        }),
        Err(Error::TooLarge)
    );
    assert_eq!(parse_message(0, b"\r\n"), Err(Error::InvalidRequest));
    assert_eq!(
        parse_message(1, &vec![0; MAX_MESSAGE + 1]),
        Err(Error::TooLarge)
    );
}

#[test]
fn rejects_malformed_mime_boundaries_and_transfer_encodings() {
    for bad in [
        "AA==AAAA",
        "AAAA=",
        "A===",
        "====",
        "AA",
        "AB==",
        "ABC=",
        "AA?A",
        "AQ==\nAg==",
    ] {
        let msg = format!("Content-Transfer-Encoding: base64\r\n\r\n{bad}");
        assert_eq!(
            parse_message(1, msg.as_bytes()),
            Err(Error::Encoding),
            "{bad}"
        );
    }
    for raw in [
        "Content-Transfer-Encoding: quoted-printable\r\n\r\nbad=x",
        "Content-Transfer-Encoding: rot13\r\n\r\nunsupported",
        "Content-Type: text/plain\r\nContent-Type: text/html\r\n\r\nconflict",
        "Content-Type: multipart/mixed; boundary=x\r\n\r\n--x\r\n\r\ntruncated",
        "Content-Type: multipart/mixed; boundary=x; boundary=y\r\n\r\n--x--\r\n",
    ] {
        assert!(parse_message(1, raw.as_bytes()).is_err());
    }
    let mut nested = String::from("\r\ndata");
    for n in 0..9 {
        nested = format!("Content-Type: multipart/mixed; boundary=b{n}\r\n\r\n--b{n}\r\n{nested}\r\n--b{n}--\r\n");
    }
    assert_eq!(parse_message(1, nested.as_bytes()), Err(Error::TooLarge));
}
