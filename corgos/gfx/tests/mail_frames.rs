//! Exercise the same one-request worker codec used by the desktop and TUI.
//! This needs no guest sockets, user account, or POSIX service.
extern crate alloc;
use corgos_gfx::mail::{File, Letter, Reply, Request, Row};

type Result<T> = core::result::Result<T, &'static str>;
#[path = "../../user/apps/src/mail/frame.rs"]
mod frame;

#[test]
fn summaries_and_file_metadata_round_trip_without_binary_data() {
    let reply = Reply::Open(Letter {
        row: Row {
            uid: 31,
            from: "me@example.test".into(),
            subject: "Hi π".into(),
            date: "Fri".into(),
        },
        body: "A message\nwith a newline".into(),
        files: vec![File {
            name: "résumé.pdf".into(),
            bytes: 9_000_000,
            digest: "digest".into(),
            path: String::new(),
        }],
        ..Default::default()
    });
    let data = frame::encode(Ok(reply));
    assert!(data.len() < 512);
    let Ok(Reply::Open(letter)) = frame::decode(&data, Request::Open) else {
        panic!("expected message")
    };
    assert_eq!(letter.row.subject, "Hi π");
    assert_eq!(letter.body, "A message\nwith a newline");
    assert_eq!(letter.files[0].name, "résumé.pdf");
    assert_eq!(letter.files[0].bytes, 9_000_000);
    for n in 0..data.len() {
        assert!(frame::decode(&data[..n], Request::Open).is_err());
    }
    assert!(frame::decode(&data, Request::List).is_err());
}

#[test]
fn only_matching_complete_replies_confirm_side_effects() {
    for (reply, request) in [(Reply::Saved, Request::Save), (Reply::Sent, Request::Send)] {
        let mut data = frame::encode(Ok(reply));
        assert!(frame::decode(&data, request).is_ok());
        assert!(frame::decode(&data, Request::Attach).is_err());
        data.push(0);
        assert!(frame::decode(&data, request).is_err());
    }
    let data = frame::encode(Err("Delivery unknown"));
    assert_eq!(
        frame::decode(&data, Request::Send).err().as_deref(),
        Some("Delivery unknown")
    );
    let too_large = frame::encode(Ok(Reply::Open(Letter {
        body: "x".repeat(frame::LIMIT),
        ..Default::default()
    })));
    assert!(frame::decode(&too_large, Request::Open).is_err());
}
