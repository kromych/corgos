//! Exercise the terminal confirmation barrier with simulated input batches.
use corgos_gfx::mail::{Mail, Page, Request, BODY};

#[path = "../../user/apps/src/bin/mail/tui/prompt.rs"]
mod prompt;

fn draft() -> Mail {
    let mut m = Mail::new("/home/test");
    m.page = Page::Compose;
    m.draft.to = "peer@example.test".into();
    m.focus_field(BODY);
    m
}

fn feed(m: &mut Mail, byte: u8) {
    m.key(u16::from(byte), 10);
}

#[test]
fn a_pasted_yes_never_confirms_across_a_read_boundary() {
    for last in [254, 255] {
        let mut m = draft();
        let mut input = [b'x'; 256];
        input[255] = b'y';
        input[last] = 19;
        let mut queued = [b"y", b"y"].into_iter();
        prompt::batch(&mut m, &input, feed, || Ok(queued.next().is_some())).unwrap();
        assert!(queued.next().is_none());
        assert_eq!(m.draft.body, "x".repeat(last));
        assert_eq!(m.page, Page::Confirm);
        assert!(!m.busy());
        prompt::batch(&mut m, b"y", feed, || unreachable!()).unwrap();
        assert_eq!(m.pending().unwrap().1, Request::Send);
    }
}

#[test]
fn discard_also_requires_fresh_input_and_busy_input_keeps_the_draft() {
    let mut m = draft();
    let mut queued = [b"y"].into_iter();
    prompt::batch(&mut m, b"draft\x03y", feed, || Ok(queued.next().is_some())).unwrap();
    assert!(queued.next().is_none());
    assert_eq!(m.page, Page::Discard);
    prompt::batch(&mut m, b"n", feed, || unreachable!()).unwrap();
    for key in [19, 3] {
        prompt::batch(&mut m, &[key], feed, || Ok(true)).unwrap();
        assert_eq!(m.page, Page::Compose);
        assert_eq!(m.draft.body, "draft");
        assert!(!m.busy());
        assert!(m.status.contains("pending"));
    }
    assert_eq!(
        prompt::batch(&mut m, b"\x13y", feed, || Err("disconnected")),
        Err("disconnected")
    );
    assert!(!m.busy());
}
