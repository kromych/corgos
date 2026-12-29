use super::*;
use alloc::vec;

fn type_text(m: &mut Mail, text: &str) {
    for c in text.chars() {
        m.type_char(c);
    }
}

fn pending(m: &Mail) -> u64 {
    m.pending().unwrap().0
}

fn logged_in() -> Mail {
    let mut m = Mail::new("/home/test");
    m.act(Action::NextProfile);
    type_text(&mut m, "me@example.test");
    m.focus_field(PASSWORD);
    type_text(&mut m, "testpass");
    m.key(KEY_ENTER, 10);
    m.complete(
        pending(&m),
        Ok(Reply::List(
            7,
            vec![Row {
                uid: 42,
                ..Default::default()
            }],
        )),
    );
    m
}

#[test]
fn passwords_never_render_and_endpoint_edits_require_reentry() {
    let mut m = Mail::new("/home/test");
    m.key(KEY_F2, 10);
    assert_eq!(m.account.imap, "imap.mailbox.org:993");
    m.focus_field(PASSWORD);
    type_text(&mut m, "aπ");
    m.key(KEY_BS, 10);
    assert_eq!(m.account.password(), "a");
    assert_eq!(m.field(PASSWORD), "********");
    m.focus_field(2);
    m.key(KEY_BS, 10);
    assert!(m.account.password().is_empty());
    assert!(m.field(PASSWORD).is_empty());
    m.key(KEY_F2, 10);
    m.key(KEY_F2, 10);
    m.key(KEY_F2, 10);
    type_text(&mut m, "me@example.test");
    assert_eq!(m.account.imap_user(), "me");
    assert_eq!(m.account.smtp_user(), "me@example.test");
    assert_eq!(m.account.security, "STARTTLS");
}

#[test]
fn login_navigation_keeps_the_password_and_provider_defaults() {
    let mut m = Mail::new("/home/test");
    for _ in 0..3 {
        m.key(KEY_F2, 10);
    }
    type_text(&mut m, "me@example.test");
    m.focus_field(PASSWORD);
    type_text(&mut m, "testpass");
    for field in 0..PASSWORD {
        m.focus_field(field);
        for key in [KEY_LEFT, KEY_RIGHT, KEY_HOME, KEY_END, KEY_DELETE] {
            m.key(key, 10);
        }
        if m.field(field).is_empty() {
            m.key(21, 10);
        }
        assert!(m.account.profile == Profile::ICloud);
        assert_eq!(m.account.imap_user(), "me");
        assert_eq!(m.field(PASSWORD), "********");
    }
    m.focus_field(1);
    m.key(KEY_BS, 10);
    assert!(m.account.profile == Profile::Manual);
    assert!(m.account.password().is_empty());
}

#[test]
fn cancellation_cannot_publish_a_stale_reply() {
    let mut m = logged_in();
    m.key(KEY_ENTER, 10);
    let old = pending(&m);
    m.key(KEY_ESC, 10);
    m.key(b'r' as u16, 10);
    let new = pending(&m);
    m.complete(old, Ok(Reply::Open(Letter::default())));
    assert_eq!(pending(&m), new);
    m.complete(new, Ok(Reply::List(8, Vec::new())));
    assert_eq!(m.page, Page::Inbox);
    assert!(m.rows.is_empty());
    assert_eq!(m.validity, 8);
    m.act(Action::SignOut);
    assert_eq!(m.page, Page::Login);
    assert!(m.account.password().is_empty());
    assert_eq!(m.validity, 0);
}

#[test]
fn reply_uses_explicit_address_and_never_forwards_original_files() {
    let mut m = logged_in();
    m.act(Action::Open);
    m.complete(
        pending(&m),
        Ok(Reply::Open(Letter {
            row: Row {
                uid: 42,
                from: "Alice".into(),
                subject: "Hello".into(),
                ..Default::default()
            },
            reply_to: "reply@example.test".into(),
            body: "first\nsecond".into(),
            files: vec![File {
                name: "data.bin".into(),
                ..Default::default()
            }],
        })),
    );
    m.key(b's' as u16, 10);
    assert_eq!(m.path, "/home/test/data.bin");
    m.key(KEY_ENTER, 10);
    assert_eq!(m.pending().unwrap().1, Request::Save);
    m.complete(pending(&m), Err("exists".into()));
    assert_eq!(m.page, Page::Save);
    m.key(KEY_ESC, 10);
    m.key(b'r' as u16, 10);
    assert_eq!(m.draft.to, "reply@example.test");
    assert_eq!(m.draft.subject, "Re: Hello");
    assert!(m.draft.files.is_empty());
    type_text(&mut m, "Yes");
    assert_eq!(m.draft.body, "Yes\n\n> first\n> second\n");
    m.close();
    assert_eq!(m.page, Page::Discard);
    m.key(b'n' as u16, 10);
    assert!(!m.closed);
    assert!(!m.draft.body.is_empty());
    m.key(KEY_ESC, 10);
    m.key(b'y' as u16, 10);
    assert_eq!(m.page, Page::Inbox);
    assert!(m.draft.body.is_empty());
}

#[test]
fn reply_subject_fits_the_draft_even_after_prefixing_unicode_text() {
    for (subject, expected, shortened) in [
        ("x".repeat(180), format!("Re: {}", "x".repeat(176)), true),
        (
            format!("RE: x{}", "🐾".repeat(100)),
            format!("RE: x{}", "🐾".repeat(43)),
            true,
        ),
        ("π".repeat(88), format!("Re: {}", "π".repeat(88)), false),
    ] {
        let mut m = logged_in();
        m.page = Page::Read;
        m.letter.row.subject = subject;
        m.act(Action::Reply);
        assert_eq!(m.draft.subject, expected);
        assert!(m.draft.subject.len() <= corgos_net::mail::MAX_SUBJECT);
        assert_eq!(m.status.contains("shortened"), shortened);
        assert!(m.status.contains("reply address"));
    }
}

#[test]
fn new_message_requires_confirmation_and_retains_draft_on_interruption() {
    let mut m = logged_in();
    m.key(b'c' as u16, 10);
    type_text(&mut m, "peer@example.test");
    m.key(KEY_TAB, 10);
    type_text(&mut m, "Subject");
    m.key(KEY_ENTER, 10);
    type_text(&mut m, "ABπ");
    m.key(KEY_LEFT, 10);
    m.key(KEY_BS, 10);
    assert_eq!(m.draft.body, "Aπ");
    m.key(KEY_F2, 10);
    type_text(&mut m, "file.bin");
    m.key(KEY_ENTER, 10);
    m.complete(
        pending(&m),
        Ok(Reply::Attached(File {
            name: "file.bin".into(),
            bytes: 123,
            ..Default::default()
        })),
    );
    m.key(KEY_F5, 10);
    m.key(KEY_ENTER, 10);
    assert_eq!(m.page, Page::Confirm);
    assert!(!m.busy());
    m.key(b'y' as u16, 10);
    assert_eq!(m.pending().unwrap().1, Request::Send);
    m.key(KEY_ESC, 10);
    assert_eq!(m.page, Page::Compose);
    assert!(m.status.contains("unknown"));
    assert_eq!(m.draft.files.len(), 1);
    m.act(Action::Review);
    m.act(Action::Send);
    m.complete(pending(&m), Err("Rejected".into()));
    assert_eq!(m.draft.to, "peer@example.test");
    assert_eq!(m.draft.files[0].bytes, 123);
    m.act(Action::Remove);
    assert!(m.draft.files.is_empty());
    m.act(Action::Review);
    m.act(Action::Send);
    m.complete(pending(&m), Ok(Reply::Sent));
    assert!(m.draft.to.is_empty());
    assert_eq!(m.page, Page::Inbox);
    m.close();
    assert!(m.closed);
    assert!(m.account.password().is_empty());
}
