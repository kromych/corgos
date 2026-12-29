use super::*;
use crate::desktop::{StartItemKind, START_MENU_ITEMS};
use crate::mail::{File, Letter, Reply, Request, Row};
use alloc::vec;

fn key(shell: &mut DesktopShell, code: u16) -> Vec<DesktopAction> {
    shell.handle_input(
        InputEvent::key(code, if code < 128 { code as u8 } else { 0 }, 0, true),
        1,
    )
}

fn click(shell: &mut DesktopShell, r: Rect) -> Vec<DesktopAction> {
    let x = (r.x + r.w / 2) as i16;
    let y = (r.y + r.h / 2) as i16;
    let actions = shell.handle_input(InputEvent::mouse_move(x, y, MOUSE_BTN_LEFT), 2);
    shell.handle_input(InputEvent::mouse_move(x, y, 0), 3);
    actions
}

fn button(shell: &mut DesktopShell, label: &str) -> Vec<DesktopAction> {
    let r = shell
        .mail_layout()
        .buttons(shell.mail.as_ref().unwrap())
        .find(|(_, s, _)| *s == label)
        .unwrap()
        .0;
    click(shell, r)
}

fn shell(width: i32, height: i32) -> DesktopShell {
    let mut s = DesktopShell::new(width, height);
    s.set_session("/home/user".into(), "user".into(), false);
    s.focus_or_open(WindowKind::Mail);
    s.mail = Some(Mail::new(&s.explorer.home));
    s
}

fn present_and_drain(s: &mut DesktopShell) {
    s.mail_frame(true);
    assert!(s.mail_draining());
    s.mail_events_drained();
}

fn pixels(s: &DesktopShell) -> Vec<u32> {
    let (w, h) = (s.width as usize, s.height as usize);
    let mut data = vec![0; w * h];
    let mut canvas = Canvas::new(&mut data, w, h);
    draw(
        s,
        s.theme.palette(),
        s.windows.last().unwrap().rect,
        &mut canvas,
    );
    data
}

#[test]
fn compact_start_requests_permission_and_locked_mail_never_accepts_input() {
    let mut s = DesktopShell::new(640, 360);
    s.set_session("/home/user".into(), "user".into(), false);
    let menu = s.start_menu_rect();
    assert!(menu.y2() + 5 <= s.height);
    key(&mut s, KEY_F1);
    s.start_hover = START_MENU_ITEMS
        .iter()
        .position(|i| i.kind == StartItemKind::OpenMail)
        .unwrap();
    assert!(matches!(
        key(&mut s, KEY_ENTER).as_slice(),
        [DesktopAction::OpenMail]
    ));
    assert_eq!(s.focused_window(), Some(WindowKind::Mail));
    let locked = pixels(&s);
    for code in [b'x' as u16, KEY_ENTER, KEY_F2, KEY_TAB] {
        key(&mut s, code);
    }
    assert!(s.mail.is_none());
    assert!(pixels(&s) == locked);
    key(&mut s, KEY_ESC);
    assert_ne!(s.focused_window(), Some(WindowKind::Mail));
}

#[test]
fn keyboard_sign_in_masks_secret_and_cancel_ignores_stale_results() {
    let mut s = shell(1024, 768);
    key(&mut s, KEY_F2);
    assert_eq!(
        s.mail.as_ref().unwrap().account.profile.name(),
        "mailbox.org"
    );
    for b in b"reader@example.org" {
        key(&mut s, u16::from(*b));
    }
    for _ in 0..PASSWORD {
        key(&mut s, KEY_TAB);
    }
    key(&mut s, b'a' as u16);
    let mask = pixels(&s);
    for b in b" longer synthetic value" {
        key(&mut s, u16::from(*b));
    }
    assert!(pixels(&s) == mask);
    key(&mut s, KEY_ENTER);
    let (id, op) = s.mail.as_ref().unwrap().pending().unwrap();
    assert_eq!(op, Request::List);
    present_and_drain(&mut s);
    button(&mut s, "Cancel");
    let m = s.mail.as_mut().unwrap();
    m.complete(id, Ok(Reply::List(42, vec![])));
    assert_eq!(m.page, Page::Login);
    assert!(m.field(PASSWORD).is_empty());
}

#[test]
fn read_split_view_save_as_and_reply_keep_correct_addresses_and_files() {
    let mut s = shell(1180, 720);
    let m = s.mail.as_mut().unwrap();
    m.page = Page::Inbox;
    m.rows.push(Row {
        uid: 77,
        from: "sender@example.org".into(),
        subject: "Status".into(),
        ..Default::default()
    });
    let (list, pane) = s.mail_layout().panes(Page::Inbox);
    assert!(!pane.is_empty());
    click(&mut s, Rect::new(list.x, list.y, list.w, ROW));
    present_and_drain(&mut s);
    let m = s.mail.as_mut().unwrap();
    let (id, op) = m.pending().unwrap();
    assert_eq!(op, Request::Open);
    m.complete(
        id,
        Ok(Reply::Open(Letter {
            row: Row {
                uid: 77,
                from: "sender@example.org".into(),
                subject: "Status".into(),
                ..Default::default()
            },
            reply_to: "reply@example.org".into(),
            body: "message line\n".repeat(90),
            files: vec![File {
                name: "notice.txt".into(),
                bytes: 13,
                ..Default::default()
            }],
        })),
    );
    s.resize(640, 360);
    assert!(s.mail_layout().panes(Page::Read).0.is_empty());
    s.handle_input(InputEvent::mouse_scroll(-1, 0), 3);
    assert!(s.mail.as_ref().unwrap().scroll > 0);
    assert!(
        matches!(button(&mut s,"Save as").as_slice(),[DesktopAction::MailDirectory(path)] if path=="/home/user")
    );
    s.mail_directory("/home/user".into(), Some(vec![]));
    button(&mut s, "Up");
    s.mail_directory("/home".into(), Some(vec![]));
    assert_eq!(s.mail.as_ref().unwrap().path, "/home/notice.txt");
    button(&mut s, "Save as");
    present_and_drain(&mut s);
    let m = s.mail.as_mut().unwrap();
    let (id, op) = m.pending().unwrap();
    assert_eq!(op, Request::Save);
    m.complete(id, Ok(Reply::Saved));
    button(&mut s, "Reply");
    let m = s.mail.as_ref().unwrap();
    assert_eq!(m.draft.to, "reply@example.org");
    assert_eq!(m.draft.subject, "Re: Status");
    assert!(m.draft.files.is_empty());
    assert_eq!(m.cursor, 0);
}

#[test]
fn compose_picker_and_uncertain_submission_require_deliberate_discard() {
    let mut s = shell(800, 600);
    s.mail.as_mut().unwrap().page = Page::Inbox;
    key(&mut s, b'c' as u16);
    for b in b"user@example.org" {
        key(&mut s, u16::from(*b));
    }
    key(&mut s, KEY_TAB);
    key(&mut s, KEY_TAB);
    key(&mut s, 0x03bb);
    s.clipboard.mime = CLIP_MIME_TEXT;
    s.clipboard.data = "hello\n自".as_bytes().to_vec();
    s.handle_input(InputEvent::key(b'v' as u16, b'v', KEY_MOD_CTRL, true), 1);
    assert_eq!(s.mail.as_ref().unwrap().draft.body, "λhello\n自");
    assert!(matches!(
        key(&mut s, KEY_F2).as_slice(),
        [DesktopAction::MailDirectory(_)]
    ));
    s.mail_directory(
        "/home/user".into(),
        Some(vec![FileEntry {
            name: "note.bin".into(),
            is_dir: false,
            is_exec: false,
            size: 4,
        }]),
    );
    let files = s.mail_layout().files();
    click(&mut s, Rect::new(files.x, files.y, files.w, FILE));
    assert_eq!(s.mail.as_ref().unwrap().path, "/home/user/note.bin");
    button(&mut s, "Attach");
    present_and_drain(&mut s);
    let m = s.mail.as_mut().unwrap();
    let (id, op) = m.pending().unwrap();
    assert_eq!(op, Request::Attach);
    m.complete(
        id,
        Ok(Reply::Attached(File {
            name: "note.bin".into(),
            bytes: 4,
            ..Default::default()
        })),
    );
    let theme = s.theme;
    key(&mut s, KEY_F3);
    assert_eq!(s.theme, theme);
    assert!(s.mail.as_ref().unwrap().draft.files.is_empty());
    key(&mut s, KEY_F5);
    assert_eq!(s.mail.as_ref().unwrap().page, Page::Confirm);
    assert!(!s.mail.as_ref().unwrap().busy());
    present_and_drain(&mut s);
    button(&mut s, "Send");
    button(&mut s, "Cancel");
    assert_eq!(s.mail.as_ref().unwrap().pending().unwrap().1, Request::Send);
    present_and_drain(&mut s);
    s.close_window(WindowKind::Mail);
    let m = s.mail.as_ref().unwrap();
    assert_eq!(m.page, Page::Compose);
    assert!(m.status.contains("unknown"));
    present_and_drain(&mut s);
    assert!(!s.allow_mail_exit());
    assert_eq!(s.mail.as_ref().unwrap().page, Page::Discard);
    present_and_drain(&mut s);
    button(&mut s, "Keep editing");
    assert_eq!(s.mail.as_ref().unwrap().draft.body, "λhello\n自");
    s.close_window(WindowKind::Mail);
    present_and_drain(&mut s);
    button(&mut s, "Discard");
    assert!(s.mail.is_none());
    assert_ne!(s.focused_window(), Some(WindowKind::Mail));
}

fn draft() -> DesktopShell {
    let mut s = shell(800, 600);
    let m = s.mail.as_mut().unwrap();
    m.page = Page::Compose;
    m.draft.to = "user@example.org".into();
    s
}

#[test]
fn review_waits_for_commit_and_drain_without_losing_mouse_release() {
    let mut s = draft();
    button(&mut s, "Review");
    assert_eq!(s.prev_buttons, 0);
    key(&mut s, b'y' as u16);
    s.take_dirty();
    s.mail_frame(false);
    assert!(s.needs_redraw);
    assert!(!s.mail_draining());
    s.mail_events_drained();
    button(&mut s, "Send");
    assert!(!s.mail.as_ref().unwrap().busy());
    s.mail_frame(true);
    assert!(s.mail_draining());
    key(&mut s, b'y' as u16);
    button(&mut s, "Send");
    assert!(!s.mail.as_ref().unwrap().busy());
    s.mail_events_drained();
    button(&mut s, "Send");
    assert_eq!(s.mail.as_ref().unwrap().pending().unwrap().1, Request::Send);
}

#[test]
fn changing_review_to_discard_needs_a_separate_confirmation() {
    for console in [false, true] {
        let mut s = draft();
        key(&mut s, KEY_F5);
        present_and_drain(&mut s);
        if console {
            assert!(!s.allow_mail_exit());
        } else {
            let r = s.windows.last().unwrap().rect;
            click(&mut s, Rect::new(r.x2() - 28, r.y + 4, 22, 20));
        }
        key(&mut s, b'y' as u16);
        assert_eq!(s.mail.as_ref().unwrap().page, Page::Discard);
        s.mail_frame(true);
        key(&mut s, b'y' as u16);
        assert_eq!(s.mail.as_ref().unwrap().draft.to, "user@example.org");
        s.mail_events_drained();
        key(&mut s, b'y' as u16);
        assert!(s.mail.is_none());
    }
}

#[test]
fn stale_cancel_click_cannot_start_another_action_or_block_other_windows() {
    let mut s = shell(800, 600);
    let m = s.mail.as_mut().unwrap();
    m.page = Page::Inbox;
    m.act(Action::Refresh);
    let id = m.pending().unwrap().0;
    let bar = s.mail_layout().bar;
    let cancel = Rect::new(bar.x + 5, bar.y, 12, bar.h);
    s.mail
        .as_mut()
        .unwrap()
        .complete(id, Ok(Reply::List(42, vec![])));
    s.mail_completed();
    s.mail_frame(true);
    click(&mut s, cancel);
    assert_eq!(s.mail.as_ref().unwrap().page, Page::Inbox);
    s.focus_or_open(WindowKind::TextPad);
    s.textpad.text.clear();
    key(&mut s, b'x' as u16);
    assert_eq!(s.textpad.text, "x");
    s.focus_or_open(WindowKind::Mail);
    s.mail_events_drained();
    click(&mut s, cancel);
    assert_eq!(s.mail.as_ref().unwrap().page, Page::Compose);
}

#[test]
fn compact_and_large_layouts_render_all_pages_without_overlapping_controls() {
    for (w, h) in [(640, 360), (1280, 720)] {
        let mut s = shell(w, h);
        if h == 360 {
            let r = &mut s.windows.last_mut().unwrap().rect;
            (r.w, r.h) = WindowKind::Mail.min_size();
        }
        let layout = s.mail_layout();
        for page in [
            Page::Login,
            Page::Inbox,
            Page::Read,
            Page::Compose,
            Page::Save,
            Page::Attach,
            Page::Confirm,
            Page::Discard,
        ] {
            let m = s.mail.as_mut().unwrap();
            m.page = page;
            m.draft.body = "héllo 界\n".repeat(120);
            m.focus_field(BODY);
            let mut x = layout.bar.x;
            for (r, _, _) in layout.buttons(m) {
                assert!(r.x >= x && r.x2() <= layout.bar.x2());
                x = r.x2();
            }
            let mut y = layout.content.y;
            for i in 0..m.field_count() {
                let field = layout.field(page, i);
                assert!(field.y >= y && field.y2() <= layout.footer.y);
                y = field.y2();
            }
            assert!(pixels(&s).iter().any(|&p| p != 0));
        }
    }
    assert_eq!(
        lines("aé\nλ界c\n", 2).collect::<Vec<_>>(),
        vec![(0, "aé"), (4, "λ界"), (9, "c"), (11, "")]
    );
}
