//! Draw with the desktop palette and fixed-cell font. The password field
//! comes only from Mail::field, which returns a fixed mask when nonempty.
use super::*;
use crate::mail::{COMPOSE, FIELDS};

// The desktop bitmap font is ASCII. Unavailable glyphs take exactly one
// cell each, so UTF-8 byte offsets never displace the editing cursor.
fn text(canvas: &mut Canvas<'_>, r: Rect, s: &str, ink: u32) {
    let count = (r.w / CELL).max(0) as usize;
    let y = r.y + (r.h - 16) / 2;
    if s.is_ascii() {
        canvas.draw_text(r.x, y, &s[..count.min(s.len())], ink);
    } else {
        let visible: String = s
            .chars()
            .take(count)
            .map(|ch| if ch.is_ascii() { ch } else { '?' })
            .collect();
        canvas.draw_text(r.x, y, &visible, ink);
    }
}

fn line(r: Rect, row: usize) -> Rect {
    Rect::new(r.x, r.y + LINE * row as i32, r.w, LINE)
}

fn hint(page: Page, i: usize) -> &'static str {
    match (page, i) {
        (Page::Login, 0) => "name@example.org",
        (Page::Login, 1) => "imap.example.org:993",
        (Page::Login, 2) => "smtp.example.org:465",
        (Page::Login, 3) => "TLS or STARTTLS",
        (Page::Login, 4 | 5) => "Account default",
        (Page::Login, PASSWORD) => "App password",
        (Page::Compose, 0) => "One recipient",
        (Page::Compose, 1) => "Subject",
        _ => "",
    }
}

fn field(mail: &Mail, layout: &Layout, index: usize, p: &ThemePalette, canvas: &mut Canvas<'_>) {
    let r = layout.field(mail.page, index);
    let active = !mail.busy() && mail.focus == index;
    let body = mail.page == Page::Compose && index == BODY;
    let label = match mail.page {
        Page::Login => FIELDS[index],
        Page::Compose => COMPOSE[index],
        _ => "Path",
    };
    if !body {
        let width = match mail.page {
            Page::Login => 126,
            Page::Compose => 72,
            _ => 48,
        };
        text(
            canvas,
            Rect::new(r.x - width, r.y, width - 4, r.h),
            label,
            if active { p.cyan } else { p.muted },
        );
    }
    canvas.fill_rounded_rect(r, 3, p.win_input);
    if active {
        canvas.stroke_rect(r, p.accent);
    }
    let value = mail.field(index);
    let first = field_start(mail, index, r);
    let caret = |canvas: &mut Canvas<'_>, x: i32, y: i32| {
        canvas.fill_rect(Rect::new(x, y, 2, 16), p.cyan);
    };
    if body {
        let slots = ((r.h - 8) / LINE).max(1) as usize;
        for (i, (start, s)) in lines(value, columns(r)).skip(first).take(slots).enumerate() {
            let row = line(Rect::new(r.x + 6, r.y + 4, r.w - 12, r.h - 8), i);
            text(canvas, row, s, p.text);
            let end = start + s.len();
            if active
                && (start..=end).contains(&mail.cursor)
                && (mail.cursor < end || end == value.len() || value.as_bytes()[end] == b'\n')
            {
                let col = value[start..mail.cursor].chars().count() as i32;
                caret(canvas, row.x + CELL * col, row.y + 1);
            }
        }
        return;
    }
    let inner = Rect::new(r.x + 6, r.y, r.w - 12, r.h);
    let start = value
        .char_indices()
        .nth(first)
        .map_or(value.len(), |(pos, _)| pos);
    if value.is_empty() && !active {
        text(canvas, inner, hint(mail.page, index), p.muted);
    } else {
        text(canvas, inner, &value[start..], p.text);
    }
    if active {
        let pos = value.floor_char_boundary(mail.cursor.min(value.len()));
        let col = value[..pos].chars().count().saturating_sub(first);
        caret(canvas, inner.x + CELL * col as i32, r.y + (r.h - 16) / 2);
    }
}

fn inbox(mail: &Mail, r: Rect, p: &ThemePalette, canvas: &mut Canvas<'_>) {
    if r.is_empty() {
        return;
    }
    canvas.fill_rect(r, p.win_sidebar);
    if mail.rows.is_empty() {
        text(
            canvas,
            Rect::new(r.x + 8, r.y + 8, r.w - 16, LINE),
            "No recent messages",
            p.muted,
        );
        return;
    }
    let count = (r.h / ROW).max(1) as usize;
    let first = visible_start(mail.selected, mail.rows.len(), count);
    for (i, item) in mail.rows.iter().enumerate().skip(first).take(count) {
        let row = Rect::new(r.x, r.y + (i - first) as i32 * ROW, r.w, ROW - 2);
        let selected = mail.selected == i;
        if selected {
            canvas.fill_rounded_rect(row, 4, p.accent_dark);
            canvas.fill_rect(Rect::new(row.x, row.y + 2, 3, row.h - 4), p.accent);
        } else if i.is_multiple_of(2) {
            canvas.fill_rect(row, p.win_row_alt);
        }
        let top = Rect::new(row.x + 9, row.y + 3, row.w - 18, LINE);
        text(
            canvas,
            top,
            &item.from,
            if selected { p.accent_text } else { p.cyan },
        );
        let subject = if item.subject.is_empty() {
            "(no subject)"
        } else {
            &item.subject
        };
        text(
            canvas,
            line(top, 1),
            subject,
            if selected { p.accent_text } else { p.text },
        );
    }
}

fn attachments(mail: &Mail, r: Rect, p: &ThemePalette, canvas: &mut Canvas<'_>) {
    let files = if mail.page == Page::Read {
        &mail.letter.files
    } else {
        &mail.draft.files
    };
    if let Some(file) = files.get(mail.part) {
        canvas.fill_rounded_rect(r, 3, p.win_input);
        let info = format!(
            "File {}/{}   {} bytes   {}",
            mail.part + 1,
            files.len(),
            file.bytes,
            file.name
        );
        text(
            canvas,
            Rect::new(r.x + 6, r.y, r.w - 12, r.h),
            &info,
            p.cyan,
        );
    } else {
        text(canvas, r, "No attachments", p.muted);
    }
}

fn message(mail: &Mail) -> (String, &str) {
    if mail.page == Page::Confirm {
        let d = &mail.draft;
        let mut header = format!(
            "To  {}\nFrom  {}\nSubject  {}",
            d.to, mail.account.email, d.subject
        );
        for f in &d.files {
            header.push_str(&format!("\nFile  {} bytes   {}", f.bytes, f.name));
        }
        (header, &d.body)
    } else {
        let letter = &mail.letter;
        let row = &letter.row;
        let header = format!(
            "{}\nFrom  {}\nReply to  {}\n{}",
            row.subject, row.from, letter.reply_to, row.date
        );
        (header, &letter.body)
    }
}

fn page_rect(mail: &Mail, layout: &Layout) -> Rect {
    if mail.page == Page::Read {
        let mut pane = layout.panes(mail.page).1;
        pane.h -= 30;
        pane
    } else {
        layout.content
    }
}

pub(super) fn clamp_scroll(mail: &mut Mail, layout: &Layout) {
    if mail.scroll == 0 || !matches!(mail.page, Page::Read | Page::Confirm) {
        return;
    }
    let (header, body) = message(mail);
    let cols = columns(page_rect(mail, layout));
    let total = lines(&header, cols).count() + 1 + lines(body, cols).count();
    mail.scroll = mail
        .scroll
        .min(total.saturating_sub(layout.lines(mail.page)));
}

fn reader(mail: &Mail, layout: &Layout, p: &ThemePalette, canvas: &mut Canvas<'_>) {
    let (header, body) = message(mail);
    let r = page_rect(mail, layout);
    let cols = columns(r);
    let all = lines(&header, cols)
        .map(|(_, s)| (s, p.cyan))
        .chain(core::iter::once(("", p.muted)))
        .chain(lines(body, cols).map(|(_, s)| (s, p.text)));
    for (i, (s, color)) in all
        .skip(mail.scroll)
        .take(layout.lines(mail.page))
        .enumerate()
    {
        text(canvas, line(r, i), s, color);
    }
    if mail.page == Page::Read {
        attachments(mail, Rect::new(r.x, r.y2() + 4, r.w, 26), p, canvas);
    }
}

fn picker(mail: &Mail, ui: &Ui, layout: &Layout, p: &ThemePalette, canvas: &mut Canvas<'_>) {
    let r = layout.files();
    text(
        canvas,
        Rect::new(r.x, r.y - 24, r.w, LINE),
        &ui.directory,
        p.cyan,
    );
    for (i, entry) in ui
        .entries
        .iter()
        .skip(ui.first)
        .take(layout.lines(mail.page))
        .enumerate()
    {
        let row = Rect::new(r.x, r.y + i as i32 * FILE, r.w, FILE - 1);
        if i.is_multiple_of(2) {
            canvas.fill_rect(row, p.win_row_alt);
        }
        let label = if entry.is_dir {
            format!("  {}/", entry.name)
        } else {
            format!("  {}", entry.name)
        };
        text(
            canvas,
            row,
            &label,
            if entry.is_dir { p.cyan } else { p.text },
        );
    }
}

fn help(mail: &Mail) -> &str {
    if !mail.status.is_empty() {
        return &mail.status;
    }
    match mail.page {
        Page::Login => "F2 profile   Tab next   Use an app password",
        Page::Inbox => "Enter opens   C new   R refresh   L sign out",
        Page::Read => "R reply   Tab next file   Esc inbox",
        Page::Compose => "F2 attach   F3 remove   F4 file   F5 review",
        Page::Confirm => "Check recipient and files   Y send   N edit",
        Page::Discard => "Y discard    N keep editing",
        Page::Save => "Choose a new file. Existing files are kept.",
        Page::Attach => "Select a file or type an absolute path.",
    }
}

pub(in crate::desktop) fn draw(
    shell: &DesktopShell,
    p: &ThemePalette,
    r: Rect,
    canvas: &mut Canvas<'_>,
) {
    let layout = Layout::new(r);
    let Some(mail) = &shell.mail else {
        text(canvas, layout.bar, "PawPost is locked", p.amber);
        text(
            canvas,
            line(layout.content, 0),
            "Core dump protection is unavailable.",
            p.text,
        );
        text(
            canvas,
            line(layout.content, 1),
            "Close this window and try again.",
            p.muted,
        );
        return;
    };
    let mut end = layout.bar.x;
    for (i, (button, label, _)) in layout.buttons(mail).enumerate() {
        let primary = i == 0 && !mail.busy();
        canvas.fill_rounded_rect(button, 4, if primary { p.accent_dark } else { p.btn_bg });
        if primary {
            canvas.stroke_rect(button, p.accent);
        }
        text(
            canvas,
            Rect::new(button.x + 10, button.y, button.w - 20, button.h),
            label,
            if primary { p.accent_text } else { p.text },
        );
        end = button.x2() + 12;
    }
    let right = Rect::new(end, layout.bar.y, layout.bar.x2() - end, layout.bar.h);
    let context = if let Some((_, request)) = mail.pending() {
        request.label()
    } else if mail.page == Page::Login {
        mail.account.profile.name()
    } else {
        &mail.account.email
    };
    text(canvas, right, context, p.muted);
    if mail.page == Page::Login && layout.content.h >= 422 && layout.content.w >= 654 {
        let field = layout.field(Page::Login, 0);
        let panel = Rect::new(field.x - 148, field.y - 65, field.w + 170, 7 * 41 + 84);
        canvas.fill_rounded_rect(panel, 8, p.win_alt);
        let title = Rect::new(panel.x + 22, panel.y + 10, panel.w - 44, LINE);
        text(canvas, title, "Connect your account", p.text);
        text(
            canvas,
            line(title, 1),
            "Choose a profile or enter your IMAP and SMTP servers.",
            p.muted,
        );
    }
    for i in 0..mail.field_count() {
        field(mail, &layout, i, p, canvas);
    }
    match mail.page {
        Page::Inbox | Page::Read => {
            let (list, pane) = layout.panes(mail.page);
            inbox(mail, list, p, canvas);
            if mail.page == Page::Read {
                reader(mail, &layout, p, canvas);
            } else if let Some(row) = mail.rows.get(mail.selected).filter(|_| !pane.is_empty()) {
                text(canvas, line(pane, 0), &row.subject, p.text);
                text(canvas, line(pane, 1), &row.from, p.cyan);
                text(canvas, line(pane, 2), &row.date, p.muted);
                text(
                    canvas,
                    line(pane, 4),
                    "Press Enter to open this message",
                    p.muted,
                );
            }
        }
        Page::Compose => attachments(mail, layout.attachment(), p, canvas),
        Page::Confirm => reader(mail, &layout, p, canvas),
        Page::Save | Page::Attach => picker(mail, &shell.mail_ui, &layout, p, canvas),
        Page::Discard => {
            text(
                canvas,
                line(layout.content, 1),
                "Discard this draft?",
                p.amber,
            );
            text(
                canvas,
                line(layout.content, 3),
                "Your unsent edits will be lost.",
                p.text,
            );
            text(
                canvas,
                line(layout.content, 5),
                &mail.draft.subject,
                p.muted,
            );
        }
        Page::Login => {}
    }
    canvas.fill_rect(
        Rect::new(r.x + 1, layout.footer.y - 2, r.w - 2, 31),
        p.win_input,
    );
    text(
        canvas,
        layout.footer,
        help(mail),
        if mail.busy() {
            p.cyan
        } else if mail.status.is_empty() {
            p.muted
        } else {
            p.text
        },
    );
}
