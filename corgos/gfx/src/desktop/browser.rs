//! Sniff toolbar and page. Hit testing and rendering share the text grid.
use super::{DesktopShell, ThemePalette, WindowKind, TITLE_BAR_H};
use crate::{
    blit::{Canvas, Rect},
    browser::{Browser, Ink, MAX_URL},
};
use alloc::format;
use corgos_abi::input::{
    InputEvent, KEY_BS, KEY_DOWN, KEY_END, KEY_ENTER, KEY_ESC, KEY_HOME, KEY_LEFT, KEY_PGDN,
    KEY_PGUP, KEY_RIGHT, KEY_TAB, KEY_UP,
};

const TOP: i32 = TITLE_BAR_H + 63;
const LINE: i32 = 19;
const LEFT: i32 = 14;
const FOOTER: i32 = 28;

fn grid(rect: Rect) -> (usize, usize) {
    (
        ((rect.w - LEFT * 2) / 8).max(1) as usize,
        ((rect.h - TOP - FOOTER) / LINE).max(1) as usize,
    )
}

impl DesktopShell {
    pub(super) fn size_browser(&mut self) {
        if let Some(win) = self.windows.iter().find(|w| w.kind == WindowKind::Browser) {
            let (cols, rows) = grid(win.rect);
            self.browser.resize(cols, rows);
        }
    }

    pub(super) fn browser_click(&mut self, rect: Rect, x: i32, y: i32) {
        let (x, y) = (x - rect.x, y - rect.y);
        if (TITLE_BAR_H + 6..TITLE_BAR_H + 32).contains(&y) {
            if self.browser.pending().is_some() {
                self.browser.key(27);
            } else if (10..64).contains(&x) {
                if self.browser.address.is_some() {
                    self.browser.key(27);
                }
                self.browser.key(b'b');
            } else if x >= rect.w - 56 {
                self.browser.key(if self.browser.address.is_some() {
                    b'\n'
                } else if self.browser.url().is_empty() {
                    b'g'
                } else {
                    b'r'
                });
            } else if self.browser.address.is_none() {
                self.browser.key(b'g');
            }
        } else if x >= LEFT && y >= TOP && y < TOP + grid(rect).1 as i32 * LINE {
            self.browser
                .click(((x - LEFT) / 8) as usize, ((y - TOP) / LINE) as usize);
        }
        self.mark_window_dirty(WindowKind::Browser);
    }

    pub(super) fn browser_key(&mut self, ev: InputEvent) {
        let key = match ev.code {
            KEY_ENTER => b'\n',
            KEY_BS => 8,
            KEY_ESC => 27,
            KEY_TAB if self.browser.address.is_none() && ev.shift() => b'p',
            KEY_TAB => b'\t',
            _ if ev.ctrl() && ev.ascii().eq_ignore_ascii_case(&b'l') => {
                if self.browser.pending().is_none() {
                    self.browser.address = Some(self.browser.url().into());
                }
                0
            }
            _ if ev.ctrl() && ev.ascii().eq_ignore_ascii_case(&b'v') => {
                if let Some(input) = &mut self.browser.address {
                    if self.clipboard.mime == super::CLIP_MIME_TEXT
                        && self.clipboard.data.len() <= MAX_URL - input.len()
                    {
                        if let Ok(clip) = core::str::from_utf8(&self.clipboard.data) {
                            if clip.trim().bytes().all(|c| c.is_ascii_graphic()) {
                                input.push_str(clip.trim());
                            }
                        }
                    }
                }
                0
            }
            _ if ev.ctrl() && ev.ascii().eq_ignore_ascii_case(&b'u') => 21,
            _ if self.browser.address.is_some() => ev.ascii(),
            KEY_DOWN => b'j',
            KEY_UP => b'k',
            KEY_LEFT => b'b',
            KEY_RIGHT => b'\n',
            KEY_HOME => b't',
            KEY_END => b'G',
            KEY_PGUP => b'u',
            KEY_PGDN => b' ',
            _ => ev.ascii(),
        };
        if self.browser.key(key) {
            self.close_window(WindowKind::Browser);
        } else {
            self.mark_window_dirty(WindowKind::Browser);
        }
    }
}

pub(super) fn draw(browser: &Browser, pal: &ThemePalette, r: Rect, canvas: &mut Canvas<'_>) {
    let (cols, rows) = grid(r);
    let y = r.y + TITLE_BAR_H + 6;
    let button = if browser.pending().is_some() {
        "Stop"
    } else if browser.address.is_some() || browser.url().is_empty() {
        "Go"
    } else {
        "Load"
    };
    for (x, w, label) in [(r.x + 10, 54, "Back"), (r.x2() - 56, 46, button)] {
        canvas.fill_rounded_rect(Rect::new(x, y, w, 26), 4, pal.btn_bg);
        canvas.draw_text(
            x + (w - label.len() as i32 * 8) / 2,
            y + 5,
            label,
            pal.accent,
        );
    }
    let address = Rect::new(r.x + 70, y, r.w - 132, 26);
    canvas.fill_rounded_rect(address, 4, pal.win_input);
    let width = ((address.w - 12) / 8).max(1) as usize;
    let x = address.x + 6;
    if let Some(input) = &browser.address {
        canvas.stroke_rect(address, pal.accent);
        let start = input.len().saturating_sub(width - 1);
        canvas.draw_text(x, y + 5, &format!("{}_", &input[start..]), pal.text);
    } else {
        let url = browser.pending().unwrap_or_else(|| browser.url());
        if url.is_empty() {
            canvas.draw_text(x, y + 5, "Enter a web address", pal.muted);
        } else {
            canvas.draw_text(x, y + 5, &url[..width.min(url.len())], pal.text);
        }
    }
    let x = r.x + LEFT;
    let (line, total) = browser.position();
    let mode = if browser.mobile() { "Mobile  " } else { "" };
    let counter = format!("{mode}{line}/{total}");
    let title = browser.title();
    let limit = cols.saturating_sub(counter.len() + 2);
    canvas.draw_text(x, y + 34, &title[..title.len().min(limit)], pal.muted);
    canvas.draw_text(
        r.x2() - LEFT - counter.len() as i32 * 8,
        y + 34,
        &counter,
        pal.muted,
    );
    for row in 0..rows {
        let mut left = x;
        let top = r.y + TOP + LINE * row as i32;
        browser.row(row, |s, ink| {
            let width = s.len() as i32 * 8;
            let fg = match ink {
                Ink::Heading => pal.accent,
                Ink::Body => pal.text,
                Ink::Link => {
                    canvas.fill_rect(Rect::new(left, top + 16, width, 1), pal.cyan);
                    pal.cyan
                }
                Ink::Selected => {
                    canvas.fill_rect(Rect::new(left, top - 1, width, 18), pal.accent);
                    pal.win_input
                }
            };
            canvas.draw_text(left, top, s, fg);
            left += width;
        });
    }
    let status = browser.status();
    let color = if browser.error().is_some() {
        pal.red
    } else {
        pal.muted
    };
    canvas.fill_rect(
        Rect::new(r.x + 1, r.y2() - FOOTER, r.w - 2, FOOTER - 1),
        pal.win_input,
    );
    canvas.draw_text(x, r.y2() - 22, &status[..status.len().min(cols)], color);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::desktop::{StartItemKind, START_MENU_ITEMS};
    use corgos_abi::input::{KEY_F1, MOUSE_BTN_LEFT};

    #[test]
    fn compact_menu_fits_and_opens_browser() {
        for height in [360, 480, 720] {
            let mut shell = DesktopShell::new(640, height);
            let menu = shell.start_menu_rect();
            assert!(menu.y2() <= height);
            let index = START_MENU_ITEMS
                .iter()
                .position(|i| i.kind == StartItemKind::OpenBrowser)
                .unwrap();
            let y = menu.y + 6 + shell.start_item_height() * index as i32 + 10;
            shell.handle_input(InputEvent::key(KEY_F1, 0, 0, true), 0);
            shell.handle_input(InputEvent::mouse_move(55, y as i16, MOUSE_BTN_LEFT), 1);
            assert_eq!(shell.focused_window(), Some(WindowKind::Browser));
        }
    }

    #[test]
    fn start_menu_link_click_cancel_and_close() {
        let mut shell = DesktopShell::new(1024, 768);
        shell.handle_input(InputEvent::key(KEY_F1, 0, 0, true), 0);
        shell.start_hover = START_MENU_ITEMS
            .iter()
            .position(|i| i.kind == StartItemKind::OpenBrowser)
            .unwrap();
        shell.handle_input(InputEvent::key(KEY_ENTER, 0, 0, true), 0);
        assert_eq!(shell.focused_window(), Some(WindowKind::Browser));
        let r = shell.windows.last().unwrap().rect;
        let mut y = None;
        for row in 0..grid(r).1 {
            shell.browser.row(row, |_, ink| {
                if ink == Ink::Link && y.is_none() {
                    y = Some(row);
                }
            });
        }
        let row = y.unwrap() as i32;
        shell.handle_input(
            InputEvent::mouse_move(
                (r.x + LEFT) as i16,
                (r.y + TOP + LINE * row) as i16,
                MOUSE_BTN_LEFT,
            ),
            1,
        );
        assert_eq!(shell.browser.pending(), Some("https://example.org/"));
        shell.handle_input(InputEvent::key(KEY_ESC, 0, 0, true), 2);
        assert!(shell.browser.pending().is_none());
        assert_eq!(shell.focused_window(), Some(WindowKind::Browser));
        shell.handle_input(InputEvent::key(KEY_ESC, 0, 0, true), 3);
        assert_ne!(shell.focused_window(), Some(WindowKind::Browser));
    }
}
