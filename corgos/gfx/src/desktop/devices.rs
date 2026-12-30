//! Passive Bluetooth inventory within Connected Devices. USB enumeration
//! does not imply that a controller is initialized, paired or connected.
use super::{DesktopShell, ThemePalette, WindowKind, TITLE_BAR_H, TOP_BAR_H};
use crate::blit::{Canvas, Rect};
use alloc::{format, string::String};
use corgos_abi::input::{
    KEY_DOWN, KEY_END, KEY_ESC, KEY_HOME, KEY_LEFT, KEY_PGDN, KEY_PGUP, KEY_RIGHT, KEY_TAB, KEY_UP,
};

pub(super) const TAB_H: i32 = 36;
const FOOT_H: i32 = 24;
const GAP: i32 = 8;

pub(super) fn window_rect(width: i32, available: i32, pad: i32) -> Rect {
    let w = 460.min(width - 2 * pad);
    let h = 340.min(available);
    Rect::new(
        width - w - pad,
        TOP_BAR_H + pad + 24.min(available - h),
        w,
        h,
    )
}

fn tabs(r: Rect) -> [Rect; 2] {
    let y = r.y + TITLE_BAR_H;
    [
        Rect::new(r.x + 10, y, 88, TAB_H),
        Rect::new(r.x + 102, y, 132, TAB_H),
    ]
}

fn row_pitch(r: Rect) -> i32 {
    if r.w < 412 {
        88
    } else {
        76
    }
}

fn capacity(r: Rect) -> usize {
    ((r.h - TITLE_BAR_H - TAB_H - FOOT_H - GAP) / row_pitch(r)).max(0) as usize
}

#[derive(Debug, Eq, PartialEq)]
struct Controller<'a> {
    bus: u8,
    number: u8,
    ids: &'a str,
    speed: &'a str,
    model: &'a str,
    port: &'a str,
}

fn controller(line: &str) -> Option<Controller<'_>> {
    // Match lsbth. The last field can contain spaces and even the word
    // "Bluetooth" on unrelated devices. Only the class column counts.
    let mut fields = line.trim().splitn(6, ' ');
    let bus = fields.next()?.parse::<u8>().ok()?;
    let number = fields.next()?.parse::<u8>().ok()?;
    let ids = fields.next()?;
    let speed = fields.next()?;
    if fields.next()? != "Bluetooth" || bus == 0 || number == 0 || speed.is_empty() {
        return None;
    }
    let (vid, pid) = ids.split_once(':')?;
    if ![vid, pid]
        .iter()
        .all(|s| s.len() == 4 && s.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return None;
    }
    let description = fields.next()?.trim();
    let (model, port) = description
        .strip_suffix(']')
        .and_then(|s| s.rsplit_once(" [port "))
        .filter(|(_, route)| {
            route
                .split('.')
                .all(|n| n.parse::<u8>().is_ok_and(|v| v > 0))
        })
        .unwrap_or((description, "-"));
    Some(Controller {
        bus,
        number,
        ids,
        speed,
        model: model.trim(),
        port,
    })
}

impl DesktopShell {
    /// Open the existing inventory window directly on its Bluetooth tab.
    pub fn open_bluetooth(&mut self) {
        self.bluetooth_offset = Some(0);
        self.focus_or_open(WindowKind::Devices);
    }

    /// The Bluetooth tab can stay open behind another application.
    pub fn bluetooth_tab_open(&self) -> bool {
        self.bluetooth_offset.is_some()
            && self
                .windows
                .iter()
                .any(|w| w.open && w.kind == WindowKind::Devices)
    }

    fn controllers(&self) -> impl Iterator<Item = Controller<'_>> {
        self.metrics
            .usb_devices
            .iter()
            .filter_map(|s| controller(s))
    }

    fn bluetooth_limits(&self) -> (usize, usize) {
        let rows = self
            .windows
            .iter()
            .find(|w| w.kind == WindowKind::Devices)
            .map_or(0, |w| capacity(w.rect));
        (rows, self.controllers().count().saturating_sub(rows))
    }

    pub(super) fn clamp_bluetooth(&mut self) {
        if let Some(offset) = self.bluetooth_offset {
            self.bluetooth_offset = Some(offset.min(self.bluetooth_limits().1));
        }
    }

    pub(super) fn devices_click(&mut self, r: Rect, x: i32, y: i32) {
        let [overview, bluetooth] = tabs(r);
        if overview.contains(x, y) {
            self.devices_key(KEY_LEFT);
        } else if bluetooth.contains(x, y) {
            self.devices_key(KEY_RIGHT);
        }
    }

    pub(super) fn devices_key(&mut self, key: u16) {
        let old = self.bluetooth_offset;
        self.bluetooth_offset = match key {
            KEY_ESC => return self.close_window(WindowKind::Devices),
            KEY_TAB => old.is_none().then_some(0),
            KEY_LEFT => None,
            KEY_RIGHT => Some(old.unwrap_or(0)),
            _ => {
                let Some(offset) = old else { return };
                let (rows, last) = self.bluetooth_limits();
                let first = offset.min(last);
                Some(match key {
                    KEY_UP => first.saturating_sub(1),
                    KEY_DOWN => (first + 1).min(last),
                    KEY_PGUP => first.saturating_sub(rows),
                    KEY_PGDN => (first + rows).min(last),
                    KEY_HOME => 0,
                    KEY_END => last,
                    _ => return,
                })
            }
        };
        if old != self.bluetooth_offset {
            self.mark_window_dirty(WindowKind::Devices);
        }
    }
}

fn glyph(canvas: &mut Canvas<'_>, x: i32, y: i32, color: u32) {
    canvas.fill_rect(Rect::new(x, y - 9, 2, 20), color);
    for side in [1, -1] {
        for i in 0..=5 {
            canvas.fill_rect(Rect::new(x + i, y + side * (9 - i), 2, 2), color);
            canvas.fill_rect(Rect::new(x + i, y + side * i, 2, 2), color);
            canvas.fill_rect(Rect::new(x - i, y + side * i, 2, 2), color);
        }
    }
}

pub(super) fn draw_tabs(shell: &DesktopShell, p: &ThemePalette, r: Rect, c: &mut Canvas<'_>) {
    let [left, right] = tabs(r);
    let active = shell.bluetooth_offset.is_some();
    c.fill_rect(Rect::new(r.x + 1, left.y, r.w - 2, TAB_H), p.win_alt);
    c.fill_rect(Rect::new(r.x + 1, left.y2() - 1, r.w - 2, 1), p.win_border);
    let selected = if active { right } else { left };
    c.fill_rect(
        Rect::new(selected.x, selected.y2() - 3, selected.w, 3),
        p.accent,
    );
    c.draw_text(
        left.x + 16,
        left.y + 9,
        "Devices",
        if active { p.muted } else { p.text },
    );
    glyph(c, right.x + 18, right.y + 16, p.cyan);
    c.draw_text(
        right.x + 34,
        right.y + 9,
        "Bluetooth",
        if active { p.text } else { p.muted },
    );
    if r.w >= 380 {
        c.draw_text(r.x2() - 116, left.y + 9, "Tab to switch", p.muted);
    }
}

// Canvas text is byte-oriented. Keep each Unicode character to one cell
// and elide long descriptor strings before drawing the next column.
fn fit(text: &str, width: i32) -> String {
    let cols = (width.max(0) / 8) as usize;
    let mut chars = text.chars();
    let mut line: String = chars
        .by_ref()
        .take(cols)
        .map(|ch| {
            if ch.is_ascii_graphic() || ch == ' ' {
                ch
            } else {
                '?'
            }
        })
        .collect();
    if chars.next().is_some() && cols >= 3 {
        line.truncate(cols - 3);
        line.push_str("...");
    }
    line
}

fn draw_controller(c: &mut Canvas<'_>, p: &ThemePalette, row: Rect, d: Controller<'_>) {
    c.fill_rounded_rect(row, 5, p.win_alt);
    let cy = row.y + row.h / 2;
    c.draw_text_small(row.x + 10, cy - 14, "DEVICE", p.muted);
    c.draw_text(row.x + 22, cy, &format!("{:03}", d.number), p.text);
    c.fill_rect(
        Rect::new(row.x + 67, row.y + 10, 1, row.h - 20),
        p.win_border,
    );

    let x = row.x + 80;
    let end = row.x2() - 12;
    let compact = row.h == 80;
    let model = fit(d.model, end - x - if compact { 0 } else { 92 });
    let route = format!("Bus {}  Port {}", d.bus, d.port);
    let speed = match d.speed.strip_suffix('M') {
        Some(rate) => fit(&format!("{rate} Mb/s"), 80),
        None => fit(d.speed, 80),
    };
    let speed_x = end - speed.len() as i32 * 8;
    c.draw_text(x, row.y + 10, &model, p.text);
    if compact {
        c.draw_text(x, row.y + 32, d.ids, p.cyan);
        c.draw_text(speed_x, row.y + 32, &speed, p.text);
        c.draw_text(x, row.y + 54, &fit(&route, end - x), p.text);
    } else {
        c.draw_text(end - 72, row.y + 10, d.ids, p.cyan);
        c.draw_text(x, row.y + 40, &fit(&route, speed_x - x - 12), p.text);
        c.draw_text(speed_x, row.y + 40, &speed, p.text);
    }
}

pub(super) fn draw_bluetooth(
    shell: &DesktopShell,
    p: &ThemePalette,
    r: Rect,
    c: &mut Canvas<'_>,
    offset: usize,
) {
    let top = r.y + TITLE_BAR_H + TAB_H;
    let bottom = r.y2() - FOOT_H;
    let count = shell.controllers().count();
    let rows = capacity(r);
    let first = offset.min(count.saturating_sub(rows));
    let pitch = row_pitch(r);
    if count == 0 {
        let mid = (top + bottom) / 2;
        glyph(c, r.x + r.w / 2, mid - 25, p.cyan);
        for (y, text, color) in [
            (mid - 4, "No Bluetooth controllers", p.text),
            (mid + 18, "Connect a USB Bluetooth adapter.", p.muted),
        ] {
            c.draw_text(r.x + (r.w - 8 * text.len() as i32) / 2, y, text, color);
        }
    }
    for (i, d) in shell.controllers().skip(first).take(rows).enumerate() {
        let row = Rect::new(
            r.x + 12,
            top + GAP + i as i32 * pitch,
            r.w - 24,
            pitch - GAP,
        );
        draw_controller(c, p, row, d);
    }
    if count > rows && rows > 0 {
        let track = rows as i32 * pitch - GAP;
        let thumb = (track * rows as i32 / count as i32).max(8);
        let y = top + GAP + (track - thumb) * first as i32 / (count - rows) as i32;
        c.fill_rounded_rect(Rect::new(r.x2() - 8, y, 3, thumb), 2, p.accent);
    }
    c.fill_rect(Rect::new(r.x + 1, bottom, r.w - 2, FOOT_H - 1), p.win_alt);
    let status = if count > rows {
        format!("{}-{} of {count}  Up/Down", first + 1, first + rows)
    } else if count == 1 {
        String::from("1 controller")
    } else {
        format!("{count} controllers")
    };
    c.draw_text(r.x + 12, bottom + 3, &fit(&status, r.w - 124), p.text);
    c.draw_text(r.x2() - 94, bottom + 3, "Read-only", p.muted);
}

#[cfg(test)]
mod tests;
