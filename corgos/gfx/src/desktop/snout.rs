//! Snout camera controls. No camera is opened by launching or focusing the window.
use super::{
    render, DesktopAction, DesktopShell, ThemePalette, WindowKind, TITLE_BAR_H, TOP_BAR_H,
};
use crate::{
    blit::{rgb, Canvas, Rect},
    picture::{buffer, Picture},
};
use alloc::{format, string::String, vec::Vec};
use corgos_abi::input::{InputEvent, KEY_BS, KEY_ESC};

#[path = "snout_matrix.rs"]
mod matrix;

const LIMIT_MS: u64 = 60_000;
const STALL_MS: u64 = 5_000;

#[derive(Default)]
pub struct Snout {
    preview: Option<Preview>,
    lan_peer: Option<String>,
    matrix: Option<matrix::Form>,
    message: String,
}

struct Preview {
    start_ms: u64,
    last_ms: u64,
    picture: Option<Picture>,
    jpeg: Vec<u8>,
}

impl Drop for Preview {
    fn drop(&mut self) {
        self.jpeg.fill(0);
        core::hint::black_box(&self.jpeg);
        if let Some(pic) = &mut self.picture {
            pic.pixels.fill(0);
            core::hint::black_box(&pic.pixels);
        }
    }
}

impl Snout {
    pub fn active(&self) -> bool {
        self.preview.is_some()
    }

    fn start(&mut self, now_ms: u64) {
        if !self.active() {
            self.message.clear();
            self.preview = Some(Preview {
                start_ms: now_ms,
                last_ms: now_ms,
                picture: None,
                jpeg: Vec::new(),
            });
        }
    }

    pub fn stop(&mut self, message: impl Into<String>) {
        self.preview = None;
        self.lan_peer = None;
        self.matrix = None;
        self.message = message.into();
    }

    fn enter_lan(&mut self) {
        self.stop("");
        self.lan_peer = Some(String::new());
    }

    fn call(&mut self, answer: bool, actions: &mut Vec<DesktopAction>) {
        let Some(peer) = &self.lan_peer else { return };
        // The console client checks the route and subnet just before setup.
        if peer
            .parse::<core::net::SocketAddrV4>()
            .is_ok_and(|addr| addr.port() >= 1024)
        {
            actions.push(DesktopAction::SnoutLan {
                answer,
                peer: peer.clone(),
            });
            self.stop("");
        } else {
            self.message = String::from("Enter the peer IPv4 and a port from 1024 to 65535");
        }
    }

    fn edit_peer(&mut self, ev: InputEvent, actions: &mut Vec<DesktopAction>) {
        let Some(peer) = &mut self.lan_peer else {
            return;
        };
        self.message.clear();
        if ev.code == KEY_BS {
            peer.pop();
            return;
        }
        match ev.ascii().to_ascii_lowercase() {
            b'c' => self.call(false, actions),
            b'a' => self.call(true, actions),
            c @ (b'0'..=b'9' | b'.' | b':') if peer.len() < 21 => peer.push(char::from(c)),
            _ => {}
        }
    }

    pub fn expired(&self, now_ms: u64) -> Option<&'static str> {
        let preview = self.preview.as_ref()?;
        if now_ms.saturating_sub(preview.start_ms) >= LIMIT_MS {
            Some("Preview ended after 60 seconds")
        } else if now_ms.saturating_sub(preview.last_ms) >= STALL_MS {
            Some("Camera timed out waiting for a frame")
        } else {
            None
        }
    }

    /// Only the exact standalone JPEG used to draw the latest frame can be saved.
    pub fn jpeg(&self) -> Option<&[u8]> {
        let preview = self.preview.as_ref()?;
        preview.picture.as_ref()?;
        Some(&preview.jpeg)
    }

    pub fn frame(
        &mut self,
        raw: &mut [u8],
        len: usize,
        width: u32,
        height: u32,
        now_ms: u64,
    ) -> Result<(), &'static str> {
        if let Some(msg) = self.expired(now_ms) {
            return Err(msg);
        }
        let preview = self.preview.as_mut().ok_or("Camera is off")?;
        let (picture, jpeg) = Picture::decode_camera_jpeg(raw, len, width, height)
            .map_err(|_| "Invalid MJPEG frame")?;
        preview.jpeg.fill(0);
        preview.jpeg.clear();
        if preview.jpeg.capacity() < jpeg.len() {
            preview.jpeg = buffer(jpeg.len())?;
        }
        preview.jpeg.extend_from_slice(jpeg);
        if let Some(mut old) = preview.picture.replace(picture) {
            old.pixels.fill(0);
            core::hint::black_box(&old.pixels);
        }
        preview.last_ms = now_ms;
        Ok(())
    }
}

pub(super) fn window_rect(w: i32, h: i32, pad: i32) -> Rect {
    let width = (w - 2 * pad).min(672);
    let height = h.min(584);
    Rect::new(
        (w - width) / 2,
        TOP_BAR_H + pad + (h - height) / 2,
        width,
        height,
    )
}

fn buttons(r: Rect) -> (Rect, Rect, Rect) {
    // Keep the indicator below the desktop hotplug notification banner.
    let y = r.y2() - 56;
    (
        Rect::new(r.x + 10, y, 112, 26),
        Rect::new(r.x + 130, y, 128, 26),
        Rect::new(r.x + 266, y, 90, 26),
    )
}

impl DesktopShell {
    pub(super) fn stop_hidden_preview(&mut self) {
        if self.snout.active()
            && (self.start_menu_open || self.focused_window() != Some(WindowKind::Snout))
        {
            self.snout.stop("Preview stopped when Snout lost focus");
            self.mark_window_dirty(WindowKind::Snout);
        }
    }

    pub(super) fn snout_click(
        &mut self,
        rect: Rect,
        x: i32,
        y: i32,
        now_ms: u64,
        actions: &mut Vec<DesktopAction>,
    ) {
        let (toggle, save, lan) = buttons(rect);
        if self.snout.matrix.is_some() {
            self.snout.matrix_click(rect, x, y, actions);
        } else if self.snout.lan_peer.is_some() {
            if toggle.contains(x, y) {
                self.snout.call(false, actions);
            } else if save.contains(x, y) {
                self.snout.call(true, actions);
            } else if lan.contains(x, y) {
                self.snout.stop("");
            }
        } else if matrix::button(rect).contains(x, y) {
            self.snout.enter_matrix();
        } else if lan.contains(x, y) {
            self.snout.enter_lan();
        } else if toggle.contains(x, y) {
            if self.snout.active() {
                self.snout.stop("");
            } else {
                self.snout.start(now_ms);
            }
        } else if save.contains(x, y) && self.snout.jpeg().is_some() {
            actions.push(DesktopAction::SaveSnout);
        }
    }

    pub(super) fn snout_key(
        &mut self,
        ev: InputEvent,
        now_ms: u64,
        actions: &mut Vec<DesktopAction>,
    ) {
        if ev.code == KEY_ESC {
            if self.snout.active() || self.snout.lan_peer.is_some() || self.snout.matrix.is_some() {
                self.snout.stop("");
            } else {
                self.close_window(WindowKind::Snout);
            }
        } else if ev.ctrl() || ev.alt() {
            return;
        } else if self.snout.matrix.is_some() {
            self.snout.edit_matrix(ev, actions);
        } else if self.snout.lan_peer.is_some() {
            self.snout.edit_peer(ev, actions);
        } else {
            match ev.ascii().to_ascii_lowercase() {
                b'm' => self.snout.enter_matrix(),
                b'l' => self.snout.enter_lan(),
                b'p' => self.snout.start(now_ms),
                b's' if self.snout.jpeg().is_some() => actions.push(DesktopAction::SaveSnout),
                _ => return,
            }
        }
        self.mark_window_dirty(WindowKind::Snout);
    }
}

fn centered(canvas: &mut Canvas<'_>, r: Rect, text: &str, color: u32) {
    canvas.draw_text(
        r.x + (r.w - text.len() as i32 * 8) / 2,
        r.y + (r.h - 16) / 2,
        text,
        color,
    );
}

fn viewfinder(canvas: &mut Canvas<'_>, r: Rect, pal: &ThemePalette, starting: bool) {
    let bg = rgb(16, 24, 36);
    canvas.fill_vgradient(r, rgb(30, 45, 64), bg);
    let edge = rgb(93, 124, 150);
    for x in [r.x + 14, r.x2() - 16] {
        for y in [r.y + 14, r.y2() - 16] {
            let dx = if x > r.x + 14 { -16 } else { 0 };
            let dy = if y > r.y + 14 { -16 } else { 0 };
            canvas.fill_rect(Rect::new(x + dx, y, 18, 2), edge);
            canvas.fill_rect(Rect::new(x, y + dy, 2, 18), edge);
        }
    }
    let x = r.x + r.w / 2;
    let y = r.y + r.h / 2 - 16;
    let fg = rgb(219, 231, 241);
    canvas.fill_rounded_rect(Rect::new(x - 12, y - 24, 24, 12), 4, fg);
    canvas.fill_rounded_rect(Rect::new(x - 32, y - 18, 64, 40), 6, fg);
    canvas.fill_rounded_rect(Rect::new(x - 29, y - 15, 58, 34), 4, bg);
    canvas.fill_rounded_rect(Rect::new(x - 13, y - 11, 26, 26), 13, fg);
    canvas.fill_rounded_rect(Rect::new(x - 10, y - 8, 20, 20), 10, bg);
    canvas.fill_rounded_rect(Rect::new(x - 6, y - 4, 12, 12), 6, pal.accent);
    canvas.fill_rect(
        Rect::new(x + 18, y - 10, 6, 4),
        if starting { pal.red } else { edge },
    );
    let text = if starting {
        "Starting camera..."
    } else {
        "Camera is off"
    };
    centered(canvas, Rect::new(r.x, y + 32, r.w, 16), text, fg);
}

fn lan_form(canvas: &mut Canvas<'_>, area: Rect, pal: &ThemePalette, peer: &str) {
    canvas.fill_rect(area, pal.win_alt);
    let y = area.y + (area.h - 140) / 2;
    let line = |i| Rect::new(area.x, y + i * 22, area.w, 18);
    centered(canvas, line(0), "UNENCRYPTED LAN VIDEO", pal.red);
    centered(
        canvas,
        line(1),
        "Others could see or alter the video.",
        pal.text,
    );
    centered(
        canvas,
        line(2),
        "Use a trusted peer on the same subnet.",
        pal.text,
    );
    centered(
        canvas,
        line(4),
        "Other device's IPv4 address and call port",
        pal.text,
    );
    let field = Rect::new(area.x + (area.w - 246) / 2, y + 112, 246, 28);
    canvas.fill_rounded_rect(field, 4, pal.win_input);
    canvas.stroke_rect(field, pal.accent);
    if peer.is_empty() {
        centered(canvas, field, "e.g. 192.168.1.42:4433", pal.muted);
    } else {
        centered(canvas, field, &format!("{peer}_"), pal.text);
    }
}

pub(super) fn draw(state: &Snout, pal: &ThemePalette, r: Rect, canvas: &mut Canvas<'_>) {
    let (toggle, save, lan) = buttons(r);
    let live = state.active();
    let ready = state.jpeg().is_some();
    let labels = if let Some(form) = &state.matrix {
        [form.submit_label(), "Back [Esc]", "Next [F5]", "Mode [F6]"]
    } else if state.lan_peer.is_some() {
        ["Call [C]", "Answer [A]", "Back [Esc]", ""]
    } else {
        [
            if live { "Stop [Esc]" } else { "Preview [P]" },
            "Save photo [S]",
            "LAN [L]",
            "Matrix [M]",
        ]
    };
    for (button, text, primary, enabled) in [
        (toggle, labels[0], !live, true),
        (
            save,
            labels[1],
            ready,
            ready || state.lan_peer.is_some() || state.matrix.is_some(),
        ),
        (lan, labels[2], false, true),
        (matrix::button(r), labels[3], false, true),
    ] {
        if text.is_empty() {
            continue;
        }
        let (bg, fg) = if primary {
            (pal.accent_dark, pal.accent_text)
        } else if enabled {
            (pal.btn_bg, pal.text)
        } else {
            (pal.win_alt, pal.muted)
        };
        canvas.fill_rounded_rect(button, 5, bg);
        centered(canvas, button, text, fg);
    }
    let dot = Rect::new(r.x2() - 92, toggle.y + 8, 10, 10);
    canvas.fill_rounded_rect(dot, 5, if live { pal.red } else { pal.muted });
    let label = if let Some(p) = &state.preview {
        let left = LIMIT_MS.saturating_sub(p.last_ms.saturating_sub(p.start_ms));
        format!("ON {:2}s", left.div_ceil(1000))
    } else {
        String::from("OFF")
    };
    canvas.draw_text(
        dot.x + 16,
        toggle.y + 5,
        &label,
        if live { pal.red } else { pal.muted },
    );

    let area = matrix::area(r);
    let status;
    let message = if let Some(form) = &state.matrix {
        matrix::draw(canvas, area, pal, form);
        if state.message.is_empty() {
            "Tab switches fields. Confirm the call on the console."
        } else {
            state.message.as_str()
        }
    } else if let Some(peer) = &state.lan_peer {
        lan_form(canvas, area, pal, peer);
        if state.message.is_empty() {
            "Continue on the console. Both people must confirm."
        } else {
            state.message.as_str()
        }
    } else if let Some(pic) = state.preview.as_ref().and_then(|p| p.picture.as_ref()) {
        canvas.fill_rect(area, rgb(9, 14, 21));
        render::paint_picture(pic, area, canvas);
        status = format!(
            "{} x {}   Save to Home and stop preview",
            pic.width, pic.height
        );
        status.as_str()
    } else {
        viewfinder(canvas, area, pal, live);
        if live {
            "Waiting for the first frame"
        } else if state.message.is_empty() {
            "Local MJPEG preview for up to 60 seconds"
        } else {
            state.message.as_str()
        }
    };
    canvas.draw_text(
        area.x,
        toggle.y2() + 6,
        render::trim_str(message, ((area.w - 10) / 8) as usize),
        pal.text,
    );
}

#[cfg(test)]
#[path = "snout_test.rs"]
mod tests;
