//! Snout camera controls. No camera is opened by launching or focusing the window.
use super::{
    render, DesktopAction, DesktopShell, ThemePalette, WindowKind, TITLE_BAR_H, TOP_BAR_H,
};
use crate::{
    blit::{rgb, Canvas, Rect},
    picture::{buffer, Picture},
};
use alloc::{format, string::String, vec::Vec};
use corgos_abi::input::{InputEvent, KEY_ESC};

const LIMIT_MS: u64 = 60_000;
const STALL_MS: u64 = 5_000;

#[derive(Default)]
pub struct Snout {
    preview: Option<Preview>,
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
        self.message = message.into();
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

fn buttons(r: Rect) -> (Rect, Rect) {
    // Keep the indicator below the desktop hotplug notification banner.
    let y = r.y2() - 56;
    (
        Rect::new(r.x + 10, y, 134, 26),
        Rect::new(r.x + 152, y, 126, 26),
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
        let (toggle, save) = buttons(rect);
        if toggle.contains(x, y) {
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
            if self.snout.active() {
                self.snout.stop("");
            } else {
                self.close_window(WindowKind::Snout);
            }
        } else if !ev.ctrl() && !ev.alt() {
            match ev.ascii().to_ascii_lowercase() {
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

pub(super) fn draw(state: &Snout, pal: &ThemePalette, r: Rect, canvas: &mut Canvas<'_>) {
    let (toggle, save) = buttons(r);
    let live = state.active();
    let ready = state.jpeg().is_some();
    let primary = if live { "Stop [Esc]" } else { "Preview [P]" };
    canvas.fill_rounded_rect(toggle, 5, if live { pal.btn_bg } else { pal.accent_dark });
    centered(
        canvas,
        toggle,
        primary,
        if live { pal.text } else { pal.accent_text },
    );
    canvas.fill_rounded_rect(save, 5, if ready { pal.accent_dark } else { pal.win_alt });
    centered(
        canvas,
        save,
        "Save photo [S]",
        if ready { pal.accent_text } else { pal.muted },
    );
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

    let top = r.y + TITLE_BAR_H + 8;
    let area = Rect::new(r.x + 10, top, r.w - 20, toggle.y - top - 8);
    let status;
    let message = if let Some(pic) = state.preview.as_ref().and_then(|p| p.picture.as_ref()) {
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
