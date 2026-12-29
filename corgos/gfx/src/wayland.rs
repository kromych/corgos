//! Wayland-inspired microkernel display protocol and multi-surface compositor
//! (`#![forbid(unsafe_code)]`).
//!
//! Protocol mapping onto CorgOS capability IPC (`CAP_GFX_ENDPOINT = 7`):
//! - `wl_output` / `wl_display`: `WL_OP_GET_DISPLAY_INFO`, `WL_OP_QUERY_STATUS`
//! - `wl_shm` + `wl_surface`: `WL_OP_CREATE_SURFACE` (attaches Frame cap),
//!   `WL_OP_COMMIT_SURFACE` (atomic damage + composite), `WL_OP_DESTROY_SURFACE`
//! - `xdg_toplevel`: `WL_OP_SET_SURFACE_POS` (move/raise)
//! - `wl_seat`: `WL_OP_REGISTER_WAKE` (Notification cap), `WL_OP_POLL_EVENT`
//! - `wl_data_device`: `WL_OP_SET_CLIPBOARD`, `WL_OP_GET_CLIPBOARD`

#![forbid(unsafe_code)]

use alloc::collections::VecDeque;
use alloc::vec;
use alloc::vec::Vec;
use corgos_abi::input::{InputEvent, INPUT_MOUSE_MOVE};

use crate::blit::{
    blend_over, draw_cursor_sw, Canvas, DamageTracker, DisplayGeometry, Rect, CURSOR_SW_H,
    CURSOR_SW_W,
};

/// IPC opcodes served by `gfxd` on `CAP_GFX_ENDPOINT`.
pub const WL_OP_GET_DISPLAY_INFO: u64 = 1;
pub const WL_OP_CREATE_SURFACE: u64 = 2;
pub const WL_OP_COMMIT_SURFACE: u64 = 3;
pub const WL_OP_DESTROY_SURFACE: u64 = 4;
pub const WL_OP_SET_SURFACE_POS: u64 = 5;
pub const WL_OP_POLL_EVENT: u64 = 6;
pub const WL_OP_REGISTER_WAKE: u64 = 7;
pub const WL_OP_SET_CLIPBOARD: u64 = 8;
pub const WL_OP_GET_CLIPBOARD: u64 = 9;
pub const WL_OP_QUERY_STATUS: u64 = 10;
pub const WL_OP_CAPTURE_SCREENSHOT: u64 = 11;
pub const WL_OP_DISPLAY_CTRL: u64 = 12;
pub const WL_OP_CLIENT_EXIT: u64 = 13;
/// Only posixd can authorize a PID-badged endpoint to control the seat.
pub const WL_OP_CLIENT_ENTER: u64 = 14;

// posixd sets the immutable endpoint badge. Keep privilege out of caller-controlled
// request words and distinguish queued requests across a credential change.
const DISPLAY_ADMIN: u64 = 1 << 32;

pub fn display_client_badge(pid: u32, admin: bool) -> u64 {
    u64::from(pid) | if admin { DISPLAY_ADMIN } else { 0 }
}

pub fn display_request_allowed(owner: u64, badge: u64, op: u64) -> bool {
    if badge == 0 {
        return true; // Unbadged service endpoints, including posixd and vfsd.
    }
    if badge != owner || badge as u32 == 0 {
        return false;
    }
    match op {
        WL_OP_GET_DISPLAY_INFO | WL_OP_CREATE_SURFACE | WL_OP_COMMIT_SURFACE
        | WL_OP_DESTROY_SURFACE | WL_OP_SET_SURFACE_POS | WL_OP_POLL_EVENT
        | WL_OP_REGISTER_WAKE | WL_OP_SET_CLIPBOARD | WL_OP_GET_CLIPBOARD => true,
        WL_OP_QUERY_STATUS | WL_OP_CAPTURE_SCREENSHOT | WL_OP_DISPLAY_CTRL => {
            badge & DISPLAY_ADMIN != 0
        }
        _ => false, // Clients can never acquire or release the seat themselves.
    }
}

/// Sub-commands for `WL_OP_DISPLAY_CTRL`.
pub const WL_DISP_AUTO: u64 = 0;
pub const WL_DISP_INTERNAL: u64 = 1;
pub const WL_DISP_EXTERNAL: u64 = 2;
pub const WL_DISP_STATUS_TEXT: u64 = 3;
pub const WL_DISP_TOGGLE: u64 = 4;
/// Set desktop UI scale (`words[1]` = `0` for auto, or `1..=4` explicit scale factor).
pub const WL_DISP_SET_SCALE: u64 = 5;

/// Screenshot capture source modes for `WL_OP_CAPTURE_SCREENSHOT`.
pub const WL_CAPTURE_COMPOSITOR: u64 = 0;
pub const WL_CAPTURE_VRAM_LOGICAL: u64 = 1;
pub const WL_CAPTURE_VRAM_RAW: u64 = 2;

pub const WL_SURFACE_FLAG_OPAQUE: u32 = 1 << 0;
pub const WL_SURFACE_FLAG_RAISE: u32 = 1 << 1;

pub const WL_HW_FLAG_INTEL_GEN9: u32 = 1 << 0;
pub const WL_HW_FLAG_HW_CURSOR: u32 = 1 << 1;
pub const WL_HW_FLAG_VBLANK_IRQ: u32 = 1 << 2;
pub const WL_HW_FLAG_EXTERNAL_ACTIVE: u32 = 1 << 3;
pub const WL_HW_FLAG_EXT_HDMI: u32 = 1 << 4;
pub const WL_HW_FLAG_EXT_DP: u32 = 1 << 5;

pub const CLIP_MIME_NONE: u32 = 0;
pub const CLIP_MIME_TEXT: u32 = 1;
pub const CLIP_MIME_FILE_COPY: u32 = 2;
pub const CLIP_MIME_FILE_CUT: u32 = 3;

pub const MAX_SURFACES: usize = 8;
pub const MAX_CLIPBOARD_BYTES: usize = 4096;
pub const MAX_SEAT_EVENTS: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WlDisplayInfo {
    pub logical_w: u32,
    pub logical_h: u32,
    pub phys_w: u32,
    pub phys_h: u32,
    pub scale: u32,
    pub rotation: u32,
    pub hw_flags: u32,
    pub pci_device_id: u16,
}

impl WlDisplayInfo {
    pub const fn pack_words(self) -> [u64; 4] {
        let w0 = (self.logical_w as u64) | ((self.logical_h as u64) << 32);
        let w1 = (self.phys_w as u64) | ((self.phys_h as u64) << 32);
        let w2 = (self.scale as u64)
            | ((self.rotation as u64) << 8)
            | ((self.hw_flags as u64) << 16)
            | ((self.pci_device_id as u64) << 32);
        [w0, w1, w2, 0]
    }

    /// The first word carries either packed dimensions or a negative IPC error.
    pub fn from_reply(words: [u64; 4]) -> Option<Self> {
        if (words[0] as i64) < 0 {
            return None;
        }
        let info = Self::unpack_words(words);
        let dimensions = [info.logical_w, info.logical_h, info.phys_w, info.phys_h];
        (dimensions.into_iter().all(|n| (1..=u16::MAX as u32).contains(&n))
            && (1..=4).contains(&info.scale))
            .then_some(info)
    }

    pub const fn unpack_words(w: [u64; 4]) -> Self {
        Self {
            logical_w: (w[0] & 0xFFFF_FFFF) as u32,
            logical_h: (w[0] >> 32) as u32,
            phys_w: (w[1] & 0xFFFF_FFFF) as u32,
            phys_h: (w[1] >> 32) as u32,
            scale: (w[2] & 0xFF) as u32,
            rotation: ((w[2] >> 8) & 0xFF) as u32,
            hw_flags: ((w[2] >> 16) & 0xFFFF) as u32,
            pci_device_id: ((w[2] >> 32) & 0xFFFF) as u16,
        }
    }
}

/// Global `wl_data_device` clipboard state shared across all Wayland clients.
#[derive(Debug, Clone, Default)]
pub struct ClipboardState {
    pub mime: u32,
    pub seq: u32,
    pub data: Vec<u8>,
}

impl ClipboardState {
    pub fn set(&mut self, mime: u32, payload: &[u8]) -> u32 {
        let len = payload.len().min(MAX_CLIPBOARD_BYTES);
        self.mime = mime;
        self.data.clear();
        self.data.extend_from_slice(&payload[..len]);
        self.seq = self.seq.wrapping_add(1);
        self.seq
    }

    pub fn clear(&mut self) {
        self.mime = CLIP_MIME_NONE;
        self.data.clear();
        self.seq = self.seq.wrapping_add(1);
    }
}

#[derive(Debug, Clone)]
pub struct SurfaceMeta {
    pub id: u32,
    pub x: i32,
    pub y: i32,
    pub w: u32,
    pub h: u32,
    pub opaque: bool,
    pub committed: bool,
}

impl SurfaceMeta {
    #[inline]
    pub const fn rect(&self) -> Rect {
        Rect::new(self.x, self.y, self.w as i32, self.h as i32)
    }
}

/// Hardware-independent Wayland compositor maintaining wallpaper, backbuffer, surface z-order,
/// pointer state, software cursor fallback, `wl_seat` queue, and `wl_data_device` clipboard.
pub struct Compositor {
    pub geom: DisplayGeometry,
    pub wallpaper: Vec<u32>,
    pub backbuffer: Vec<u32>,
    pub surfaces: Vec<SurfaceMeta>,
    pub focused_surface: Option<u32>,
    pub next_surface_id: u32,
    pub cursor_x: i32,
    pub cursor_y: i32,
    pub cursor_buttons: u8,
    pub hw_cursor: bool,
    pub damage: DamageTracker,
    pub seat_events: VecDeque<InputEvent>,
    pub clipboard: ClipboardState,
    pub frames_composited: u64,
    prev_sw_cursor: Option<(i32, i32)>,
}

impl Compositor {
    pub fn new(geom: DisplayGeometry, hw_cursor: bool) -> Self {
        let pixels = (geom.logical_w as usize).saturating_mul(geom.logical_h as usize);
        let mut wallpaper = vec![0u32; pixels];
        {
            let mut canvas = Canvas::new(&mut wallpaper, geom.logical_w as usize, geom.logical_h as usize);
            canvas.draw_corgi_wallpaper();
        }
        let backbuffer = wallpaper.clone();
        let mut damage = DamageTracker::new();
        damage.mark_all(geom.logical_bounds());
        Self {
            geom,
            wallpaper,
            backbuffer,
            surfaces: Vec::new(),
            focused_surface: None,
            next_surface_id: 1,
            cursor_x: (geom.logical_w / 2) as i32,
            cursor_y: (geom.logical_h / 2) as i32,
            cursor_buttons: 0,
            hw_cursor,
            damage,
            seat_events: VecDeque::new(),
            clipboard: ClipboardState::default(),
            frames_composited: 0,
            prev_sw_cursor: None,
        }
    }

    pub fn active_surface_count(&self) -> usize {
        self.surfaces.len()
    }

    /// Resize compositor backbuffer and wallpaper when switching display outputs.
    pub fn resize(&mut self, geom: DisplayGeometry, hw_cursor: bool) {
        self.geom = geom;
        self.hw_cursor = hw_cursor;
        // Release old buffers before allocating new ones so peak RAM does not temporarily double.
        self.wallpaper = Vec::new();
        self.backbuffer = Vec::new();
        let pixels = (geom.logical_w as usize).saturating_mul(geom.logical_h as usize);
        self.wallpaper = vec![0u32; pixels];
        {
            let mut canvas =
                Canvas::new(&mut self.wallpaper, geom.logical_w as usize, geom.logical_h as usize);
            canvas.draw_corgi_wallpaper();
        }
        self.backbuffer = self.wallpaper.clone();
        self.cursor_x = (geom.logical_w / 2) as i32;
        self.cursor_y = (geom.logical_h / 2) as i32;
        self.prev_sw_cursor = None;
        self.damage.mark_all(geom.logical_bounds());
    }

    pub fn create_surface(&mut self, x: i32, y: i32, w: u32, h: u32, flags: u32) -> Option<u32> {
        if self.surfaces.len() >= MAX_SURFACES || w == 0 || h == 0 {
            return None;
        }
        let id = self.next_surface_id;
        self.next_surface_id = self.next_surface_id.wrapping_add(1).max(1);
        self.surfaces.push(SurfaceMeta {
            id,
            x,
            y,
            w,
            h,
            opaque: (flags & WL_SURFACE_FLAG_OPAQUE) != 0,
            committed: false,
        });
        self.focused_surface = Some(id);
        Some(id)
    }

    pub fn destroy_surface(&mut self, id: u32) -> bool {
        if let Some(pos) = self.surfaces.iter().position(|s| s.id == id) {
            let old = self.surfaces.remove(pos);
            self.damage.mark(old.rect(), self.geom.logical_bounds());
            if self.focused_surface == Some(id) {
                self.focused_surface = self.surfaces.last().map(|s| s.id);
            }
            true
        } else {
            false
        }
    }

    pub fn set_surface_pos(&mut self, id: u32, x: i32, y: i32, raise: bool) -> bool {
        let Some(pos) = self.surfaces.iter().position(|s| s.id == id) else {
            return false;
        };
        let old_rect = self.surfaces[pos].rect();
        self.surfaces[pos].x = x;
        self.surfaces[pos].y = y;
        let new_rect = self.surfaces[pos].rect();
        if raise && pos + 1 < self.surfaces.len() {
            let s = self.surfaces.remove(pos);
            self.surfaces.push(s);
            self.focused_surface = Some(id);
        }
        self.damage.mark(old_rect, self.geom.logical_bounds());
        self.damage.mark(new_rect, self.geom.logical_bounds());
        true
    }

    pub fn mark_surface_commit(&mut self, id: u32, local_damage: Rect) -> bool {
        let Some(s) = self.surfaces.iter_mut().find(|s| s.id == id) else {
            return false;
        };
        s.committed = true;
        let surf_bounds = Rect::new(0, 0, s.w as i32, s.h as i32);
        let eff = if local_damage.is_empty() {
            surf_bounds
        } else {
            local_damage.intersect(surf_bounds)
        };
        let global = Rect::new(s.x + eff.x, s.y + eff.y, eff.w, eff.h);
        self.damage.mark(global, self.geom.logical_bounds());
        true
    }

    /// Handle a raw hardware input event, updating pointer coordinates, focus-on-click,
    /// cursor damage (for software cursor fallback), and queuing the event for `wl_seat`.
    /// Returns `true` if the cursor moved (so callers can update the Intel HW cursor plane).
    pub fn push_input(&mut self, mut ev: InputEvent) -> bool {
        let mut cursor_moved = false;
        if ev.kind == INPUT_MOUSE_MOVE {
            let old_x = self.cursor_x;
            let old_y = self.cursor_y;
            let max_x = (self.geom.logical_w as i32).saturating_sub(1);
            let max_y = (self.geom.logical_h as i32).saturating_sub(1);
            self.cursor_x = (self.cursor_x + ev.dx as i32).clamp(0, max_x);
            self.cursor_y = (self.cursor_y + ev.dy as i32).clamp(0, max_y);
            let newly_pressed = (ev.flags & !self.cursor_buttons) != 0;
            self.cursor_buttons = ev.flags;
            cursor_moved = self.cursor_x != old_x || self.cursor_y != old_y;

            if newly_pressed {
                // Click raises and focuses topmost surface under pointer.
                if let Some(pos) = self
                    .surfaces
                    .iter()
                    .rposition(|s| s.committed && s.rect().contains(self.cursor_x, self.cursor_y))
                {
                    let id = self.surfaces[pos].id;
                    self.focused_surface = Some(id);
                    if pos + 1 < self.surfaces.len() {
                        let s = self.surfaces.remove(pos);
                        self.damage.mark(s.rect(), self.geom.logical_bounds());
                        self.surfaces.push(s);
                    }
                }
            }

            if !self.hw_cursor && cursor_moved {
                let bounds = self.geom.logical_bounds();
                self.damage
                    .mark(Rect::new(old_x, old_y, CURSOR_SW_W, CURSOR_SW_H), bounds);
                self.damage.mark(
                    Rect::new(self.cursor_x, self.cursor_y, CURSOR_SW_W, CURSOR_SW_H),
                    bounds,
                );
            }
            // Deliver absolute logical cursor coordinates to clients inside dx/dy so
            // pointer position stays synchronized even if intermediate moves coalesce.
            ev.dx = self.cursor_x as i16;
            ev.dy = self.cursor_y as i16;
            // Coalesce consecutive pure-motion events (same button state) to prevent lag.
            if let Some(last) = self.seat_events.back_mut() {
                // The server tags queued events by input source until delivery.
                // A revoked wireless packet must never absorb a physical click.
                if last.kind == INPUT_MOUSE_MOVE && last.flags == ev.flags && last._pad == ev._pad {
                    last.dx = ev.dx;
                    last.dy = ev.dy;
                    return cursor_moved;
                }
            }
        }
        if self.seat_events.len() >= MAX_SEAT_EVENTS {
            self.seat_events.pop_front();
        }
        self.seat_events.push_back(ev);
        cursor_moved
    }

    /// POLL_EVENT and REGISTER_WAKE carry the surface ID in word 0 (zero for legacy clients).
    pub fn accepts_seat_request(&self, id: u32) -> bool {
        id == 0 || self.surfaces.iter().any(|s| s.id == id)
    }

    pub fn pop_seat_event(&mut self) -> Option<InputEvent> {
        self.seat_events.pop_front()
    }

    /// Composite all committed surfaces intersecting the accumulated damage rectangle into
    /// `self.backbuffer`, returning the logical `Rect` to blit to physical VRAM.
    pub fn composite<'a, F>(&mut self, mut surface_pixels: F) -> Rect
    where
        F: FnMut(u32) -> Option<&'a [u32]>,
    {
        let bounds = self.geom.logical_bounds();
        if !self.hw_cursor {
            if let Some((ox, oy)) = self.prev_sw_cursor {
                if ox != self.cursor_x || oy != self.cursor_y {
                    self.damage.mark(Rect::new(ox, oy, CURSOR_SW_W, CURSOR_SW_H), bounds);
                    self.damage.mark(
                        Rect::new(self.cursor_x, self.cursor_y, CURSOR_SW_W, CURSOR_SW_H),
                        bounds,
                    );
                }
            }
        }
        let dirty = self.damage.take();
        if dirty.is_empty() {
            return dirty;
        }

        let lw = self.geom.logical_w as usize;
        let x0 = dirty.x as usize;
        let x1 = dirty.x2() as usize;

        // Fast check: if a single opaque committed surface covers `dirty`, skip wallpaper restore.
        let covered_by_opaque = self
            .surfaces
            .iter()
            .any(|s| s.committed && s.opaque && s.rect().intersect(dirty) == dirty);

        if !covered_by_opaque {
            for y in dirty.y..dirty.y2() {
                let row = (y as usize) * lw;
                self.backbuffer[row + x0..row + x1]
                    .copy_from_slice(&self.wallpaper[row + x0..row + x1]);
            }
        }

        for s in &self.surfaces {
            if !s.committed {
                continue;
            }
            let hit = s.rect().intersect(dirty);
            if hit.is_empty() {
                continue;
            }
            let Some(src) = surface_pixels(s.id) else {
                continue;
            };
            let sw = s.w as usize;
            let sh = s.h as usize;
            if src.len() < sw * sh {
                continue;
            }
            let copy_w = (hit.x2() - hit.x) as usize;
            for gy in hit.y..hit.y2() {
                let ly = (gy - s.y) as usize;
                let lx = (hit.x - s.x) as usize;
                let d_off = (gy as usize) * lw + (hit.x as usize);
                let s_off = ly * sw + lx;
                if s.opaque {
                    self.backbuffer[d_off..d_off + copy_w]
                        .copy_from_slice(&src[s_off..s_off + copy_w]);
                } else {
                    for i in 0..copy_w {
                        self.backbuffer[d_off + i] =
                            blend_over(self.backbuffer[d_off + i], src[s_off + i]);
                    }
                }
            }
        }

        if !self.hw_cursor {
            let mut canvas = Canvas::new(
                &mut self.backbuffer,
                self.geom.logical_w as usize,
                self.geom.logical_h as usize,
            );
            draw_cursor_sw(&mut canvas, self.cursor_x, self.cursor_y);
            self.prev_sw_cursor = Some((self.cursor_x, self.cursor_y));
        }

        self.frames_composited = self.frames_composited.wrapping_add(1);
        dirty
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blit::{rgb, rgba, PixelOrder, Rotation};
    use corgos_abi::input::MOUSE_BTN_LEFT;

    #[test]
    fn desktop_badge_allows_only_the_current_sessions_surfaces_input_and_clipboard() {
        let user = display_client_badge(42, false);
        let root = display_client_badge(42, true);
        for op in [WL_OP_GET_DISPLAY_INFO, WL_OP_CREATE_SURFACE, WL_OP_COMMIT_SURFACE,
                   WL_OP_DESTROY_SURFACE, WL_OP_SET_SURFACE_POS, WL_OP_REGISTER_WAKE,
                   WL_OP_POLL_EVENT, WL_OP_GET_CLIPBOARD, WL_OP_SET_CLIPBOARD] {
            assert!(display_request_allowed(user, user, op));
            assert!(!display_request_allowed(0, user, op));
            assert!(!display_request_allowed(user, display_client_badge(7, false), op));
            assert!(!display_request_allowed(user, root, op));
        }
        for op in [WL_OP_QUERY_STATUS, WL_OP_CAPTURE_SCREENSHOT, WL_OP_DISPLAY_CTRL] {
            assert!(!display_request_allowed(user, user, op));
            assert!(!display_request_allowed(root, user, op));
            assert!(display_request_allowed(root, root, op));
        }
        for op in [WL_OP_CLIENT_ENTER, WL_OP_CLIENT_EXIT] {
            assert!(display_request_allowed(user, 0, op));
            assert!(!display_request_allowed(user, user, op));
            assert!(!display_request_allowed(root, root, op));
        }
    }

    #[test]
    fn released_client_cannot_poll_or_register_wake_on_new_display() {
        let geom = DisplayGeometry::new(160, 100, 160, Rotation::Deg0, PixelOrder::Bgrx);
        let mut comp = Compositor::new(geom, true);
        let old = comp.create_surface(0, 0, 160, 100, 0).unwrap();
        assert!(comp.accepts_seat_request(old));
        assert!(comp.destroy_surface(old));
        let new = comp.create_surface(0, 0, 160, 100, 0).unwrap();
        assert!(!comp.accepts_seat_request(old));
        assert!(comp.accepts_seat_request(new));
        assert!(comp.accepts_seat_request(0));
    }

    #[test]
    fn test_compositor_stacking_alpha_and_clipboard() {
        let geom = DisplayGeometry::new(160, 100, 160, Rotation::Deg0, PixelOrder::Bgrx);
        let mut comp = Compositor::new(geom, true);
        let s1 = comp
            .create_surface(10, 10, 40, 40, WL_SURFACE_FLAG_OPAQUE)
            .unwrap();
        let s2 = comp.create_surface(20, 20, 30, 30, 0).unwrap();
        let buf1 = vec![rgb(200, 0, 0); 40 * 40];
        let buf2 = vec![rgba(0, 0, 200, 128); 30 * 30];

        assert!(comp.mark_surface_commit(s1, Rect::new(0, 0, 40, 40)));
        assert!(comp.mark_surface_commit(s2, Rect::new(0, 0, 30, 30)));
        let dirty = comp.composite(|id| if id == s1 { Some(&buf1) } else { Some(&buf2) });
        assert_eq!(dirty, geom.logical_bounds());
        // Inside s1 only -> pure red.
        assert_eq!(comp.backbuffer[12 * 160 + 12], rgb(200, 0, 0));
        // Inside s1 & s2 overlap -> blended purple.
        let p = comp.backbuffer[25 * 160 + 25];
        assert!(((p >> 16) & 0xFF) > 80 && (p & 0xFF) > 80);

        // Click on s1 (12, 12) raises s1 above s2.
        comp.cursor_x = 12;
        comp.cursor_y = 12;
        comp.push_input(InputEvent::mouse_move(0, 0, MOUSE_BTN_LEFT));
        assert_eq!(comp.focused_surface, Some(s1));
        assert_eq!(comp.surfaces.last().unwrap().id, s1);

        // Clipboard roundtrip.
        let seq = comp.clipboard.set(CLIP_MIME_FILE_COPY, b"/etc/hosts");
        assert_eq!(seq, 1);
        assert_eq!(comp.clipboard.mime, CLIP_MIME_FILE_COPY);
        assert_eq!(comp.clipboard.data, b"/etc/hosts");
    }

    #[test]
    fn test_display_info_pack_unpack() {
        let info = WlDisplayInfo {
            logical_w: 1280,
            logical_h: 720,
            phys_w: 720,
            phys_h: 1280,
            scale: 1,
            rotation: Rotation::Cw90.to_abi(),
            hw_flags: WL_HW_FLAG_INTEL_GEN9 | WL_HW_FLAG_HW_CURSOR | WL_HW_FLAG_VBLANK_IRQ,
            pci_device_id: 0x3185,
        };
        let words = info.pack_words();
        assert_eq!(WlDisplayInfo::from_reply(words), Some(info));
        let mut denied = words;
        denied[0] = (-i64::from(corgos_abi::posix::EPERM)) as u64;
        assert_eq!(WlDisplayInfo::from_reply(denied), None);
        assert_eq!(WlDisplayInfo::from_reply([0; 4]), None);
        assert_eq!(WlDisplayInfo::from_reply(WlDisplayInfo { scale: 0, ..info }.pack_words()), None);
    }
}
