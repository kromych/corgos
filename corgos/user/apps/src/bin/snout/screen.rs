//! Render to a byte sink. Only the interactive binary connects it to a terminal.
use alloc::vec::Vec;
use core::fmt::{self, Write};
use corgos_abi::{
    boot::{resolve_fb_rotation, FB_ROTATE_CW90},
    fbcon::{fb_cell_size, fb_scale_for_resolution},
    fbcon_glyphs::rgb_to_xterm256,
    syscall::SysInfo,
};
use corgos_gfx::picture::Picture;

const CONTROLS: &str = "[S] Save and exit    [Q] Quit";
const DISPLAY_ERROR: &str = "cannot update preview";

// Most consoles use 1:2 cells, but e.g. QHD defaults to 2:3. An explicit
// scale overrides the default and always restores the 1:2 ratio.
fn fit(pic: &Picture, cols: usize, rows: usize, duplex: bool, info: &SysInfo) -> (usize, usize) {
    let (mut width, mut height) = (info.fb_width, info.fb_height);
    if resolve_fb_rotation(info.fb_rotation, width, height) == FB_ROTATE_CW90 {
        core::mem::swap(&mut width, &mut height);
    }
    let (sx, sy) = fb_scale_for_resolution(width, height);
    let (cw, ch) = fb_cell_size(sx, sy);
    // Bound the ANSI traffic for moving video without changing the native
    // console's pixel aspect ratio or the larger still-image preview.
    let w = (cols - 1).min(if duplex { 96 } else { 160 });
    let h = ((rows - 2) * 2).min(if duplex { 72 } else { 120 });
    if width as usize / cw == cols && height as usize / ch == rows && sy != 2 * sx {
        let (w, h) = pic.fit(w, h * sy / (2 * sx));
        (w, (h * 2 * sx).div_ceil(sy))
    } else {
        pic.fit(w, h)
    }
}

// Each half of a block has its own color. Average source pixels to reduce sampling noise.
fn color(pic: &Picture, x: usize, y: usize, w: usize, h: usize) -> u8 {
    let x0 = x * pic.width / w;
    let y0 = y * pic.height / h;
    let x1 = ((x + 1) * pic.width / w).max(x0 + 1);
    let y1 = ((y + 1) * pic.height / h).max(y0 + 1);
    let mut sums = [0u32; 3];
    for row in y0..y1 {
        let start = row * pic.width;
        for &pixel in &pic.pixels[start + x0..start + x1] {
            let [_, r, g, b] = pixel.to_be_bytes();
            sums[0] += u32::from(r);
            sums[1] += u32::from(g);
            sums[2] += u32::from(b);
        }
    }
    let count = ((x1 - x0) * (y1 - y0)) as u32;
    let [r, g, b] = sums.map(|v| ((v + count / 2) / count) as u8);
    rgb_to_xterm256(r, g, b)
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Controls {
    pub chart: bool,
    pub camera: bool,
    pub mic: bool,
    pub prompt: bool,
    pub ready: bool,
    pub voice: bool,
}
#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) enum View {
    Preview,
    Receive,
    Matrix { chart: Option<bool> },
    Protected(Controls),
    Duplex { fps: u32, encrypted: bool },
}

#[derive(Default)]
pub(super) struct Screen {
    rate: Option<u32>,
    secure: Option<Controls>,
    chart: Option<bool>,
    size: (usize, usize, usize, usize),
    raster: (usize, usize),
    cells: Vec<[u8; 2]>,
    output: Vec<u8>,
}

impl Write for Screen {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.output.extend_from_slice(s.as_bytes());
        Ok(())
    }
}

impl Drop for Screen {
    fn drop(&mut self) {
        self.cells.fill([0; 2]);
        self.output.fill(0);
        core::hint::black_box((&self.cells, &self.output));
    }
}

impl Screen {
    fn flush(&mut self, write_frame: &mut impl FnMut(&[u8]) -> bool) -> Result<(), &'static str> {
        let ok = write_frame(&self.output);
        self.output.fill(0);
        core::hint::black_box(&self.output);
        self.output.clear();
        ok.then_some(()).ok_or(DISPLAY_ERROR)
    }

    fn layout(
        &mut self,
        pic: Option<&Picture>,
        title: &str,
        (cols, rows): (usize, usize),
        info: &SysInfo,
        view: View,
    ) -> Result<(), &'static str> {
        if matches!(view, View::Matrix { .. } | View::Protected(_)) && cols < 56 {
            return Err("Matrix calls need 56 columns");
        }
        if cols <= CONTROLS.len() || rows < 6 {
            return Err("console too small for preview");
        }
        let (width, height) = pic.map_or((0, 0), |p| (p.width, p.height));
        let size = (cols, rows, width, height);
        let chart = if let View::Matrix { chart } = view {
            chart
        } else {
            None
        };
        let secure = if let View::Protected(c) = view {
            Some(c)
        } else {
            None
        };
        if size != self.size || self.chart != chart || self.secure != secure {
            self.secure = secure;
            self.chart = chart;
            self.size = size;
            self.raster = pic.map_or((0, 0), |pic| {
                fit(
                    pic,
                    cols,
                    rows,
                    matches!(
                        view,
                        View::Duplex { .. } | View::Matrix { .. } | View::Protected(_)
                    ),
                    info,
                )
            });
            self.rate = None;
            let (w, h) = self.raster;
            self.cells.fill([0; 2]);
            self.cells.resize(w * h.div_ceil(2), [0; 2]);
            let _ = self.write_str("\x1b[?25l\x1b[0m\x1b[H\x1b[2J");
            if let View::Duplex { encrypted, .. } = view {
                let status = if encrypted {
                    "\x1b[1;36mTLS 1.3"
                } else {
                    "\x1b[1;31mUNENCRYPTED"
                };
                let _ = write!(self, "{status}\x1b[0m  {title}");
            } else if let Some(pic) = pic {
                let _ = write!(
                    self,
                    "\x1b[1;36m{title}   {}x{}\x1b[0m",
                    pic.width, pic.height
                );
            } else {
                let _ = write!(self, "\x1b[1;36m{title}\x1b[0m");
            }
            if let Some(c) = secure {
                let cam = if c.camera {
                    "\x1b[1;31mCAM ON\x1b[0m"
                } else {
                    "Camera off"
                };
                let mic = if c.mic {
                    "\x1b[1;31mMIC ON\x1b[0m"
                } else {
                    "Mic muted"
                };
                let _ = write!(self, "  {cam}  {mic}");
            } else if matches!(view, View::Matrix { .. }) {
                let _ = write!(self, "   Camera off   Mic muted");
            }
            if cols >= 48 && matches!(view, View::Preview) {
                let _ = write!(self, "   60 s preview");
            }
            if !matches!(view, View::Duplex { .. }) {
                let controls = if let Some(c) = secure {
                    if c.prompt {
                        "End-to-end encrypted  Share camera for 60 s? [y/N] [Q]"
                    } else if !c.ready {
                        "End-to-end encrypted    [Q] Hang up"
                    } else if c.camera && c.voice {
                        "End-to-end encrypted  [C] Stop camera  [M] Mic  [Q]"
                    } else if c.camera {
                        "End-to-end encrypted  [C] Stop camera  [Q] Exit"
                    } else if c.chart && c.voice {
                        "End-to-end encrypted [T] Pause [C] Camera [M] Mic [Q]"
                    } else if c.chart {
                        "End-to-end encrypted [T] Pause [C] Camera [Q] Exit"
                    } else if c.voice {
                        "End-to-end encrypted [T] Chart [C] Camera [M] Mic [Q]"
                    } else {
                        "End-to-end encrypted [T] Chart [C] Camera [Q] Exit"
                    }
                } else if matches!(view, View::Matrix { .. }) {
                    match (chart, cols) {
                        (Some(true), 72..) => {
                            "Media server can access this call   [T] Pause test chart   [Q] Hang up"
                        }
                        (Some(false), 72..) => {
                            "Media server can access this call   [T] Send test chart   [Q] Hang up"
                        }
                        (Some(true), _) => "Media server can access this call [T] Pause [Q] Exit",
                        (Some(false), _) => "Media server can access this call [T] Chart [Q] Exit",
                        _ => "Media server can access this call   [Q] Hang up",
                    }
                } else if matches!(view, View::Receive) {
                    "Receiving    [Q] Hang up"
                } else {
                    CONTROLS
                };
                let x = (cols - controls.len()) / 2 + 1;
                let _ = write!(self, "\x1b[{rows};{x}H{controls}");
            }
            if pic.is_none() {
                let label = if secure.is_some_and(|c| c.mic) {
                    "Audio only    Speaker paused"
                } else {
                    "Audio only"
                };
                let x = (cols - label.len()) / 2 + 1;
                let _ = write!(self, "\x1b[{};{x}H{label}", rows / 2);
            }
        }
        Ok(())
    }

    pub(super) fn listen(
        &mut self,
        size: (usize, usize),
        view: View,
        mut write_frame: impl FnMut(&[u8]) -> bool,
    ) -> Result<(), &'static str> {
        self.layout(None, "Snout  Matrix  Opus", size, &SysInfo::default(), view)?;
        self.flush(&mut write_frame)
    }

    pub(super) fn draw(
        &mut self,
        pic: &Picture,
        title: &str,
        (cols, rows): (usize, usize),
        info: &SysInfo,
        view: View,
        mut write_frame: impl FnMut(&[u8]) -> bool,
    ) -> Result<(), &'static str> {
        self.layout(Some(pic), title, (cols, rows), info, view)?;
        if let View::Duplex { fps, .. } = view {
            if self.rate != Some(fps) {
                self.rate = Some(fps);
                let x = (cols - 29) / 2 + 1;
                let _ = write!(
                    self,
                    "\x1b[{rows};{x}H\x1b[0;1;31mCAM ON\x1b[0m   {fps:2} fps   [Q] Hang up"
                );
            }
        }
        let (w, h) = self.raster;
        let left = (cols - w) / 2 + 1;
        let top = (rows - h.div_ceil(2)) / 2 + 1;
        // Address only changed runs. No newline, erase or margin wrap on
        // ordinary refreshes, even when the image reaches the last row.
        for y in (0..h).step_by(2) {
            let mut last = None;
            for x in 0..w {
                let pair = [
                    color(pic, x, y, w, h),
                    color(pic, x, (y + 1).min(h - 1), w, h),
                ];
                let cell = &mut self.cells[y / 2 * w + x];
                if *cell == pair {
                    last = None;
                    continue;
                }
                *cell = pair;
                if last.is_none() {
                    let _ = write!(self, "\x1b[{};{}H", top + y / 2, left + x);
                }
                if last != Some(pair) {
                    let _ = write!(self, "\x1b[38;5;{};48;5;{}m", pair[0], pair[1]);
                }
                let _ = self.write_char('▀');
                last = Some(pair);
            }
            if self.output.len() >= 4096 {
                self.flush(&mut write_frame)?;
            }
        }
        self.flush(&mut write_frame)
    }
}
