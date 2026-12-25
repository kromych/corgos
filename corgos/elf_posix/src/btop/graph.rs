//! High-resolution 2x4 Unicode Braille graphs, single-row sparklines, and
//! color-graded meter bars for `btop` (`#![forbid(unsafe_code)]`).

#![forbid(unsafe_code)]

use crate::btop::render::{Rect, ScreenBuf, Style};

/// Unicode Braille dot bit masks from bottom sub-row (0) to top sub-row (3).
const BRAILLE_LEFT_UP: [u8; 4] = [0x40, 0x04, 0x02, 0x01];
const BRAILLE_RIGHT_UP: [u8; 4] = [0x80, 0x20, 0x10, 0x08];

/// Unicode Braille dot bit masks from top sub-row (0) to bottom sub-row (3) for inverted graphs.
const BRAILLE_LEFT_DOWN: [u8; 4] = [0x01, 0x02, 0x04, 0x40];
const BRAILLE_RIGHT_DOWN: [u8; 4] = [0x08, 0x10, 0x20, 0x80];

/// Pick low / mid / high theme color stop according to normalized position `num / den`.
#[inline]
pub fn gradient_stop(num: usize, den: usize, stops: (u8, u8, u8)) -> u8 {
    let den = den.max(1);
    let pct = num.saturating_mul(100) / den;
    if pct >= 70 {
        stops.2
    } else if pct >= 35 {
        stops.1
    } else {
        stops.0
    }
}

/// Convert a Braille bitmask (`0..=255`) into a Unicode Braille character (`U+2800..=U+28FF`).
#[inline]
pub fn braille_char(mask: u8) -> char {
    char::from_u32(0x2800 + mask as u32).unwrap_or(' ')
}

/// Plot a multi-row time-series area graph using 2x4 Unicode Braille (or ASCII blocks).
///
/// Each column cell encodes two consecutive horizontal samples (total `rect.w * 2` samples)
/// and four vertical sub-pixels per row (total `rect.h * 4` vertical resolution).
/// When `inverted == true`, the plot hangs downward from the top of `rect` (used for the
/// Upload half of the mirrored Network graph and Write half of Disk activity).
pub fn draw_braille_graph(
    screen: &mut ScreenBuf,
    rect: Rect,
    samples: &[u64],
    max_val: u64,
    inverted: bool,
    stops: (u8, u8, u8),
    ascii_only: bool,
) {
    if rect.w == 0 || rect.h == 0 {
        return;
    }
    let scale_max = max_val.max(1);
    let total_sub_y = rect.h * 4;
    let total_sub_x = rect.w * 2;
    let avail = samples.len();

    let sample_level = |sx: usize| -> usize {
        if total_sub_x == 0 {
            return 0;
        }
        // Right-align samples so the newest data sits on the right edge of the graph.
        let val = if avail >= total_sub_x {
            samples[avail - total_sub_x + sx]
        } else {
            let pad = total_sub_x - avail;
            if sx < pad { 0 } else { samples[sx - pad] }
        };
        if val == 0 {
            return 0;
        }
        let lvl = ((val as u128 * total_sub_y as u128) / scale_max as u128) as usize;
        lvl.clamp(1, total_sub_y)
    };

    for cx in 0..rect.w {
        let lv_l = sample_level(cx * 2);
        let lv_r = sample_level(cx * 2 + 1);

        for ry in 0..rect.h {
            let (dist_from_base, y) = if inverted {
                (ry, rect.y + ry)
            } else {
                (rect.h - 1 - ry, rect.y + ry)
            };
            let base_sub = dist_from_base * 4;
            let fill_l = lv_l.saturating_sub(base_sub).min(4);
            let fill_r = lv_r.saturating_sub(base_sub).min(4);
            if fill_l == 0 && fill_r == 0 {
                continue;
            }
            let color = gradient_stop(dist_from_base + 1, rect.h, stops);
            let ch = if ascii_only {
                let avg = (fill_l + fill_r).div_ceil(2);
                match avg {
                    0 => ' ',
                    1 => '.',
                    2 => ':',
                    3 => '=',
                    _ => '#',
                }
            } else {
                let mut mask = 0u8;
                let left_tbl = if inverted { BRAILLE_LEFT_DOWN } else { BRAILLE_LEFT_UP };
                let right_tbl = if inverted { BRAILLE_RIGHT_DOWN } else { BRAILLE_RIGHT_UP };
                for &bit in left_tbl.iter().take(fill_l) {
                    mask |= bit;
                }
                for &bit in right_tbl.iter().take(fill_r) {
                    mask |= bit;
                }
                braille_char(mask)
            };
            screen.set(rect.x + cx, y, ch, Style::fg(color));
        }
    }
}

/// Render a compact single-row 2-sample-per-cell Braille sparkline (`⠀..⣿`).
pub fn draw_sparkline(
    screen: &mut ScreenBuf,
    rect: Rect,
    samples: &[u64],
    max_val: u64,
    stops: (u8, u8, u8),
    ascii_only: bool,
) {
    draw_braille_graph(
        screen,
        Rect { x: rect.x, y: rect.y, w: rect.w, h: 1 },
        samples,
        max_val,
        false,
        stops,
        ascii_only,
    );
}

/// Render a horizontal color-graded bar gauge (`0..=1000` tenths of a percent).
pub fn draw_meter(
    screen: &mut ScreenBuf,
    rect: Rect,
    pct_tenths: u16,
    stops: (u8, u8, u8),
    muted_fg: u8,
    ascii_only: bool,
) {
    if rect.w == 0 {
        return;
    }
    let clamped = (pct_tenths as usize).min(1000);
    let filled = (clamped * rect.w + 500) / 1000;
    let fill_ch = if ascii_only { '#' } else { '■' };
    let empty_ch = if ascii_only { '-' } else { '·' };
    for i in 0..rect.w {
        if i < filled {
            let c = gradient_stop(i + 1, rect.w, stops);
            screen.set(rect.x + i, rect.y, fill_ch, Style::fg(c));
        } else {
            screen.set(rect.x + i, rect.y, empty_ch, Style::fg(muted_fg).dim());
        }
    }
}
