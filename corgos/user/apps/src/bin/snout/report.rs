//! Format one versioned /proc/cameras snapshot. Keep bus and slot together
//! so identical cameras on different controllers stay distinguishable.
use alloc::string::String;
use core::fmt::Write;

/// (0, 0) is reserved for implicit selection of a single attached camera.
pub fn camera_id(value: &str) -> Option<(u8, u8)> {
    let component = |s: &str| {
        if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        s.parse::<u8>().ok().filter(|n| *n != 0)
    };
    let (bus, slot) = value.split_once(':')?;
    Some((component(bus)?, component(slot)?))
}

pub fn render(bytes: &[u8]) -> Option<(String, bool)> {
    // Only driver-generated ASCII belongs in the terminal output.
    if !bytes.ends_with(b"\n") || bytes.iter().any(|b| !matches!(b, b' '..=b'~' | b'\n')) {
        return None;
    }
    let mut lines = core::str::from_utf8(bytes).ok()?.lines().peekable();
    let (count, omitted) = lines
        .next()?
        .strip_prefix("cameras v1 count=")?
        .split_once(" omitted=")?;
    let count = count.parse::<usize>().ok()?;
    let omitted = omitted.parse::<usize>().ok()?;
    let mut complete = omitted == 0;
    let mut out = String::new();
    let (mut mjpeg, mut yuy2) = (false, false);
    for _ in 0..count.checked_sub(omitted)? {
        let (id, usb) = lines.next()?.strip_prefix("camera ")?.split_once(' ')?;
        if id.is_empty() || usb.is_empty() {
            return None;
        }
        writeln!(out, "Camera {id}  USB {usb}").ok()?;
        let mut modes = false;
        while let Some(line) = lines.next_if(|line| !line.starts_with("camera ")) {
            let (kind, rest) = line.split_once(' ')?;
            if kind == "incomplete" && rest == id {
                out.push_str("  warning: incomplete USB camera report\n");
                complete = false;
                continue;
            }
            let (owner, fields) = rest.split_once(' ')?;
            if owner != id || fields.is_empty() || !matches!(kind, "endpoint" | "mode") {
                return None;
            }
            if kind == "mode" {
                modes = true;
                mjpeg |= fields.contains(" MJPEG ");
                yuy2 |= fields.contains(" YUY2 ");
            }
            writeln!(out, "  {kind} {fields}").ok()?;
        }
        if !modes {
            out.push_str("  no recognized video modes reported\n");
        }
    }
    if lines.next().is_some() {
        return None;
    }
    if omitted != 0 {
        writeln!(
            out,
            "snout: report size limit reached, {omitted} of {count} cameras omitted"
        )
        .ok()?;
    }
    if count == 0 {
        out.push_str("snout: no USB video inputs reported\n");
    } else if mjpeg || yuy2 {
        let output = match (mjpeg, yuy2) {
            (true, true) => "photo.jpg (MJPEG) or photo.png (YUY2)",
            (true, _) => "photo.jpg",
            _ => "photo.png",
        };
        writeln!(out, "Local console: snout --camera BUS:SLOT --capture {output}").ok()?;
        writeln!(out, "Preview with snout --camera BUS:SLOT --preview").ok()?;
    }
    Some((out, complete))
}
