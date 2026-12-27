//! Format one versioned /proc/cameras snapshot. Keep bus and slot together
//! so identical cameras on different controllers stay distinguishable.
use alloc::string::String;
use core::fmt::Write;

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
            modes |= kind == "mode";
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
    } else {
        out.push_str("snout: advertised modes only. Capture is unavailable.\n");
    }
    Some((out, complete))
}
