//! Validate one HID Report Reference against a complete Report Map.
//! Only the six-key keyboard layout and relative pointers are accepted.
use super::*;

#[derive(Default)]
struct Fields {
    page: u32,
    usage: Option<u32>,
    min: Option<u32>,
    max: Option<u32>,
    size: u32,
    count: u32,
    id: u8,
    depth: u8,
    application: u32,
}

impl Fields {
    fn keyboard(&self, bits: u32, flags: u32) -> bool {
        match bits {
            0 => {
                self.page == 7
                    && self.size == 1
                    && self.count == 8
                    && flags == 2
                    && self.min == Some(0xe0)
                    && self.max == Some(0xe7)
            }
            8 => flags & 1 != 0 && self.count * self.size == 8,
            16 => {
                self.page == 7
                    && self.size == 8
                    && self.count == 6
                    && flags == 0
                    && self.min == Some(0)
                    && self.max.is_some_and(|hi| (0x65..=0xff).contains(&hi))
            }
            _ => false,
        }
    }
}

const KEYBOARD: u32 = 0x10006;
const MOUSE: u32 = 0x10002;
const POINTER: u32 = 0x10001;

pub(super) fn decode(map: &[u8], id: u8) -> Result<(Decoder, usize), Error> {
    if map.is_empty() || map.len() > 512 {
        return Err(Error::Invalid);
    }
    let mut data = map;
    let mut f = Fields::default();
    let mut application = None;
    let mut bits = 0;
    let mut numbered = false;
    while let Some((&prefix, tail)) = data.split_first() {
        let width = [0, 1, 2, 4][(prefix & 3) as usize];
        if prefix == 0xfe || width > tail.len() {
            return Err(Error::Malformed);
        }
        let mut raw = [0; 4];
        raw[..width].copy_from_slice(&tail[..width]);
        let n = u32::from_le_bytes(raw);
        data = &tail[width..];
        match prefix & 0xfc {
            0x04 if n <= 0xffff => f.page = n,
            0x08 => f.usage = Some(if width == 4 { n } else { (f.page << 16) | n }),
            0x18 => f.min = Some(n),
            0x28 => f.max = Some(n),
            0x74 if (1..=32).contains(&n) => f.size = n,
            0x84 if width == 1 && n != 0 => {
                f.id = n as u8;
                numbered = true;
            }
            0x94 if (1..=256).contains(&n) => f.count = n,
            0xa0 if f.depth < 8 => {
                if f.depth == 0 {
                    if n != 1 {
                        return Err(Error::Unsupported);
                    }
                    f.application = f.usage.ok_or(Error::Malformed)?;
                } else if n == 1 {
                    return Err(Error::Unsupported);
                }
                f.depth += 1;
            }
            0xc0 if width == 0 && f.depth != 0 => f.depth -= 1,
            0x80 if width != 0 && f.depth != 0 && f.size != 0 && f.count != 0 => {
                if f.id == id {
                    if application.is_some_and(|app| app != f.application) {
                        return Err(Error::Malformed);
                    }
                    application = Some(f.application);
                    if f.application == KEYBOARD && !f.keyboard(bits, n) {
                        return Err(Error::Unsupported);
                    }
                    bits += f.count * f.size;
                    if bits > 512 {
                        return Err(Error::Unsupported);
                    }
                }
            }
            // Output, feature, logical/physical ranges, units and unit exponent.
            0x90 | 0xb0 | 0x14 | 0x24 | 0x34 | 0x44 | 0x54 | 0x64 => {}
            _ => return Err(Error::Unsupported),
        }
        if prefix & 0x0c == 0 {
            f.min = None;
            f.max = None;
            f.usage = None;
        }
    }
    if f.depth != 0 || numbered != (id != 0) {
        return Err(Error::Malformed);
    }
    let len = bits.div_ceil(8) as usize;
    let decoder = match application {
        Some(KEYBOARD) if bits == 64 => Decoder::Keyboard(HidKbdState::new()),
        Some(MOUSE | POINTER) => {
            let layout = HidMouseLayout::parse_report_desc(map).ok_or(Error::Unsupported)?;
            if layout.report_id.unwrap_or(0) != id
                || !layout.x.signed
                || !layout.y.signed
                || layout.min_report_bytes > len + usize::from(id != 0)
            {
                return Err(Error::Unsupported);
            }
            Decoder::Mouse(layout, 0)
        }
        _ => return Err(Error::Unsupported),
    };
    Ok((decoder, len))
}
