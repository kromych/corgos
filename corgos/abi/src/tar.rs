//! `no_std` POSIX USTAR initrd reader.
//!
//! Reads standard 512-byte USTAR headers (`name` up to 100 bytes). Does not
//! concatenate the USTAR `prefix` field or handle PAX/GNU long-name extensions.

#[derive(Debug, Clone, Copy)]
pub struct TarEntry<'a> {
    pub name: &'a str,
    pub data: &'a [u8],
    pub mode: u32,
    pub is_dir: bool,
}

pub struct TarIter<'a> {
    buf: &'a [u8],
    offset: usize,
}

impl<'a> TarIter<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf, offset: 0 }
    }

    pub fn find(buf: &'a [u8], target: &str) -> Option<TarEntry<'a>> {
        let target_trimmed = target.trim_start_matches("./").trim_start_matches('/');
        for entry in Self::new(buf) {
            let name_trimmed = entry.name.trim_start_matches("./").trim_start_matches('/');
            if name_trimmed == target_trimmed {
                return Some(entry);
            }
        }
        None
    }
}

fn parse_octal(field: &[u8]) -> Option<usize> {
    let mut val = 0usize;
    let mut seen = false;
    for &b in field {
        if b == 0 || b == b' ' {
            if seen {
                break;
            }
            continue;
        }
        if !(b'0'..=b'7').contains(&b) {
            return None;
        }
        seen = true;
        val = val.checked_mul(8)?.checked_add((b - b'0') as usize)?;
    }
    Some(val)
}

fn cstr_slice(field: &[u8]) -> &str {
    let len = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    core::str::from_utf8(&field[..len]).unwrap_or("")
}

impl<'a> Iterator for TarIter<'a> {
    type Item = TarEntry<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        while self.offset + 512 <= self.buf.len() {
            let hdr = &self.buf[self.offset..self.offset + 512];
            if hdr.iter().all(|&b| b == 0) {
                return None;
            }
            let name = cstr_slice(&hdr[0..100]);
            let mode = parse_octal(&hdr[100..108]).unwrap_or(0o755) as u32;
            let size = parse_octal(&hdr[124..136])?;
            let typeflag = hdr[156];

            let data_start = self.offset + 512;
            let data_end = data_start.checked_add(size)?;
            if data_end > self.buf.len() {
                return None;
            }
            let padded = size.checked_add(511)? & !511;
            let next_off = data_start.checked_add(padded)?;
            self.offset = next_off;

            if name.is_empty() {
                continue;
            }
            let is_dir = typeflag == b'5' || name.ends_with('/');
            return Some(TarEntry {
                name,
                data: &self.buf[data_start..data_end],
                mode,
                is_dir,
            });
        }
        None
    }
}
