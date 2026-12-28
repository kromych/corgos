//! Streaming fetch response. At most one fragmented packet is retained.
//! A missing delimiter, truncated sideband or trailing bytes aborts the
//! transfer before the importer publishes anything.
use super::{line, oid, Error, PackWriter, Result, Selection, BAD, MAX_ADVERTISEMENT};
use crate::{pack::MAX_PACKS, text};
use alloc::vec::Vec;

#[derive(PartialEq)]
enum Section {
    Header,
    Shallow,
    Uris,
    Pack,
    End,
}

pub(super) struct Decoder<'a> {
    selection: &'a Selection<'a>,
    uris: bool,
    sideband_all: bool,
    section: Section,
    shallow_seen: bool,
    uris_seen: bool,
    metadata: usize,
    fragmented: Vec<u8>,
}

fn length(header: &[u8]) -> Result<usize> {
    if !header.iter().all(u8::is_ascii_hexdigit) {
        return Err(BAD);
    }
    match usize::from_str_radix(text(header)?, 16) {
        Ok(0 | 1) => Ok(4),
        Ok(n @ 5..=65_520) => Ok(n),
        _ => Err(BAD),
    }
}

impl<'a> Decoder<'a> {
    pub(super) fn new(selection: &'a Selection, uris: bool, sideband_all: bool) -> Self {
        Self {
            selection,
            uris,
            sideband_all,
            section: Section::Header,
            shallow_seen: false,
            uris_seen: false,
            metadata: MAX_ADVERTISEMENT,
            fragmented: Vec::new(),
        }
    }

    pub(super) fn push(&mut self, mut input: &[u8], write: &mut PackWriter<'_>) -> Result<()> {
        while !input.is_empty() {
            if self.section == Section::End {
                return Err(BAD);
            }
            if self.fragmented.is_empty() && input.len() >= 4 {
                let n = length(&input[..4])?;
                if input.len() >= n {
                    self.process(&input[..n], write)?;
                    input = &input[n..];
                    continue;
                }
            }
            let mut buf = core::mem::take(&mut self.fragmented);
            if buf.len() < 4 {
                let n = (4 - buf.len()).min(input.len());
                buf.extend_from_slice(&input[..n]);
                input = &input[n..];
            }
            if buf.len() >= 4 {
                let size = length(&buf[..4])?;
                let n = (size - buf.len()).min(input.len());
                buf.extend_from_slice(&input[..n]);
                input = &input[n..];
                if buf.len() == size {
                    self.process(&buf, write)?;
                    buf.clear();
                }
            }
            self.fragmented = buf;
        }
        Ok(())
    }

    fn process(&mut self, frame: &[u8], write: &mut PackWriter<'_>) -> Result<()> {
        if self.section != Section::Pack {
            self.metadata = self
                .metadata
                .checked_sub(frame.len())
                .ok_or(Error::TooLarge)?;
        }
        if frame.len() == 4 {
            self.section = match frame {
                b"0001" if matches!(self.section, Section::Shallow | Section::Uris) => {
                    Section::Header
                }
                b"0000" if self.section == Section::Pack => Section::End,
                _ => return Err(BAD),
            };
            return Ok(());
        }
        let mut payload = &frame[4..];
        if self.section == Section::Pack || self.sideband_all {
            match payload.split_first() {
                Some((1, rest)) => payload = rest,
                Some((2, _)) => return Ok(()),
                Some((3, _)) => return Err(Error::Invalid("remote pack transfer failed")),
                _ => return Err(BAD),
            }
        }
        if self.section == Section::Pack {
            return write(payload);
        }
        let info = line(payload)?;
        match self.section {
            Section::Header => match info {
                "shallow-info"
                    if self.selection.depth.is_some() && !self.shallow_seen && !self.uris_seen =>
                {
                    self.shallow_seen = true;
                    self.section = Section::Shallow;
                }
                "packfile-uris" if self.uris && !self.uris_seen => {
                    self.uris_seen = true;
                    self.section = Section::Uris;
                }
                "packfile" if self.selection.depth.is_none() || self.shallow_seen => {
                    self.section = Section::Pack;
                    // No local objects were offered. The importer must check
                    // a complete graph except for explicitly negotiated gaps.
                    write(b"0008NAK\n")?;
                }
                _ => return Err(BAD),
            },
            Section::Shallow => {
                if let Some(raw) = info.strip_prefix("unshallow ") {
                    let id = oid(raw)?;
                    if !self.selection.declared.contains(&id)
                        || !self.selection.removed.borrow_mut().insert(id)
                    {
                        return Err(BAD);
                    }
                } else {
                    let id = oid(info.strip_prefix("shallow ").ok_or(BAD)?)?;
                    if self.selection.declared.contains(&id)
                        || !self.selection.shallow.borrow_mut().insert(id)
                    {
                        return Err(BAD);
                    }
                }
            }
            Section::Uris => {
                let (id, uri) = info.split_once(' ').ok_or(BAD)?;
                let id = oid(id)?;
                let mut packs = self.selection.packs.borrow_mut();
                if !uri.starts_with("https://")
                    || uri.len() > 4096
                    || packs.iter().any(|(hash, _)| *hash == id)
                {
                    return Err(BAD);
                }
                if packs.len() >= MAX_PACKS - 1 {
                    return Err(Error::TooLarge);
                }
                packs.push((id, uri.into()));
            }
            _ => return Err(BAD),
        }
        Ok(())
    }

    pub(super) fn finish(self) -> Result<()> {
        if self.section != Section::End || !self.fragmented.is_empty() {
            return Err(BAD);
        }
        Ok(())
    }
}
