//! Git v0 ref discovery over smart HTTP or SSH. Parse the entire advertisement
//! before displaying any refs, including a final flush and no trailing data.

use crate::{refs, text, Error, Oid, Result};
use alloc::{collections::BTreeSet, format, string::String, vec::Vec};

pub const MAX_ADVERTISEMENT: usize = 2 * 1024 * 1024;
const SERVICE: &[u8] = b"# service=git-upload-pack\n";
const BAD: Error = Error::Invalid("remote advertisement");

/// Only accept public repositories with an explicit HTTPS origin. The
/// transport checks the authority and performs normal TLS verification.
pub fn discovery_url(base: &str) -> Result<String> {
    let base = base.trim_end_matches('/');
    let tail = base
        .strip_prefix("https://")
        .ok_or(Error::Unsupported("remote URL"))?;
    let (host, path) = tail
        .split_once('/')
        .ok_or(Error::Invalid("repository URL"))?;
    if host.is_empty()
        || path.is_empty()
        || base.len() > 4096
        || !tail
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._~/:+%".contains(&b))
        || path.split('/').any(|part| matches!(part, "" | "." | ".."))
    {
        return Err(Error::Invalid("repository URL"));
    }
    Ok(format!("{base}/info/refs?service=git-upload-pack"))
}

/// A flush is distinct from an empty data packet. Delimiter and
/// response-end codes are not legal in a v0 advertisement.
pub(crate) fn packet<'a>(input: &mut &'a [u8]) -> Result<Option<&'a [u8]>> {
    let raw = input.get(..4).ok_or(BAD)?;
    if !raw.iter().all(u8::is_ascii_hexdigit) {
        return Err(BAD);
    }
    let len = usize::from_str_radix(text(raw)?, 16).map_err(|_| BAD)?;
    if len == 0 {
        *input = &input[4..];
        return Ok(None);
    }
    if !(4..=65_520).contains(&len) || len > input.len() {
        return Err(BAD);
    }
    let (line, rest) = input.split_at(len);
    *input = rest;
    Ok(Some(&line[4..]))
}

/// Preserve server ordering, including peeled annotated tags. Names
/// borrow from the bounded HTTP response buffer.
pub fn advertised_refs(input: &[u8]) -> Result<Vec<(&str, Oid)>> {
    Ok(parse(input, Some(SERVICE))?.refs)
}

pub(crate) struct Advertisement<'a> {
    pub refs: Vec<(&'a str, Oid)>,
    pub caps: &'a str,
}

/// SSH starts with the refs. Smart HTTPS precedes them with the service name.
pub(crate) fn parse<'a>(mut input: &'a [u8], service: Option<&[u8]>) -> Result<Advertisement<'a>> {
    if input.len() > MAX_ADVERTISEMENT {
        return Err(Error::TooLarge);
    }
    if let Some(service) = service {
        if packet(&mut input)? != Some(service) || packet(&mut input)?.is_some() {
            return Err(BAD);
        }
    }
    let mut capabilities = "";
    let mut out = Vec::new();
    let mut names = BTreeSet::new();
    let mut first = true;
    let mut empty = false;
    while let Some(line) = packet(&mut input)? {
        if out.len() >= 16_384 {
            return Err(Error::TooLarge);
        }
        let line = text(line.strip_suffix(b"\n").unwrap_or(line))?;
        let entry = if first {
            first = false;
            let (entry, caps) = line.split_once('\0').ok_or(BAD)?;
            if caps.bytes().any(|b| b.is_ascii_control()) {
                return Err(BAD);
            }
            capabilities = caps;
            for cap in caps.split_ascii_whitespace() {
                if cap.starts_with("object-format=") && cap != "object-format=sha1" {
                    return Err(Error::Unsupported("remote object format"));
                }
            }
            entry
        } else {
            if empty {
                return Err(BAD);
            }
            line
        };
        let (id, name) = entry.split_once(' ').ok_or(BAD)?;
        let id: Oid = id.parse()?;
        if id.0 == [0; 20] {
            if name != "capabilities^{}" || !out.is_empty() {
                return Err(BAD);
            }
            empty = true;
            continue;
        }
        if name != "HEAD" {
            let base = name.strip_suffix("^{}").unwrap_or(name);
            if !base.starts_with("refs/") || (base != name && !names.contains(base)) {
                return Err(BAD);
            }
            refs::valid(base)?;
        }
        if !names.insert(name) {
            return Err(BAD);
        }
        out.push((name, id));
    }
    if first || !input.is_empty() {
        return Err(BAD);
    }
    Ok(Advertisement {
        refs: out,
        caps: capabilities,
    })
}
