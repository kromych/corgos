//! Stage-zero Git index v2 and deterministic tree construction.
use super::{text, tree, Error, Kind, Object, Oid, Result};
use alloc::{collections::BTreeMap, format, string::String, vec, vec::Vec};
use core::borrow::Borrow;
use corgos_sha1::sha1;

/// Object graph traversal and network transfers have their own, smaller bounds.
pub(crate) const MAX_NODES: usize = 100_000;
pub(crate) const MAX_CHECKOUT_ENTRIES: usize = 160_000;
pub(crate) const MAX_CHECKOUT_BYTES: usize = 3 * 1024 * 1024 * 1024;
pub(crate) const MAX_CHECKOUT_NAMES: usize = 8 * 1024 * 1024;
pub(crate) const MAX_PATH: usize = 2048;
pub(crate) const MAX_INDEX: usize = 24 * 1024 * 1024;
// Header, checksum, each v2 record with the maximum padding and the names.
const _: () = assert!(32 + MAX_CHECKOUT_ENTRIES * 70 + MAX_CHECKOUT_NAMES <= MAX_INDEX);
pub(crate) type Files = BTreeMap<String, (u32, Oid)>;
const INVALID: Error = Error::Invalid("Git index");

/// Git index v2, sorted by pathname. Zeroed stat fields force Git to
/// refresh the metadata on first use rather than trust fabricated times.
pub(crate) fn encode(files: impl Borrow<Files>) -> Vec<u8> {
    let files = files.borrow();
    let size = files
        .keys()
        .map(|p| (63 + p.len()).next_multiple_of(8))
        .sum::<usize>();
    let mut data = Vec::with_capacity(32 + size);
    data.extend_from_slice(b"DIRC\0\0\0\x02");
    data.extend_from_slice(&(files.len() as u32).to_be_bytes());
    for (path, &(mode, id)) in files {
        let start = data.len();
        data.extend_from_slice(&[0; 24]);
        data.extend_from_slice(&mode.to_be_bytes());
        data.extend_from_slice(&[0; 12]);
        data.extend_from_slice(&id.0);
        data.extend_from_slice(&(path.len() as u16).to_be_bytes());
        data.extend_from_slice(path.as_bytes());
        data.resize(start + (data.len() + 1 - start).next_multiple_of(8), 0);
    }
    data.extend_from_slice(&sha1(&data));
    data
}

pub(crate) fn valid_path(path: &str) -> Result<()> {
    if path.len() > MAX_PATH {
        return Err(Error::TooLarge);
    }
    for name in path.split('/') {
        tree::valid_name(name)?;
    }
    Ok(())
}

/// Accept exactly a plain stage-zero v2 index, plus the optional TREE
/// cache. Ignore stat metadata. Verify all staged IDs against HEAD later.
pub(crate) fn decode(raw: &[u8]) -> Result<Files> {
    if raw.len() < 32 || &raw[..4] != b"DIRC" {
        return Err(INVALID);
    }
    if raw[4..8] != 2u32.to_be_bytes() {
        return Err(Error::Unsupported("index version"));
    }
    let (body, sum) = raw.split_at(raw.len() - 20);
    if sha1(body) != sum {
        return Err(Error::Invalid("index checksum"));
    }
    let count = u32::from_be_bytes(body[8..12].try_into().map_err(|_| INVALID)?) as usize;
    if count > MAX_CHECKOUT_ENTRIES {
        return Err(Error::TooLarge);
    }
    let mut data = &body[12..];
    let mut files = Files::new();
    let mut names = MAX_CHECKOUT_NAMES;
    for _ in 0..count {
        let header = data.first_chunk::<62>().ok_or(INVALID)?;
        let flags = u16::from_be_bytes([header[60], header[61]]);
        if flags & 0xf000 != 0 {
            return Err(Error::Unsupported("index flags or merge stages"));
        }
        let len = flags as usize;
        let end = (62 + len + 1).next_multiple_of(8);
        let (entry, tail) = data.split_at_checked(end).ok_or(INVALID)?;
        if entry[62 + len..].iter().any(|&b| b != 0) {
            return Err(INVALID);
        }
        let mode = u32::from_be_bytes(header[24..28].try_into().map_err(|_| INVALID)?);
        let id = Oid(header[40..60].try_into().map_err(|_| INVALID)?);
        if !matches!(mode, 0o100644 | 0o100755 | 0o120000 | 0o160000) || id.0 == [0; 20] {
            return Err(INVALID);
        }
        let path = text(&entry[62..62 + len])?;
        valid_path(path)?;
        names = names.checked_sub(len).ok_or(Error::TooLarge)?;
        if files
            .last_key_value()
            .is_some_and(|(last, _)| last.as_str() >= path)
        {
            return Err(INVALID);
        }
        files.insert(path.into(), (mode, id));
        data = tail;
    }
    if !data.is_empty() {
        let header = data.first_chunk::<8>().ok_or(INVALID)?;
        let len = u32::from_be_bytes(header[4..].try_into().map_err(|_| INVALID)?) as usize;
        if &header[..4] != b"TREE" || data.len() - 8 != len {
            return Err(Error::Unsupported("index extension"));
        }
    }
    Ok(files)
}

#[derive(Default)]
struct Directory<'a> {
    name: &'a str,
    data: Vec<u8>,
}

impl Directory<'_> {
    fn add(&mut self, name: &str, mode: u32, id: Oid) {
        self.data
            .extend_from_slice(format!("{mode:o} {name}\0").as_bytes());
        self.data.extend_from_slice(&id.0);
    }
    fn object(self) -> Object {
        Object {
            kind: Kind::Tree,
            data: self.data,
        }
    }
}

fn finish(
    stack: &mut Vec<Directory<'_>>,
    depth: usize,
    store: &mut impl FnMut(&Object) -> Result<Oid>,
) -> Result<()> {
    while stack.len() > depth {
        let dir = stack.pop().ok_or(INVALID)?;
        let name = dir.name;
        let id = store(&dir.object())?;
        stack.last_mut().ok_or(INVALID)?.add(name, 0o40000, id);
    }
    Ok(())
}

/// Full paths sort as Git orders trees, with a slash after directory
/// names. Close each subtree as soon as the next file leaves it. The
/// caller can hash only (index validation) or write the resulting objects.
pub(crate) fn tree_id(files: &Files, mut store: impl FnMut(&Object) -> Result<Oid>) -> Result<Oid> {
    if files.len() > MAX_CHECKOUT_ENTRIES {
        return Err(Error::TooLarge);
    }
    let mut stack = vec![Directory::default()];
    let mut names = MAX_CHECKOUT_NAMES;
    let mut dirs = MAX_CHECKOUT_ENTRIES - files.len();
    for (path, &(mode, id)) in files {
        names = names.checked_sub(path.len()).ok_or(Error::TooLarge)?;
        let mut depth = 1;
        let mut offset = 0;
        let mut parts = path.split('/').peekable();
        while let Some(name) = parts.next() {
            if parts.peek().is_none() {
                finish(&mut stack, depth, &mut store)?;
                stack.last_mut().ok_or(INVALID)?.add(name, mode, id);
                break;
            }
            offset += name.len() + 1;
            if !stack.get(depth).is_some_and(|d| d.name == name) {
                dirs = dirs.checked_sub(1).ok_or(Error::TooLarge)?;
                if files.contains_key(&path[..offset - 1]) {
                    return Err(Error::Invalid("file/directory conflict"));
                }
                finish(&mut stack, depth, &mut store)?;
                stack.push(Directory {
                    name,
                    data: Vec::new(),
                });
            }
            depth += 1;
        }
    }
    finish(&mut stack, 1, &mut store)?;
    store(&stack.pop().ok_or(INVALID)?.object())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Vec<u8> {
        encode(Files::from([("a".into(), (0o100644, Oid([7; 20])))]))
    }

    fn resign(bytes: &mut Vec<u8>) {
        bytes.truncate(bytes.len() - 20);
        bytes.extend_from_slice(&sha1(bytes));
    }

    #[test]
    fn unsupported_index_versions_flags_and_partial_records_fail_with_valid_checksums() {
        let bytes = sample();
        assert_eq!(decode(&bytes).unwrap().len(), 1);
        for (at, value) in [
            (7, 3),
            (7, 4),
            (11, 2),
            (72, 0x10),
            (72, 0x20),
            (72, 0x40),
            (72, 0x80),
            (73, 0xff),
            (75, 1),
        ] {
            let mut changed = bytes.clone();
            changed[at] = value;
            resign(&mut changed);
            assert!(decode(&changed).is_err(), "byte {at}: {value}");
        }
        for n in 0..bytes.len() {
            assert!(decode(&bytes[..n]).is_err());
        }
    }

    #[test]
    fn file_directory_conflict_cannot_build_a_tree() {
        let mut files = decode(&sample()).unwrap();
        files.insert("a/b".into(), (0o100644, Oid([2; 20])));
        assert!(tree_id(&files, Object::id).is_err());
    }

    #[test]
    fn linux_sized_index_round_trips_above_the_transfer_entry_limit() {
        let files: Files = (0..=MAX_NODES)
            .map(|n| {
                (
                    format!("src/{:04}/file{n}", n / 100),
                    (0o100644, Oid([1; 20])),
                )
            })
            .collect();
        let root = tree_id(&files, Object::id).unwrap();
        let bytes = encode(files);
        assert!(bytes.len() < MAX_INDEX);
        let decoded = decode(&bytes).unwrap();
        assert_eq!(decoded.len(), MAX_NODES + 1);
        assert_eq!(tree_id(&decoded, Object::id).unwrap(), root);
    }
}
