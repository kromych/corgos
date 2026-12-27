//! Git index v2 and deterministic tree construction. Higher stages are
//! accepted only in Corgit's private conflict index.
use super::{text, tree, Error, Fs, Kind, Object, Oid, Result, MAX_OBJECT};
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
    encode_cached(files.borrow(), &Stats::new())
}

pub(crate) type Stats<'a> = BTreeMap<&'a str, [u32; 10]>;

/// A post-write stat alone could bless edits made by another process.
/// Only cache a regular file whose stable bytes match the staged object.
pub(crate) fn verified_stat(
    fs: &impl Fs,
    path: &str,
    (mode, id): (u32, Oid),
    budget: &mut usize,
) -> Option<[u32; 10]> {
    let stat = fs.index_stat(path).ok()??;
    let len = stat[9] as usize;
    if stat[6] != mode || len > MAX_OBJECT {
        return None;
    }
    *budget = budget.checked_sub(len)?;
    let data = fs.read(path, len).ok()?;
    if data.len() != len || fs.index_stat(path).ok()?? != stat {
        return None;
    }
    let matches = (Object {
        kind: Kind::Blob,
        data,
    })
    .id()
    .ok()?
        == id;
    matches.then_some(stat)
}

/// Read only a previously decoded index. Do not promote racy entries into
/// a fresh index with a later mtime. The next reader must rehash them.
pub(crate) fn stats<'a>(files: &'a Files, raw: &[u8], stamp: [u32; 10]) -> Stats<'a> {
    let mut out = Stats::new();
    let mut offset = 12;
    for name in files.keys() {
        let Some(bytes) = raw.get(offset..offset + 40) else {
            break;
        };
        let (words, _) = bytes.as_chunks::<4>();
        let entry: [u32; 10] = core::array::from_fn(|i| u32::from_be_bytes(words[i]));
        if entry[1] != 0 && entry[3] != 0 && entry[0..2] < stamp[2..4] && entry[2..4] < stamp[2..4]
        {
            out.insert(name, entry);
        }
        offset += (63 + name.len()).next_multiple_of(8);
    }
    out
}

pub(crate) type Stages = [Option<(u32, Oid)>; 3];
pub(crate) type Conflicts = BTreeMap<String, Stages>;

fn entry(data: &mut Vec<u8>, path: &str, (mode, id): (u32, Oid), stage: u16, mut words: [u32; 10]) {
    let start = data.len();
    words[6] = mode;
    for word in words {
        data.extend_from_slice(&word.to_be_bytes());
    }
    data.extend_from_slice(&id.0);
    let flags = (stage << 12) | path.len() as u16;
    data.extend_from_slice(&flags.to_be_bytes());
    data.extend_from_slice(path.as_bytes());
    data.resize(start + (data.len() + 1 - start).next_multiple_of(8), 0);
}

pub(crate) fn encode_cached(files: &Files, stats: &Stats<'_>) -> Vec<u8> {
    let size = files
        .keys()
        .map(|p| (63 + p.len()).next_multiple_of(8))
        .sum::<usize>();
    let mut data = Vec::with_capacity(32 + size);
    data.extend_from_slice(b"DIRC\0\0\0\x02");
    data.extend_from_slice(&(files.len() as u32).to_be_bytes());
    for (path, &file) in files {
        entry(
            &mut data,
            path,
            file,
            0,
            stats.get(path.as_str()).copied().unwrap_or_default(),
        );
    }
    data.extend_from_slice(&sha1(&data));
    data
}

/// A read-only alternate index for Git tools. Keep the operation
/// descriptor in its own optional extension so one atomic rename publishes
/// both the stage entries and the replay cursor.
pub(crate) fn encode_conflicts(
    files: &Files,
    conflicts: &Conflicts,
    state: &[u8],
) -> Result<Vec<u8>> {
    let mut data = Vec::from(&b"DIRC\0\0\0\x02\0\0\0\0"[..]);
    let mut count = 0usize;
    let mut names = MAX_CHECKOUT_NAMES;
    for path in files
        .keys()
        .chain(conflicts.keys())
        .collect::<alloc::collections::BTreeSet<_>>()
    {
        valid_path(path)?;
        if let Some(stages) = conflicts.get(path) {
            if files.contains_key(path) {
                return Err(INVALID);
            }
            for (i, file) in stages.iter().enumerate() {
                if let Some(file) = file {
                    names = names.checked_sub(path.len()).ok_or(Error::TooLarge)?;
                    entry(&mut data, path, *file, i as u16 + 1, [0; 10]);
                    count += 1;
                }
            }
        } else {
            names = names.checked_sub(path.len()).ok_or(Error::TooLarge)?;
            entry(&mut data, path, files[path], 0, [0; 10]);
            count += 1;
        }
        if count > MAX_CHECKOUT_ENTRIES {
            return Err(Error::TooLarge);
        }
    }
    if data.len() + state.len() + 28 > MAX_INDEX {
        return Err(Error::TooLarge);
    }
    data[8..12].copy_from_slice(&(count as u32).to_be_bytes());
    data.extend_from_slice(b"CRGS");
    data.extend_from_slice(&(state.len() as u32).to_be_bytes());
    data.extend_from_slice(state);
    data.extend_from_slice(&sha1(&data));
    Ok(data)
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
/// cache. Ignore stat metadata. Callers validate changes against HEAD.
pub(crate) fn decode(raw: &[u8]) -> Result<Files> {
    let (files, data) = decode_entries(raw, None)?;
    if !data.is_empty() {
        extension(data, b"TREE")?;
    }
    Ok(files)
}

pub(crate) fn decode_conflicts(raw: &[u8]) -> Result<(Files, Conflicts, &[u8])> {
    let mut conflicts = Conflicts::new();
    let (files, data) = decode_entries(raw, Some(&mut conflicts))?;
    Ok((files, conflicts, extension(data, b"CRGS")?))
}

fn extension<'a>(data: &'a [u8], expected: &[u8; 4]) -> Result<&'a [u8]> {
    let header = data.first_chunk::<8>().ok_or(INVALID)?;
    let len = u32::from_be_bytes(header[4..].try_into().map_err(|_| INVALID)?) as usize;
    if &header[..4] != expected || data.len() - 8 != len {
        return Err(Error::Unsupported("index extension"));
    }
    Ok(&data[8..])
}

fn decode_entries<'a>(
    raw: &'a [u8],
    mut conflicts: Option<&mut Conflicts>,
) -> Result<(Files, &'a [u8])> {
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
    let mut previous: Option<(&str, u16)> = None;
    for _ in 0..count {
        let header = data.first_chunk::<62>().ok_or(INVALID)?;
        let flags = u16::from_be_bytes([header[60], header[61]]);
        let stage = (flags >> 12) & 3;
        if flags & 0xc000 != 0 || (stage != 0 && conflicts.is_none()) {
            return Err(Error::Unsupported("index flags or merge stages"));
        }
        let len = (flags & 0x0fff) as usize;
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
        if previous.is_some_and(|(p, s)| p > path || (p == path && (s == 0 || s >= stage))) {
            return Err(INVALID);
        }
        previous = Some((path, stage));
        if stage == 0 {
            files.insert(path.into(), (mode, id));
        } else {
            let map = conflicts.as_deref_mut().ok_or(INVALID)?;
            map.entry(path.into()).or_default()[usize::from(stage - 1)] = Some((mode, id));
        }
        data = tail;
    }
    Ok((files, data))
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
    fn stat_hints_require_both_precise_timestamps_before_index_publication() {
        let files = decode(&sample()).unwrap();
        let index = [21, 200, 21, 100, 1, 2, 0o100644, 3, 4, 5];
        for (ctime, mtime, valid) in [
            ([20, 123], [21, 99], true),
            ([21, 100], [21, 99], false),
            ([20, 123], [21, 100], false),
            ([20, 0], [20, 123], false),
            ([20, 123], [20, 0], false),
            ([22, 123], [21, 99], false),
            ([20, 123], [21, 101], false),
        ] {
            let mut entry = index;
            entry[..2].copy_from_slice(&ctime);
            entry[2..4].copy_from_slice(&mtime);
            let raw = encode_cached(&files, &Stats::from([("a", entry)]));
            let good = stats(&files, &raw, index);
            assert_eq!(good.contains_key("a"), valid);
            let rewritten = encode_cached(&files, &good);
            let mut later = index;
            later[2] += 100;
            assert_eq!(stats(&files, &rewritten, later).contains_key("a"), valid);
        }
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
    fn alternate_stages_are_unique_ordered_and_never_valid_in_the_ordinary_index() {
        let file = (0o100644, Oid([7; 20]));
        let stages = Conflicts::from([("a".into(), [Some(file), Some(file), Some(file)])]);
        let files = Files::new();
        let raw = encode_conflicts(&files, &stages, b"operation").unwrap();
        assert_eq!(
            decode_conflicts(&raw).unwrap(),
            (files, stages, b"operation".as_slice())
        );
        assert!(decode(&raw).is_err());
        // Each "a" entry is exactly 64 bytes. Alter flag bits, the name,
        // the extension type and its length under a valid checksum.
        let extension = 12 + 3 * 64;
        for (at, value) in [
            (72, 0),
            (72, 0x30),
            (72 + 64, 0x10),
            (72 + 128, 0),
            (72 + 128, 0x20),
            (74, b'b'),
            (extension, b'X'),
            (extension + 7, 0xff),
        ] {
            let mut bad = raw.clone();
            bad[at] = value;
            resign(&mut bad);
            assert!(decode_conflicts(&bad).is_err(), "byte {at}: {value}");
        }
        for end in 0..raw.len() {
            assert!(decode_conflicts(&raw[..end]).is_err());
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
