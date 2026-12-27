use super::{index::MAX_PATH, text, Error, Oid, Result};
use alloc::{format, string::String, vec::Vec};

pub(crate) struct TreeEntry<'a> {
    pub mode: &'a str,
    pub name: &'a str,
    pub id: Oid,
}

pub(crate) fn valid_name(name: &str) -> Result<()> {
    if matches!(name, "" | "." | "..")
        || name.eq_ignore_ascii_case(".git")
        || name.contains(['/', '\\'])
        || name.chars().any(char::is_control)
    {
        return Err(Error::Invalid("tree name"));
    }
    Ok(())
}

/// Resolve only leading parent steps, where the ancestors are known directories.
/// Never cancel "name/.." lexically: name could be a link on disk. Keep the
/// original spelling (including "./") for the symlink and Git blob checksum.
pub(crate) fn link_destination(path: &str, target: &str) -> Result<String> {
    if target.len() > MAX_PATH {
        return Err(Error::TooLarge);
    }
    let mut parts: Vec<_> = path.split('/').collect();
    parts.pop();
    let mut named = false;
    for name in target.split('/') {
        match name {
            "." => (),
            ".." if !named && !parts.is_empty() => {
                parts.pop();
            }
            _ => {
                valid_name(name)?;
                parts.push(name);
                named = true;
            }
        }
    }
    if !named {
        return Err(Error::Invalid("symbolic link target"));
    }
    let dest = parts.join("/");
    if dest.len() > MAX_PATH {
        return Err(Error::TooLarge);
    }
    Ok(dest)
}

/// Full paths are sorted, so a directory's children form one contiguous run.
/// Only visit the parents we have yet to create or check for this run.
pub(crate) fn new_parents<'a>(path: &'a str, previous: &'a str) -> impl Iterator<Item = &'a str> {
    path.match_indices('/')
        .filter_map(move |(end, _)| (!previous.starts_with(&path[..=end])).then_some(&path[..end]))
}

// Historical trees can name byte strings and include the old regular
// file permission bits. Connectivity checks never create paths. Keep
// the stricter checkout rules in entries(), including the mode whitelist.
fn records(mut data: &[u8], mut visit: impl FnMut(&[u8], &[u8], Oid) -> Result<()>) -> Result<()> {
    while !data.is_empty() {
        let end = data
            .iter()
            .position(|&b| b == 0)
            .ok_or(Error::Invalid("tree entry"))?;
        let header = &data[..end];
        let sep = header
            .iter()
            .take(7)
            .position(|&b| b == b' ')
            .ok_or(Error::Invalid("tree mode"))?;
        let (raw, rest) = data[end + 1..]
            .split_first_chunk::<20>()
            .ok_or(Error::Invalid("tree ID"))?;
        if *raw == [0; 20] {
            return Err(Error::Invalid("tree ID"));
        }
        visit(&header[..sep], &header[sep + 1..], Oid(*raw))?;
        data = rest;
    }
    Ok(())
}

pub(crate) fn links(
    data: &[u8],
    mut visit: impl FnMut(Oid, super::Kind) -> Result<()>,
) -> Result<()> {
    use super::Kind;
    records(data, |mode, name, id| {
        if matches!(name, b"" | b"." | b"..")
            || name.eq_ignore_ascii_case(b".git")
            || name.contains(&b'/')
        {
            return Err(Error::Invalid("tree name"));
        }
        match mode {
            b"40000" | b"040000" => visit(id, Kind::Tree),
            b"160000" => Ok(()),
            b"120000" | [b'1', b'0', b'0', b'0'..=b'7', b'0'..=b'7', b'0'..=b'7'] => {
                visit(id, Kind::Blob)
            }
            _ => Err(Error::Invalid("tree mode")),
        }
    })
}

pub(crate) fn entries(
    data: &[u8],
    mut visit: impl FnMut(TreeEntry<'_>) -> Result<()>,
) -> Result<()> {
    records(data, |mode, name, id| {
        let mode = text(mode)?;
        if !matches!(mode, "40000" | "100644" | "100755" | "120000" | "160000") {
            return Err(Error::Invalid("tree mode"));
        }
        let name = text(name)?;
        valid_name(name)?;
        visit(TreeEntry { mode, name, id })
    })
}

pub(crate) fn print(data: &[u8], out: &mut dyn FnMut(&[u8]) -> Result<()>) -> Result<()> {
    entries(data, |entry| {
        let kind = match entry.mode {
            "40000" => "tree",
            "160000" => "commit",
            _ => "blob",
        };
        out(format!("{:0>6} {kind} {}\t{}\n", entry.mode, entry.id, entry.name).as_bytes())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn historical_modes_and_raw_names_are_links_only() {
        for header in [
            b"100664 file".as_slice(),
            b"100600 private",
            b"100644 non-utf8-\xff",
        ] {
            let mut raw = header.to_vec();
            raw.push(0);
            raw.extend([2; 20]);
            let mut ids = Vec::new();
            links(&raw, |id, kind| {
                ids.push((id, kind));
                Ok(())
            })
            .unwrap();
            assert_eq!(ids, [(Oid([2; 20]), crate::Kind::Blob)]);
            assert!(entries(&raw, |_| panic!()).is_err());
        }
        for header in [
            "100888 invalid",
            "100644 .git",
            "100664 ..",
            "100755 x/y",
            "60000 device",
        ] {
            let mut raw = format!("{header}\0").into_bytes();
            raw.extend([2; 20]);
            assert!(links(&raw, |_, _| panic!()).is_err());
        }
    }

    #[test]
    fn relative_link_targets_must_remain_inside_the_checkout() {
        let name = "arch/arm64/tools/syscall_64.tbl";
        assert_eq!(
            link_destination(name, "../.././../scripts/syscall.tbl").unwrap(),
            "scripts/syscall.tbl"
        );
        for target in [
            "",
            "/",
            "/tmp/file",
            "../../../../outside",
            "./../.gIt/config",
            "../link/../file",
            ".",
            "a//b",
            "a\\b",
            "a\0b",
            "a\nb",
        ] {
            assert!(link_destination(name, target).is_err(), "{target:?}");
        }
        assert_eq!(
            link_destination(name, &"a".repeat(MAX_PATH + 1)),
            Err(Error::TooLarge)
        );
    }

    #[test]
    fn refuse_metadata_paths_and_truncated_tree_ids_before_visiting() {
        for name in [".", "..", ".git", ".GIT", "a/b", "x\\y", "line\n"] {
            let mut raw = format!("100644 {name}\0").into_bytes();
            raw.extend_from_slice(&[1; 20]);
            assert_eq!(
                entries(&raw, |_| panic!()),
                Err(Error::Invalid("tree name"))
            );
        }
        let mut short = b"40000 x\0".to_vec();
        short.extend_from_slice(&[0; 19]);
        assert_eq!(
            entries(&short, |_| panic!()),
            Err(Error::Invalid("tree ID"))
        );
        let mut null = b"160000 link\0".to_vec();
        null.extend_from_slice(&[0; 20]);
        assert_eq!(entries(&null, |_| panic!()), Err(Error::Invalid("tree ID")));
    }
}
