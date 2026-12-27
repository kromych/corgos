use super::{text, Error, Oid, Result};
use alloc::format;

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

pub(crate) fn entries(
    mut data: &[u8],
    mut visit: impl FnMut(TreeEntry<'_>) -> Result<()>,
) -> Result<()> {
    while !data.is_empty() {
        let end = data
            .iter()
            .position(|&b| b == 0)
            .ok_or(Error::Invalid("tree entry"))?;
        let (mode, name) = text(&data[..end])?
            .split_once(' ')
            .ok_or(Error::Invalid("tree mode"))?;
        if !matches!(mode, "40000" | "100644" | "100755" | "120000" | "160000") {
            return Err(Error::Invalid("tree mode"));
        }
        valid_name(name)?;
        let (raw, rest) = data[end + 1..]
            .split_first_chunk::<20>()
            .ok_or(Error::Invalid("tree ID"))?;
        visit(TreeEntry {
            mode,
            name,
            id: Oid(*raw),
        })?;
        data = rest;
    }
    Ok(())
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
    }
}
