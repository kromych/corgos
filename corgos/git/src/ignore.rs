//! Untracked file enumeration. Ignore rules never hide already tracked
//! changes. Do not follow symbolic links or descend into other repositories.
use super::{
    index::{self, Files, MAX_CHECKOUT_ENTRIES, MAX_CHECKOUT_NAMES},
    join,
    staging::Paths,
    text, tree, Entry, Error, Fs, Result,
};
use alloc::{collections::BTreeSet, string::String, vec, vec::Vec};

#[derive(Default)]
struct Rules {
    lines: Vec<(String, String)>,
    bytes: usize,
}

impl Rules {
    fn append(&mut self, base: &str, data: &[u8]) -> Result<()> {
        for line in text(data.strip_prefix(b"\xef\xbb\xbf").unwrap_or(data))?.lines() {
            // The first trailing space is literal after an odd run of
            // escapes. Keep it for glob() to consume along with the slash.
            let trimmed = line.trim_end_matches(' ');
            let escaped = trimmed.len() < line.len()
                && trimmed.bytes().rev().take_while(|&b| b == b'\\').count() % 2 != 0;
            let line = &line[..trimmed.len() + usize::from(escaped)];
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if line.len() > index::MAX_PATH || line.contains('\0') {
                return Err(Error::Invalid("ignore pattern"));
            }
            self.bytes += line.len() + base.len();
            if self.bytes > 1024 * 1024 || self.lines.len() >= 8192 {
                return Err(Error::TooLarge);
            }
            self.lines.push((base.into(), line.into()));
        }
        Ok(())
    }

    fn ignored(&self, path: &str, name: &str, dir: bool) -> Result<bool> {
        for (base, line) in self.lines.iter().rev() {
            let rule = line.strip_prefix('!').unwrap_or(line);
            if rule.ends_with('/') && !dir {
                continue;
            }
            let pat = rule.trim_end_matches('/');
            let (pat, target) = if pat.contains('/') {
                (pat.strip_prefix('/').unwrap_or(pat), &path[base.len()..])
            } else {
                (pat, name)
            };
            if glob(pat.as_bytes(), target.as_bytes())? {
                return Ok(!line.starts_with('!'));
            }
        }
        Ok(false)
    }
}

// Keep a bit per reachable input position. Nested wildcards must never
// turn into recursive, exponential searches on the guest.
fn glob(mut pat: &[u8], name: &[u8]) -> Result<bool> {
    if !pat.iter().any(|b| b"*?[\\".contains(b)) {
        return Ok(pat == name);
    }
    let mut positions = vec![false; name.len() + 1];
    positions[0] = true;
    let mut boundary = true;
    while let Some((&ch, rest)) = pat.split_first() {
        pat = rest;
        if ch == b'*' {
            let recursive = boundary && (pat == b"*" || pat.starts_with(b"*/"));
            if recursive {
                pat = &pat[1..];
                if pat.is_empty() {
                    return Ok(positions.iter().any(|&v| v));
                }
                pat = &pat[1..];
                let mut seen = false;
                for i in 0..name.len() {
                    seen |= positions[i];
                    positions[i + 1] |= seen && name[i] == b'/';
                }
                continue;
            }
            for i in 0..name.len() {
                positions[i + 1] |= positions[i] && name[i] != b'/';
            }
        } else {
            let mut literal = ch;
            let mut set = None;
            if ch == b'\\' {
                let (&next, tail) = pat.split_first().ok_or(Error::Invalid("ignore escape"))?;
                literal = next;
                pat = tail;
            } else if ch == b'[' {
                let end = pat
                    .iter()
                    .position(|&b| b == b']')
                    .ok_or(Error::Unsupported("ignore class"))?;
                let class = &pat[..end];
                if class.is_empty() || class.contains(&b'[') || class.contains(&b'\\') {
                    return Err(Error::Unsupported("ignore class"));
                }
                set = Some(class);
                pat = &pat[end + 1..];
            }
            for i in (0..name.len()).rev() {
                positions[i + 1] = positions[i]
                    && match set {
                        Some(class) => name[i] != b'/' && class_matches(class, name[i]),
                        None if ch == b'?' => name[i] != b'/',
                        None => name[i] == literal,
                    };
            }
            positions[0] = false;
        }
        boundary = ch == b'/';
    }
    Ok(positions[name.len()])
}

fn class_matches(mut class: &[u8], ch: u8) -> bool {
    let negate = matches!(class.first(), Some(b'!' | b'^'));
    if negate {
        class = &class[1..];
    }
    while let Some((&first, rest)) = class.split_first() {
        class = rest;
        if let [b'-', last, tail @ ..] = rest {
            if (first..=*last).contains(&ch) {
                return !negate;
            }
            class = tail;
        } else if ch == first {
            return !negate;
        }
    }
    negate
}

pub(crate) fn untracked(
    fs: &impl Fs,
    root: &str,
    files: &Files,
    paths: &Paths<'_>,
    exclude: Option<&[u8]>,
    missing: Option<&BTreeSet<&str>>,
) -> Result<BTreeSet<String>> {
    let mut rules = Rules::default();
    if let Some(data) = exclude {
        rules.append("", data)?;
    }
    let mut out = BTreeSet::new();
    let mut budget = MAX_CHECKOUT_NAMES;
    let mut count = MAX_CHECKOUT_ENTRIES * 2;
    let mut pending = vec![(String::new(), rules.lines.len())];
    while let Some((base, keep)) = pending.pop() {
        rules.lines.truncate(keep);
        let dir = if base.is_empty() {
            String::from(root)
        } else {
            join(root, base.trim_end_matches('/'))
        };
        if !base.is_empty() && fs.kind(&join(&dir, ".git"))?.is_some() {
            continue;
        }
        let ignore = join(&dir, ".gitignore");
        if fs.kind(&ignore)? == Some(Entry::File) {
            rules.append(&base, &fs.read(&ignore, 1024 * 1024)?)?;
        }
        for name in fs.list(&dir)? {
            if name.eq_ignore_ascii_case(".git") {
                continue;
            }
            tree::valid_name(&name)?;
            let mut rel = base.clone();
            rel.push_str(&name);
            if !paths.relevant(&rel) {
                continue;
            }
            count = count.checked_sub(1).ok_or(Error::TooLarge)?;
            if rel.len() > index::MAX_PATH {
                return Err(Error::TooLarge);
            }
            // Status already examined the tracked files. Only paths
            // reported as missing might now be directories with new files.
            let tracked = files.get(&rel);
            if tracked.is_some_and(|&(m, _)| {
                m == 0o160000 || missing.is_some_and(|set| !set.contains(rel.as_str()))
            }) {
                continue;
            }
            let is_dir = match fs.kind(&join(root, &rel))? {
                Some(Entry::Directory) => true,
                Some(_) if tracked.is_some() => continue,
                Some(_) => false,
                None => continue,
            };
            if rules.ignored(&rel, &name, is_dir)? {
                continue;
            }
            budget = budget.checked_sub(rel.len()).ok_or(Error::TooLarge)?;
            if is_dir {
                rel.push('/');
                pending.push((rel, rules.lines.len()));
            } else if paths.contains(&rel) {
                out.insert(rel);
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn directory_wildcards_and_rule_precedence() {
        let mut rules = Rules::default();
        rules
            .append(
                "",
                b"# build output\n*.o\n/target/\nfoo/**/a[0-9]?.c\n!keep.o\n",
            )
            .unwrap();
        for (path, expected) in [
            ("foo/a1a.c", true),
            ("foo/x/y/a11.c", true),
            ("foo/bb1a.c", false),
            ("tmp/target", false),
            ("target", true),
            ("dir/ab.o", true),
            ("dir/keep.o", false),
        ] {
            let name = path.rsplit('/').next().unwrap();
            assert_eq!(
                rules.ignored(path, name, name == "target").unwrap(),
                expected,
                "{path}"
            );
        }
        assert!(!glob(b"foo/*.o", b"foo/bar/a.o").unwrap());
        assert!(glob(b"\\!config", b"!config").unwrap());
    }
}
