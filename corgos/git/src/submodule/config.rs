//! Read path and URL pairs from the committed .gitmodules blob. Never
//! import settings into repository configuration or follow includes.
use crate::{index, text, Error, Result};
use alloc::{
    collections::{BTreeMap, BTreeSet},
    string::String,
};
use core::str::Chars;

pub(super) const LIMIT: usize = 64 * 1024;
const BAD: Error = Error::Invalid(".gitmodules");

fn comment(line: &str) -> bool {
    line.is_empty() || line.starts_with(['#', ';'])
}

// A backslash can quote a backslash or double quote. Reject control
// escapes and line continuations rather than interpreting another key.
fn literal(c: char, rest: &mut Chars<'_>) -> Result<char> {
    match c {
        '\\' => rest.next().filter(|c| matches!(c, '\\' | '"')).ok_or(BAD),
        _ => Ok(c),
    }
}

fn quoted(rest: &mut Chars<'_>, value: &mut String) -> Result<()> {
    while let Some(c) = rest.next() {
        if c == '"' {
            return Ok(());
        }
        value.push(literal(c, rest)?);
    }
    Err(BAD)
}

fn section(line: &str) -> Result<String> {
    let (kind, raw) = line.split_once([' ', '\t']).ok_or(BAD)?;
    let mut rest = raw.trim_ascii_start().chars();
    if !kind.eq_ignore_ascii_case("[submodule") || rest.next() != Some('"') {
        return Err(BAD);
    }
    let mut name = String::new();
    quoted(&mut rest, &mut name)?;
    if name.is_empty() || rest.next() != Some(']') || !comment(rest.as_str().trim_ascii_start()) {
        return Err(BAD);
    }
    Ok(name)
}

fn value(raw: &str) -> Result<String> {
    let mut rest = raw.trim_ascii_start().chars();
    let mut out = String::new();
    let mut end = 0;
    while let Some(c) = rest.next() {
        match c {
            '#' | ';' => break,
            '"' => quoted(&mut rest, &mut out)?,
            ' ' | '\t' => {
                out.push(c);
                continue;
            }
            _ => out.push(literal(c, &mut rest)?),
        }
        end = out.len();
    }
    out.truncate(end);
    Ok(out)
}

pub(super) fn parse(data: &[u8]) -> Result<BTreeMap<String, String>> {
    if data.len() > LIMIT {
        return Err(Error::TooLarge);
    }
    let raw = text(data)?;
    if raw
        .lines()
        .any(|s| s.chars().any(|c| c.is_control() && c != '\t'))
    {
        return Err(BAD);
    }
    let mut lines = raw
        .lines()
        .map(str::trim_ascii)
        .filter(|s| !comment(s))
        .peekable();
    let mut names = BTreeSet::new();
    let mut modules = BTreeMap::new();
    while let Some(header) = lines.next() {
        if !names.insert(section(header)?) {
            return Err(BAD);
        }
        let mut settings = BTreeMap::new();
        while let Some(line) = lines.next_if(|s| !s.starts_with('[')) {
            let (key, raw) = line.split_once('=').unwrap_or((line, ""));
            let key = key.trim_ascii_end().to_ascii_lowercase();
            if !key.starts_with(|c: char| c.is_ascii_alphabetic())
                || !key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                || settings.insert(key, value(raw)?).is_some()
            {
                return Err(BAD);
            }
        }
        let path = settings.remove("path").ok_or(BAD)?;
        let url = settings.remove("url").ok_or(BAD)?;
        index::valid_path(&path)?;
        if url.is_empty()
            || url.contains('\t')
            || settings.get("update").is_some_and(|s| s.starts_with('!'))
            || modules.insert(path, url).is_some()
        {
            return Err(BAD);
        }
    }
    Ok(modules)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_escaped_subsections_and_preserves_quoted_comments() {
        let raw = br#"
            # Optional fields are not imported.
            [SubModule "a\"b"] ; quoted name
                Path = lib/"a #1"  # comment
                URL = "../lib; a"   ; comment
                branch = release
                shallow
            [submodule "other"]
                url = ../other
                path = lib/other
        "#;
        let modules = parse(raw).unwrap();
        assert_eq!(modules.len(), 2);
        assert_eq!(modules["lib/a #1"], "../lib; a");
        assert_eq!(modules["lib/other"], "../other");
    }

    #[test]
    fn refuses_ambiguous_or_incomplete_settings() {
        let valid = "[submodule \"a\"]\r\npath = a\r\nurl = ../a\r\n";
        assert_eq!(parse(valid.as_bytes()).unwrap()["a"], "../a");
        for suffix in [
            "UrL = ../b",
            "path = a",
            "update = !run",
            "branch = \"unterminated",
            "branch = b\\\nother",
            "[submodule \"a\"]\npath=b\nurl=../b",
            "[submodule \"b\"]\npath=a\nurl=../b",
            "[submodule \"b\"]\npath=b",
            "[submodule \"b\"]\nurl=../b",
            "[submodule \"b\"]\npath=../b\nurl=../b",
            "[include]\npath=foo",
            "# hidden NUL\0",
        ] {
            assert!(
                parse(alloc::format!("{valid}{suffix}").as_bytes()).is_err(),
                "{suffix}"
            );
        }
        assert_eq!(parse(&alloc::vec![b' '; LIMIT + 1]), Err(Error::TooLarge));
    }
}
