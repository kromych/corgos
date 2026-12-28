//! Populate only gitlinks found in the just-verified tree. Read the matching
//! configuration by object ID, never from an editable checkout or a symlink.
mod config;

use crate::{
    advertise,
    clone::{Outcome, Remote},
    index, join,
    network::{network_url, ssh_target},
    progress, require, tree, Entry, Error, Fs, Head, Kind, Oid, Repository, Result,
};
use alloc::{format, string::String, vec, vec::Vec};

pub(crate) const MAX_MODULES: usize = 128;
const MAX_DEPTH: usize = 8;
const BAD: Error = Error::Invalid("submodule URL");

fn https(url: &str) -> Result<&str> {
    advertise::discovery_url(url)?;
    Ok(url["https://".len()..].split_once('/').ok_or(BAD)?.0)
}

// A relative module URL starts at the repository directory itself.
// Keep the authority separate so ".." can never change the destination.
fn relative(prefix: &str, base: &str, url: &str) -> Result<String> {
    let mut parts: Vec<_> = base.trim_end_matches('/').split('/').collect();
    for part in url.split('/') {
        match part {
            "." => (),
            ".." => {
                parts.pop().ok_or(BAD)?;
            }
            "" => return Err(BAD),
            name => parts.push(name),
        }
    }
    if parts.is_empty() {
        return Err(BAD);
    }
    Ok(format!("{prefix}{}", parts.join("/")))
}

fn resolve(parent: &str, url: &str) -> Result<String> {
    if url.len() > 4096 || url.starts_with('-') || url.chars().any(char::is_control) {
        return Err(BAD);
    }
    let rel = url.starts_with("./") || url.starts_with("../");
    if !network_url(parent) {
        // Only an explicitly local source may name another local repository.
        if url.starts_with("https://") {
            https(url)?;
            return Ok(url.into());
        }
        if network_url(url) || !(rel || url.starts_with('/')) {
            return Err(BAD);
        }
        return Ok(join(parent, url));
    }
    if parent.starts_with("https://") {
        let host = https(parent)?;
        let child = if rel {
            let (prefix, base) = parent.split_at("https://".len() + host.len() + 1);
            relative(prefix, base, url)?
        } else {
            url.into()
        };
        if !https(&child)?.eq_ignore_ascii_case(host) {
            return Err(BAD);
        }
        return Ok(child);
    }
    let from = ssh_target(parent)?;
    if url.starts_with("https://") && https(url)?.eq_ignore_ascii_case(from.host) {
        return Ok(url.into());
    }
    let child = if rel {
        let path = from.path.trim_start_matches('/');
        relative(&parent[..parent.len() - path.len()], path, url)?
    } else {
        url.into()
    };
    let to = ssh_target(&child)?;
    if to.user != from.user || to.port != from.port || !to.host.eq_ignore_ascii_case(from.host) {
        return Err(BAD);
    }
    Ok(child)
}

struct Child {
    path: String,
    source: String,
    pin: Oid,
    depth: usize,
}

fn children(
    fs: &impl Fs,
    source: &str,
    dest: &str,
    result: &mut Outcome,
    depth: usize,
    pending: &mut Vec<Child>,
    done: usize,
) -> Result<()> {
    if result.links.is_empty() {
        return Ok(());
    }
    if depth >= MAX_DEPTH || done + pending.len() + result.links.len() > MAX_MODULES {
        return Err(Error::TooLarge);
    }
    let Some((0o100644 | 0o100755, id)) = result.modules else {
        return Err(Error::Invalid("missing or nonregular .gitmodules"));
    };
    let repo = Repository::open(fs, dest)?;
    let blob = repo.object(id)?;
    if blob.kind != Kind::Blob {
        return Err(Error::Invalid(".gitmodules object"));
    }
    let mut urls = config::parse(&blob.data)?;
    for (rel, pin) in result.links.drain(..).rev() {
        let url = urls
            .remove(&rel)
            .ok_or(Error::Invalid("missing submodule URL"))?;
        let path = join(dest, &rel);
        if path.len() > index::MAX_PATH {
            return Err(Error::TooLarge);
        }
        for parent in tree::new_parents(&rel, "") {
            require(fs, &join(dest, parent), Entry::Directory)?;
        }
        require(fs, &path, Entry::Directory)?;
        if !fs.list(&path)?.is_empty() {
            return Err(Error::Exists);
        }
        pending.push(Child {
            path,
            source: resolve(source, &url)?,
            pin,
            depth: depth + 1,
        });
    }
    Ok(())
}

pub(crate) fn populate(
    fs: &impl Fs,
    source: &str,
    dest: &str,
    total: &mut Outcome,
    remote: &mut Remote<'_>,
) -> Result<usize> {
    let mut pending = Vec::new();
    let mut done = 0;
    children(fs, source, dest, total, 0, &mut pending, done)?;
    // Keep recursion off the process stack and release every parent's
    // packs and decoder state before opening its children.
    while let Some(Child {
        path,
        source,
        pin,
        depth,
    }) = pending.pop()
    {
        let mut child = if network_url(&source) {
            remote(&source, &path, &[], Some(pin))?
        } else {
            progress::announce(fs.clone_progress(), &source);
            let src = Repository::open(fs, &source)?;
            let mut dst = Repository::prepare(fs, &path, false)?;
            src.transfer(&dst, vec![(pin, Some(Kind::Commit))])?;
            let result = dst.checkout(&path, pin)?;
            dst.remember_source(&src, &Head::Detached(pin))?;
            dst.publish("HEAD", format!("{pin}\n").as_bytes())?;
            dst.io.finish(result, 0)
        };
        done += 1;
        total.files += child.files;
        total.refs += child.refs;
        total.bytes += child.bytes;
        total.written += child.written;
        total.network += child.network;
        children(fs, &source, &path, &mut child, depth, &mut pending, done)?;
    }
    Ok(done)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn relative_paths_stay_under_the_same_authority() {
        let parent = "https://code.example.org/team/repo.git/";
        assert_eq!(
            resolve(parent, "../lib").unwrap(),
            "https://code.example.org/team/lib"
        );
        assert_eq!(
            resolve("ssh://git@server:2222/team/repo", "../lib").unwrap(),
            "ssh://git@server:2222/team/lib"
        );
        for url in [
            "../../../other/foo",
            "//other/foo",
            "file:///tmp/a",
            "ssh://git@server/foo",
            "/tmp/local",
        ] {
            assert!(resolve(parent, url).is_err(), "{url}");
        }
        for url in [
            "other@server:team/lib",
            "git@other:team/lib",
            "ssh://git@server:22/lib",
        ] {
            assert!(resolve("ssh://git@server:2222/team/repo", url).is_err());
        }
    }
}
