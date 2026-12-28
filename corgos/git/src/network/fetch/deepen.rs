//! Relative depth extends the exact shallow roots declared to upload-pack.
//! Git can omit those commits, even without any have lines. Verify the
//! missing edges against their trees, then open their parent edges explicitly.
use super::{
    receive_v2, target, transfer, v2, CloneOptions, Error, Fs, Kind, Oid, Repository, Result,
    Selection, Storage, Transport, MAX_NODES,
};
use crate::management::Fetch;
use alloc::{collections::BTreeSet, format, string::String, vec, vec::Vec};

const COMPLETE: u32 = i32::MAX as u32;
const LIMIT: usize = 41 * MAX_NODES;
const DEPTH: Error = Error::Invalid("fetch depth");
const BAD: Error = Error::Invalid("shallow boundary update");

pub(crate) fn options<'a, 'b>(rest: &'a [&'b str]) -> Result<(Option<u32>, &'a [&'b str])> {
    let (depth, rest) = match rest {
        ["--unshallow", args @ ..] => (COMPLETE, args),
        ["--deepen", value, args @ ..] => (depth(value)?, args),
        [flag, args @ ..] if flag.starts_with("--deepen=") => (depth(&flag[9..])?, args),
        [flag, ..] if flag.starts_with('-') => return Err(DEPTH),
        _ => return Ok((None, rest)),
    };
    if rest.iter().any(|arg| arg.starts_with('-')) {
        return Err(DEPTH);
    }
    Ok((Some(depth), rest))
}

fn depth(value: &str) -> Result<u32> {
    value
        .parse::<u32>()
        .ok()
        .filter(|n| (1..COMPLETE).contains(n) && value.bytes().all(|c| c.is_ascii_digit()))
        .ok_or(DEPTH)
}

pub(crate) fn run(
    fs: &impl Fs,
    root: &str,
    args: &[&str],
    remote: Option<&str>,
    depth: u32,
    peer: &mut impl Transport,
) -> Result<Oid> {
    let (url, name) = match args {
        [url] => (*url, "HEAD"),
        [url, name] => (*url, *name),
        _ => return Err(DEPTH),
    };
    if !url.starts_with("https://") {
        return Err(Error::Unsupported("deepening requires HTTPS"));
    }
    let mut repo = Repository::open(fs, root)?;
    let old = repo
        .load_shallow()?
        .ok_or(Error::Invalid("repository is complete"))?;
    let declared = repo.shallow_commits()?.clone();
    if declared.is_empty() || declared.len() > MAX_NODES {
        return Err(BAD);
    }
    for &id in &declared {
        if repo.object(id)?.kind != Kind::Commit {
            return Err(BAD);
        }
    }
    let origin = repo.promisor_url()?;
    if origin.as_deref().is_some_and(|origin| origin != url) {
        return Err(Error::Invalid("partial clone requires its promisor origin"));
    }
    let selection = Selection {
        depth: Some(depth),
        blobs_omitted: origin.is_some(),
        declared,
        ..Selection::default()
    };
    let features = v2::discover(peer, url)?;
    features.check(&CloneOptions {
        depth: selection.depth,
        blobs_omitted: selection.blobs_omitted,
        ..CloneOptions::default()
    })?;
    let listing = v2::list(peer, url, true, true)?;
    let (key, id) = target(name, &listing.advertisement())?;
    let fetch = repo.begin_fetch(key, url, remote, true)?;
    receive_v2(
        Storage::Fetch,
        &mut repo,
        vec![(id, Some(Kind::Commit))],
        url,
        peer,
        &selection,
        features,
    )?;
    validate(&repo, &selection)?;
    publish(&repo, &old, selection, fetch, id)?;
    Ok(id)
}

fn parents(
    repo: &Repository<'_, impl Fs>,
    id: Oid,
    mut parent: impl FnMut(Oid) -> Result<()>,
) -> Result<()> {
    let obj = repo.object(id)?;
    if obj.kind != Kind::Commit {
        return Err(BAD);
    }
    transfer::links(&obj, |id, kind| {
        if kind == Kind::Commit {
            parent(id)?;
        }
        Ok(())
    })
}

// These are new graph roots even if the advertised branch tip and old
// shallow commits are all present locally. Missing any parent is fatal.
pub(super) fn require_parents(
    repo: &Repository<'_, impl Fs>,
    selection: &Selection,
    roots: &mut Vec<(Oid, Option<Kind>)>,
) -> Result<()> {
    let removed = selection.removed.borrow();
    if removed.is_empty()
        || (selection.depth == Some(COMPLETE)
            && (removed.len() != selection.declared.len()
                || !selection.shallow.borrow().is_empty()))
    {
        return Err(BAD);
    }
    for &id in removed.iter() {
        parents(repo, id, |parent| {
            if roots.len() >= MAX_NODES {
                return Err(Error::TooLarge);
            }
            roots.push((parent, Some(Kind::Commit)));
            Ok(())
        })?;
    }
    Ok(())
}

// New cut points must occur exactly N parent steps behind a removed root.
// Use breadth-first traversal for merges and do not walk a complete history
// when no new cuts are proposed. The pack verifier already checked its edges.
fn validate(repo: &Repository<'_, impl Fs>, selection: &Selection) -> Result<()> {
    let new = selection.shallow.borrow();
    if new.is_empty() {
        return Ok(());
    }
    let mut level = selection.removed.borrow().clone();
    let mut seen = level.clone();
    for _ in 0..selection.depth.ok_or(BAD)? {
        if level.is_empty() {
            return Err(BAD);
        }
        let mut next = BTreeSet::new();
        for id in level {
            parents(repo, id, |parent| {
                if seen.insert(parent) {
                    if seen.len() > MAX_NODES {
                        return Err(Error::TooLarge);
                    }
                    next.insert(parent);
                }
                Ok(())
            })?;
        }
        level = next;
    }
    if !new.is_subset(&level) {
        return Err(BAD);
    }
    Ok(())
}

fn publish(
    repo: &Repository<'_, impl Fs>,
    old: &[u8],
    selection: Selection,
    fetch: Fetch,
    id: Oid,
) -> Result<()> {
    let removed = selection.removed.into_inner();
    let mut next = selection.shallow.into_inner();
    next.extend(selection.declared.difference(&removed).copied());
    let mut data = String::new();
    for boundary in next {
        data.push_str(&format!("{boundary}\n"));
    }
    if data.len() > LIMIT {
        return Err(Error::TooLarge);
    }
    // Hold shallow.lock across both observations and ref publication. A
    // stale marker or competing tracking update leaves the old cuts intact.
    let check = || {
        if repo.read("shallow", LIMIT)? != old {
            return Err(Error::Invalid("concurrent shallow change"));
        }
        repo.finish_fetch(fetch, id)
    };
    if data.is_empty() {
        repo.locked("shallow", || {
            check()?;
            repo.fs.remove_file(&repo.path("shallow", false)?)
        })
    } else {
        repo.publish_if("shallow", data.as_bytes(), |_| check())
    }
}
