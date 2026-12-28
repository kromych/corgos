mod incoming;
use super::{packet, Transport, UPLOAD};
use crate::{
    advertise::{self, Advertisement},
    index::MAX_NODES,
    pack::{self, wire::Storage},
    refs, transfer, Error, Fs, Head, Kind, Oid, Repository, Result,
};
use alloc::{
    collections::{BTreeMap, BTreeSet},
    format,
    vec::Vec,
};

const MISSING: Error = Error::Invalid("incomplete remote object graph");
const BAD_HEAD: Error = Error::Invalid("advertised HEAD");

fn is_branch(name: &str) -> bool {
    name == "HEAD" || name.starts_with("refs/heads/")
}

/// The server can omit objects reachable from the acknowledged commit.
/// Verify each boundary against that graph, not just the local object
/// directory. In particular an unrelated local blob cannot satisfy a
/// broken transfer. Search changed directories before the subtrees already
/// proven to be shared. Usually just one commit and a few trees suffice.
fn verify_boundary(
    repo: &Repository<'_, impl Fs>,
    base: Oid,
    mut missing: BTreeMap<Oid, Kind>,
) -> Result<()> {
    let mut pending = alloc::vec![(base, Kind::Commit)];
    let mut deferred = Vec::new();
    let mut visited = BTreeSet::new();
    let mut bytes = 512usize * 1024 * 1024;
    while !missing.is_empty() {
        let (id, expected) = pending.pop().or_else(|| deferred.pop()).ok_or(MISSING)?;
        if !visited.insert(id) {
            continue;
        }
        if visited.len() > MAX_NODES {
            return Err(Error::TooLarge);
        }
        let obj = repo.object(id)?;
        if obj.kind != expected || missing.remove(&id).is_some_and(|k| k != expected) {
            return Err(MISSING);
        }
        bytes = bytes.checked_sub(obj.data.len()).ok_or(Error::TooLarge)?;
        if missing.is_empty() {
            break;
        }
        transfer::links(&obj, |child, kind| {
            let shared = missing.remove(&child);
            if let Some(k) = shared {
                let local = repo.object(child)?;
                bytes = bytes.checked_sub(local.data.len()).ok_or(Error::TooLarge)?;
                if kind != k || local.kind != k {
                    return Err(MISSING);
                }
            }
            if kind != Kind::Blob && !visited.contains(&child) && !missing.is_empty() {
                if pending.len() + deferred.len() >= MAX_NODES {
                    return Err(Error::TooLarge);
                }
                if shared.is_some() || kind == Kind::Commit {
                    deferred.push((child, kind));
                } else {
                    pending.push((child, kind));
                }
            }
            Ok(())
        })?;
    }
    Ok(())
}

/// Single-round Git v0 negotiation. Accept exactly one ACK and only for
/// the offered commit. A NAK still requires a complete response graph.
fn receive(
    repo: &mut Repository<'_, impl Fs>,
    storage: Storage,
    have: Option<Oid>,
    wanted: &BTreeMap<&str, Oid>,
    caps: &str,
    url: &str,
    peer: &mut impl Transport,
) -> Result<()> {
    let ids: BTreeSet<_> = wanted.values().copied().collect();
    if ids.is_empty() {
        return Ok(());
    }
    let mut request = Vec::new();
    for id in ids {
        let mut want = format!("want {id}");
        if request.is_empty() {
            for cap in ["ofs-delta", "no-progress"] {
                if caps.split_ascii_whitespace().any(|c| c == cap) {
                    want.push(' ');
                    want.push_str(cap);
                }
            }
        }
        packet(&mut request, &format!("{want}\n"))?;
    }
    request.extend_from_slice(b"0000");
    if let Some(id) = have {
        packet(&mut request, &format!("have {id}\n"))?;
    }
    request.extend_from_slice(b"0009done\n");
    let mut pending: Vec<_> = wanted
        .iter()
        .map(|(name, id)| (*id, is_branch(name).then_some(Kind::Commit)))
        .collect();
    let Some((base, reply)) =
        incoming::receive(repo, storage, have, &pending, url, &request, peer)?
    else {
        return Ok(());
    };
    let _progress = crate::progress::Meter::new(
        if storage == Storage::NewClone {
            repo.fs.clone_progress()
        } else {
            None
        },
        "Indexing objects",
    );
    let mut objects = pack::wire::import(repo, reply, storage)?;
    let mut seen = BTreeMap::new();
    let mut missing = BTreeMap::new();
    while let Some((id, expected)) = pending.pop() {
        let kind = if let Some(&kind) = seen.get(&id) {
            kind
        } else {
            let Some(kind) = objects.remove(&id) else {
                let kind = expected.ok_or(MISSING)?;
                if base.is_none() || missing.insert(id, kind).is_some_and(|old| old != kind) {
                    return Err(MISSING);
                }
                if missing.len() > MAX_NODES {
                    return Err(Error::TooLarge);
                }
                continue;
            };
            seen.insert(id, kind);
            // Import has already verified every blob. Only the other
            // kinds can introduce new links into the graph.
            if kind != Kind::Blob {
                transfer::links(&repo.object(id)?, |id, kind| {
                    if pending.len() >= MAX_NODES {
                        return Err(Error::TooLarge);
                    }
                    pending.push((id, Some(kind)));
                    Ok(())
                })?;
            }
            kind
        };
        if expected.is_some_and(|k| k != kind) {
            return Err(MISSING);
        }
    }
    if let Some(id) = base {
        verify_boundary(repo, id, missing)?;
    }
    Ok(())
}

/// A clone materializes advertised heads and tags only. A remote HEAD can
/// choose an advertised branch, never an arbitrary path or extra command.
pub(super) fn clone(
    fs: &impl Fs,
    path: &str,
    bare: bool,
    ad: Advertisement<'_>,
    url: &str,
    peer: &mut impl Transport,
) -> Result<()> {
    let mut wanted = BTreeMap::new();
    for (name, id) in ad.refs {
        if let Some(short) = name
            .strip_prefix("refs/heads/")
            .or_else(|| name.strip_prefix("refs/tags/"))
        {
            if name.ends_with("^{}") {
                continue;
            }
            refs::valid(short)?;
        } else if name != "HEAD" {
            continue;
        }
        wanted.insert(name, id);
    }
    let tip = wanted.get("HEAD").copied();
    let symbolic = ad
        .caps
        .split_ascii_whitespace()
        .find_map(|cap| cap.strip_prefix("symref=HEAD:"));
    let branch = |key: &str| -> Result<Head> {
        Ok(Head::Branch(
            key.strip_prefix("refs/heads/").ok_or(BAD_HEAD)?.into(),
        ))
    };
    let head = match (tip, symbolic) {
        (Some(id), Some(key)) if key.starts_with("refs/heads/") && wanted.get(key) == Some(&id) => {
            branch(key)?
        }
        (Some(id), None) => {
            if let Some((key, _)) = wanted
                .iter()
                .find(|(key, value)| key.starts_with("refs/heads/") && **value == id)
            {
                branch(key)?
            } else {
                Head::Detached(id)
            }
        }
        (None, _) if wanted.is_empty() => Head::Branch("main".into()),
        _ => return Err(BAD_HEAD),
    };
    fs.mkdir(path)?;
    let mut dst = Repository::prepare(fs, path, bare)?;
    receive(
        &mut dst,
        Storage::NewClone,
        None,
        &wanted,
        ad.caps,
        url,
        peer,
    )?;
    if !bare {
        if let Some(id) = tip {
            dst.checkout(path, id)?;
        }
    }
    wanted.remove("HEAD");
    let mut progress = crate::progress::Meter::new(fs.clone_progress(), "Writing refs");
    let total = wanted.len();
    for (i, (key, id)) in wanted.into_iter().enumerate() {
        dst.publish(key, format!("{id}\n").as_bytes())?;
        progress.count(i + 1, total);
    }
    if !bare {
        dst.set_origin(url, &head)?;
    }
    let value = match head {
        Head::Branch(name) => format!("ref: refs/heads/{name}\n"),
        Head::Detached(id) => format!("{id}\n"),
    };
    dst.publish("HEAD", value.as_bytes())
}

pub(super) fn fetch(
    repo: &mut Repository<'_, impl Fs>,
    name: &str,
    ad: Advertisement<'_>,
    url: &str,
    peer: &mut impl Transport,
    remote: Option<&str>,
) -> Result<Oid> {
    let head = format!("refs/heads/{name}");
    let tag = format!("refs/tags/{name}");
    let mut found = ad.refs.iter().copied().filter(|(key, _)| {
        if name == "HEAD" || name.starts_with("refs/") {
            *key == name
                && (is_branch(key) || key.starts_with("refs/tags/"))
                && !key.ends_with("^{}")
        } else {
            *key == head || *key == tag
        }
    });
    let (key, id) = found.next().ok_or(Error::NotFound)?;
    if found.next().is_some() {
        return Err(Error::Invalid("ambiguous fetch source"));
    }
    let key = if key == "HEAD" {
        // Only an advertised branch at the same commit can name the
        // remote HEAD. Detached and hidden targets stay untracked.
        ad.caps
            .split_ascii_whitespace()
            .find_map(|cap| cap.strip_prefix("symref=HEAD:refs/heads/"))
            .and_then(|name| {
                ad.refs
                    .iter()
                    .find(|(key, tip)| key.strip_prefix("refs/heads/") == Some(name) && *tip == id)
            })
            .map_or(key, |(name, _)| name)
    } else {
        key
    };
    let fetch = repo.begin_fetch(key, url, remote, true)?;
    receive(
        repo,
        Storage::Fetch,
        fetch.base,
        &BTreeMap::from([(key, id)]),
        ad.caps,
        url,
        peer,
    )?;
    repo.finish_fetch(fetch, id)?;
    Ok(id)
}
