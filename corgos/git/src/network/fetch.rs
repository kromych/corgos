pub(crate) mod deepen;
mod incoming;
use super::{packet, v2, CloneOptions, Transport, UPLOAD};
use crate::{
    advertise::{self, Advertisement},
    checkout::Ready,
    index::MAX_NODES,
    pack::{self, wire::Storage},
    refs, transfer, Error, Fs, Head, Kind, Oid, Repository, Result,
};
use alloc::{
    collections::{BTreeMap, BTreeSet},
    format,
    string::String,
    vec::Vec,
};
use core::cell::RefCell;

/// A fresh response owns its shallow boundary and URI list. They are populated
/// by the streaming decoder and consumed only after the final flush packet.
#[derive(Default)]
pub(crate) struct Selection<'a> {
    pub(crate) depth: Option<u32>,
    pub(crate) blobs_omitted: bool,
    pub(crate) shallow: RefCell<BTreeSet<Oid>>,
    pub(crate) declared: BTreeSet<Oid>,
    pub(crate) removed: RefCell<BTreeSet<Oid>>,
    pub(crate) packs: RefCell<Vec<(Oid, String)>>,
    checkout: Option<RefCell<Ready>>,
    tip_batch: bool,
    pub(super) writer_failed: Option<&'a dyn Fn() -> bool>,
}

const MISSING: Error = Error::Invalid("incomplete remote object graph");
const BAD_HEAD: Error = Error::Invalid("advertised HEAD");

fn is_branch(name: &str) -> bool {
    name == "HEAD" || name.starts_with("refs/heads/")
}

/// The server can omit objects reachable from an acknowledged commit
/// or the shallow roots it was given during a relative fetch.
/// Verify each boundary against that graph, not just the local object
/// directory. In particular an unrelated local blob cannot satisfy a
/// broken transfer. Search changed directories before the subtrees already
/// proven to be shared. Usually just one commit and a few trees suffice.
fn verify_boundary(
    repo: &Repository<'_, impl Fs>,
    bases: impl IntoIterator<Item = Oid>,
    mut missing: BTreeMap<Oid, Kind>,
) -> Result<()> {
    let mut pending: Vec<_> = bases.into_iter().map(|id| (id, Kind::Commit)).collect();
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
        let boundary = obj.kind == Kind::Commit && repo.is_shallow(id)?;
        transfer::links(&obj, |child, kind| {
            if boundary && kind == Kind::Commit {
                return Ok(());
            }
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
    clone: Option<&Selection>,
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
    if have.is_some() {
        // An ACK covers only the history we actually hold. Declare the
        // boundary before negotiation so the sender includes older blobs
        // reintroduced after a shallow commit.
        let shallow = repo.shallow_commits()?;
        if !shallow.is_empty() && !caps.split_ascii_whitespace().any(|c| c == "shallow") {
            return Err(Error::Unsupported("server does not support shallow fetch"));
        }
        for id in shallow {
            packet(&mut request, &format!("shallow {id}\n"))?;
        }
    }
    request.extend_from_slice(b"0000");
    if let Some(id) = have {
        packet(&mut request, &format!("have {id}\n"))?;
    }
    request.extend_from_slice(b"0009done\n");
    let pending = roots(wanted);
    import(
        repo,
        peer,
        Download {
            storage: if clone.is_some() {
                Storage::NewClone
            } else {
                Storage::Fetch
            },
            have,
            pending,
            url,
            request: &request,
            selection: clone.unwrap_or(&Selection::default()),
        },
    )
}

fn roots(wanted: &BTreeMap<&str, Oid>) -> Vec<(Oid, Option<Kind>)> {
    wanted
        .iter()
        .map(|(name, id)| (*id, is_branch(name).then_some(Kind::Commit)))
        .collect()
}

struct Download<'a> {
    storage: Storage,
    have: Option<Oid>,
    pending: Vec<(Oid, Option<Kind>)>,
    url: &'a str,
    request: &'a [u8],
    selection: &'a Selection<'a>,
}

fn import(
    repo: &mut Repository<'_, impl Fs>,
    peer: &mut impl Transport,
    download: Download<'_>,
) -> Result<()> {
    let Download {
        storage,
        have,
        mut pending,
        url,
        request,
        selection,
    } = download;
    let Some((base, reply)) = incoming::receive(
        repo,
        storage,
        have,
        &pending,
        (url, request),
        peer,
        selection,
    )?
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
    let mut ready = Ready::new(selection.checkout.is_some());
    let mut objects = pack::wire::import(repo, reply, storage, &mut ready)?;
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
        verify_boundary(repo, [id], missing)?;
    }
    if let Some(cache) = &selection.checkout {
        cache.replace(ready);
    }
    Ok(())
}

pub(super) fn receive_v2(
    storage: Storage,
    repo: &mut Repository<'_, impl Fs>,
    pending: Vec<(Oid, Option<Kind>)>,
    url: &str,
    peer: &mut impl Transport,
    selection: &Selection,
    features: v2::Features,
) -> Result<()> {
    if pending.is_empty() {
        return Ok(());
    }
    let mut reply = v2::Reply::new(peer, selection, features);
    let request = reply.request(&pending)?;
    import(
        repo,
        &mut reply,
        Download {
            storage,
            have: None,
            pending,
            url,
            request: &request,
            selection,
        },
    )
}

/// Request missing blobs in path order. Each call returns only after the
/// requested objects and the entire response have passed verification.
fn tip_blobs(
    repo: &mut Repository<'_, impl Fs>,
    batch: &[Oid],
    url: &str,
    peer: &mut impl Transport,
    writer_failed: &dyn Fn() -> bool,
) -> Result<Ready> {
    let selection = Selection {
        checkout: Some(RefCell::default()),
        tip_batch: true,
        writer_failed: Some(writer_failed),
        ..Selection::default()
    };
    receive_v2(
        Storage::NewClone,
        repo,
        batch.iter().map(|&id| (id, Some(Kind::Blob))).collect(),
        url,
        peer,
        &selection,
        v2::Features::default(),
    )?;
    Ok(selection.checkout.unwrap().into_inner())
}

fn persist_selection(
    repo: &Repository<'_, impl Fs>,
    url: &str,
    bare: bool,
    selection: Selection,
) -> Result<()> {
    let shallow = selection.shallow.into_inner();
    if !shallow.is_empty() {
        let mut lines = String::new();
        for id in shallow {
            lines.push_str(&format!("{id}\n"));
        }
        repo.publish("shallow", lines.as_bytes())?;
    }
    if !selection.blobs_omitted {
        return Ok(());
    }
    // This gitdir is new. Only validated packs from this origin are present.
    for name in repo.fs.list(&repo.path("objects/pack", false)?)? {
        if let Some(stem) = name.strip_suffix(".idx") {
            let id: Oid = stem.strip_prefix("pack-").ok_or(MISSING)?.parse()?;
            repo.publish(&format!("objects/pack/pack-{id}.promisor"), b"")?;
        }
    }
    let old = repo.config()?;
    let mut config = format!("{old}\n[remote \"origin\"]\n");
    if bare {
        config.push_str(&format!("\turl = {url}\n"));
    }
    config.push_str("\tpromisor = true\n\tpartialclonefilter = blob:none\n");
    repo.update_config(&old, &config)
}

/// A clone materializes advertised heads and tags only. A remote HEAD can
/// choose an advertised branch, never an arbitrary path or extra command.
pub(super) fn clone(
    fs: &impl Fs,
    path: &str,
    options: CloneOptions,
    ad: Advertisement<'_>,
    url: &str,
    peer: &mut impl Transport,
) -> Result<crate::clone::Outcome> {
    let mut result = crate::clone::Outcome::default();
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
    let bare = options.bare;
    if options.depth.is_some() {
        // Git's --depth implies a single branch. Do not accidentally fetch
        // unrelated heads or tags that would reopen the truncated history.
        wanted.retain(|key, _| {
            *key == "HEAD"
                || matches!(&head, Head::Branch(name)
            if key.strip_prefix("refs/heads/") == Some(name.as_str()))
        });
    }
    // A submodule destination is the empty directory just made by
    // the parent checkout. Never check out the advertised tip first.
    let (tip, head) = if let Some(pin) = options.pin {
        (Some(pin), Head::Detached(pin))
    } else {
        fs.mkdir(path)?;
        (tip, head)
    };
    let mut dst = Repository::prepare(fs, path, bare)?;
    let selection = Selection {
        depth: options.depth,
        blobs_omitted: options.blobs_omitted,
        checkout: (!bare && !options.blobs_omitted).then(RefCell::default),
        ..Selection::default()
    };
    if let Some(features) = options.v2 {
        receive_v2(
            Storage::NewClone,
            &mut dst,
            roots(&wanted),
            url,
            peer,
            &selection,
            features,
        )?;
    } else {
        receive(
            &mut dst,
            Some(&selection),
            None,
            &wanted,
            ad.caps,
            url,
            peer,
        )?;
    }
    if !bare {
        if let Some(id) = tip {
            if selection.blobs_omitted {
                result = dst.checkout_received(
                    path,
                    id,
                    Ready::default(),
                    Some(&mut |repo, ids, failed| tip_blobs(repo, ids, url, peer, failed)),
                )?;
            } else {
                let ready = selection.checkout.as_ref().unwrap().take();
                result = dst.checkout_received(path, id, ready, None)?;
            }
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
    persist_selection(&dst, url, bare, selection)?;
    let value = match head {
        Head::Branch(name) => format!("ref: refs/heads/{name}\n"),
        Head::Detached(id) => format!("{id}\n"),
    };
    dst.publish("HEAD", value.as_bytes())?;
    Ok(dst.io.finish(result, total))
}

pub(super) fn fetch(
    repo: &mut Repository<'_, impl Fs>,
    name: &str,
    ad: Advertisement<'_>,
    url: &str,
    peer: &mut impl Transport,
    remote: Option<&str>,
) -> Result<Oid> {
    let (key, id) = target(name, &ad)?;
    let fetch = repo.begin_fetch(key, url, remote, true)?;
    receive(
        repo,
        None,
        fetch.base,
        &BTreeMap::from([(key, id)]),
        ad.caps,
        url,
        peer,
    )?;
    repo.finish_fetch(fetch, id)?;
    Ok(id)
}

fn target<'a>(name: &str, ad: &Advertisement<'a>) -> Result<(&'a str, Oid)> {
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
    Ok((key, id))
}
