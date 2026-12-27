use super::{packet, Transport, UPLOAD};
use crate::{
    advertise::{self, Advertisement},
    index::MAX_NODES,
    pack::{self, wire::Storage},
    refs, transfer, Error, Fs, Kind, Oid, Repository, Result,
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

/// A single stateless round works on both transports. No "have" information
/// leaves this machine. Require a complete graph, even if this repository
/// already contains an object referenced by a broken response.
fn receive(
    repo: &Repository<'_, impl Fs>,
    storage: Storage,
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
    request.extend_from_slice(b"00000009done\n");
    let mut reply = peer.exchange(url, UPLOAD, &request, pack::MAX_PACK_BYTES + 8)?;
    let mut body = reply.as_slice();
    if advertise::packet(&mut body)? != Some(b"NAK\n") {
        return Err(Error::Invalid("upload-pack negotiation"));
    }
    reply.drain(..reply.len() - body.len());
    let mut objects = pack::wire::import(repo, reply, storage)?;
    let mut seen = BTreeMap::new();
    let mut pending: Vec<_> = wanted
        .iter()
        .map(|(name, id)| (*id, is_branch(name).then_some(Kind::Commit)))
        .collect();
    while let Some((id, expected)) = pending.pop() {
        let kind = if let Some(&kind) = seen.get(&id) {
            kind
        } else {
            let kind = objects.remove(&id).ok_or(MISSING)?;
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
    let head = match (tip, symbolic) {
        (Some(id), Some(key)) if key.starts_with("refs/heads/") && wanted.get(key) == Some(&id) => {
            format!("ref: {key}\n")
        }
        (Some(id), None) => {
            if let Some((key, _)) = wanted
                .iter()
                .find(|(key, value)| key.starts_with("refs/heads/") && **value == id)
            {
                format!("ref: {key}\n")
            } else {
                format!("{id}\n")
            }
        }
        (None, _) if wanted.is_empty() => "ref: refs/heads/main\n".into(),
        _ => return Err(BAD_HEAD),
    };
    fs.mkdir(path)?;
    let dst = Repository::prepare(fs, path, bare)?;
    receive(&dst, Storage::NewClone, &wanted, ad.caps, url, peer)?;
    if !bare {
        if let Some(id) = tip {
            dst.checkout(path, id)?;
        }
    }
    wanted.remove("HEAD");
    for (key, id) in wanted {
        dst.publish(key, format!("{id}\n").as_bytes())?;
    }
    dst.publish("HEAD", head.as_bytes())
}

pub(super) fn fetch(
    repo: &Repository<'_, impl Fs>,
    name: &str,
    ad: Advertisement<'_>,
    url: &str,
    peer: &mut impl Transport,
) -> Result<Oid> {
    let head = format!("refs/heads/{name}");
    let tag = format!("refs/tags/{name}");
    let mut found = ad.refs.into_iter().filter(|(key, _)| {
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
    let old = repo.optional("FETCH_HEAD", 2 * 1024 * 1024)?;
    receive(
        repo,
        Storage::Fetch,
        &BTreeMap::from([(key, id)]),
        ad.caps,
        url,
        peer,
    )?;
    repo.publish_fetch_head(old.as_deref(), id, key)?;
    Ok(id)
}
