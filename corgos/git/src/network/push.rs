use super::{discover, packet, parse, Transport, RECEIVE};
use crate::{
    advertise, index::MAX_NODES, pack::wire::Writer, transfer, Error, Fs, Kind, Oid, PushPolicy,
    Repository, Result,
};
use alloc::{
    collections::{BTreeMap, BTreeSet},
    format,
    string::String,
    vec,
    vec::Vec,
};

const BAD: Error = Error::Invalid("receive-pack status (check remote before retrying)");
const MAX_STATUS: usize = 64 * 1024;

fn status(mut data: &[u8], key: &str) -> Result<()> {
    if data.len() > MAX_STATUS {
        return Err(Error::TooLarge);
    }
    if advertise::packet(&mut data)? != Some(b"unpack ok\n") {
        return Err(Error::Invalid("remote unpack"));
    }
    let ack = advertise::packet(&mut data)?.ok_or(BAD)?;
    if ack.starts_with(b"ng ") {
        return Err(Error::Invalid("push rejected by remote"));
    }
    if ack != format!("ok {key}\n").as_bytes()
        || advertise::packet(&mut data)?.is_some()
        || !data.is_empty()
    {
        return Err(BAD);
    }
    Ok(())
}

/// Mark objects already present under the old branch's tree. Stop at
/// gitlinks and do not traverse all parents of an existing branch.
fn mark_tree(
    repo: &Repository<'_, impl Fs>,
    old: Oid,
    known: &mut BTreeSet<Oid>,
    budget: &mut usize,
) -> Result<()> {
    let mut pending = vec![repo.current_tree(old)?];
    while let Some(id) = pending.pop() {
        if !known.insert(id) {
            continue;
        }
        let tree = repo.object(id)?;
        if tree.kind != Kind::Tree {
            return Err(Error::Invalid("remote base tree"));
        }
        *budget = budget.checked_sub(tree.data.len()).ok_or(Error::TooLarge)?;
        transfer::links(&tree, |child, kind| {
            if pending.len() + known.len() >= MAX_NODES {
                return Err(Error::TooLarge);
            }
            if kind == Kind::Tree {
                pending.push(child);
            } else {
                known.insert(child);
            }
            Ok(())
        })?;
    }
    Ok(())
}

fn pack(
    repo: &Repository<'_, impl Fs>,
    tip: Oid,
    mut known: BTreeSet<Oid>,
    base: Option<Oid>,
    request: Vec<u8>,
) -> Result<Vec<u8>> {
    let mut budget = 512_usize * 1024 * 1024;
    if let Some(old) = base {
        mark_tree(repo, old, &mut known, &mut budget)?;
    }
    let mut writer = Writer::new(request);
    let mut pending = vec![(tip, None)];
    let mut seen = BTreeMap::new();
    while let Some((id, expected)) = pending.pop() {
        if known.contains(&id) {
            continue;
        }
        let kind = if let Some(&kind) = seen.get(&id) {
            kind
        } else {
            let obj = repo.object(id)?;
            budget = budget.checked_sub(obj.data.len()).ok_or(Error::TooLarge)?;
            transfer::links(&obj, |child, kind| {
                if pending.len() >= MAX_NODES {
                    return Err(Error::TooLarge);
                }
                pending.push((child, Some(kind)));
                Ok(())
            })?;
            writer.push(&obj)?;
            seen.insert(id, obj.kind);
            obj.kind
        };
        if expected.is_some_and(|k| k != kind) {
            return Err(Error::Invalid("object link"));
        }
    }
    Ok(writer.finish())
}

pub(super) fn send(
    repo: &Repository<'_, impl Fs>,
    name: &str,
    policy: PushPolicy,
    url: &str,
    peer: &mut impl Transport,
) -> Result<(String, Oid)> {
    let (key, id) = repo.push_source(name)?;
    let branch = key.starts_with("refs/heads/");
    if repo.object(id)?.kind != Kind::Commit && branch {
        return Err(Error::Invalid("branch target"));
    }
    let bytes = discover(peer, url, RECEIVE)?;
    let ad = parse(&bytes, url, RECEIVE)?;
    let before = ad
        .refs
        .iter()
        .find(|(name, _)| *name == key)
        .map(|(_, id)| *id);
    policy.check(before)?;
    if before == Some(id) {
        return Ok((key, id));
    }
    let mut base = None;
    if let Some(old) = before {
        if policy == PushPolicy::FastForward {
            if !branch {
                return Err(Error::Invalid("push (tag already exists)"));
            }
            repo.require_ancestor(old, id)?;
            base = Some(old);
        }
    }
    if !ad
        .caps
        .split_ascii_whitespace()
        .any(|cap| cap == "report-status")
    {
        return Err(Error::Unsupported("remote without report-status"));
    }
    // Even --force must fail if a concurrent writer raced discovery.
    let mut request = Vec::new();
    let old = before.unwrap_or(Oid([0; 20]));
    packet(&mut request, &format!("{old} {id} {key}\0report-status\n"))?;
    request.extend_from_slice(b"0000");
    let known = ad.refs.into_iter().map(|(_, id)| id).collect();
    let request = pack(repo, id, known, base, request)?;
    status(&peer.exchange(url, RECEIVE, &request, MAX_STATUS)?, &key)?;
    Ok((key, id))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn require_full_status_for_the_exact_update() {
        let key = "refs/heads/main";
        let mut reply = Vec::new();
        packet(&mut reply, "unpack ok\n").unwrap();
        packet(&mut reply, "ok refs/heads/main\n").unwrap();
        reply.extend_from_slice(b"0000");
        status(&reply, key).unwrap();
        for i in 0..reply.len() {
            assert!(status(&reply[..i], key).is_err());
        }
        assert!(status(&reply, "refs/tags/main").is_err());
        reply.push(0);
        assert!(status(&reply, key).is_err());
    }
}
