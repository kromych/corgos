use super::{discover, packet, parse, Request, Transport, RECEIVE};
use crate::{advertise, pack::wire::Writer, Error, Fs, Kind, Oid, PushPolicy, Repository, Result};
use alloc::{collections::BTreeSet, format, vec, vec::Vec};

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

fn pack(
    repo: &Repository<'_, impl Fs>,
    tip: Oid,
    known: BTreeSet<Oid>,
    base: Option<Oid>,
    request: Vec<u8>,
) -> Result<(Writer, Vec<Oid>)> {
    let mut writer = Writer::new(request);
    let mut rest = Vec::new();
    repo.walk_changes(
        repo,
        base,
        vec![(tip, None)],
        |id| known.contains(&id),
        |id, obj| {
            if rest.is_empty() && writer.fits_prefix(obj) {
                writer.push(obj)
            } else {
                rest.push(id);
                Ok(())
            }
        },
    )?;
    Ok((writer, rest))
}

pub(super) fn send(
    repo: &Repository<'_, impl Fs>,
    key: &str,
    id: Oid,
    policy: PushPolicy,
    url: &str,
    peer: &mut impl Transport,
) -> Result<()> {
    let branch = key.starts_with("refs/heads/");
    if repo.object(id)?.kind != Kind::Commit && branch {
        return Err(Error::Invalid("branch target"));
    }
    let bytes = discover(peer, url, RECEIVE, None)?;
    let ad = parse(&bytes, url, RECEIVE)?;
    let before = ad
        .refs
        .iter()
        .find(|(name, _)| *name == key)
        .map(|(_, id)| *id);
    policy.check(before)?;
    if before == Some(id) {
        return Ok(());
    }
    let known = ad.refs.into_iter().map(|(_, id)| id).collect();
    let mut base = match (branch, before) {
        (true, None) => repo.topic_base(id, &known)?,
        (true, old) => old,
        _ => None,
    };
    if let Some(old) = before {
        if policy == PushPolicy::FastForward {
            if !branch {
                return Err(Error::Invalid("push (tag already exists)"));
            }
            repo.require_ancestor(old, id)?;
        }
    }
    if let Some(old) = base {
        // A remote parent can be named by the new commit without
        // being stored locally. In that case use the advertised
        // boundary but send the complete new tree.
        match repo.object(old) {
            Ok(commit) if commit.kind == Kind::Commit => (),
            Ok(_) => return Err(Error::Invalid("destination branch")),
            Err(Error::NotFound) => base = None,
            Err(e) => return Err(e),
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
    let (writer, rest) = pack(repo, id, known, base, request)?;
    if rest.is_empty() {
        return status(
            &peer.exchange(url, RECEIVE, &writer.finish(), MAX_STATUS)?,
            key,
        );
    }

    // No transport attempt until the complete request is flushed. Remove
    // only a file we created, including when upload or status parsing fails.
    let path = repo.path("objects/pack/corgit-outgoing.lock", true)?;
    let mut size = 0;
    repo.fs.create_pack(&path, |write| {
        size = writer.spool(repo, &rest, write)?;
        Ok(())
    })?;
    let result = (|| {
        let mut file = repo.fs.open_pack(&path)?;
        if file.len() != size {
            return Err(Error::Io);
        }
        let mut request = Request::file(&mut *file);
        let reply = peer.upload(url, &mut request, MAX_STATUS)?;
        if request.remaining() != 0 {
            return Err(BAD);
        }
        status(&reply, key)
    })();
    let cleanup = repo.fs.remove_file(&path);
    result?;
    cleanup.map_err(|_| {
        Error::Invalid("push succeeded but spool cleanup failed (check remote before retrying)")
    })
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
