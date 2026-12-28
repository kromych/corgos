//! Fetch selected blobs promised by an HTTPS blob:none origin. Object
//! lookup itself stays offline, including during import and verification.
use super::{discover, fetch, v2, CloneOptions, Transport, UPLOAD};
use crate::{
    checkout::MAX_BLOBS, index::Files, pack::wire::Storage, progress::Meter, Entry, Error, Fs,
    Kind, Oid, Repository, Result,
};
use alloc::{collections::BTreeSet, string::String};

pub(crate) enum Need<'a> {
    Blob(Oid),
    Switch(&'a Files, &'a Files),
}

pub(crate) type Load<'a, F> = dyn FnMut(&mut Repository<'_, F>, Need<'_>) -> Result<()> + 'a;

// Never turn a missing submodule commit, ref, or tree into a blob request.
// A literal object name is also accepted for cat-file and its batch form.
pub(crate) fn candidate(name: &str, id: Oid, mode: Option<u32>) -> bool {
    matches!(mode, Some(0o100644 | 0o100755 | 0o120000))
        || (mode.is_none() && name.parse::<Oid>() == Ok(id))
}

pub(crate) fn load(
    repo: &mut Repository<'_, impl Fs>,
    peer: &mut impl Transport,
    need: Need<'_>,
) -> Result<()> {
    let Some(mut source) = Source::open(repo, peer)? else {
        return Ok(());
    };
    let ids = match need {
        Need::Blob(id) => BTreeSet::from([id]),
        Need::Switch(old, new) => new
            .iter()
            .filter_map(|(path, &(mode, id))| {
                (mode != 0o160000 && old.get(path) != Some(&(mode, id))).then_some(id)
            })
            .collect(),
    };
    source.request(repo, ids)
}

pub(crate) struct Source<'a, T> {
    peer: &'a mut T,
    url: String,
    discovered: bool,
}

impl<'a, T: Transport> Source<'a, T> {
    pub(crate) fn open(repo: &Repository<'_, impl Fs>, peer: &'a mut T) -> Result<Option<Self>> {
        if !peer.anonymous_https() {
            return Ok(None);
        }
        Ok(repo.promisor_url()?.map(|url| Self {
            peer,
            url,
            discovered: false,
        }))
    }

    pub(crate) fn request(
        &mut self,
        repo: &mut Repository<'_, impl Fs>,
        ids: BTreeSet<Oid>,
    ) -> Result<()> {
        if ids.is_empty() {
            return Ok(());
        }
        let mut missing = repo
            .packed_store()?
            .missing(ids, &mut Meter::new(None, ""))?;
        // Loose files may include a previous small fetch. Never mask a
        // corrupt or inaccessible local object with another transfer.
        let mut count = 0;
        for i in 0..missing.len() {
            let id = missing[i];
            match repo
                .path(&id.path(), false)
                .and_then(|path| repo.fs.kind(&path))
            {
                Ok(None) | Err(Error::NotFound) => {
                    missing[count] = id;
                    count += 1;
                }
                Ok(Some(Entry::File)) => (),
                Ok(Some(_)) => return Err(Error::Invalid("loose object type")),
                Err(err) => return Err(err),
            }
        }
        for batch in missing[..count].chunks(MAX_BLOBS) {
            if !self.discovered {
                self.peer.protocol_v2(true);
                let bytes = discover(self.peer, &self.url, UPLOAD, None);
                self.peer.protocol_v2(false);
                let features = v2::capabilities(&bytes?)?
                    .ok_or(Error::Unsupported("promisor requires Git protocol v2"))?;
                features.check(&CloneOptions {
                    blobs_omitted: true,
                    ..CloneOptions::default()
                })?;
                self.discovered = true;
            }
            // These are ordinary complete packs, with no thin bases,
            // filter, static URLs, or trust in the server's object types.
            fetch::receive_v2(
                Storage::Fetch,
                repo,
                batch.iter().map(|&id| (id, Some(Kind::Blob))).collect(),
                &self.url,
                self.peer,
                &fetch::Selection::default(),
                v2::Features::default(),
            )?;
        }
        Ok(())
    }
}
