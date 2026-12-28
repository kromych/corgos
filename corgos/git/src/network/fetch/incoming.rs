//! Keep ordinary small updates cheap. Larger transfers use an exclusive
//! staging file beside the destination, with no pack-sized allocation.
use super::{
    advertise, pack, verify_boundary, Error, Fs, Kind, Oid, Repository, Result, Storage, Transport,
    UPLOAD,
};
use crate::{progress::Meter, PackWriter};
use alloc::{format, vec::Vec};

const BLOCK: usize = 256 * 1024;
const BAD: Error = Error::Invalid("upload-pack negotiation");

fn begin(reply: &mut Vec<u8>, have: Option<Oid>) -> Result<Option<Oid>> {
    let mut body = reply.as_slice();
    let base = match (advertise::packet(&mut body)?, have) {
        (Some(b"NAK\n"), _) => None,
        (Some(ack), Some(id)) if ack == format!("ACK {id}\n").as_bytes() => Some(id),
        _ => return Err(BAD),
    };
    reply.drain(..reply.len() - body.len());
    Ok(base)
}

struct Spool {
    bytes: Vec<u8>,
    base: Option<Oid>,
    written: usize,
}

impl Spool {
    fn push(
        &mut self,
        mut bytes: &[u8],
        have: Option<Oid>,
        write: &mut PackWriter<'_>,
    ) -> Result<()> {
        while !bytes.is_empty() {
            let first = self.written == 0;
            let target = if first { BLOCK + 49 } else { BLOCK };
            let n = bytes.len().min(target - self.bytes.len());
            self.bytes.extend_from_slice(&bytes[..n]);
            bytes = &bytes[n..];
            if self.bytes.len() == target {
                if self.written == 0 {
                    self.base = begin(&mut self.bytes, have)?;
                    let excess = self.bytes.split_off(BLOCK);
                    self.flush(write)?;
                    self.bytes.extend_from_slice(&excess);
                    continue;
                }
                self.flush(write)?;
            }
        }
        Ok(())
    }

    fn flush(&mut self, write: &mut PackWriter<'_>) -> Result<()> {
        self.written += self.bytes.len();
        if self.written as u64 > pack::MAX_DISK_BYTES {
            return Err(Error::TooLarge);
        }
        write(&self.bytes).map_err(|e| e.during("writing the incoming pack"))?;
        self.bytes.clear();
        Ok(())
    }
}

pub(super) type Small = (Option<Oid>, Vec<u8>);

pub(super) fn receive(
    repo: &mut Repository<'_, impl Fs>,
    storage: Storage,
    have: Option<Oid>,
    roots: &[(Oid, Option<Kind>)],
    url: &str,
    request: &[u8],
    peer: &mut impl Transport,
) -> Result<Option<Small>> {
    let path = repo.path("objects/pack/corgit-incoming.lock", true)?;
    let header = if have.is_some() { 49 } else { 8 };
    let mut spool = Spool {
        bytes: Vec::with_capacity(BLOCK + 49),
        base: None,
        written: 0,
    };
    let mut started = false;
    let mut progress = Meter::waiting(
        match storage {
            Storage::NewClone => repo.fs.clone_progress(),
            Storage::Fetch => None,
        },
        "Waiting for pack",
    );
    let result = repo.fs.create_pack(&path, |write| {
        started = true;
        let limit = usize::try_from(pack::MAX_DISK_BYTES).unwrap_or(usize::MAX - header) + header;
        let mut received = 0;
        peer.exchange_stream(url, UPLOAD, request, limit, &mut |data| {
            // A server can send just the negotiation reply before a long
            // wait while it prepares the actual pack.
            if received <= header as u64 && received + data.len() as u64 > header as u64 {
                progress.stage("Receiving pack");
            }
            spool.push(data, have, write)?;
            received += data.len() as u64;
            if received > header as u64 {
                progress.bytes(received - header as u64);
            }
            Ok(())
        })
        .map_err(|e| e.during("receiving the pack"))?;
        progress.stage("Saving pack");
        if spool.written == 0 {
            spool.base = begin(&mut spool.bytes, have)?;
            Ok(())
        } else {
            spool.flush(write)
        }
    });
    if !started && matches!(result, Err(Error::Unsupported(_))) {
        // A filesystem without streaming support never started a request.
        let mut reply = peer.exchange(url, UPLOAD, request, pack::MAX_PACK_BYTES + header)?;
        return Ok(Some((begin(&mut reply, have)?, reply)));
    }
    result.map_err(|e| {
        e.during(if started {
            "flushing the incoming pack"
        } else {
            "creating the incoming pack"
        })
    })?;
    if spool.written == 0 {
        repo.fs.remove_file(&path)?;
        return Ok(Some((spool.base, spool.bytes)));
    }
    pack::stream::install(
        repo,
        &path,
        roots,
        spool.base.is_some(),
        &mut progress,
        |missing| {
            if let Some(id) = spool.base {
                verify_boundary(repo, id, missing)
            } else if missing.is_empty() {
                Ok(())
            } else {
                Err(super::MISSING)
            }
        },
    )
    .map_err(|e| e.during("indexing the incoming pack"))?;
    repo.packs.take();
    if storage == Storage::NewClone {
        repo.load_fresh_packs()
            .map_err(|e| e.during("opening the new pack"))?;
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pack_writes_keep_storage_errors_distinct_from_network_errors() {
        for (source, expected) in [
            (Error::Io, Error::IoDuring("writing the incoming pack")),
            (Error::NoSpace, Error::NoSpace),
            (Error::FileSizeLimit(1024), Error::FileSizeLimit(1024)),
        ] {
            let mut spool = Spool {
                bytes: alloc::vec![1],
                base: None,
                written: 0,
            };
            let error = spool.flush(&mut |_| Err(source.clone())).unwrap_err();
            assert_eq!(error.during("receiving the pack"), expected);
        }
    }
}
