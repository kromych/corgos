//! Line-delimited cat-file requests share verified object stores and their
//! pack readers. Bound each input line independently of stream size.
use super::{text, Error, Fs, Object, Oid, Repository, Result};
use alloc::{format, vec::Vec};

/// Optional parallel engine for buffered requests. Read the given IDs via
/// Repository::object and deliver one result per ID in order. Stop on the
/// first callback error. Bound queued responses independently of their size.
pub trait BatchReader {
    fn read(
        &mut self,
        ids: &[Oid],
        emit: &mut dyn FnMut(Result<Object>) -> Result<()>,
    ) -> Result<()>;
}

impl<F: Fs> Repository<'_, F> {
    /// Share immutable packs and fork file-backed cursors for a worker.
    /// Only a fresh, unpublished clone can skip loose lookups.
    pub fn batch_worker<'a>(&self, fs: &'a F) -> Option<impl Fn(Oid) -> Result<Object> + 'a> {
        let worker = Repository {
            fs,
            dir: self.dir.clone(),
            packs: self.packs.get()?.fork()?.into(),
            shallow: Default::default(),
        };
        Some(move |id| worker.object(id))
    }
}

/// Consume only a contiguous run of complete requests already in the input
/// buffer. Leave names, abbreviated IDs and partial lines to the normal path.
fn read_ids(
    reader: &mut dyn BatchReader,
    input: &[u8],
    ids: &mut Vec<Oid>,
    mut emit: impl FnMut(&str, Result<(Oid, Object)>) -> Result<()>,
) -> Result<usize> {
    ids.clear();
    let records = input.as_chunks::<41>().0;
    for record in records {
        if record[40] != b'\n' {
            break;
        }
        let Ok(id) = text(&record[..40]).and_then(str::parse) else {
            break;
        };
        ids.push(id);
    }
    if ids.is_empty() {
        return Ok(0);
    }
    let mut requests = ids.iter().zip(records);
    reader.read(ids, &mut |result| {
        let (&id, record) = requests.next().ok_or(Error::Io)?;
        // Preserve the spelling of missing IDs, including uppercase hex.
        emit(text(&record[..40])?, result.map(|obj| (id, obj)))
    })?;
    if requests.next().is_some() {
        return Err(Error::Io);
    }
    Ok(ids.len() * 41)
}

pub(super) fn read_objects(
    fs: &impl Fs,
    root: &str,
    contents: bool,
    mut buffered: bool,
    input: &mut dyn FnMut(&mut [u8]) -> Result<usize>,
    output: &mut dyn FnMut(&[u8]) -> Result<()>,
) -> Result<()> {
    let repo = Repository::open(fs, root)?;
    let mut emit = |name: &str, result: Result<(Oid, Object)>| {
        match result {
            Ok((id, obj)) => {
                output(format!("{id} {} {}\n", obj.kind.name(), obj.data.len()).as_bytes())?;
                if contents {
                    output(&obj.data)?;
                    output(b"\n")?;
                }
            }
            Err(Error::NotFound) => output(format!("{name} missing\n").as_bytes())?,
            Err(e) => return Err(e),
        }
        Ok(())
    };
    let mut buf = [0u8; 4096];
    let mut line = Vec::new();
    let mut ids = Vec::new();
    let mut reader = None;
    let mut serial = 0usize;
    loop {
        let n = input(&mut buf)?;
        let mut block = buf.get(..n).ok_or(Error::Io)?;
        // Skip setup on short jobs and interactive streams.
        if buffered && serial >= 512 && n >= 82 {
            reader = fs.batch_reader(&repo);
            buffered = false;
        }
        while !block.is_empty() || (n == 0 && !line.is_empty()) {
            if let Some(pool) = reader.as_deref_mut().filter(|_| line.is_empty()) {
                let used = read_ids(pool, block, &mut ids, &mut emit)?;
                if used > 0 {
                    block = &block[used..];
                    continue;
                }
            }
            let end = block
                .iter()
                .position(|&b| b == b'\n')
                .unwrap_or(block.len());
            if line.len() + end > 4096 {
                return Err(Error::TooLarge);
            }
            line.extend_from_slice(&block[..end]);
            if end == block.len() && n != 0 {
                break;
            }
            block = block.get(end + 1..).unwrap_or_default();
            let name = text(&line)?;
            let id = match name.parse::<Oid>() {
                Ok(id) => {
                    serial = serial.saturating_add(1);
                    Ok(id)
                }
                Err(_) => repo.resolve(name),
            };
            emit(name, id.and_then(|id| Ok((id, repo.object(id)?))))?;
            line.clear();
        }
        if n == 0 {
            return Ok(());
        }
    }
}
