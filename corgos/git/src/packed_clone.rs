//! Explicit bulk copy from a trusted, quiescent, fully packed local mirror.
//! This includes unreachable objects. Unlike a graph transfer we can copy
//! millions of objects without holding their IDs or decoding their history.
use super::{
    join,
    pack::{check_pair, MAX_DISK_BYTES, MAX_DISK_OBJECTS, MAX_PACKS},
    progress::Meter,
    require, Entry, Error, Fs, Head, Kind, Oid, PackReader, Repository, Result,
};
use alloc::{collections::BTreeSet, format, string::String, vec};
use core::fmt::Write;
use corgos_sha1::Sha1;

const PACK: Error = Error::Invalid("source pack");
const MIB: u64 = 1 << 20;
type Report<'a> = dyn FnMut(&[u8]) -> Result<()> + 'a;

impl<F: Fs> Repository<'_, F> {
    fn source_packs(&self) -> Result<BTreeSet<Oid>> {
        for file in [
            "shallow",
            "objects/info/alternates",
            "objects/info/http-alternates",
        ] {
            match self.path(file, false) {
                Err(Error::NotFound) => (),
                Err(e) => return Err(e),
                Ok(path) if self.fs.kind(&path)?.is_some() => {
                    return Err(Error::Unsupported("shallow or alternate object store"));
                }
                _ => (),
            }
        }
        let objects = join(&self.dir, "objects");
        for name in self.fs.list(&objects)? {
            if matches!(name.as_str(), "pack" | "info") {
                continue;
            }
            // Repacking may leave empty loose-object directories.
            if name.len() == 2 && name.bytes().all(|b| b.is_ascii_hexdigit()) {
                let dir = join(&objects, &name);
                require(self.fs, &dir, Entry::Directory)?;
                if self.fs.list(&dir)?.is_empty() {
                    continue;
                }
            }
            return Err(Error::Unsupported("loose objects in packed clone source"));
        }
        let dir = join(&objects, "pack");
        require(self.fs, &dir, Entry::Directory)?;
        let mut packs = BTreeSet::new();
        let mut indexes = BTreeSet::new();
        for name in self.fs.list(&dir)? {
            let Some((stem, ext)) = name.rsplit_once('.') else {
                continue;
            };
            let set = match ext {
                "pack" => &mut packs,
                "idx" => &mut indexes,
                "promisor" => return Err(Error::Unsupported("partial clone")),
                _ => continue,
            };
            let id: Oid = stem.strip_prefix("pack-").ok_or(PACK)?.parse()?;
            if stem != format!("pack-{id}") || !set.insert(id) {
                return Err(PACK);
            }
            if set.len() > MAX_PACKS {
                return Err(Error::TooLarge);
            }
            require(self.fs, &join(&dir, &name), Entry::File)?;
        }
        if packs.is_empty() || packs != indexes {
            return Err(Error::Invalid("missing pack or index"));
        }
        Ok(packs)
    }

    fn copy_pairs(&self, dst: &Self, packs: &BTreeSet<Oid>, report: &mut Report<'_>) -> Result<()> {
        let mut bytes = MAX_DISK_BYTES;
        let mut objects = MAX_DISK_OBJECTS;
        let mut buf = vec![0; 256 * 1024];
        for &id in packs {
            let stem = format!("objects/pack/pack-{id}");
            let pack = format!("{stem}.pack");
            let index = format!("{stem}.idx");
            let mut data = self.fs.open_pack(&self.path(&pack, false)?)?;
            let mut idx = self.fs.open_pack(&self.path(&index, false)?)?;
            bytes = bytes.checked_sub(data.len()).ok_or(Error::TooLarge)?;
            let count = check_pair(&mut *data, &mut *idx, id)?;
            objects = objects.checked_sub(count).ok_or(Error::TooLarge)?;
            report(format!("Copying {id} ({count} objects, {} bytes)\n", data.len()).as_bytes())?;
            dst.copy_checked(&pack, &mut *data, &mut buf, report)?;
            dst.copy_checked(&index, &mut *idx, &mut buf, report)?;
            dst.io.wrote(data.len() + idx.len());
        }
        Ok(())
    }

    fn copy_checked(
        &self,
        name: &str,
        source: &mut dyn PackReader,
        buf: &mut [u8],
        report: &mut Report<'_>,
    ) -> Result<()> {
        // A fresh gitdir has no HEAD and no readers. The index goes last.
        self.fs.create_pack(&self.path(name, false)?, |write| {
            let mut progress = Meter::new(self.fs.clone_progress(), "Copying pack data");
            let mut digest = Sha1::new();
            let end = source.len().checked_sub(20).ok_or(PACK)?;
            let mut pos = 0;
            while pos < end {
                let n = (end - pos).min(buf.len() as u64) as usize;
                source.read_at(pos, &mut buf[..n])?;
                digest.update(&buf[..n]);
                write(&buf[..n])?;
                pos += n as u64;
                progress.bytes(pos);
                if !progress.enabled() && pos.is_multiple_of(512 * MIB) {
                    report(format!("  {} MiB copied\n", pos / MIB).as_bytes())?;
                }
            }
            let mut sum = [0; 20];
            source.read_at(end, &mut sum)?;
            if digest.finalize() != sum {
                return Err(Error::Invalid("packed clone checksum"));
            }
            write(&sum)
        })
    }

    /// Preserve local heads, tags and HEAD. No external object directory,
    /// hard links, configuration, hooks or reflogs are installed.
    pub fn clone_packed(&self, dest: &str, bare: bool, report: &mut Report<'_>) -> Result<()> {
        self.packed_checkout(dest, bare, report).map(drop)
    }

    pub(crate) fn packed_checkout(
        &self,
        dest: &str,
        bare: bool,
        report: &mut Report<'_>,
    ) -> Result<crate::clone::Outcome> {
        let mut result = crate::clone::Outcome::default();
        let head = self.head()?;
        let refs = self.refs()?;
        let ref_count = refs.len();
        // Both loose and packed source refs go into one packed-refs file.
        if refs.len() > super::refs::MAX_REFS {
            return Err(Error::TooLarge);
        }
        let packs = self.source_packs()?;
        let (current, head_line) = match &head {
            Head::Detached(id) => (*id, format!("{id}\n")),
            Head::Branch(name) => {
                let key = format!("refs/heads/{name}");
                (
                    *refs.get(&key).ok_or(Error::Invalid("unborn HEAD"))?,
                    format!("ref: {key}\n"),
                )
            }
        };
        self.fs.mkdir(dest)?;
        let mut dst = Self::prepare(self.fs, dest, bare)?;
        self.copy_pairs(&dst, &packs, report)?;
        dst.load_fresh_packs()?;
        report(b"Checking branches and tags\n")?;
        let mut packed = String::from("# pack-refs with: sorted\n");
        for (name, &id) in &refs {
            let obj = dst.object(id)?;
            if name.starts_with("refs/heads/") && obj.kind != Kind::Commit {
                return Err(Error::Invalid("branch target"));
            }
            if obj.kind == Kind::Tag {
                super::transfer::links(&obj, |target, kind| {
                    if dst.object(target)?.kind != kind {
                        return Err(Error::Invalid("tag target"));
                    }
                    Ok(())
                })?;
            }
            writeln!(packed, "{id} {name}").map_err(|_| Error::Io)?;
            if packed.len() > 2 * 1024 * 1024 {
                return Err(Error::TooLarge);
            }
        }
        dst.current_tree(current)?;
        if !bare {
            report(b"Checking out files\n")?;
            result = dst.checkout(dest, current)?;
        }
        if self.head()? != head || self.refs()? != refs || self.source_packs()? != packs {
            return Err(Error::Invalid("source changed during packed clone"));
        }
        dst.publish("packed-refs", packed.as_bytes())?;
        if !bare {
            dst.remember_source(self, &head)?;
        }
        dst.publish("HEAD", head_line.as_bytes())?;
        Ok(dst.io.finish(result, ref_count))
    }
}
