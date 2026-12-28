//! Bounded revision expressions. Tree lookup reads objects, never host paths.
use super::{
    index::{MAX_NODES, MAX_PATH},
    join,
    pack::Packs,
    transfer, tree, Entry, Error, Fs, Kind, Object, Oid, Repository, Result,
};
use alloc::{format, string::String, vec::Vec};

const AMBIGUOUS: Error = Error::Invalid("ambiguous object prefix");
const INVALID: Error = Error::Invalid("revision expression");

/// Account for work across a whole walk, including negative tips and tags.
pub(crate) struct WalkBudget {
    remaining: usize,
    edges: usize,
    bytes: usize,
}

impl WalkBudget {
    pub(crate) fn new() -> Self {
        Self {
            remaining: MAX_NODES,
            edges: 500_000,
            bytes: 128 * 1024 * 1024,
        }
    }

    pub(crate) fn read(&mut self, repo: &Repository<'_, impl Fs>, id: Oid) -> Result<Object> {
        self.remaining = self.remaining.checked_sub(1).ok_or(Error::TooLarge)?;
        let object = repo.object(id)?;
        self.bytes = self
            .bytes
            .checked_sub(object.data.len())
            .ok_or(Error::TooLarge)?;
        Ok(object)
    }

    pub(crate) fn parents(
        &mut self,
        repo: &Repository<'_, impl Fs>,
        id: Oid,
        object: &Object,
    ) -> Result<Vec<Oid>> {
        if object.kind != Kind::Commit {
            return Err(Error::Invalid("revision (expected commit)"));
        }
        if repo.is_shallow(id)? {
            return Ok(Vec::new());
        }
        let mut parents = Vec::new();
        transfer::links(object, |target, kind| {
            if kind == Kind::Commit {
                self.edges = self.edges.checked_sub(1).ok_or(Error::TooLarge)?;
                parents.push(target);
            }
            Ok(())
        })?;
        Ok(parents)
    }

    /// Peel annotated tags. A tree request may also peel a commit.
    pub(crate) fn peel(
        &mut self,
        repo: &Repository<'_, impl Fs>,
        id: Oid,
        want: Option<Kind>,
    ) -> Result<(Oid, Object)> {
        self.peel_with_tags(repo, id, want, |_| Ok(()))
    }

    pub(crate) fn peel_with_tags(
        &mut self,
        repo: &Repository<'_, impl Fs>,
        mut id: Oid,
        want: Option<Kind>,
        mut tag: impl FnMut(&Object) -> Result<()>,
    ) -> Result<(Oid, Object)> {
        let mut expected = None;
        for _ in 0..32 {
            let obj = self.read(repo, id)?;
            if expected.is_some_and(|k| obj.kind != k) {
                return Err(Error::Invalid("revision target"));
            }
            if Some(obj.kind) == want || (want.is_none() && obj.kind != Kind::Tag) {
                return Ok((id, obj));
            }
            if obj.kind != Kind::Tag && !(obj.kind == Kind::Commit && want == Some(Kind::Tree)) {
                return Err(Error::Invalid("revision type"));
            }
            if obj.kind == Kind::Tag {
                tag(&obj)?;
            }
            transfer::links(&obj, |next, kind| {
                if obj.kind == Kind::Tag || kind == Kind::Tree {
                    id = next;
                    expected = Some(kind);
                }
                Ok(())
            })?;
        }
        Err(Error::TooLarge)
    }
}

impl<F: Fs> Repository<'_, F> {
    pub(crate) fn packed_store(&self) -> Result<&Packs> {
        if self.packs.get().is_none() {
            self.packs
                .set(Packs::load(self, false)?)
                .map_err(|_| Error::Io)?;
        }
        self.packs.get().ok_or(Error::Io)
    }

    /// Search loose and packed stores together. A duplicate object in two
    /// stores still has one identity. Do not trust an abbreviated lookup
    /// to supply a valid object until its contents have been verified.
    fn prefix_candidate(&self, name: &str) -> Result<Oid> {
        if !(4..40).contains(&name.len()) || !name.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(Error::NotFound);
        }
        let first: Oid = format!("{name:0<40}").parse()?;
        let last: Oid = format!("{name:f<40}").parse()?;
        let mut found = None;
        let mut visit = |id| {
            if found.replace(id).is_some_and(|other| other != id) {
                return Err(AMBIGUOUS);
            }
            Ok(())
        };
        let packs = self.packed_store()?;
        if !packs.fresh() {
            let bucket = format!("{:02x}", first.0[0]);
            let dir = self.path(&format!("objects/{bucket}"), false)?;
            match self.fs.kind(&dir)? {
                None => (),
                Some(Entry::Directory) => {
                    for file in self.fs.list(&dir)? {
                        if file.len() == 38
                            && file.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
                        {
                            let id = format!("{bucket}{file}").parse::<Oid>()?;
                            if (first..=last).contains(&id) {
                                if self.fs.kind(&join(&dir, &file))? != Some(Entry::File) {
                                    return Err(Error::Invalid("loose object type"));
                                }
                                visit(id)?;
                            }
                        }
                    }
                }
                _ => return Err(Error::Invalid("loose object directory")),
            }
        }
        packs.prefix(first, last, visit)?;
        found.ok_or(Error::NotFound)
    }

    pub(crate) fn resolve_prefix(&self, name: &str) -> Result<Oid> {
        let id = self.prefix_candidate(name)?;
        self.object(id)?;
        Ok(id)
    }

    pub(crate) fn abbreviate(&self, id: Oid, length: Option<usize>) -> Result<String> {
        self.unique_name(id, length, false)
    }

    /// A working file in a diff need not have been added to the object
    /// store yet. Reserve more digits if another object shares its prefix.
    pub(crate) fn abbreviate_blob(&self, id: Oid) -> Result<String> {
        self.unique_name(id, None, true)
    }

    fn unique_name(&self, id: Oid, length: Option<usize>, unstored: bool) -> Result<String> {
        let mut hex = format!("{id}");
        let count = self.packed_store()?.count();
        let bits = usize::BITS - count.leading_zeros();
        let start = length
            .unwrap_or((bits as usize).div_ceil(2).max(7))
            .clamp(4, 40);
        if unstored && id.0 == [0; 20] {
            hex.truncate(start);
            return Ok(hex);
        }
        for n in start..40 {
            match self.prefix_candidate(&hex[..n]) {
                Ok(found) if found == id => {
                    hex.truncate(n);
                    break;
                }
                Ok(_) if unstored => (),
                Err(Error::NotFound) if unstored => {
                    hex.truncate(n);
                    break;
                }
                Err(AMBIGUOUS) => (),
                Err(e) => return Err(e),
                _ => return Err(Error::Invalid("inconsistent abbreviated ID")),
            }
        }
        Ok(hex)
    }

    /// Resolve one revision expression, optionally followed by a literal
    /// path in its tree. No recursive calls, even for long operator chains.
    pub fn resolve(&self, name: &str) -> Result<Oid> {
        self.resolve_entry(name).map(|(id, _)| id)
    }

    pub(crate) fn resolve_entry(&self, name: &str) -> Result<(Oid, Option<u32>)> {
        if name.len() > 4096 {
            return Err(Error::TooLarge);
        }
        let (expr, path) = match name.split_once(':') {
            Some((expr, path)) => (expr, Some(path)),
            None => (name, None),
        };
        let (base, mut rest) = expr.split_at(expr.find(['^', '~']).unwrap_or(expr.len()));
        let mut id = self.resolve_atom(if base == "@" { "HEAD" } else { base })?;
        let mut budget = WalkBudget::new();
        while !rest.is_empty() {
            if let Some(arg) = rest.strip_prefix("^{") {
                let (kind, next) = arg.split_once('}').ok_or(INVALID)?;
                if kind == "object" {
                    budget.read(self, id)?;
                } else {
                    let want = if kind.is_empty() {
                        None
                    } else {
                        Some(Kind::parse(kind)?)
                    };
                    id = budget.peel(self, id, want)?.0;
                }
                rest = next;
                continue;
            }
            let (op, digits) = match rest.as_bytes()[0] {
                op @ (b'^' | b'~') => (op, &rest[1..]),
                _ => return Err(INVALID),
            };
            let n = digits.bytes().take_while(u8::is_ascii_digit).count();
            let arg = if n == 0 {
                1
            } else {
                digits[..n].parse::<usize>().map_err(|_| INVALID)?
            };
            if arg > MAX_NODES {
                return Err(Error::TooLarge);
            }
            rest = &digits[n..];
            let (tip, mut object) = budget.peel(self, id, Some(Kind::Commit))?;
            id = tip;
            if arg == 0 {
                continue;
            }
            let (steps, slot) = if op == b'~' { (arg, 0) } else { (1, arg - 1) };
            for _ in 0..steps {
                id = *budget
                    .parents(self, id, &object)?
                    .get(slot)
                    .ok_or(Error::NotFound)?;
                object = budget.read(self, id)?;
                if object.kind != Kind::Commit {
                    return Err(Error::Invalid("commit parent"));
                }
            }
        }
        let Some(path) = path else {
            return Ok((id, None));
        };
        if path.len() > MAX_PATH {
            return Err(Error::TooLarge);
        }
        let (id, obj) = budget.peel(self, id, Some(Kind::Tree))?;
        if path.is_empty() {
            return Ok((id, Some(0o40000)));
        }
        self.tree_entry(obj, path, &mut budget)?
            .map(|(id, mode)| (id, Some(mode)))
            .ok_or(Error::NotFound)
    }

    pub(crate) fn tree_entry(
        &self,
        mut obj: Object,
        path: &str,
        budget: &mut WalkBudget,
    ) -> Result<Option<(Oid, u32)>> {
        let mut components = path.split('/').peekable();
        while let Some(name) = components.next() {
            tree::valid_name(name)?;
            if obj.kind != Kind::Tree {
                return Err(Error::Invalid("tree entry type"));
            }
            let mut found = None;
            tree::entries(&obj.data, |entry| {
                if entry.name == name {
                    let mode = u32::from_str_radix(entry.mode, 8).map_err(|_| INVALID)?;
                    if found.replace((entry.id, mode)).is_some() {
                        return Err(Error::Invalid("duplicate tree entry"));
                    }
                }
                Ok(())
            })?;
            if components.peek().is_none() {
                return Ok(found);
            }
            let Some((id, 0o40000)) = found else {
                return Ok(None);
            };
            obj = budget.read(self, id)?;
        }
        Ok(None)
    }
}
