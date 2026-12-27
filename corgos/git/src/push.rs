//! Push policy shared by local and remote transports. Every update still
//! compares the tip observed at the start of the transfer on publication.
use super::{refs, Error, Fs, Oid, Repository, Result};
use alloc::{format, string::String};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PushPolicy {
    FastForward,
    Force,
    Lease(Option<Oid>),
}

impl PushPolicy {
    /// Parse the arguments after `push`. An empty lease means "must be new".
    pub fn parse<'a>(args: &[&'a str]) -> Result<(Self, &'a str, &'a str)> {
        const USAGE: Error = Error::Invalid("push arguments");
        let (mode, dest, name) = match args {
            [dest, name] => (Self::FastForward, *dest, *name),
            ["--force", dest, name] => (Self::Force, *dest, *name),
            [flag, dest, name] => {
                let raw = flag.strip_prefix("--force-with-lease=").ok_or(USAGE)?;
                let expected = if raw.is_empty() {
                    None
                } else {
                    let id = raw.parse::<Oid>()?;
                    if id.0 == [0; 20] {
                        return Err(USAGE);
                    }
                    Some(id)
                };
                (Self::Lease(expected), *dest, *name)
            }
            _ => return Err(USAGE),
        };
        if dest.starts_with('-') || dest.is_empty() || name.is_empty() {
            return Err(USAGE);
        }
        Ok((mode, dest, name))
    }

    /// A lease must match even when the requested update is a fast-forward.
    pub fn check(self, observed: Option<Oid>) -> Result<()> {
        if matches!(self,Self::Lease(expected) if expected != observed) {
            return Err(Error::Invalid("push lease (destination changed)"));
        }
        Ok(())
    }
}

impl<F: Fs> Repository<'_, F> {
    /// Only concrete named heads and tags are push sources. Never infer
    /// the namespace of an ambiguous short name from the destination.
    pub fn push_source(&self, name: &str) -> Result<(String, Oid)> {
        let refs = self.refs()?;
        if name.starts_with("refs/") {
            let id = refs.get(name).copied().ok_or(Error::NotFound)?;
            return Ok((name.into(), id));
        }
        refs::valid(name)?;
        let head = format!("refs/heads/{name}");
        let tag = format!("refs/tags/{name}");
        match (refs.get(&head), refs.get(&tag)) {
            (Some(_), Some(_)) => Err(Error::Invalid("ambiguous push source")),
            (Some(&id), None) => Ok((head, id)),
            (None, Some(&id)) => Ok((tag, id)),
            _ => Err(Error::NotFound),
        }
    }
}
