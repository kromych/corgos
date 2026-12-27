//! Git's files backend stores one reflog per reference. The corresponding
//! reference lock serializes cooperating writers. Publish logs first and
//! undo them on an ordinary failure before the ref rename.
use super::{refs, text, Error, Fs, Head, Oid, Repository, Result};
use alloc::{format, string::String};

const LIMIT: usize = 8 * 1024 * 1024;
const INVALID: Error = Error::Invalid("reflog");

fn log_key(name: &str) -> Result<String> {
    if matches!(name, "HEAD" | "@" | "") {
        return Ok("logs/HEAD".into());
    }
    let short = name.strip_prefix("refs/heads/").unwrap_or(name);
    refs::valid(short)?;
    Ok(format!("logs/refs/heads/{short}"))
}

fn parse(line: &str) -> Result<(Oid, &str)> {
    let (details, msg) = line.split_once('\t').unwrap_or((line, ""));
    let mut parts = details.splitn(3, ' ');
    let _: Oid = parts.next().ok_or(INVALID)?.parse()?;
    let id: Oid = parts.next().ok_or(INVALID)?.parse()?;
    if parts.next().is_none() || id.0 == [0; 20] {
        return Err(INVALID);
    }
    Ok((id, msg))
}

impl<F: Fs> Repository<'_, F> {
    pub(crate) fn reflog_id(&self, name: &str, n: usize) -> Result<Oid> {
        let raw = self.read(&log_key(name)?, LIMIT)?;
        let line = text(&raw)?.lines().rev().nth(n).ok_or(Error::NotFound)?;
        Ok(parse(line)?.0)
    }

    pub(crate) fn reflog(
        &self,
        args: &[&str],
        colors: crate::Colors,
        output: &mut dyn FnMut(&[u8]) -> Result<()>,
    ) -> Result<()> {
        let mut args = args.strip_prefix(&["show"]).unwrap_or(args);
        let mut max = usize::MAX;
        if let ["-n", s, tail @ ..] = args {
            max = s.parse().map_err(|_| INVALID)?;
            args = tail;
        }
        let name = match args {
            [] => "HEAD",
            [name] => *name,
            _ => return Err(INVALID),
        };
        let raw = self.read(&log_key(name)?, LIMIT)?;
        for (n, line) in text(&raw)?.lines().rev().take(max).enumerate() {
            let (id, msg) = parse(line)?;
            let msg: String = msg.chars().filter(|c| !c.is_control()).collect();
            output(
                format!(
                    "{} {name}@{{{n}}}: {msg}\n",
                    colors.yellow(&format!("{id}")[..7])
                )
                .as_bytes(),
            )?;
        }
        Ok(())
    }

    /// The caller holds HEAD.lock for changes to the active branch, and
    /// the branch lock for a branch update. Avoid a log for bare receivers.
    pub(crate) fn record_move(
        &self,
        rel: &str,
        old: Option<Oid>,
        new: Oid,
        identity: Option<&str>,
        message: &str,
        publish: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        if (rel != "HEAD" && !rel.starts_with("refs/heads/")) || self.configured_bare()? {
            return publish();
        }
        let who = match identity {
            Some(who) => String::from(who),
            None => {
                let user = self
                    .user()
                    .unwrap_or_else(|_| "Corgit <corgit@localhost>".into());
                match self.identity(&user) {
                    Ok(who) => who,
                    Err(Error::Unsupported("wall clock")) => return publish(),
                    Err(e) => return Err(e),
                }
            }
        };
        let msg: String = message
            .lines()
            .next()
            .unwrap_or("")
            .chars()
            .filter(|c| !c.is_control())
            .take(512)
            .collect();
        let line = format!("{} {new} {who}\t{msg}\n", old.unwrap_or(Oid([0; 20])));
        let active = rel != "HEAD"
            && matches!(self.head()?,Head::Branch(b) if rel.strip_prefix("refs/heads/")==Some(&b));
        self.with_entry(&log_key(rel)?, &line, || {
            if active {
                self.with_entry("logs/HEAD", &line, publish)
            } else {
                publish()
            }
        })
    }

    fn with_entry(
        &self,
        key: &str,
        line: &str,
        publish: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        let old = self.optional(key, LIMIT)?;
        let bytes = old.as_deref().unwrap_or_default();
        if !bytes.is_empty() && !bytes.ends_with(b"\n") {
            return Err(INVALID);
        }
        if bytes.len() + line.len() > LIMIT {
            return Err(Error::TooLarge);
        }
        let next = [bytes, line.as_bytes()].concat();
        self.publish_if(key, &next, |_| {
            if self.optional(key, LIMIT)? != old {
                return Err(Error::Invalid("reflog changed"));
            }
            Ok(())
        })?;
        if let Err(err) = publish() {
            let unchanged = || {
                if self.read(key, LIMIT)? == next {
                    Ok(())
                } else {
                    Err(INVALID)
                }
            };
            let undo = if let Some(bytes) = old {
                self.publish_if(key, &bytes, |_| unchanged())
            } else {
                self.locked(key, || {
                    unchanged()?;
                    self.fs.remove_file(&self.path(key, false)?)
                })
            };
            undo.map_err(|_| Error::Invalid("reflog rollback failed, check reference and logs"))?;
            return Err(err);
        }
        Ok(())
    }
}
