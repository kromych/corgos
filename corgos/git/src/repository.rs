use super::{join, require, text, Entry, Error, Fs, Kind, Oid, Result};
use alloc::{collections::BTreeSet, format, string::String, vec::Vec};

pub struct Repository<'a, F> {
    pub(crate) io: crate::clone::Io,
    pub(crate) fs: &'a F,
    pub(crate) dir: String,
    pub(crate) shallow: core::cell::OnceCell<BTreeSet<Oid>>,
    pub(crate) packs: core::cell::OnceCell<super::pack::Packs>,
}

impl<'a, F: Fs> Repository<'a, F> {
    /// Initialize a new repository. Never reinitialize an existing gitdir.
    pub fn init(fs: &'a F, path: &str, bare: bool) -> Result<Self> {
        match fs.kind(path)? {
            None => fs.mkdir(path)?,
            Some(Entry::Directory) if !bare || fs.list(path)?.is_empty() => {}
            Some(_) => return Err(Error::Exists),
        }
        let repo = Self::prepare(fs, path, bare)?;
        repo.publish("HEAD", b"ref: refs/heads/main\n")?;
        Ok(repo)
    }

    pub(crate) fn prepare(fs: &'a F, path: &str, bare: bool) -> Result<Self> {
        let dir = if bare {
            path.into()
        } else {
            let dir = join(path, ".git");
            fs.mkdir(&dir)?;
            dir
        };
        let repo = Self {
            fs,
            dir,
            packs: core::cell::OnceCell::new(),
            shallow: core::cell::OnceCell::new(),
            io: Default::default(),
        };
        for sub in ["objects", "objects/pack", "refs", "refs/heads", "refs/tags"] {
            fs.mkdir(&join(&repo.dir, sub))?;
        }
        let config = format!("[core]\n\trepositoryformatversion = 0\n\tbare = {bare}\n");
        repo.publish("config", config.as_bytes())?;
        Ok(repo)
    }

    /// Open from the repository root. No ancestor discovery or gitfile redirects.
    pub fn open(fs: &'a F, path: &str) -> Result<Self> {
        require(fs, path, Entry::Directory)?;
        let git = join(path, ".git");
        let dir = match fs.kind(&git)? {
            None => path.into(),
            Some(Entry::Directory) => git,
            _ => return Err(Error::Unsupported("gitfile or linked worktree")),
        };
        let repo = Self {
            fs,
            dir,
            packs: core::cell::OnceCell::new(),
            shallow: core::cell::OnceCell::new(),
            io: Default::default(),
        };
        for sub in ["refs", "objects"] {
            require(fs, &join(&repo.dir, sub), Entry::Directory)?;
        }
        require(fs, &join(&repo.dir, "HEAD"), Entry::File)?;
        if let Some(config) = repo.optional("config", 64 * 1024)? {
            for line in text(&config)?.lines() {
                let line = line.trim();
                if line.eq_ignore_ascii_case("[extensions]") {
                    return Err(Error::Unsupported("repository extensions"));
                }
                if let Some((key, value)) = line.split_once('=') {
                    if key.trim().eq_ignore_ascii_case("repositoryformatversion")
                        && value.trim() != "0"
                    {
                        return Err(Error::Unsupported("repository format version"));
                    }
                }
            }
        }
        Ok(repo)
    }

    /// For writes to an existing worktree or a push target, require a direct
    /// [core] bare setting and no external worktree.
    pub(crate) fn configured_bare(&self) -> Result<bool> {
        let raw = self.read("config", 64 * 1024)?;
        let mut core = false;
        let mut bare = None;
        for line in text(&raw)?.lines() {
            let line = line.trim();
            if line.starts_with('[') {
                if line.to_ascii_lowercase().starts_with("[include") {
                    return Err(Error::Unsupported("indirect repository configuration"));
                }
                core = line.eq_ignore_ascii_case("[core]");
            } else if core {
                if let Some((key, value)) = line.split_once('=') {
                    if key.trim().eq_ignore_ascii_case("worktree") {
                        return Err(Error::Unsupported("indirect repository configuration"));
                    }
                    if key.trim().eq_ignore_ascii_case("bare") {
                        bare = Some(match value.trim().to_ascii_lowercase().as_str() {
                            "true" => true,
                            "false" => false,
                            _ => return Err(Error::Unsupported("core.bare setting")),
                        });
                    }
                }
            }
        }
        bare.ok_or(Error::Unsupported("missing core.bare setting"))
    }

    /// Shallow commits are roots for history walks. Keep the original commit
    /// bytes intact, including parent lines used by object verification.
    pub(crate) fn is_shallow(&self, id: Oid) -> Result<bool> {
        Ok(self.shallow_commits()?.contains(&id))
    }

    pub(crate) fn shallow_commits(&self) -> Result<&BTreeSet<Oid>> {
        if self.shallow.get().is_none() {
            self.load_shallow()?;
        }
        self.shallow.get().ok_or(Error::Io)
    }

    /// Keep the precise bytes used for negotiation so a concurrent
    /// writer cannot change the boundaries between two separate reads.
    pub(crate) fn load_shallow(&self) -> Result<Option<Vec<u8>>> {
        let raw = self.optional("shallow", 41 * super::index::MAX_NODES)?;
        let mut roots = BTreeSet::new();
        if let Some(data) = &raw {
            for line in text(data)?.lines() {
                roots.insert(line.parse()?);
            }
        }
        self.shallow.set(roots).map_err(|_| Error::Io)?;
        Ok(raw)
    }

    pub(crate) fn current_tree(&self, id: Oid) -> Result<Oid> {
        let obj = self.object(id)?;
        if obj.kind != Kind::Commit {
            return Err(Error::Invalid("branch target"));
        }
        let header = obj
            .data
            .split(|&b| b == b'\n')
            .next()
            .and_then(|line| line.strip_prefix(b"tree "))
            .ok_or(Error::Invalid("commit tree"))?;
        text(header)?.parse()
    }

    /// All names here are constructed from validated relative components.
    /// Reject symlinks at every intermediate directory.
    pub(crate) fn path(&self, rel: &str, create_dirs: bool) -> Result<String> {
        if create_dirs {
            self.fs.check_metadata_path(rel)?;
        }
        let mut path = self.dir.clone();
        let mut parts = rel.split('/').peekable();
        while let Some(name) = parts.next() {
            if matches!(name, "" | "." | "..") {
                return Err(Error::Invalid("path component"));
            }
            path = join(&path, name);
            if parts.peek().is_some() {
                match self.fs.kind(&path)? {
                    Some(Entry::Directory) => (),
                    None if create_dirs => self.fs.mkdir(&path)?,
                    None => return Err(Error::NotFound),
                    _ => return Err(Error::Invalid("repository directory")),
                }
            }
        }
        Ok(path)
    }

    pub(crate) fn read(&self, rel: &str, limit: usize) -> Result<Vec<u8>> {
        let path = self.path(rel, false)?;
        require(self.fs, &path, Entry::File)?;
        self.fs.read(&path, limit)
    }

    pub(crate) fn optional(&self, rel: &str, limit: usize) -> Result<Option<Vec<u8>>> {
        match self.read(rel, limit) {
            Ok(data) => Ok(Some(data)),
            Err(Error::NotFound) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Take the Git lock *before* checking the destination. Never steal
    /// another writer's lock or expose part of a new file.
    pub(crate) fn publish(&self, rel: &str, data: &[u8]) -> Result<()> {
        self.publish_if(rel, data, |path| {
            if self.fs.kind(path)?.is_some() {
                return Err(Error::Exists);
            }
            Ok(())
        })
    }

    pub(crate) fn publish_if(
        &self,
        rel: &str,
        data: &[u8],
        check: impl FnOnce(&str) -> Result<()>,
    ) -> Result<()> {
        self.publish_using(rel, data, check, |lock, path| self.fs.rename(lock, path))
    }

    pub(crate) fn publish_using(
        &self,
        rel: &str,
        data: &[u8],
        check: impl FnOnce(&str) -> Result<()>,
        install: impl FnOnce(&str, &str) -> Result<()>,
    ) -> Result<()> {
        let path = self.path(rel, true)?;
        let lock = format!("{path}.lock");
        self.fs.create(&lock, data, false)?;
        let result = check(&path).and_then(|_| install(&lock, &path));
        if result.is_err() {
            self.fs.remove_file(&lock)?;
        } else {
            self.io.wrote(data.len() as u64);
        }
        result
    }
}
