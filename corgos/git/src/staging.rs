//! Literal path selection and stage-zero index operations. Every mutation
//! rechecks the original HEAD, branch and index under the index lock.
use super::{
    ignore,
    index::{self, Files},
    join, tree,
    worktree::Snapshot,
    Entry, Error, Fs, Head, Kind, Object, Oid, Repository, Result, WorkingEntry, MAX_OBJECT,
};
use alloc::{
    collections::{BTreeMap, BTreeSet},
    format,
    string::String,
    vec::Vec,
};

pub(crate) type File = (u32, Oid);
pub(crate) type Output<'a> = dyn FnMut(&[u8]) -> Result<()> + 'a;

#[derive(Default)]
pub(crate) struct Paths<'a>(Vec<&'a str>);

fn under(path: &str, dir: &str) -> bool {
    dir == "."
        || path == dir
        || path
            .strip_prefix(dir)
            .is_some_and(|tail| tail.starts_with('/'))
}

impl<'a> Paths<'a> {
    pub(crate) fn parse(args: &[&'a str]) -> Result<Self> {
        let mut paths = Vec::new();
        let explicit = args.first() == Some(&"--");
        for &arg in args.strip_prefix(&["--"]).unwrap_or(args) {
            if !explicit && arg.starts_with('-') {
                return Err(Error::Invalid("path option (use -- before paths)"));
            }
            let path = arg.trim_end_matches('/');
            let path = path.strip_prefix("./").unwrap_or(path);
            if path != "." {
                index::valid_path(path)?;
            }
            paths.push(path);
        }
        Ok(Self(paths))
    }

    pub(crate) fn contains(&self, path: &str) -> bool {
        self.0.is_empty() || self.0.iter().any(|dir| under(path, dir))
    }

    pub(crate) fn relevant(&self, path: &str) -> bool {
        self.contains(path) || self.0.iter().any(|selected| under(selected, path))
    }

    fn check(&self, names: impl Iterator<Item = impl AsRef<str>> + Clone) -> Result<()> {
        for &dir in &self.0 {
            if dir != "." && !names.clone().any(|p| under(p.as_ref(), dir)) {
                return Err(Error::Invalid("unmatched or ignored path"));
            }
        }
        Ok(())
    }
}

pub(crate) fn change(before: Option<File>, after: Option<File>) -> char {
    match (before, after) {
        (None, Some(_)) => 'A',
        (Some(_), None) => 'D',
        (Some((a, _)), Some((b, _))) if a >> 12 != b >> 12 => 'T',
        _ if before != after => 'M',
        _ => ' ',
    }
}

// Git porcelain quotes spaces, double quotes, and non-ASCII bytes unless
// the caller requested NUL-delimited records. Control bytes and backslashes
// have already been excluded by tree::valid_name.
pub(crate) fn quoted(name: &str, nul: bool, spaces: bool) -> String {
    if nul || (name.is_ascii() && !name.contains('"') && !(spaces && name.contains(' '))) {
        return name.into();
    }
    let mut s = String::from("\"");
    for b in name.bytes() {
        match b {
            b'"' => s.push_str("\\\""),
            128.. => s.push_str(&format!("\\{b:03o}")),
            _ => s.push(char::from(b)),
        }
    }
    s.push('"');
    s
}

/// An intermediate link must never cause a tracked-file scan to look
/// outside the repository, even when an entire directory was replaced.
pub(crate) fn working_file(
    fs: &impl Fs,
    root: &str,
    rel: &str,
    previous: Option<File>,
) -> Result<Option<(File, Vec<u8>)>> {
    let Some(path) = working_path(fs, root, rel, &mut "")? else {
        return Ok(None);
    };
    working_leaf(fs, &path, previous)
}

// Only read-only scans of sorted paths reuse checked directories. Never
// remember a path with a missing or non-directory parent, even for siblings.
fn working_path<'a>(
    fs: &impl Fs,
    root: &str,
    rel: &'a str,
    checked: &mut &'a str,
) -> Result<Option<String>> {
    for parent in tree::new_parents(rel, checked) {
        if fs.kind(&join(root, parent))? != Some(Entry::Directory) {
            return Ok(None);
        }
    }
    *checked = rel;
    Ok(Some(join(root, rel)))
}

fn working_leaf(
    fs: &impl Fs,
    path: &str,
    previous: Option<File>,
) -> Result<Option<(File, Vec<u8>)>> {
    let (mode, data) = match fs.working_entry(path, MAX_OBJECT)? {
        Some(WorkingEntry::File { executable, data }) => {
            (if executable { 0o100755 } else { 0o100644 }, data)
        }
        Some(WorkingEntry::Link(target)) => (0o120000, target.into_bytes()),
        Some(WorkingEntry::Directory) if matches!(previous, Some((0o160000, _))) => {
            return Ok(previous.map(|entry| (entry, Vec::new())));
        }
        _ => return Ok(None),
    };
    let obj = Object {
        kind: Kind::Blob,
        data,
    };
    Ok(Some(((mode, obj.id()?), obj.data)))
}

impl<F: Fs> Repository<'_, F> {
    pub(crate) fn cached_stats<'s>(&self, state: &'s Snapshot) -> index::Stats<'s> {
        match (&state.raw, state.stamp) {
            (Some(raw), Some(stamp)) => index::stats(&state.files, raw, stamp),
            _ => index::Stats::new(),
        }
    }

    /// Carry hints only when both the pathname and staged entry survive.
    /// A clean index never implies a clean working tree.
    pub(crate) fn retained_stats<'s>(
        &self,
        state: &'s Snapshot,
        files: &Files,
    ) -> index::Stats<'s> {
        let mut stats = self.cached_stats(state);
        stats.retain(|name, _| state.files.get(*name) == files.get(*name));
        stats
    }

    /// Changed paths may already have local edits. Compare their actual
    /// bytes with the new object before recording a hint. A cache miss
    /// cannot prevent a reset, including over an unreadable working file.
    pub(crate) fn index_with_stats(&self, root: &str, state: &Snapshot, files: &Files) -> Vec<u8> {
        let mut stats = self.retained_stats(state, files);
        if self.can_cache(state) {
            let mut budget = index::MAX_CHECKOUT_BYTES;
            for (path, &entry) in files {
                if state.files.get(path) == Some(&entry) || !matches!(entry.0, 0o100644 | 0o100755)
                {
                    continue;
                }
                if !tree::new_parents(path, "")
                    .all(|p| self.fs.kind(&join(root, p)) == Ok(Some(Entry::Directory)))
                {
                    continue;
                }
                if let Some(stamp) =
                    index::verified_stat(self.fs, &join(root, path), entry, &mut budget)
                {
                    stats.insert(path, stamp);
                }
            }
        }
        index::encode_cached(files, &stats)
    }

    pub(crate) fn can_cache(&self, state: &Snapshot) -> bool {
        state.stamp.is_some()
            || (state.raw.is_none()
                && matches!(self.fs.index_stat(&join(&self.dir, "config")), Ok(Some(_))))
    }

    /// Supply a cached stamp only when the staged entry is also the comparison
    /// base. On a stat hit the working bytes are unnecessary for either command.
    pub(crate) fn tracked_file<'a>(
        &self,
        root: &str,
        path: &'a str,
        entry: File,
        expected: Option<&[u32; 10]>,
        previous: &mut &'a str,
    ) -> Result<(Option<File>, Option<Vec<u8>>)> {
        let Some(full) = working_path(self.fs, root, path, previous)? else {
            return Ok((None, None));
        };
        if let Some(&stamp) = expected {
            if self.fs.index_stat(&full)? == Some(stamp) {
                return Ok((Some(entry), None));
            }
        }
        Ok(working_leaf(self.fs, &full, Some(entry))?.unzip())
    }

    pub(crate) fn stage_command(
        &self,
        root: &str,
        args: &[&str],
        colors: crate::Colors,
        output: &mut Output<'_>,
    ) -> Result<()> {
        if let ["commit-tree", tree, rest @ ..] = args {
            let id = self.commit_tree(tree, rest)?;
            return output(format!("{id}\n").as_bytes());
        }
        let colors = colors.when(
            !args
                .iter()
                .take_while(|s| **s != "--")
                .any(|s| matches!(*s, "--porcelain" | "--porcelain=v1" | "-z")),
        );
        if matches!(args, ["status" | "ls-files", ..]) && self.resolving()? {
            return self.conflict_status(args, colors, output);
        }
        let state = self.index_snapshot(root)?;
        match args {
            ["update-index", rest @ ..] => self.update_index(root, &state, rest),
            ["ls-files", rest @ ..] => {
                let (mut stage, mut nul, mut rest) = (false, false, rest);
                let mut unresolved = false;
                while let Some((flag, tail)) = rest.split_first() {
                    match *flag {
                        "-s" | "--stage" => stage = true,
                        "-u" | "--unmerged" => unresolved = true,
                        "-z" => nul = true,
                        _ => break,
                    }
                    rest = tail;
                }
                let paths = Paths::parse(rest)?;
                if unresolved {
                    return Ok(());
                }
                let end = if nul { '\0' } else { '\n' };
                for (path, (mode, id)) in &state.files {
                    if paths.contains(path) {
                        if stage {
                            output(format!("{mode:o} {id} 0\t").as_bytes())?;
                        }
                        output(format!("{}{end}", quoted(path, nul, false)).as_bytes())?;
                    }
                }
                Ok(())
            }
            ["write-tree"] => {
                let id = self.write_staged_tree(&state.files, &self.head_files(&state)?)?;
                output(format!("{id}\n").as_bytes())
            }
            ["read-tree", rev] if !rev.starts_with('-') => {
                let id = self.resolve(rev)?;
                let files = if self.object(id)?.kind == Kind::Tree {
                    self.tree_files(id, &Default::default())?
                } else {
                    self.files_at(self.commit_id(id)?)?
                };
                self.store_index(&state, &files)
            }
            ["add", rest @ ..] => self.add(root, &state, rest, false),
            ["restore", rest @ ..] => self.restore(root, &state, rest),
            ["rm", rest @ ..] => self.remove(root, &state, rest),
            ["mv", from, to] | ["mv", "--", from, to] => self.move_file(root, &state, from, to),
            ["status", rest @ ..] => self.status(root, &state, rest, colors, output),
            ["diff", rest @ ..] => self.diff_command(root, &state, rest, colors, output),
            _ => Err(Error::Invalid("index command arguments")),
        }
    }

    fn update_index(&self, root: &str, state: &Snapshot, args: &[&str]) -> Result<()> {
        if args == ["--refresh"] {
            return self.add(root, state, &["-u"], true);
        }
        let mut next = state.files.clone();
        match args {
            ["--force-remove", path] => {
                index::valid_path(path)?;
                next.remove(*path).ok_or(Error::NotFound)?;
            }
            _ => {
                let rest = args.strip_prefix(&["--add"]).unwrap_or(args);
                let (mode, id, path) = match rest {
                    ["--cacheinfo", mode, id, path] => (*mode, *id, *path),
                    ["--cacheinfo", entry] => {
                        let mut fields = entry.splitn(3, ',');
                        match (fields.next(), fields.next(), fields.next()) {
                            (Some(m), Some(id), Some(p)) => (m, id, p),
                            _ => return Err(Error::Invalid("cacheinfo")),
                        }
                    }
                    _ => return Err(Error::Invalid("update-index arguments")),
                };
                index::valid_path(path)?;
                if rest.len() == args.len() && !next.contains_key(path) {
                    return Err(Error::Invalid("new index entry needs --add"));
                }
                let mode =
                    u32::from_str_radix(mode, 8).map_err(|_| Error::Invalid("cacheinfo mode"))?;
                if !matches!(mode, 0o100644 | 0o100755 | 0o120000 | 0o160000) {
                    return Err(Error::Invalid("cacheinfo mode"));
                }
                let id = id.parse::<Oid>()?;
                if id.0 == [0; 20] {
                    return Err(Error::Invalid("cacheinfo object"));
                }
                if mode != 0o160000 {
                    let mut budget = MAX_OBJECT;
                    let blob = self.checkout_blob(id, &mut budget)?;
                    if mode == 0o120000 {
                        tree::link_destination(path, super::text(&blob)?)?;
                    }
                }
                next.insert(path.into(), (mode, id));
            }
        }
        self.store_index(state, &next)
    }

    fn store_index(&self, state: &Snapshot, files: &Files) -> Result<()> {
        index::tree_id(files, Object::id)?;
        let encoded = index::encode_cached(files, &self.retained_stats(state, files));
        self.publish_if("index", &encoded, |_| self.recheck(state))
    }

    fn untracked(
        &self,
        root: &str,
        state: &Snapshot,
        paths: &Paths<'_>,
        missing: Option<&BTreeSet<&str>>,
    ) -> Result<BTreeSet<String>> {
        let exclude = self.optional("info/exclude", 1024 * 1024)?;
        ignore::untracked(
            self.fs,
            root,
            &state.files,
            paths,
            exclude.as_deref(),
            missing,
        )
    }

    fn add(&self, root: &str, state: &Snapshot, args: &[&str], refresh: bool) -> Result<()> {
        let (tracked_only, rest) = match args {
            ["-A" | "--all", rest @ ..] => (false, rest),
            ["-u" | "--update", rest @ ..] => (true, rest),
            [] | ["--"] => return Err(Error::Invalid("add requires paths, -A or -u")),
            _ => (false, args),
        };
        let paths = Paths::parse(rest)?;
        let untracked = if tracked_only {
            BTreeSet::new()
        } else {
            self.untracked(root, state, &paths, None)?
        };
        paths.check(state.files.keys().chain(untracked.iter()))?;
        let mut files = state.files.clone();
        let mut stats = self.cached_stats(state);
        let mut budget = index::MAX_CHECKOUT_BYTES;
        for path in state
            .files
            .keys()
            .chain(untracked.iter())
            .filter(|p| paths.contains(p))
        {
            let old = state.files.get(path).copied();
            stats.remove(path.as_str());
            let mut safe = true;
            for parent in tree::new_parents(path, "") {
                if self.fs.kind(&join(root, parent))? != Some(Entry::Directory) {
                    safe = false;
                    break;
                }
            }
            let full = join(root, path);
            let start = if safe {
                self.fs.index_stat(&full)?
            } else {
                None
            };
            let work = working_file(self.fs, root, path, old)?;
            if old.is_some_and(|(mode, _)| mode == 0o160000) {
                if work.as_ref().map(|w| w.0) != old {
                    return Err(Error::Unsupported("changing a submodule"));
                }
                continue;
            }
            match work {
                None if refresh => return Err(Error::Conflict(path.clone())),
                None if old.is_some() => {
                    files.remove(path);
                }
                None => return Err(Error::Conflict(path.clone())),
                Some((entry, data)) => {
                    budget = budget.checked_sub(data.len()).ok_or(Error::TooLarge)?;
                    if let Some(stamp) = start {
                        if stamp[6] == entry.0
                            && stamp[9] as usize == data.len()
                            && self.fs.index_stat(&full)? == start
                        {
                            stats.insert(path, stamp);
                        }
                    }
                    if Some(entry) != old {
                        if refresh {
                            return Err(Error::Conflict(path.clone()));
                        }
                        if entry.0 == 0o120000 {
                            tree::link_destination(path, super::text(&data)?)?;
                        }
                        self.write_object(&Object {
                            kind: Kind::Blob,
                            data,
                        })?;
                        files.insert(path.clone(), entry);
                    }
                }
            }
        }
        index::tree_id(&files, Object::id)?;
        self.publish_if("index", &index::encode_cached(&files, &stats), |_| {
            self.recheck(state)
        })
    }

    fn restore(&self, root: &str, state: &Snapshot, args: &[&str]) -> Result<()> {
        let (staged, rest) = match args {
            ["--staged" | "-S", rest @ ..] => (true, rest),
            ["--worktree" | "-W", rest @ ..] => (false, rest),
            _ => (false, args),
        };
        let paths = Paths::parse(rest)?;
        if paths.0.is_empty() {
            return Err(Error::Invalid("restore requires paths"));
        }
        if staged {
            let head = self.head_files(state)?;
            paths.check(state.files.keys().chain(head.keys()))?;
            let mut next = state.files.clone();
            next.retain(|path, _| !paths.contains(path));
            next.extend(head.into_iter().filter(|(p, _)| paths.contains(p)));
            self.store_index(state, &next)
        } else {
            paths.check(state.files.keys())?;
            let mut work = state.files.clone();
            for (path, &entry) in &state.files {
                if paths.contains(path) {
                    match working_file(self.fs, root, path, Some(entry))? {
                        Some((current, _)) => {
                            work.insert(path.clone(), current);
                        }
                        None => {
                            work.remove(path);
                        }
                    }
                }
            }
            self.edit_index(root, state, &work, &state.files, None)
        }
    }

    fn remove(&self, root: &str, state: &Snapshot, mut args: &[&str]) -> Result<()> {
        let (mut cached, mut recursive) = (false, false);
        while let Some((flag, rest)) = args.split_first() {
            match *flag {
                "--cached" => cached = true,
                "-r" => recursive = true,
                _ => break,
            }
            args = rest;
        }
        let paths = Paths::parse(args)?;
        if paths.0.is_empty()
            || (!recursive && paths.0.iter().any(|&p| !state.files.contains_key(p)))
        {
            return Err(Error::Invalid("rm requires file paths or -r"));
        }
        paths.check(state.files.keys())?;
        let head = self.head_files(state)?;
        let mut next = state.files.clone();
        let mut before = state.files.clone();
        for (path, &entry) in &state.files {
            if !paths.contains(path) {
                continue;
            }
            if entry.0 == 0o160000 {
                return Err(Error::Unsupported("removing a submodule"));
            }
            let current = working_file(self.fs, root, path, Some(entry))?.map(|w| w.0);
            let staged = head.get(path) != Some(&entry);
            if staged && (!cached || current != Some(entry)) {
                return Err(Error::Conflict(path.clone()));
            }
            if current.is_none() {
                before.remove(path);
            }
            next.remove(path);
        }
        if cached {
            self.store_index(state, &next)
        } else {
            self.edit_index(
                root,
                state,
                &before,
                &next,
                Some(&index::encode_cached(
                    &next,
                    &self.retained_stats(state, &next),
                )),
            )
        }
    }

    fn move_file(&self, root: &str, state: &Snapshot, from: &str, to: &str) -> Result<()> {
        index::valid_path(from)?;
        index::valid_path(to)?;
        let mut next = state.files.clone();
        let entry = next.remove(from).ok_or(Error::NotFound)?;
        if !matches!(entry.0, 0o100644 | 0o100755) {
            return Err(Error::Unsupported("moving a symlink or submodule"));
        }
        if from == to || next.insert(to.into(), entry).is_some() {
            return Err(Error::Exists);
        }
        index::tree_id(&next, Object::id)?;
        self.edit_index(
            root,
            state,
            &state.files,
            &next,
            Some(&index::encode_cached(
                &next,
                &self.retained_stats(state, &next),
            )),
        )
    }

    fn status(
        &self,
        root: &str,
        state: &Snapshot,
        mut args: &[&str],
        colors: crate::Colors,
        output: &mut Output<'_>,
    ) -> Result<()> {
        let mut renames = true;
        let (mut short, mut nul, mut untracked, mut all) = (false, false, true, false);
        while let Some((flag, rest)) = args.split_first() {
            match *flag {
                "--short" | "-s" | "--porcelain" | "--porcelain=v1" => short = true,
                "-z" => {
                    nul = true;
                    short = true;
                }
                "--no-renames" => renames = false,
                "-uno" | "--untracked-files=no" => untracked = false,
                "-u" | "-uall" | "--untracked-files=all" => {
                    untracked = true;
                    all = true;
                }
                _ => break,
            }
            args = rest;
        }
        let paths = Paths::parse(args)?;
        if !short {
            match &state.head {
                Head::Branch(name) => {
                    output(format!("On branch {}\n", colors.green(name)).as_bytes())?
                }
                Head::Detached(id) => {
                    output(format!("HEAD detached at {}\n", colors.yellow(id)).as_bytes())?
                }
            }
            if state.tip.is_none() {
                output(b"No commits yet\n")?;
            }
        }
        let end = if nul { '\0' } else { '\n' };
        let mut dirty = false;
        let cache = self.cached_stats(state);
        let mut previous = "";
        let head = self.head_files(state)?;
        let mut missing = BTreeSet::new();
        let mut moved = BTreeMap::new();
        let mut sources = BTreeSet::new();
        if renames {
            let mut deleted = BTreeMap::<File, Vec<&String>>::new();
            for (path, &entry) in &head {
                if paths.contains(path) && !state.files.contains_key(path) {
                    deleted.entry(entry).or_default().push(path);
                }
            }
            if !deleted.is_empty() {
                for (path, entry) in &state.files {
                    if paths.contains(path) && !head.contains_key(path) {
                        if let Some(old) = deleted.get_mut(entry).and_then(Vec::pop) {
                            moved.insert(path, old);
                            sources.insert(old);
                        }
                    }
                }
            }
        }
        for path in head
            .keys()
            .chain(state.files.keys())
            .collect::<BTreeSet<_>>()
        {
            if !paths.contains(path) || sources.contains(path) {
                continue;
            }
            let staged = state.files.get(path).copied();
            let x = change(head.get(path).copied(), staged);
            let y = if let Some(entry) = staged {
                let (work, _) =
                    self.tracked_file(root, path, entry, cache.get(path.as_str()), &mut previous)?;
                change(staged, work)
            } else {
                ' '
            };
            if y == 'D' {
                missing.insert(path.as_str());
            }
            if (x, y) != (' ', ' ') {
                dirty = true;
                let name = quoted(path, nul, true);
                let y = colors.when(y != ' ').red(y);
                if let Some(old) = moved.get(path) {
                    let old = quoted(old, nul, true);
                    if nul {
                        output(format!("R{y} {name}{end}{old}{end}").as_bytes())?;
                    } else {
                        output(
                            format!("{}{y} {old} -> {name}{end}", colors.green("R")).as_bytes(),
                        )?;
                    }
                } else {
                    output(
                        format!("{}{y} {name}{end}", colors.when(x != ' ').green(x)).as_bytes(),
                    )?;
                }
            }
        }
        if untracked {
            let files = self.untracked(root, state, &paths, Some(&missing))?;
            let mut last = "";
            for path in &files {
                let mut name = path.as_str();
                if !all {
                    for (i, _) in path.match_indices('/') {
                        if !paths.contains(&path[..i]) {
                            continue;
                        }
                        let dir = &path[..=i];
                        if !state
                            .files
                            .range(String::from(dir)..)
                            .next()
                            .is_some_and(|(p, _)| p.starts_with(dir))
                        {
                            name = dir;
                            break;
                        }
                    }
                }
                if last != name {
                    dirty = true;
                    output(
                        format!("{} {}{end}", colors.red("??"), quoted(name, nul, true)).as_bytes(),
                    )?;
                    last = name;
                }
            }
        }
        if !short && !dirty {
            output(b"nothing to commit, working tree clean\n")?;
        }
        Ok(())
    }
}
