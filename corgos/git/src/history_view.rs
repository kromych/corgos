//! Read-only history and tree commands. Order the live frontier by committer
//! date, retaining parent insertion order for ties. A short log never needs
//! to scan all ancestors or load any file contents.
use super::{
    index::{MAX_CHECKOUT_ENTRIES, MAX_CHECKOUT_NAMES, MAX_PATH},
    revision::WalkBudget,
    text, tree, Colors, Error, Fs, Kind, Object, Oid, Repository, Result,
};
use alloc::{
    collections::{BTreeMap, BTreeSet, BinaryHeap},
    format,
    string::String,
    vec,
};
use core::cmp::Reverse;
use corgos_abi::time::CivilTime;

type Output<'a> = dyn FnMut(&[u8]) -> Result<()> + 'a;
const ARGS: Error = Error::Invalid("history arguments");
const IDENTITY: Error = Error::Invalid("commit identity");

struct Options<'a> {
    revision: &'a str,
    limit: usize,
    first_parent: bool,
    oneline: bool,
    no_patch: bool,
    no_merges: bool,
    count: bool,
    parents: bool,
    abbrev: Option<usize>,
    path: Option<&'a str>,
}

fn number(s: &str) -> Result<usize> {
    if !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ARGS);
    }
    s.parse().map_err(|_| ARGS)
}

impl<'a> Options<'a> {
    fn parse(cmd: &str, args: &[&'a str]) -> Result<Self> {
        let mut opts = Self {
            revision: "HEAD",
            limit: usize::MAX,
            first_parent: false,
            oneline: false,
            no_patch: false,
            no_merges: false,
            count: false,
            parents: false,
            abbrev: None,
            path: None,
        };
        let mut rev = None;
        let mut iter = args.iter().copied();
        while let Some(arg) = iter.next() {
            match arg {
                "--" if cmd != "show" => {
                    if let Some(path) = iter.next() {
                        let name = path.strip_suffix('/').unwrap_or(path);
                        if iter.next().is_some() || name.is_empty() || name.len() > MAX_PATH {
                            return Err(ARGS);
                        }
                        for component in name.split('/') {
                            tree::valid_name(component)?;
                        }
                        opts.path = Some(name);
                    }
                    break;
                }
                "--oneline" => opts.oneline = true,
                "--pretty=oneline" => {
                    opts.oneline = true;
                    opts.abbrev = Some(40);
                }
                "--no-abbrev-commit" => opts.abbrev = Some(40),
                "--no-patch" | "-s" if cmd != "rev-list" => opts.no_patch = true,
                "--first-parent" if cmd != "show" => opts.first_parent = true,
                "--no-merges" if cmd != "show" => opts.no_merges = true,
                "--parents" if cmd == "rev-list" => opts.parents = true,
                "--count" if cmd == "rev-list" => opts.count = true,
                x if x.starts_with("--abbrev=") => opts.abbrev = Some(number(&x[9..])?),
                "-n" if cmd != "show" => opts.limit = number(iter.next().ok_or(ARGS)?)?,
                x if x.starts_with('-') && cmd != "show" => {
                    let n = x
                        .strip_prefix("--max-count=")
                        .or_else(|| x.strip_prefix("-n"))
                        .unwrap_or(&x[1..]);
                    opts.limit = number(n)?;
                }
                x if !x.starts_with('-') && rev.is_none() => rev = Some(x),
                _ => return Err(ARGS),
            }
        }
        if opts.parents && (opts.path.is_some() || opts.oneline) {
            return Err(ARGS);
        }
        if let Some(name) = rev {
            opts.revision = name;
        }
        Ok(opts)
    }
}

fn header<'a>(obj: &'a Object, prefix: &[u8]) -> Result<&'a str> {
    let line = obj
        .data
        .split(|&b| b == b'\n')
        .take_while(|line| !line.is_empty())
        .find_map(|line| line.strip_prefix(prefix))
        .ok_or(IDENTITY)?;
    text(line)
}

fn stamp(line: &str) -> Result<(&str, i64, &str)> {
    let (who, zone) = line.rsplit_once(' ').ok_or(IDENTITY)?;
    let (who, time) = who.rsplit_once(' ').ok_or(IDENTITY)?;
    let time = time.parse::<i64>().map_err(|_| IDENTITY)?;
    Ok((who, time, zone))
}

fn pretty_date(when: i64, zone: &str) -> Result<String> {
    if zone.len() != 5
        || !zone.starts_with(['+', '-'])
        || !zone[1..].bytes().all(|b| b.is_ascii_digit())
    {
        return Err(IDENTITY);
    }
    let hh = number(&zone[1..3])?;
    let mm = number(&zone[3..])?;
    if hh >= 24 || mm >= 60 || !(-62_135_596_800..=253_402_300_799).contains(&when) {
        return Err(IDENTITY);
    }
    let offset = ((hh * 60 + mm) as i64) * if zone.starts_with('-') { -60 } else { 60 };
    let t = CivilTime::from_unix(when + offset, 0);
    Ok(format!(
        "{} {} {} {:02}:{:02}:{:02} {} {zone}",
        t.weekday_short(),
        t.month_short(),
        t.day,
        t.hour,
        t.minute,
        t.second,
        t.year
    ))
}

/// Keep terminal control sequences out of formatted history. Raw blob output
/// for show REV:path is intentionally byte preserving.
fn printable(value: &str) -> String {
    value
        .chars()
        .map(|c| {
            if c.is_control() && c != '\t' {
                '�'
            } else {
                c
            }
        })
        .collect()
}

fn message(obj: &Object) -> &[u8] {
    obj.data
        .windows(2)
        .position(|p| p == b"\n\n")
        .map(|n| &obj.data[n + 2..])
        .unwrap_or_default()
}

impl<F: Fs> Repository<'_, F> {
    pub(crate) fn history_view(
        &mut self,
        args: &[&str],
        colors: Colors,
        output: &mut Output<'_>,
        load: &mut crate::network::promisor::Load<'_, F>,
    ) -> Result<()> {
        match args {
            ["merge-base", left, right] => {
                let left = self.commit_id(self.resolve(left)?)?;
                let right = self.commit_id(self.resolve(right)?)?;
                output(format!("{}\n", self.merge_base(left, right)?).as_bytes())
            }
            ["ls-tree", rest @ ..] => self.ls_tree(rest, output),
            [cmd @ ("log" | "rev-list" | "show"), rest @ ..] => {
                let opts = Options::parse(cmd, rest)?;
                match *cmd {
                    "show" => {
                        let (id, mode) = self.resolve_entry(opts.revision)?;
                        if crate::network::promisor::candidate(opts.revision, id, mode) {
                            load(self, crate::network::promisor::Need::Blob(id))?;
                        }
                        self.show(id, &opts, colors, output)
                    }
                    "rev-list" => self.log(true, &opts, Colors::default(), output),
                    _ => self.log(false, &opts, colors, output),
                }
            }
            _ => Err(ARGS),
        }
    }

    fn print_commit(
        &self,
        id: Oid,
        object: &Object,
        parents: &[Oid],
        opts: &Options<'_>,
        colors: Colors,
        output: &mut Output<'_>,
    ) -> Result<()> {
        let body = String::from_utf8_lossy(message(object));
        let body = body.trim_matches('\n');
        if opts.oneline {
            let id = self.abbreviate(id, opts.abbrev)?;
            let mut subject = String::new();
            for line in body.lines().take_while(|line| !line.trim().is_empty()) {
                if !subject.is_empty() {
                    subject.push(' ');
                }
                subject.push_str(line.trim_end());
            }
            let sep = if subject.is_empty() { "" } else { " " };
            return output(
                format!("{}{sep}{}\n", colors.yellow(id), printable(&subject)).as_bytes(),
            );
        }
        let (author, when, zone) = stamp(header(object, b"author ")?)?;
        let date = pretty_date(when, zone)?;
        output(format!("{}\n", colors.yellow(format_args!("commit {id}"))).as_bytes())?;
        if parents.len() > 1 {
            output(b"Merge:")?;
            for &parent in parents {
                output(format!(" {}", self.abbreviate(parent, opts.abbrev)?).as_bytes())?;
            }
            output(b"\n")?;
        }
        output(format!("Author: {}\nDate:   {date}\n", printable(author)).as_bytes())?;
        if !body.is_empty() {
            output(b"\n")?;
            for line in body.lines() {
                output(format!("    {}\n", printable(line)).as_bytes())?;
            }
        }
        Ok(())
    }

    fn show(
        &self,
        tip: Oid,
        opts: &Options<'_>,
        colors: Colors,
        output: &mut Output<'_>,
    ) -> Result<()> {
        let mut budget = WalkBudget::new();
        let (id, obj) = budget.peel_with_tags(self, tip, None, |tag| {
            let name = printable(header(tag, b"tag ")?);
            output(format!("{}\n", colors.yellow(format_args!("tag {name}"))).as_bytes())?;
            if !opts.oneline {
                if let Ok(who) = header(tag, b"tagger ") {
                    let (name, when, zone) = stamp(who)?;
                    let date = pretty_date(when, zone)?;
                    output(format!("Tagger: {}\nDate:   {date}\n", printable(name)).as_bytes())?;
                }
            }
            output(b"\n")?;
            for line in String::from_utf8_lossy(message(tag)).lines() {
                output(format!("{}\n", printable(line)).as_bytes())?;
            }
            if !opts.oneline {
                output(b"\n")?;
            }
            Ok(())
        })?;
        match obj.kind {
            Kind::Blob => output(&obj.data),
            Kind::Tree => {
                output(format!("tree {}\n\n", printable(opts.revision)).as_bytes())?;
                tree::entries(&obj.data, |e| {
                    let suffix = if e.mode == "40000" { "/" } else { "" };
                    output(format!("{}{suffix}\n", e.name).as_bytes())
                })
            }
            Kind::Commit => {
                let parents = budget.parents(self, id, &obj)?;
                self.print_commit(id, &obj, &parents, opts, colors, output)?;
                if !opts.no_patch && parents.len() <= 1 {
                    let mut separate = !opts.oneline;
                    self.diff_commits(parents.first().copied(), id, colors, &mut |data| {
                        if separate {
                            output(b"\n")?;
                            separate = false;
                        }
                        output(data)
                    })?;
                }
                Ok(())
            }
            Kind::Tag => Err(Error::Invalid("unpeeled tag")),
        }
    }

    /// A..B can stop immediately at A if every path from B passes through
    /// it. If a path reaches another root, subtract the full exclusion cone
    /// instead. Commit dates alone cannot prove reachability.
    fn exclusions(
        &self,
        tip: Oid,
        omit: Oid,
        first_parent: bool,
        budget: &mut WalkBudget,
    ) -> Result<BTreeSet<Oid>> {
        let mut seen = BTreeSet::new();
        let mut pending = vec![tip];
        while let Some(id) = pending.pop() {
            if id == omit || !seen.insert(id) {
                continue;
            }
            let obj = budget.read(self, id)?;
            let mut parents = budget.parents(self, id, &obj)?;
            if parents.is_empty() {
                seen.clear();
                pending.clear();
                pending.push(omit);
                while let Some(next) = pending.pop() {
                    if seen.insert(next) {
                        let obj = budget.read(self, next)?;
                        pending.extend(budget.parents(self, next, &obj)?);
                    }
                }
                return Ok(seen);
            }
            if first_parent {
                parents.truncate(1);
            }
            pending.extend(parents);
        }
        Ok(BTreeSet::from([omit]))
    }

    fn log(
        &self,
        list: bool,
        opts: &Options<'_>,
        colors: Colors,
        output: &mut Output<'_>,
    ) -> Result<()> {
        let mut budget = WalkBudget::new();
        let resolve = |name: &str| {
            self.commit_id(self.resolve(if name.is_empty() { "HEAD" } else { name })?)
        };
        let (tip, mut visited) = match opts.revision.split_once("..") {
            Some((a, b)) if !b.starts_with('.') => {
                let tip = resolve(b)?;
                (
                    tip,
                    self.exclusions(tip, resolve(a)?, opts.first_parent, &mut budget)?,
                )
            }
            Some(_) => return Err(ARGS),
            None => (resolve(opts.revision)?, BTreeSet::new()),
        };
        let mut paths = BTreeMap::new();
        let mut queue = BinaryHeap::new();
        let mut loaded = BTreeMap::new();
        let mut next = vec![tip];
        let mut count = 0;
        while count < opts.limit {
            for id in next.drain(..) {
                if visited.insert(id) {
                    let obj = budget.read(self, id)?;
                    let time = stamp(header(&obj, b"committer ")?)?.1;
                    queue.push((time, Reverse(visited.len()), id));
                    loaded.insert(id, obj);
                }
            }
            let Some((_, _, id)) = queue.pop() else { break };
            let obj = loaded
                .remove(&id)
                .ok_or(Error::Invalid("commit frontier"))?;
            let parents = budget.parents(self, id, &obj)?;
            let mut follow = if opts.first_parent {
                &parents[..parents.len().min(1)]
            } else {
                &parents
            };
            // A merge identical to one parent at this path only continues
            // along that parent. Compare both object ID and executable mode.
            let mut changed = true;
            if let Some(path) = opts.path {
                let mut lookup = |at: Oid| -> Result<Option<(Oid, u32)>> {
                    if let Some(&value) = paths.get(&at) {
                        return Ok(value);
                    }
                    let tree = if at == id {
                        header(&obj, b"tree ")?.parse()?
                    } else {
                        let parent = budget.read(self, at)?;
                        if parent.kind != Kind::Commit {
                            return Err(Error::Invalid("commit parent"));
                        }
                        header(&parent, b"tree ")?.parse()?
                    };
                    let root = budget.read(self, tree)?;
                    let value = self.tree_entry(root, path, &mut budget)?;
                    paths.insert(at, value);
                    Ok(value)
                };
                let here = lookup(id)?;
                changed = here.is_some() || !parents.is_empty();
                for parent in follow {
                    if lookup(*parent)? == here {
                        changed = false;
                        follow = core::slice::from_ref(parent);
                        break;
                    }
                }
            }
            if changed && (!opts.no_merges || parents.len() <= 1) {
                if !opts.count {
                    if list && !opts.oneline {
                        output(format!("{id}").as_bytes())?;
                        if opts.parents {
                            for parent in &parents {
                                output(format!(" {parent}").as_bytes())?;
                            }
                        }
                        output(b"\n")?;
                    } else {
                        if count > 0 && !opts.oneline {
                            output(b"\n")?;
                        }
                        self.print_commit(id, &obj, &parents, opts, colors, output)?;
                    }
                }
                count += 1;
            }
            next.extend_from_slice(follow);
        }
        if opts.count {
            output(format!("{count}\n").as_bytes())?;
        }
        Ok(())
    }

    fn ls_tree(&self, args: &[&str], output: &mut Output<'_>) -> Result<()> {
        let (mut recursive, mut names, mut trees, mut nul) = (false, false, false, false);
        let mut revision = None;
        for &arg in args {
            match arg {
                "--name-only" => names = true,
                s if s.starts_with('-') && s.len() > 1 => {
                    for opt in s[1..].bytes() {
                        match opt {
                            b'r' => recursive = true,
                            b't' => trees = true,
                            b'z' => nul = true,
                            _ => return Err(ARGS),
                        }
                    }
                }
                name if revision.is_none() => revision = Some(name),
                _ => return Err(ARGS),
            }
        }
        let mut budget = WalkBudget::new();
        let id = self.resolve(revision.ok_or(ARGS)?)?;
        let (root, _) = budget.peel(self, id, Some(Kind::Tree))?;
        let mut remaining = MAX_CHECKOUT_ENTRIES;
        let mut bytes = MAX_CHECKOUT_NAMES;
        let mut stack = vec![(String::new(), 0o40000, root)];
        while let Some((path, mode, id)) = stack.pop() {
            let directory = mode == 0o40000;
            if !path.is_empty() && (!directory || !recursive || trees) {
                if !names {
                    let kind = match mode {
                        0o40000 => "tree",
                        0o160000 => "commit",
                        _ => "blob",
                    };
                    output(format!("{mode:06o} {kind} {id}\t").as_bytes())?;
                }
                output(path.as_bytes())?;
                output(if nul { b"\0" } else { b"\n" })?;
            }
            if directory && (recursive || path.is_empty()) {
                let obj = budget.read(self, id)?;
                if obj.kind != Kind::Tree {
                    return Err(Error::Invalid("tree entry type"));
                }
                let start = stack.len();
                tree::entries(&obj.data, |e| {
                    remaining = remaining.checked_sub(1).ok_or(Error::TooLarge)?;
                    let mode = u32::from_str_radix(e.mode, 8).map_err(|_| ARGS)?;
                    let child = if path.is_empty() {
                        String::from(e.name)
                    } else {
                        format!("{path}/{}", e.name)
                    };
                    if child.len() > MAX_PATH {
                        return Err(Error::TooLarge);
                    }
                    bytes = bytes.checked_sub(child.len()).ok_or(Error::TooLarge)?;
                    stack.push((child, mode, e.id));
                    Ok(())
                })?;
                stack[start..].reverse();
            }
        }
        Ok(())
    }
}
