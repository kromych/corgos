//! Stream unified patches one file at a time. Reuse the merge line
//! comparison budget and keep large changes representable as a single hunk.
use super::{
    index::{self, Files},
    merge_lines::{self, Edit},
    staging::{change, File, Output, Paths},
    worktree::Snapshot,
    Colors, Error, Fs, Oid, Repository, Result,
};
use alloc::{collections::BTreeSet, format, string::String, vec, vec::Vec};

#[derive(Default, PartialEq)]
enum Format {
    #[default]
    Patch,
    Stat,
    Names,
    Status,
}

struct Diff<'a, 'p> {
    output: &'a mut Output<'p>,
    format: Format,
    colors: Colors,
    files: usize,
    added: usize,
    removed: usize,
    budget: usize,
    cells: usize,
}

impl<'a, 'p> Diff<'a, 'p> {
    fn new(format: Format, colors: Colors, output: &'a mut Output<'p>) -> Self {
        Self {
            output,
            format,
            colors,
            files: 0,
            added: 0,
            removed: 0,
            budget: index::MAX_CHECKOUT_BYTES,
            cells: 16 * 1024 * 1024,
        }
    }

    fn header(&mut self, line: core::fmt::Arguments<'_>) -> Result<()> {
        (self.output)(format!("{}\n", self.colors.bold(line)).as_bytes())
    }

    fn file(
        &mut self,
        repo: &Repository<'_, impl Fs>,
        name: &str,
        a: Option<File>,
        b: Option<File>,
        working: Option<Vec<u8>>,
    ) -> Result<()> {
        if a == b {
            return Ok(());
        }
        self.files += 1;
        match self.format {
            Format::Names => return (self.output)(format!("{name}\n").as_bytes()),
            Format::Status => {
                return (self.output)(format!("{}\t{name}\n", change(a, b)).as_bytes())
            }
            Format::Patch => {
                self.header(format_args!("diff --git a/{name} b/{name}"))?;
                match (a, b) {
                    (Some((am, _)), Some((bm, _))) if am != bm => {
                        self.header(format_args!("old mode {am:o}"))?;
                        self.header(format_args!("new mode {bm:o}"))?;
                    }
                    (Some((am, _)), None) => {
                        self.header(format_args!("deleted file mode {am:o}"))?
                    }
                    (None, Some((bm, _))) => self.header(format_args!("new file mode {bm:o}"))?,
                    _ => (),
                }
                if a.map(|v| v.1) == b.map(|v| v.1) {
                    return Ok(());
                }
                let old = a.map_or(Oid([0; 20]), |v| v.1);
                let new = b.map_or(Oid([0; 20]), |v| v.1);
                let mode = match (a, b) {
                    (Some((am, _)), Some((bm, _))) if am == bm => format!(" {am:o}"),
                    _ => String::new(),
                };
                self.header(format_args!(
                    "index {}..{}{mode}",
                    repo.abbreviate_blob(old)?,
                    repo.abbreviate_blob(new)?
                ))?;
            }
            Format::Stat => (),
        }
        let mut load = |entry| match entry {
            None => Ok(Vec::new()),
            Some((0o160000, id)) => Ok(format!("Subproject commit {id}\n").into_bytes()),
            Some((_, id)) => repo.checkout_blob(id, &mut self.budget),
        };
        let old = load(a)?;
        let new = match working {
            Some(data) => data,
            None => load(b)?,
        };
        let from = if a.is_none() {
            String::from("/dev/null")
        } else {
            format!("a/{name}")
        };
        let to = if b.is_none() {
            String::from("/dev/null")
        } else {
            format!("b/{name}")
        };
        if old.contains(&0) || new.contains(&0) {
            return if self.format == Format::Stat {
                (self.output)(
                    format!(" {name} | Bin {} -> {} bytes\n", old.len(), new.len()).as_bytes(),
                )
            } else {
                (self.output)(format!("Binary files {from} and {to} differ\n").as_bytes())
            };
        }
        let to_lines = |bytes: &[u8]| {
            bytes.iter().filter(|&&c| c == b'\n').count()
                + usize::from(!bytes.is_empty() && !bytes.ends_with(b"\n"))
        };
        let (n, m) = (to_lines(&old), to_lines(&new));
        if n.max(m) > 262_144 {
            return Err(Error::TooLarge);
        }
        let left: Vec<_> = old.split_inclusive(|&b| b == b'\n').collect();
        let right: Vec<_> = new.split_inclusive(|&b| b == b'\n').collect();
        let edits = merge_lines::edits(&left, &right, &mut self.cells).unwrap_or_else(|| {
            vec![Edit {
                start: 0,
                end: n,
                lines: &right,
            }]
        });
        if self.format == Format::Stat {
            let plus = edits.iter().map(|e| e.lines.len()).sum::<usize>();
            let minus = edits.iter().map(|e| e.end - e.start).sum::<usize>();
            self.added += plus;
            self.removed += minus;
            (self.output)(
                format!(
                    " {name} | {} {}{}\n",
                    plus + minus,
                    self.colors.when(plus != 0).green("+".repeat(plus.min(40))),
                    self.colors.when(minus != 0).red("-".repeat(minus.min(40)))
                )
                .as_bytes(),
            )?;
        } else if !edits.is_empty() {
            self.header(format_args!("--- {from}"))?;
            self.header(format_args!("+++ {to}"))?;
            hunks(&left, &edits, self.colors, self.output)?;
        }
        Ok(())
    }

    fn finish(self) -> Result<()> {
        if self.format == Format::Stat && self.files != 0 {
            let mut summary = format!(
                " {} file{} changed",
                self.files,
                if self.files == 1 { "" } else { "s" }
            );
            for (n, label, ch) in [
                (self.added, "insertion", '+'),
                (self.removed, "deletion", '-'),
            ] {
                if n > 0 {
                    summary.push_str(&format!(
                        ", {n} {label}{}({ch})",
                        if n == 1 { "" } else { "s" }
                    ));
                }
            }
            summary.push('\n');
            (self.output)(summary.as_bytes())?;
        }
        Ok(())
    }

    fn compare(
        mut self,
        repo: &Repository<'_, impl Fs>,
        left: &Files,
        right: &Files,
        paths: &Paths<'_>,
        work: Option<(&str, &Snapshot)>,
    ) -> Result<()> {
        let cache = work.map(|(_, s)| repo.cached_stats(s)).unwrap_or_default();
        let mut previous = "";
        for name in left.keys().chain(right.keys()).collect::<BTreeSet<_>>() {
            if !paths.contains(name) {
                continue;
            }
            let a = left.get(name).copied();
            let b = right.get(name).copied();
            if let (Some((root, _)), Some(entry)) = (work, b) {
                let expected = if a == b {
                    cache.get(name.as_str())
                } else {
                    None
                };
                let (file, data) = repo.tracked_file(root, name, entry, expected, &mut previous)?;
                self.file(repo, name, a, file, data)?;
            } else {
                self.file(repo, name, a, b, None)?;
            }
        }
        self.finish()
    }
}

impl<F: Fs> Repository<'_, F> {
    pub(crate) fn diff_commits(
        &self,
        old: Option<Oid>,
        new: Oid,
        colors: Colors,
        output: &mut Output<'_>,
    ) -> Result<()> {
        let before = old
            .map(|id| self.files_at(id))
            .transpose()?
            .unwrap_or_default();
        Diff::new(Format::Patch, colors, output).compare(
            self,
            &before,
            &self.files_at(new)?,
            &Paths::default(),
            None,
        )
    }

    pub(crate) fn diff_command(
        &self,
        root: &str,
        state: &Snapshot,
        mut args: &[&str],
        colors: Colors,
        output: &mut Output<'_>,
    ) -> Result<()> {
        let mut cached = false;
        let mut format = Format::Patch;
        while let Some((flag, rest)) = args.split_first() {
            match *flag {
                "--cached" | "--staged" => cached = true,
                "--name-only" => format = Format::Names,
                "--name-status" => format = Format::Status,
                "--stat" => format = Format::Stat,
                _ => break,
            }
            args = rest;
        }
        let diff = Diff::new(format, colors, output);
        let mut revisions = Vec::new();
        while let Some((arg, rest)) = args.split_first() {
            if *arg == "--" || revisions.len() == 2 || (cached && !revisions.is_empty()) {
                break;
            }
            let id = match self.resolve(arg) {
                Ok(id) => self.commit_id(id)?,
                Err(Error::NotFound | Error::Invalid(_)) if !args.contains(&"--") => break,
                Err(err) => return Err(err),
            };
            revisions.push(id);
            args = rest;
        }
        let paths = Paths::parse(args)?;
        let left;
        let right;
        let before = if let Some(&old) = revisions.first() {
            left = self.files_at(old)?;
            &left
        } else if cached {
            left = self.head_files(state)?;
            &left
        } else {
            &state.files
        };
        let after = if let Some(&new) = revisions.get(1) {
            right = self.files_at(new)?;
            &right
        } else {
            &state.files
        };
        let work = (!cached && revisions.len() < 2).then_some((root, state));
        diff.compare(self, before, after, &paths, work)
    }
}

fn range(pos: usize, n: usize) -> String {
    match n {
        0 => format!("{pos},0"),
        1 => format!("{}", pos + 1),
        _ => format!("{},{n}", pos + 1),
    }
}

fn lines(prefix: u8, data: &[&[u8]], colors: Colors, out: &mut Output<'_>) -> Result<()> {
    // A line may span the entire blob or contain non-UTF-8 bytes. Send its
    // original slice directly and reset the terminal before the newline.
    let marker = match (colors.enabled(), prefix) {
        (true, b'-') => Some(b"\x1b[31m-"),
        (true, b'+') => Some(b"\x1b[32m+"),
        _ => None,
    };
    for line in data {
        let newline = line.ends_with(b"\n");
        if let Some(marker) = marker {
            out(marker)?;
            let body = line.strip_suffix(b"\n").unwrap_or(line);
            if !body.is_empty() {
                out(body)?;
            }
            out(if newline { b"\x1b[0m\n" } else { b"\x1b[0m" })?;
        } else {
            out(&[prefix])?;
            out(line)?;
        }
        if !newline {
            out(b"\n\\ No newline at end of file\n")?;
        }
    }
    Ok(())
}

fn hunks(
    old: &[&[u8]],
    mut edits: &[Edit<'_>],
    colors: Colors,
    out: &mut Output<'_>,
) -> Result<()> {
    let mut shift = 0isize;
    while let Some(first) = edits.first() {
        let start = first.start.saturating_sub(3);
        let mut n = 1;
        while n < edits.len() && edits[n].start <= edits[n - 1].end + 6 {
            n += 1;
        }
        let stop = old.len().min(edits[n - 1].end + 3);
        let change = edits[..n]
            .iter()
            .map(|e| e.lines.len() as isize - (e.end - e.start) as isize)
            .sum::<isize>();
        let before = range(start, stop - start);
        let after = range(
            start.wrapping_add_signed(shift),
            (stop - start).wrapping_add_signed(change),
        );
        out(format!(
            "{}\n",
            colors.cyan(format_args!("@@ -{before} +{after} @@"))
        )
        .as_bytes())?;
        let mut pos = start;
        for e in &edits[..n] {
            lines(b' ', &old[pos..e.start], colors, out)?;
            lines(b'-', &old[e.start..e.end], colors, out)?;
            lines(b'+', e.lines, colors, out)?;
            pos = e.end;
        }
        lines(b' ', &old[pos..stop], colors, out)?;
        edits = &edits[n..];
        shift += change;
    }
    Ok(())
}
