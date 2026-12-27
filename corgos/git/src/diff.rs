//! Stream unified patches one file at a time. Reuse the merge line
//! comparison budget and keep large changes representable as a single hunk.
use super::{
    index::{self, Files},
    merge_lines::{self, Edit},
    staging::{change, File, Output, Paths},
    worktree::Snapshot,
    Error, Fs, Oid, Repository, Result,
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
    files: usize,
    added: usize,
    removed: usize,
    budget: usize,
    cells: usize,
}

impl<'a, 'p> Diff<'a, 'p> {
    fn new(format: Format, output: &'a mut Output<'p>) -> Self {
        Self {
            output,
            format,
            files: 0,
            added: 0,
            removed: 0,
            budget: index::MAX_CHECKOUT_BYTES,
            cells: 16 * 1024 * 1024,
        }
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
        let out = &mut self.output;
        match self.format {
            Format::Names => return out(format!("{name}\n").as_bytes()),
            Format::Status => return out(format!("{}\t{name}\n", change(a, b)).as_bytes()),
            Format::Patch => {
                out(format!("diff --git a/{name} b/{name}\n").as_bytes())?;
                match (a, b) {
                    (Some((am, _)), Some((bm, _))) if am != bm => {
                        out(format!("old mode {am:o}\nnew mode {bm:o}\n").as_bytes())?
                    }
                    (Some((am, _)), None) => out(format!("deleted file mode {am:o}\n").as_bytes())?,
                    (None, Some((bm, _))) => out(format!("new file mode {bm:o}\n").as_bytes())?,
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
                out(format!(
                    "index {}..{}{mode}\n",
                    repo.abbreviate_blob(old)?,
                    repo.abbreviate_blob(new)?
                )
                .as_bytes())?;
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
                out(format!(" {name} | Bin {} -> {} bytes\n", old.len(), new.len()).as_bytes())
            } else {
                out(format!("Binary files {from} and {to} differ\n").as_bytes())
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
            out(format!(
                " {name} | {} {}{}\n",
                plus + minus,
                "+".repeat(plus.min(40)),
                "-".repeat(minus.min(40))
            )
            .as_bytes())?;
        } else if !edits.is_empty() {
            out(format!("--- {from}\n+++ {to}\n").as_bytes())?;
            hunks(&left, &edits, *out)?;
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
        output: &mut Output<'_>,
    ) -> Result<()> {
        let before = old
            .map(|id| self.files_at(id))
            .transpose()?
            .unwrap_or_default();
        Diff::new(Format::Patch, output).compare(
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
        let diff = Diff::new(format, output);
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

fn lines(prefix: u8, data: &[&[u8]], out: &mut Output<'_>) -> Result<()> {
    for line in data {
        out(&[prefix])?;
        out(line)?;
        if !line.ends_with(b"\n") {
            out(b"\n\\ No newline at end of file\n")?;
        }
    }
    Ok(())
}

fn hunks(old: &[&[u8]], mut edits: &[Edit<'_>], out: &mut Output<'_>) -> Result<()> {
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
        out(format!("@@ -{before} +{after} @@\n").as_bytes())?;
        let mut pos = start;
        for e in &edits[..n] {
            lines(b' ', &old[pos..e.start], out)?;
            lines(b'-', &old[e.start..e.end], out)?;
            lines(b'+', e.lines, out)?;
            pos = e.end;
        }
        lines(b' ', &old[pos..stop], out)?;
        edits = &edits[n..];
        shift += change;
    }
    Ok(())
}
