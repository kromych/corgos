use super::{Action, Pending};
use crate::{
    index::{self, Stages},
    staging::{quoted, working_file, Output, Paths},
    Error, Fs, Kind, Object, Repository, Result, MAX_OBJECT,
};
use alloc::{collections::BTreeSet, format};

fn code(stages: &Stages) -> &'static str {
    match stages {
        [None, Some(_), Some(_)] => "AA",
        [Some(_), None, Some(_)] => "DU",
        [Some(_), Some(_), None] => "UD",
        _ => "UU",
    }
}

impl Pending {
    fn status(
        &self,
        mut args: &[&str],
        colors: crate::Colors,
        output: &mut Output<'_>,
    ) -> Result<()> {
        let (mut terse, mut nul) = (false, false);
        while let Some((flag, rest)) = args.split_first() {
            match *flag {
                "--short" | "-s" | "--porcelain" | "--porcelain=v1" => terse = true,
                "-z" => {
                    terse = true;
                    nul = true;
                }
                "-u" | "-uno" | "-uall" | "--untracked-files=no" | "--untracked-files=all" => (),
                _ => break,
            }
            args = rest;
        }
        let paths = Paths::parse(args)?;
        let end = if nul { '\0' } else { '\n' };
        let command = self.action.label();
        if !terse {
            output(
                format!(
                    "{command} paused on {}. Resolution choices are in a private index.\n",
                    self.branch
                )
                .as_bytes(),
            )?;
            match &self.action {
                Action::Merge { other, .. } => {
                    output(format!("Ours is {}. Theirs is {other}.\n", self.original).as_bytes())?
                }
                Action::Rebase { parent, todo } => output(
                    format!(
                        "Ours is upstream with replayed commits at {parent}. Theirs is {}.\n",
                        todo[0]
                    )
                    .as_bytes(),
                )?,
            }
        }
        for (path, stages) in &self.conflicts {
            if paths.contains(path) {
                output(
                    format!(
                        "{} {}{end}",
                        colors.red(code(stages)),
                        quoted(path, nul, true)
                    )
                    .as_bytes(),
                )?;
            }
        }
        if !terse {
            if !self.conflicts.is_empty() {
                output(
                    b"Use corgit resolve --ours PATH, --theirs PATH or --delete PATH.\n\
                      For manual edits, redirect corgit resolve --markers PATH to a new\n\
                      scratch file, edit it, then run corgit resolve --file FILE PATH.\n",
                )?;
            } else {
                output(b"All conflicts resolved.\n")?;
            }
            output(
                format!("Run corgit {command} --continue or corgit {command} --abort.\n")
                    .as_bytes(),
            )?;
        }
        Ok(())
    }

    fn list(&self, mut args: &[&str], output: &mut Output<'_>) -> Result<()> {
        let (mut unmerged, mut stages, mut nul) = (false, false, false);
        while let Some((flag, rest)) = args.split_first() {
            match *flag {
                "-s" | "--stage" => stages = true,
                "-u" | "--unmerged" => {
                    unmerged = true;
                    stages = true;
                }
                "-z" => nul = true,
                _ => break,
            }
            args = rest;
        }
        let paths = Paths::parse(args)?;
        let end = if nul { '\0' } else { '\n' };
        for path in self
            .files
            .keys()
            .chain(self.conflicts.keys())
            .collect::<BTreeSet<_>>()
        {
            if !paths.contains(path) {
                continue;
            }
            let mut line = |stage, (mode, id)| {
                if stages {
                    output(format!("{mode:o} {id} {stage}\t").as_bytes())?;
                }
                output(format!("{}{end}", quoted(path, nul, false)).as_bytes())
            };
            if let Some(entries) = self.conflicts.get(path) {
                for (i, entry) in entries.iter().enumerate() {
                    if let Some(file) = entry {
                        line(i + 1, *file)?;
                    }
                }
            } else if !unmerged {
                line(0, self.files[path])?;
            }
        }
        Ok(())
    }
}

impl<F: Fs> Repository<'_, F> {
    pub(crate) fn conflict_status(
        &self,
        args: &[&str],
        colors: crate::Colors,
        output: &mut Output<'_>,
    ) -> Result<()> {
        let (pending, _) = self.load_resolution()?;
        match args {
            ["status", rest @ ..] => pending.status(rest, colors, output),
            ["ls-files", rest @ ..] => pending.list(rest, output),
            _ => Err(Error::Invalid("resolution status arguments")),
        }
    }

    fn markers(&self, entries: &Stages, output: &mut Output<'_>) -> Result<()> {
        let mut budget = MAX_OBJECT;
        let mut data = [None, None, None];
        for (i, entry) in entries.iter().enumerate() {
            if let Some((_, id)) = entry {
                let body = self.checkout_blob(*id, &mut budget)?;
                if body.contains(&0) || core::str::from_utf8(&body).is_err() {
                    return Err(Error::Unsupported("binary conflict markers"));
                }
                data[i] = Some(body);
            }
        }
        if let [Some(base), Some(ours), Some(theirs)] = &data {
            if let Some(template) = crate::merge_lines::markers(base, ours, theirs) {
                return output(&template);
            }
        }
        for (i, header) in [
            (1, "<<<<<<< ours\n"),
            (0, "||||||| base\n"),
            (2, "=======\n"),
        ] {
            output(header.as_bytes())?;
            if let Some(body) = &data[i] {
                output(body)?;
                if !body.is_empty() && !body.ends_with(b"\n") {
                    output(b"\n")?;
                }
            }
        }
        output(b">>>>>>> theirs\n")
    }

    pub(crate) fn resolve_conflict(
        &self,
        root: &str,
        args: &[&str],
        output: &mut Output<'_>,
    ) -> Result<()> {
        let (mut pending, expected) = self.load_resolution()?;
        let path = match args {
            [_, name] | ["--file", _, name] => *name,
            _ => return Err(Error::Invalid("resolve arguments")),
        };
        index::valid_path(path)?;
        let entries = *pending
            .conflicts
            .get(path)
            .ok_or(Error::Invalid("unmerged path"))?;
        let missing = Error::Invalid("absent stage (use --delete for a deletion)");
        let stage = |i: usize| entries[i].ok_or_else(|| missing.clone());
        match args {
            ["--markers", _] => return self.markers(&entries, output),
            [opt @ ("--show-base" | "--show-ours" | "--show-theirs"), _] => {
                let i = match *opt {
                    "--show-base" => 0,
                    "--show-ours" => 1,
                    _ => 2,
                };
                let mut budget = MAX_OBJECT;
                return output(&self.checkout_blob(stage(i)?.1, &mut budget)?);
            }
            _ => (),
        }
        let state = self.resolution_snapshot(root, &pending, expected)?;
        // A single selection updates only the alternate index. Avoid
        // rehashing every changing file for each choice. Both pause and
        // continue preflight the entire checkout.
        self.check_resolution_path(root, &state.files, path)?;
        let selected = match args {
            ["--ours", _] => Some(stage(1)?),
            ["--theirs", _] => Some(stage(2)?),
            ["--delete", _] => None,
            ["--file", source, _] => {
                index::valid_path(source)?;
                let Some(((mode, _), data)) = working_file(self.fs, root, source, None)? else {
                    return Err(Error::NotFound);
                };
                if !matches!(mode, 0o100644 | 0o100755) {
                    return Err(Error::Invalid("resolution file type"));
                }
                if data.split(|b| *b == b'\n').any(|line| {
                    let line = line.strip_suffix(b"\r").unwrap_or(line);
                    matches!(line, b"<<<<<<< ours" | b"||||||| base" | b">>>>>>> theirs")
                }) {
                    return Err(Error::Invalid("unresolved conflict markers"));
                }
                let id = self.write_object(&Object {
                    kind: Kind::Blob,
                    data,
                })?;
                Some((mode, id))
            }
            _ => return Err(Error::Invalid("resolve arguments")),
        };
        if let Some(file) = selected {
            pending.files.insert(path.into(), file);
        }
        pending.conflicts.remove(path);
        self.save_resolution(&state, &pending)
    }
}
