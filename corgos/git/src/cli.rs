use super::history::Operation;
use super::{
    join, require, Entry, Error, Fs, Kind, Object, PushPolicy, Repository, Result, MAX_OBJECT,
};
use alloc::format;

pub const USAGE: &str = "\
usage: corgit [--auth-file FILE] [-C DIR] [--color=auto|always|never | --no-color] COMMAND [ARGS]
       corgit [-C DIR] init [--bare] [DIR]
       corgit [-C DIR] clone [--bare] SOURCE DEST
       corgit [-C DIR] clone [--bare] [--depth N] [--filter=blob:none] HTTPS_URL DEST
       corgit [-C DIR] clone --packed [--bare] TRUSTED_LOCAL_SOURCE DEST
       corgit [-C DIR] fetch [--deepen N | --unshallow] [SOURCE [REF]]
       corgit [-C DIR] remote [-v | --verbose | add NAME URL | get-url NAME]
       corgit [-C DIR] config user.name|user.email [VALUE]
       corgit ls-remote URL
       corgit [-C DIR] status [--porcelain] [-z] [-uno|-uall]
       corgit [-C DIR] add [-A|-u] [--] [PATH ...]
       corgit [-C DIR] rm [-r] [--cached] PATH ... | mv OLD NEW
       corgit [-C DIR] restore [--staged] [--] PATH ...
       corgit [-C DIR] diff [--cached] [--stat|--name-only|--name-status] [REV [REV]] [-- PATH ...]
       corgit [-C DIR] commit [--amend] [--author 'Name <email>'] -m MESSAGE [FILE ...]
       corgit [-C DIR] reset [--soft|--mixed] [REV]
       corgit [-C DIR] reflog [show] [-n N] [BRANCH]
       corgit [-C DIR] log | rev-list [--first-parent] [-n N] [REV|A..B] [-- PATH]
       corgit [-C DIR] show [-s] [--oneline] [REV[:PATH]]
       corgit [-C DIR] ls-files [-s|-u] [-z] | ls-tree [-rtz] [--name-only] REV
       corgit [-C DIR] read-tree REV | write-tree | update-index --refresh
       corgit [-C DIR] commit-tree TREE [-p PARENT ...] [--author ID] -m MESSAGE
       corgit [-C DIR] merge-base A B
       corgit [-C DIR] push [-u|--force|--force-with-lease=OID] [DEST [BRANCH_OR_TAG]]
       corgit [-C DIR] hash-object [-w] FILE
       corgit [-C DIR] cat-file (-t|-s|-p) REV
       corgit [-C DIR] cat-file (--batch|--batch-check) [--buffer]
       corgit [-C DIR] rev-parse [--short[=N]] REV
       corgit [-C DIR] show-ref
       corgit [-C DIR] merge [--ff-only] REV
       corgit [-C DIR] merge [--resolve] [--no-ff] [--author 'Name <email>'] -m MESSAGE REV
       corgit [-C DIR] rebase [--resolve] [--author 'Name <email>'] REV
       corgit [-C DIR] merge --continue|--abort | rebase --continue|--abort
       corgit [-C DIR] resolve --ours|--theirs|--delete PATH | resolve --file FILE PATH
       corgit [-C DIR] resolve --markers|--show-base|--show-ours|--show-theirs PATH
       corgit [-C DIR] pull [SOURCE [REF]]
       corgit [-C DIR] checkout BRANCH | -b NAME [REV] | --detach REV
       corgit [-C DIR] switch BRANCH | -c NAME [REV]
       corgit [-C DIR] branch [-a | -r | NAME [REV] | -d NAME | -D NAME]
       corgit [-C DIR] tag [NAME [REV] | -d NAME]
       corgit [-C DIR] tag -a NAME [--author 'Name <email>'] -m MESSAGE [REV]

Use --auth-file FILE before -C for HTTPS. See docs/corgit.md for HTTPS and SSH.
";

/// Shared command entry point. Arguments exclude the executable name.
pub(crate) fn local<F: Fs>(
    fs: &F,
    args: &[&str],
    remote: Option<&str>,
    colors: crate::Colors,
    output: &mut dyn FnMut(&[u8]) -> Result<()>,
    load: &mut crate::network::promisor::Load<'_, F>,
) -> Result<()> {
    let (root, args) = match args {
        ["-C", path, rest @ ..] => {
            require(fs, path, Entry::Directory)?;
            (*path, rest)
        }
        _ => (".", args),
    };
    let open = || Repository::open(fs, root);
    match args {
        ["reflog", rest @ ..] => open()?.reflog(rest, colors, output),
        ["config", key] => open()?.config_user(key, None, output),
        ["config", key, value] => open()?.config_user(key, Some(value), output),
        ["remote", rest @ ..] => open()?.remotes(rest, colors, output),
        ["--help" | "-h"] => output(USAGE.as_bytes()),
        ["init", rest @ ..] => {
            let (bare, path) = match rest {
                [] => (false, "."),
                ["--bare"] => (true, "."),
                [dir] if !dir.starts_with('-') => (false, *dir),
                ["--bare", dir] => (true, *dir),
                _ => return Err(Error::Invalid("init arguments")),
            };
            let path = join(root, path);
            Repository::init(fs, &path, bare)?;
            output(format!("Initialized Git repository in {path}\n").as_bytes())
        }
        ["clone", "--packed", src, dest] | ["clone", "--packed", "--bare", src, dest] => {
            crate::progress::announce(fs.clone_progress(), src);
            let source = Repository::open(fs, &join(root, src))?;
            source.clone_packed(&join(root, dest), args.len() == 5, output)?;
            output(format!("Cloned {src} into {dest}\n").as_bytes())
        }
        ["clone", src, dest] | ["clone", "--bare", src, dest] => {
            crate::progress::announce(fs.clone_progress(), src);
            let source = Repository::open(fs, &join(root, src))?;
            source.clone_local(&join(root, dest), args.len() == 4)?;
            output(format!("Cloned {src} into {dest}\n").as_bytes())
        }
        ["status" | "add" | "rm" | "mv" | "restore" | "diff" | "ls-files" | "write-tree"
        | "read-tree" | "commit-tree" | "update-index", ..] => {
            open()?.stage_command(root, args, colors, output)
        }
        ["reset", rest @ ..] => {
            let (soft, rev) = match rest {
                [] | ["--mixed"] => (false, "HEAD"),
                ["--soft"] => (true, "HEAD"),
                ["--soft", rev] => (true, *rev),
                ["--mixed", rev] | [rev] if !rev.starts_with('-') => (false, *rev),
                _ => return Err(Error::Invalid("reset arguments")),
            };
            let id = open()?.reset(root, rev, soft)?;
            output(format!("HEAD at {id}\n").as_bytes())
        }
        ["commit", "-m", message, paths @ ..] => {
            let repo = open()?;
            let paths = paths.strip_prefix(&["--"]).unwrap_or(paths);
            let id = repo.commit(root, &repo.user()?, message, paths)?;
            output(format!("{id}\n").as_bytes())
        }
        ["commit", "--amend", "-m", message] => {
            let repo = open()?;
            let id = repo.commit_amend(root, &repo.user()?, message, true)?;
            output(format!("{id}\n").as_bytes())
        }
        ["commit", "--amend", "--author", author, "-m", message] => {
            let id = open()?.commit_amend(root, author, message, false)?;
            output(format!("{id}\n").as_bytes())
        }
        ["commit", "--author", author, "-m", message, paths @ ..] => {
            let paths = paths.strip_prefix(&["--"]).unwrap_or(paths);
            let id = open()?.commit(root, author, message, paths)?;
            output(format!("{id}\n").as_bytes())
        }
        ["checkout" | "switch", ..] => {
            let (branch, create, rev) = match args {
                [_, "--detach", rev] => (None, false, Some(*rev)),
                ["checkout", "-b", name, ..] | ["switch", "-c", name, ..] if args.len() <= 4 => {
                    (Some(*name), true, args.get(3).copied())
                }
                [_, name] => (Some(*name), false, None),
                _ => return Err(Error::Invalid("switch arguments")),
            };
            let mut repo = open()?;
            let (state, id, files, action) = repo.prepare_switch(root, branch, create, rev)?;
            load(
                &mut repo,
                crate::network::promisor::Need::Switch(&state.files, &files),
            )?;
            let id = repo.transition(root, &state, id, files, action)?;
            output(format!("HEAD at {id}\n").as_bytes())
        }
        ["resolve", rest @ ..] => open()?.resolve_conflict(root, rest, output),
        [cmd @ ("merge" | "rebase"), flag @ ("--continue" | "--abort")] => {
            match open()?.finish_operation(root, cmd, *flag == "--abort")? {
                Some(id) => output(format!("HEAD at {id}\n").as_bytes()),
                None => output(format!("{cmd} aborted\n").as_bytes()),
            }
        }
        ["merge", rev] | ["merge", "--ff-only", rev] if !rev.starts_with('-') => {
            let id = open()?.fast_forward(root, rev)?;
            output(format!("HEAD at {id}\n").as_bytes())
        }
        [cmd @ ("merge" | "rebase"), rest @ ..] => {
            let repo = open()?;
            let (pause, rest) = match rest {
                ["--resolve", tail @ ..] => (true, tail),
                _ => (false, rest),
            };
            let (no_ff, rest) = match rest {
                ["--no-ff", tail @ ..] if *cmd == "merge" => (true, tail),
                _ => (false, rest),
            };
            let configured;
            let (author, rest) = match rest {
                ["--author", id, tail @ ..] => (*id, tail),
                _ => {
                    configured = repo.user()?;
                    (configured.as_str(), rest)
                }
            };
            let (mode, rev) = match (*cmd, rest) {
                ("merge", ["-m", message, rev]) if !rev.starts_with('-') => (
                    Operation::Merge {
                        author,
                        message,
                        no_ff,
                    },
                    rev,
                ),
                ("rebase", [rev]) if !rev.starts_with('-') => (Operation::Rebase(author), rev),
                _ => return Err(Error::Invalid("merge or rebase arguments")),
            };
            let id = repo.integrate_with(root, rev, mode, pause)?;
            output(format!("HEAD at {id}\n").as_bytes())
        }
        ["pull", src, ..] if args.len() <= 3 => {
            let repo = open()?;
            let rev = args.get(2).copied().unwrap_or("HEAD");
            let fetched = repo.fetch_local_tracking(&join(root, src), rev, remote)?;
            let id = repo.fast_forward(root, &format!("{fetched}"))?;
            output(format!("HEAD at {id}\n").as_bytes())
        }
        ["fetch", flag, ..] if flag.starts_with("--") => {
            Err(Error::Unsupported("deepening requires HTTPS"))
        }
        ["fetch", src, ..] if args.len() <= 3 => {
            let rev = args.get(2).copied().unwrap_or("HEAD");
            let id = open()?.fetch_local_tracking(&join(root, src), rev, remote)?;
            output(format!("{id} -> FETCH_HEAD\n").as_bytes())
        }
        ["branch", flag @ ("-d" | "-D"), name] => open()?.delete_ref(false, name, *flag == "-D"),
        ["tag", "-d", name] => open()?.delete_ref(true, name, false),
        ["tag", "-a", name, "-m", message, ..] if args.len() <= 6 => {
            let repo = open()?;
            let id = repo.resolve(args.get(5).copied().unwrap_or("HEAD"))?;
            repo.annotate(name, id, &repo.user()?, message)?;
            Ok(())
        }
        ["tag", "-a", name, "--author", author, "-m", message, ..] if args.len() <= 8 => {
            let repo = open()?;
            let id = repo.resolve(args.get(7).copied().unwrap_or("HEAD"))?;
            repo.annotate(name, id, author, message)?;
            Ok(())
        }
        ["push", rest @ ..] => {
            let (policy, dest, name) = PushPolicy::parse(rest)?;
            let (key, id) = open()?.push_local_tracking(&join(root, dest), name, policy, remote)?;
            output(format!("{id} -> {key}\n").as_bytes())
        }
        ["hash-object", name] | ["hash-object", "-w", name] => {
            let path = join(root, name);
            require(fs, &path, Entry::File)?;
            let obj = Object {
                kind: Kind::Blob,
                data: fs.read(&path, MAX_OBJECT)?,
            };
            let id = if args.len() == 3 {
                open()?.write_object(&obj)?
            } else {
                obj.id()?
            };
            output(format!("{id}\n").as_bytes())
        }
        ["log" | "rev-list" | "show" | "ls-tree" | "merge-base", ..] => {
            open()?.history_view(args, colors, output, load)
        }
        ["rev-parse", opt, rev] if *opt == "--short" || opt.starts_with("--short=") => {
            let repo = open()?;
            let len = opt
                .strip_prefix("--short=")
                .map(|s| s.parse().map_err(|_| Error::Invalid("short length")))
                .transpose()?;
            output(format!("{}\n", repo.abbreviate(repo.resolve(rev)?, len)?).as_bytes())
        }
        ["rev-parse", rev] => output(format!("{}\n", open()?.resolve(rev)?).as_bytes()),
        ["cat-file", flag @ ("-t" | "-s" | "-p"), rev] => {
            let mut repo = open()?;
            let (id, mode) = repo.resolve_entry(rev)?;
            if crate::network::promisor::candidate(rev, id, mode) {
                load(&mut repo, crate::network::promisor::Need::Blob(id))?;
            }
            let obj = repo.object(id)?;
            match *flag {
                "-s" => output(format!("{}\n", obj.data.len()).as_bytes()),
                "-t" => output(format!("{}\n", obj.kind.name()).as_bytes()),
                _ if obj.kind == Kind::Tree => super::tree::print(&obj.data, output),
                _ => output(&obj.data),
            }
        }
        ["branch", flags @ ..] if flags.is_empty() || flags[0].starts_with('-') => {
            open()?.list_branches(flags, colors, output)
        }
        [cmd @ ("show-ref" | "tag")] => {
            let repo = open()?;
            for (name, id) in repo.refs()? {
                if *cmd == "show-ref" {
                    output(format!("{id} {name}\n").as_bytes())?;
                } else if let Some(short) = name.strip_prefix("refs/tags/") {
                    output(format!("{short}\n").as_bytes())?;
                }
            }
            Ok(())
        }
        [cmd @ ("branch" | "tag"), name, ..] if args.len() <= 3 => {
            let repo = open()?;
            repo.create_ref(
                *cmd == "tag",
                name,
                repo.resolve(args.get(2).copied().unwrap_or("HEAD"))?,
            )
        }
        _ => Err(Error::Invalid("arguments (try corgit --help)")),
    }
}
