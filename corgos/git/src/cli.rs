use super::history::Operation;
use super::{
    join, require, Entry, Error, Fs, Head, Kind, Object, PushPolicy, Repository, Result, MAX_OBJECT,
};
use alloc::format;

pub const USAGE: &str = "\
usage: corgit [--auth-file FILE] [-C DIR] COMMAND [ARGS]
       corgit [-C DIR] init [--bare] [DIR]
       corgit [-C DIR] clone [--bare] SOURCE DEST
       corgit [-C DIR] clone --packed [--bare] TRUSTED_LOCAL_SOURCE DEST
       corgit [-C DIR] fetch SOURCE [REF]
       corgit ls-remote URL
       corgit [-C DIR] commit --author 'Name <email>' -m MESSAGE FILE [FILE ...]
       corgit [-C DIR] push [--force|--force-with-lease=OID] DEST BRANCH_OR_TAG
       corgit [-C DIR] hash-object [-w] FILE
       corgit [-C DIR] cat-file (-t|-s|-p) REV
       corgit [-C DIR] rev-parse REV
       corgit [-C DIR] show-ref
       corgit [-C DIR] merge [--ff-only] REV
       corgit [-C DIR] merge [--no-ff] --author 'Name <email>' -m MESSAGE REV
       corgit [-C DIR] rebase --author 'Name <email>' REV
       corgit [-C DIR] pull SOURCE [REF]
       corgit [-C DIR] checkout BRANCH | -b NAME [REV] | --detach REV
       corgit [-C DIR] switch BRANCH | -c NAME [REV]
       corgit [-C DIR] branch [NAME [REV] | -d NAME | -D NAME]
       corgit [-C DIR] tag [NAME [REV] | -d NAME]
       corgit [-C DIR] tag -a NAME --author 'Name <email>' -m MESSAGE [REV]

Use --auth-file FILE before -C for HTTPS. See docs/corgit.md for HTTPS and SSH.
";

/// Shared command entry point. Arguments exclude the executable name.
pub fn run(fs: &impl Fs, args: &[&str], output: &mut dyn FnMut(&[u8]) -> Result<()>) -> Result<()> {
    let (root, args) = match args {
        ["-C", path, rest @ ..] => {
            require(fs, path, Entry::Directory)?;
            (*path, rest)
        }
        _ => (".", args),
    };
    let open = || Repository::open(fs, root);
    match args {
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
            let source = Repository::open(fs, &join(root, src))?;
            source.clone_packed(&join(root, dest), args.len() == 5, output)?;
            output(format!("Cloned {src} into {dest}\n").as_bytes())
        }
        ["clone", src, dest] | ["clone", "--bare", src, dest] => {
            let source = Repository::open(fs, &join(root, src))?;
            source.clone_local(&join(root, dest), args.len() == 4)?;
            output(format!("Cloned {src} into {dest}\n").as_bytes())
        }
        ["commit", "--author", author, "-m", message, paths @ ..] => {
            let paths = paths.strip_prefix(&["--"]).unwrap_or(paths);
            let id = open()?.commit(root, author, message, paths)?;
            output(format!("{id}\n").as_bytes())
        }
        ["checkout" | "switch", "--detach", rev] => {
            let id = open()?.switch(root, None, false, Some(rev))?;
            output(format!("HEAD at {id}\n").as_bytes())
        }
        ["checkout", "-b", name, ..] | ["switch", "-c", name, ..] if args.len() <= 4 => {
            let id = open()?.switch(root, Some(name), true, args.get(3).copied())?;
            output(format!("HEAD at {id}\n").as_bytes())
        }
        ["checkout" | "switch", name] => {
            let id = open()?.switch(root, Some(name), false, None)?;
            output(format!("HEAD at {id}\n").as_bytes())
        }
        ["merge", "--author", author, "-m", message, rev]
        | ["merge", "--no-ff", "--author", author, "-m", message, rev] => {
            let mode = Operation::Merge {
                author,
                message,
                no_ff: args.len() == 7,
            };
            let id = open()?.integrate(root, rev, mode)?;
            output(format!("HEAD at {id}\n").as_bytes())
        }
        ["rebase", "--author", author, rev] => {
            let id = open()?.integrate(root, rev, Operation::Rebase(author))?;
            output(format!("HEAD at {id}\n").as_bytes())
        }
        ["merge", rev] | ["merge", "--ff-only", rev] => {
            let id = open()?.fast_forward(root, rev)?;
            output(format!("HEAD at {id}\n").as_bytes())
        }
        ["pull", src, ..] if args.len() <= 3 => {
            let repo = open()?;
            let rev = args.get(2).copied().unwrap_or("HEAD");
            let fetched = repo.fetch_local(&join(root, src), rev)?;
            let id = repo.fast_forward(root, &format!("{fetched}"))?;
            output(format!("HEAD at {id}\n").as_bytes())
        }
        ["fetch", src, ..] if args.len() <= 3 => {
            let rev = args.get(2).copied().unwrap_or("HEAD");
            let id = open()?.fetch_local(&join(root, src), rev)?;
            output(format!("{id} -> FETCH_HEAD\n").as_bytes())
        }
        ["branch", flag @ ("-d" | "-D"), name] => open()?.delete_ref(false, name, *flag == "-D"),
        ["tag", "-d", name] => open()?.delete_ref(true, name, false),
        ["tag", "-a", name, "--author", author, "-m", message, ..] if args.len() <= 8 => {
            let repo = open()?;
            let id = repo.resolve(args.get(7).copied().unwrap_or("HEAD"))?;
            repo.annotate(name, id, author, message)?;
            Ok(())
        }
        ["push", rest @ ..] => {
            let (policy, dest, name) = PushPolicy::parse(rest)?;
            let (key, id) = open()?.push_local_with(&join(root, dest), name, policy)?;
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
        ["rev-parse", rev] => output(format!("{}\n", open()?.resolve(rev)?).as_bytes()),
        ["cat-file", flag @ ("-t" | "-s" | "-p"), rev] => {
            let repo = open()?;
            let obj = repo.object(repo.resolve(rev)?)?;
            match *flag {
                "-s" => output(format!("{}\n", obj.data.len()).as_bytes()),
                "-t" => output(format!("{}\n", obj.kind.name()).as_bytes()),
                _ if obj.kind == Kind::Tree => super::tree::print(&obj.data, output),
                _ => output(&obj.data),
            }
        }
        [cmd @ ("show-ref" | "branch" | "tag")] => {
            let repo = open()?;
            let head = repo.head()?;
            for (name, id) in repo.refs()? {
                if *cmd == "show-ref" {
                    output(format!("{id} {name}\n").as_bytes())?;
                } else if *cmd == "branch" {
                    if let Some(short) = name.strip_prefix("refs/heads/") {
                        let mark = if matches!(&head, Head::Branch(cur) if cur == short) {
                            '*'
                        } else {
                            ' '
                        };
                        output(format!("{mark} {short}\n").as_bytes())?;
                    }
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
