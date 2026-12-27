use super::{
    join, require, Entry, Error, Fs, Head, Kind, Object, PushPolicy, Repository, Result, MAX_OBJECT,
};
use alloc::format;

pub const USAGE: &str = "\
usage: corgit [-C DIR] init [--bare] [DIR]
       corgit [-C DIR] clone [--bare] SOURCE DEST
       corgit [-C DIR] commit --author 'Name <email>' -m MESSAGE FILE [FILE ...]
       corgit [-C DIR] push [--force|--force-with-lease=OID] DEST BRANCH_OR_TAG
       corgit [-C DIR] hash-object [-w] FILE
       corgit [-C DIR] cat-file (-t|-s|-p) REV
       corgit [-C DIR] rev-parse REV
       corgit [-C DIR] show-ref
       corgit [-C DIR] branch [NAME [REV]]
       corgit [-C DIR] tag [NAME [REV]]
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
