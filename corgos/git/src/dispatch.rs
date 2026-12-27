//! Expand configured remotes before choosing the local, HTTPS or SSH transport.
use super::{cli, network, Colors, Error, Fs, Head, Repository, Result};
use alloc::{format, vec, vec::Vec};

type Output<'a> = dyn FnMut(&[u8]) -> Result<()> + 'a;

pub fn run(fs: &impl Fs, args: &[&str], output: &mut Output<'_>) -> Result<()> {
    let (colors, args) = Colors::parse(args, false)?;
    dispatch(fs, &args, colors, output, |_, _, _| None)
}

pub fn execute(
    fs: &impl Fs,
    args: &[&str],
    peer: &mut impl network::Transport,
    auth: bool,
    input: &mut dyn FnMut(&mut [u8]) -> Result<usize>,
    output: &mut Output<'_>,
) -> Result<()> {
    execute_with_color(fs, args, peer, auth, false, input, output)
}

/// The adapter supplies the terminal capability for automatic color.
pub fn execute_with_color(
    fs: &impl Fs,
    args: &[&str],
    peer: &mut impl network::Transport,
    auth: bool,
    auto_color: bool,
    input: &mut dyn FnMut(&mut [u8]) -> Result<usize>,
    output: &mut Output<'_>,
) -> Result<()> {
    let (colors, argv) = Colors::parse(args, auto_color)?;
    let args = argv.as_ref();
    let (root, cmd) = match args {
        ["-C", dir, rest @ ..] => (*dir, rest),
        _ => (".", args),
    };
    if let ["cat-file", flag @ ("--batch" | "--batch-check")]
    | ["cat-file", flag @ ("--batch" | "--batch-check"), "--buffer"] = cmd
    {
        if auth {
            return Err(Error::Invalid("--auth-file requires an HTTPS remote"));
        }
        return super::batch::read_objects(
            fs,
            root,
            *flag == "--batch",
            cmd.len() == 3,
            input,
            output,
        );
    }
    dispatch(fs, args, colors, output, |argv, remote, out| {
        let result = network::run_tracking(fs, argv, peer, out, remote);
        if auth && result.is_none() {
            return Some(Err(Error::Invalid("--auth-file requires an HTTPS remote")));
        }
        result
    })
}

fn dispatch(
    fs: &impl Fs,
    argv: &[&str],
    colors: Colors,
    out: &mut Output<'_>,
    mut network: impl FnMut(&[&str], Option<&str>, &mut Output<'_>) -> Option<Result<()>>,
) -> Result<()> {
    let (root, args) = match argv {
        ["-C", dir, rest @ ..] => (*dir, rest),
        _ => (".", argv),
    };
    let mut call = |args: &[&str], remote| {
        network(args, remote, out).unwrap_or_else(|| cli::local(fs, args, remote, colors, out))
    };
    let (command, mut rest) = match args {
        [cmd @ ("push" | "pull" | "fetch"), rest @ ..] => (*cmd, rest),
        _ => return call(argv, None),
    };
    let repo = Repository::open(fs, root)?;
    let mut flags = Vec::new();
    let mut upstream = false;
    if command == "push" {
        if let [flag, tail @ ..] = rest {
            if *flag == "-u" || *flag == "--set-upstream" {
                upstream = true;
                rest = tail;
            } else if *flag == "--force" || flag.starts_with("--force-with-lease=") {
                flags.push(*flag);
                rest = tail;
            }
        }
    }
    let default;
    let default_branch;
    let (remote, rev) = match rest {
        [] => {
            default = repo.upstream()?;
            if command == "push" && repo.head()? != Head::Branch(default.1.clone()) {
                return Err(Error::Invalid("upstream branch name differs"));
            }
            default_branch = format!("refs/heads/{}", default.1);
            (default.0.as_str(), Some(default_branch.as_str()))
        }
        [src] => (*src, None),
        [src, name] => (*src, Some(*name)),
        _ => return Err(Error::Invalid("remote arguments")),
    };
    // A path with a slash or an explicit URL never aliases a configured remote.
    let url = if remote.contains('/') || remote.contains(':') || remote.starts_with('.') {
        None
    } else {
        repo.remote_url(remote)?
    };
    let Some(url) = url else {
        if upstream || rest.is_empty() {
            return Err(Error::Invalid("unknown remote"));
        }
        return call(argv, None);
    };
    if command == "push" {
        repo.validate_push(remote)?;
    }
    let mut normalized = vec!["-C", root, command];
    normalized.extend(flags);
    normalized.push(&url);
    let selected;
    let branch = if let Some(rev) = rev {
        rev
    } else if command == "push" {
        let Head::Branch(name) = repo.head()? else {
            return Err(Error::Unsupported("detached HEAD"));
        };
        selected = format!("refs/heads/{name}");
        &selected
    } else {
        selected = match repo.upstream() {
            Ok((owner, target)) if owner == remote => format!("refs/heads/{target}"),
            _ => "HEAD".into(),
        };
        &selected
    };
    let short = branch.strip_prefix("refs/heads/").unwrap_or(branch);
    if upstream && repo.push_source(branch)?.0 != format!("refs/heads/{short}") {
        return Err(Error::Invalid("upstream requires a branch"));
    }
    normalized.push(branch);
    if upstream {
        repo.with_upstream(remote, short, || call(&normalized, Some(remote)))?;
    } else {
        call(&normalized, Some(remote))?;
    }
    Ok(())
}
