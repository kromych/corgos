//! Git protocol v0 over smart HTTPS and SSH. No credentials appear in
//! repository URLs, protocol messages or errors.
mod fetch;
mod push;

use crate::{advertise, join, require, Entry, Error, Fs, PushPolicy, Repository, Result};
use alloc::{format, string::String, vec::Vec};

const UPLOAD: &str = "git-upload-pack";
const RECEIVE: &str = "git-receive-pack";

/// HTTP uses a GET followed by a POST. SSH keeps a single channel alive.
/// Transports must bound the advertisement and exchange before buffering.
pub trait Transport {
    fn advertise(&mut self, url: &str, service: &str) -> Result<Vec<u8>>;
    fn exchange(
        &mut self,
        url: &str,
        service: &str,
        request: &[u8],
        limit: usize,
    ) -> Result<Vec<u8>>;
}

pub struct SshTarget<'a> {
    pub user: &'a str,
    pub host: &'a str,
    pub path: &'a str,
    pub port: u16,
}

const BAD_URL: Error = Error::Invalid("repository URL");

/// Accept names safe both as ssh arguments and as a single remote shell
/// word. Do not ask either client to interpret URL escapes.
pub fn ssh_target(url: &str) -> Result<SshTarget<'_>> {
    let (authority, path) = if let Some(remote) = url.strip_prefix("ssh://") {
        remote.split_at(remote.find('/').ok_or(BAD_URL)?)
    } else if !url.contains("://") {
        url.split_once(':').ok_or(BAD_URL)?
    } else {
        return Err(Error::Unsupported("remote URL"));
    };
    let (user, addr) = authority.split_once('@').unwrap_or(("git", authority));
    let (host, port) = if let Some((host, raw)) = addr.split_once(':') {
        (host, raw.parse::<u16>().map_err(|_| BAD_URL)?)
    } else {
        (addr, 22)
    };
    let safe = |s: &str| {
        !s.is_empty()
            && !s.starts_with('-')
            && s.bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"-._".contains(&c))
    };
    if !safe(user)
        || !safe(host)
        || port == 0
        || url.len() > 4096
        || path.starts_with('-')
        || path
            .strip_prefix('/')
            .unwrap_or(path)
            .split('/')
            .any(|part| matches!(part, "" | "." | ".."))
        || !path
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"-._+/".contains(&c))
    {
        return Err(BAD_URL);
    }
    Ok(SshTarget {
        user,
        host,
        path,
        port,
    })
}

/// HTTPS authentication is opt-in. The file holds a single Authorization
/// header, suitable for curl's header-file option or a native TLS request.
pub fn authorization(bytes: &[u8]) -> Result<&str> {
    const BAD: Error = Error::Invalid("HTTPS authorization file");
    let line = core::str::from_utf8(bytes).map_err(|_| BAD)?;
    let value = line
        .strip_suffix('\n')
        .unwrap_or(line)
        .strip_prefix("Authorization: ")
        .ok_or(BAD)?;
    let (scheme, token) = value.split_once(' ').ok_or(BAD)?;
    if !matches!(scheme, "Basic" | "Bearer")
        || token.is_empty()
        || bytes.len() > 4096
        || !token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._~+/=".contains(&b))
    {
        return Err(BAD);
    }
    Ok(value)
}

pub fn service_url(url: &str, service: &str, discovery: bool) -> Result<String> {
    advertise::discovery_url(url)?;
    let base = url.trim_end_matches('/');
    if !matches!(service, UPLOAD | RECEIVE) {
        return Err(BAD_URL);
    }
    Ok(if discovery {
        format!("{base}/info/refs?service={service}")
    } else {
        format!("{base}/{service}")
    })
}

fn discover(peer: &mut impl Transport, url: &str, service: &str) -> Result<Vec<u8>> {
    if url.starts_with("https://") {
        advertise::discovery_url(url)?;
    } else {
        ssh_target(url)?;
    }
    peer.advertise(url, service)
}

fn parse<'a>(bytes: &'a [u8], url: &str, service: &str) -> Result<advertise::Advertisement<'a>> {
    let prefix = format!("# service={service}\n");
    advertise::parse(
        bytes,
        url.starts_with("https://").then_some(prefix.as_bytes()),
    )
}

fn packet(out: &mut Vec<u8>, line: &str) -> Result<()> {
    if line.len() + 4 > 65520 {
        return Err(Error::TooLarge);
    }
    out.extend_from_slice(format!("{:04x}", line.len() + 4).as_bytes());
    out.extend_from_slice(line.as_bytes());
    Ok(())
}

pub(crate) fn network_url(url: &str) -> bool {
    url.contains("://")
        || url
            .split_once(':')
            .is_some_and(|(host, _)| !host.contains('/'))
}

/// Return None for commands handled by the local repository client.
pub fn run(
    fs: &impl Fs,
    args: &[&str],
    peer: &mut impl Transport,
    output: &mut dyn FnMut(&[u8]) -> Result<()>,
) -> Option<Result<()>> {
    run_tracking(fs, args, peer, output, None)
}

/// Resolve a configured remote before dispatch, but retain its name to
/// update the corresponding tracking branch on successful transfers.
pub(crate) fn run_tracking(
    fs: &impl Fs,
    args: &[&str],
    peer: &mut impl Transport,
    output: &mut dyn FnMut(&[u8]) -> Result<()>,
    remote: Option<&str>,
) -> Option<Result<()>> {
    let (root, args) = match args {
        ["-C", path, rest @ ..] => (*path, rest),
        _ => (".", args),
    };
    let url = match args {
        ["ls-remote", url]
        | ["clone", url, _]
        | ["clone", "--bare", url, _]
        | ["fetch" | "pull", url]
        | ["fetch" | "pull", url, _]
        | ["push", url, _]
        | ["push", _, url, _]
            if network_url(url) =>
        {
            *url
        }
        _ => return None,
    };
    Some((|| {
        require(fs, root, Entry::Directory)?;
        let open = || Repository::open(fs, root);
        match args {
            ["push", rest @ ..] => {
                let (policy, _, name) = PushPolicy::parse(rest)?;
                let repo = open()?;
                let (key, id) = repo.push_tracking(name, remote, |key, id| {
                    push::send(&repo, key, id, policy, url, peer)
                })?;
                output(format!("{id} -> {key}\n").as_bytes())
            }
            _ => {
                let bytes = discover(peer, url, UPLOAD)?;
                let ad = parse(&bytes, url, UPLOAD)?;
                match args {
                    ["ls-remote", _] => {
                        for (name, id) in ad.refs {
                            output(format!("{id}\t{name}\n").as_bytes())?;
                        }
                        Ok(())
                    }
                    ["clone", _, dest] | ["clone", "--bare", _, dest] => {
                        let path = join(root, dest);
                        fetch::clone(fs, &path, args.len() == 4, ad, url, peer)?;
                        output(format!("Cloned into {path}\n").as_bytes())
                    }
                    _ => {
                        let repo = open()?;
                        let id = fetch::fetch(
                            &repo,
                            args.get(2).copied().unwrap_or("HEAD"),
                            ad,
                            url,
                            peer,
                            remote,
                        )?;
                        if args[0] == "pull" {
                            let current = repo.fast_forward(root, &format!("{id}"))?;
                            output(format!("HEAD at {current}\n").as_bytes())
                        } else {
                            output(format!("{id} -> FETCH_HEAD\n").as_bytes())
                        }
                    }
                }
            }
        }
    })())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_ssh_components_before_opening_a_channel() {
        let target = ssh_target("ssh://git@localhost:2222/a/b.git").unwrap();
        assert_eq!(
            (target.user, target.host, target.port, target.path),
            ("git", "localhost", 2222, "/a/b.git")
        );
        assert_eq!(
            ssh_target("git@server:owner/repo.git").unwrap().path,
            "owner/repo.git"
        );
        for url in [
            "-ofoo:repo",
            "host:-r",
            "user:pwd@host:a",
            "ssh://host:0/r",
            "http://host/a",
            "ssh://user@host/../a",
            "host:quote'",
            "host:a;b",
            "ssh://host/a%20b",
            "host:a\nb",
        ] {
            assert!(ssh_target(url).is_err(), "{url}");
        }
        assert!(authorization(b"Authorization: Basic YTpi\n").is_ok());
        assert!(authorization(b"Authorization: Bearer x\nExtra: value").is_err());
    }
}
