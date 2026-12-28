//! Git protocol v2 over HTTPS, with v0 over HTTPS and SSH. No credentials appear in
//! repository URLs, protocol messages or errors.
mod fetch;
pub(crate) use fetch::deepen::options as deepen_options;
pub(crate) mod promisor;
mod push;
pub mod static_pack;
mod v2;

use crate::{
    advertise, require, Entry, Error, Fs, PackReader, PackWriter, PushPolicy, Repository, Result,
};
use alloc::{format, string::String, vec::Vec};

const UPLOAD: &str = "git-upload-pack";
const RECEIVE: &str = "git-receive-pack";

/// The standard exchange deadline also bounds an idle host helper.
pub const EXCHANGE_SECONDS: u64 = 300;

/// Only a streamed fetch may take longer than the ordinary exchange.
pub fn stream_seconds(service: &str) -> u64 {
    if service == UPLOAD {
        3600
    } else {
        EXCHANGE_SECONDS
    }
}

/// A single forward-only request. The size is fixed before the first
/// byte is sent, including the update command and pack checksum.
pub struct Request<'a> {
    source: Source<'a>,
    remaining: u64,
}

enum Source<'a> {
    Bytes(&'a [u8]),
    File(&'a mut dyn PackReader, u64),
}

impl<'a> Request<'a> {
    pub fn bytes(bytes: &'a [u8]) -> Self {
        Self {
            remaining: bytes.len() as u64,
            source: Source::Bytes(bytes),
        }
    }

    fn file(file: &'a mut dyn PackReader) -> Self {
        Self {
            remaining: file.len(),
            source: Source::File(file, 0),
        }
    }

    pub fn remaining(&self) -> u64 {
        self.remaining
    }

    pub fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
        let n = self.remaining.min(buf.len() as u64) as usize;
        if n == 0 {
            return Ok(0);
        }
        match &mut self.source {
            Source::File(file, offset) => {
                file.read_at(*offset, &mut buf[..n])?;
                *offset += n as u64;
            }
            Source::Bytes(bytes) => {
                buf[..n].copy_from_slice(&bytes[..n]);
                *bytes = &bytes[n..];
            }
        }
        self.remaining -= n as u64;
        Ok(n)
    }
}

/// HTTP uses a GET followed by a POST. SSH keeps a single channel alive.
/// Transports must bound the advertisement and exchange before buffering.
pub trait Transport {
    /// Opt in only if this peer sends no credentials and follows no
    /// redirects for HTTPS reads triggered by local repository settings.
    fn anonymous_https(&self) -> bool {
        false
    }

    /// Set the Git-Protocol header on HTTPS discovery and command requests.
    /// Legacy adapters may ignore the preference and return a v0 advertisement.
    fn protocol_v2(&mut self, _enabled: bool) {}

    /// Only advertise packfile-uris when the adapter can perform isolated
    /// HTTPS GETs without credentials or redirects.
    fn packfile_uris(&self) -> bool {
        false
    }

    /// Return the HTTP response head followed by the unencoded body.
    /// Report an interrupted connection as Io. Propagate writer errors.
    fn download_pack(
        &mut self,
        _request: static_pack::Request<'_>,
        _write: &mut PackWriter<'_>,
    ) -> Result<()> {
        Err(Error::Unsupported("packfile URI"))
    }

    fn advertise(&mut self, url: &str, service: &str) -> Result<Vec<u8>>;
    fn exchange(
        &mut self,
        url: &str,
        service: &str,
        request: &[u8],
        limit: usize,
    ) -> Result<Vec<u8>>;

    /// Deliver the raw reply, including negotiation, in order. Stop on a
    /// writer error. Success requires the transport to finish successfully
    /// even when the writer has already received a complete pack.
    fn exchange_stream(
        &mut self,
        url: &str,
        service: &str,
        request: &[u8],
        limit: usize,
        write: &mut PackWriter<'_>,
    ) -> Result<()> {
        // Keep buffered implementations bounded to one small pack and
        // the longest possible ACK. Both native clients override this.
        let limit = limit.min(crate::pack::MAX_PACK_BYTES + 49);
        let reply = self.exchange(url, service, request, limit)?;
        bounded_response(limit, write)(&reply)
    }

    /// Submit one prepared receive-pack request. Never replay a write
    /// after an ambiguous status or transport failure.
    fn upload(&mut self, url: &str, request: &mut Request<'_>, limit: usize) -> Result<Vec<u8>> {
        if request.remaining() > crate::pack::MAX_PACK_BYTES as u64 {
            return Err(Error::Unsupported("streamed push"));
        }
        let mut data = alloc::vec![0; request.remaining() as usize];
        request.read(&mut data)?;
        self.exchange(url, RECEIVE, &data, limit)
    }
}

/// Apply the wire budget before delivering each buffer, independently
/// of Content-Length, SSH packet size and transport fragmentation.
pub fn bounded_response(
    limit: usize,
    mut write: impl FnMut(&[u8]) -> Result<()>,
) -> impl FnMut(&[u8]) -> Result<()> {
    let mut remaining = limit;
    move |data| {
        remaining = remaining
            .checked_sub(data.len())
            .ok_or(Error::ResponseTooLarge(limit))?;
        for chunk in data.chunks(64 * 1024) {
            write(chunk)?;
        }
        Ok(())
    }
}

/// Buffer a small advertisement or receive-pack status reply.
pub fn collect_response(
    limit: usize,
    receive: impl FnOnce(&mut PackWriter<'_>) -> Result<()>,
) -> Result<Vec<u8>> {
    let mut reply = Vec::new();
    receive(&mut bounded_response(limit, |data| {
        reply.extend_from_slice(data);
        Ok(())
    }))?;
    Ok(reply)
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

fn discover(
    peer: &mut impl Transport,
    url: &str,
    service: &str,
    terminal: Option<&dyn crate::Progress>,
) -> Result<Vec<u8>> {
    let path = if url.starts_with("https://") {
        advertise::discovery_url(url)?;
        url
    } else {
        ssh_target(url)?.path
    };
    crate::progress::announce(terminal, path);
    let _progress = crate::progress::Meter::waiting(terminal, "Discovering remote refs");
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

#[derive(Default)]
struct CloneOptions {
    pin: Option<crate::Oid>,
    bare: bool,
    depth: Option<u32>,
    blobs_omitted: bool,
    v2: Option<v2::Features>,
}

impl CloneOptions {
    fn parse(mut flags: &[&str]) -> Result<Self> {
        let mut options = Self::default();
        while let Some((&flag, rest)) = flags.split_first() {
            flags = rest;
            match flag {
                "--bare" if !options.bare => options.bare = true,
                "--filter=blob:none" if !options.blobs_omitted => options.blobs_omitted = true,
                _ if flag.starts_with("--depth=") || flag == "--depth" => {
                    let value = if let Some(value) = flag.strip_prefix("--depth=") {
                        value
                    } else {
                        let (&value, rest) =
                            flags.split_first().ok_or(Error::Invalid("clone depth"))?;
                        flags = rest;
                        value
                    };
                    if options.depth.is_some() || !value.bytes().all(|c| c.is_ascii_digit()) {
                        return Err(Error::Invalid("clone depth"));
                    }
                    options.depth = Some(
                        value
                            .parse::<u32>()
                            .ok()
                            .filter(|n| (1..=i32::MAX as u32).contains(n))
                            .ok_or(Error::Invalid("clone depth"))?,
                    );
                }
                _ => return Err(Error::Invalid("clone options")),
            }
        }
        Ok(options)
    }
}

fn with_refs<T: Transport, R>(
    peer: &mut T,
    url: &str,
    command: &str,
    mut options: CloneOptions,
    progress: Option<&dyn crate::Progress>,
    use_refs: impl FnOnce(&mut T, CloneOptions, advertise::Advertisement<'_>) -> Result<R>,
) -> Result<R> {
    let reduced = options.depth.is_some() || options.blobs_omitted;
    let prefer_v2 = url.starts_with("https://") && matches!(command, "clone" | "ls-remote");
    if reduced && !prefer_v2 {
        return Err(Error::Unsupported(
            "shallow or filtered clone requires HTTPS",
        ));
    }
    let terminal = if command == "clone" { progress } else { None };
    peer.protocol_v2(prefer_v2);
    let bytes = discover(peer, url, UPLOAD, terminal);
    peer.protocol_v2(false);
    let bytes = bytes?;
    if prefer_v2 {
        options.v2 = v2::capabilities(&bytes)?;
    }
    let listed;
    let ad = if let Some(features) = options.v2 {
        features.check(&options)?;
        let _progress = crate::progress::Meter::waiting(terminal, "Listing remote refs");
        listed = v2::list(peer, url, command == "clone", options.depth.is_some())?;
        listed.advertisement()
    } else {
        if reduced {
            return Err(Error::Unsupported(
                "shallow or filtered clone requires Git protocol v2",
            ));
        }
        parse(&bytes, url, UPLOAD)?
    };

    use_refs(peer, options, ad)
}

pub(crate) fn clone_command(
    fs: &impl Fs,
    root: &str,
    args: &[&str],
    peer: &mut impl Transport,
    output: &mut dyn FnMut(&[u8]) -> Result<()>,
) -> Result<()> {
    require(fs, root, Entry::Directory)?;
    crate::clone::run(fs, root, args, output, &mut |url, path, flags, pin| {
        if pin.is_some() && url.starts_with("https://") && !peer.anonymous_https() {
            return Err(Error::Unsupported("authenticated HTTPS submodule"));
        }
        let mut options = CloneOptions::parse(flags)?;
        options.pin = pin;
        with_refs(
            peer,
            url,
            "clone",
            options,
            fs.clone_progress(),
            |peer, options, ad| fetch::clone(fs, path, options, ad, url, peer),
        )
    })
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
    if let ["fetch", rest @ ..] = args {
        let (depth, source) = match deepen_options(rest) {
            Ok(parsed) => parsed,
            Err(err) => return Some(Err(err)),
        };
        if let Some(depth) = depth {
            return Some(
                fetch::deepen::run(fs, root, source, remote, depth, peer)
                    .and_then(|id| output(format!("{id} -> FETCH_HEAD\n").as_bytes())),
            );
        }
    }
    let url = match args {
        ["ls-remote", url]
        | ["clone", .., url, _]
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
            ["clone", ..] => clone_command(fs, root, args, peer, output),
            ["push", rest @ ..] => {
                let (policy, _, name) = PushPolicy::parse(rest)?;
                let repo = open()?;
                let (key, id) = repo.push_tracking(name, remote, |key, id| {
                    push::send(&repo, key, id, policy, url, peer)
                })?;
                output(format!("{id} -> {key}\n").as_bytes())
            }
            _ => with_refs(
                peer,
                url,
                args[0],
                CloneOptions::default(),
                None,
                |peer, _, ad| match args {
                    ["ls-remote", _] => {
                        for (name, id) in ad.refs {
                            output(format!("{id}\t{name}\n").as_bytes())?;
                        }
                        Ok(())
                    }
                    _ => {
                        let mut repo = open()?;
                        let id = fetch::fetch(
                            &mut repo,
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
                },
            ),
        }
    })())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_streaming_upload_pack_has_a_long_deadline() {
        assert_eq!(EXCHANGE_SECONDS, 300);
        assert_eq!(stream_seconds(UPLOAD), 3600);
        assert_eq!(stream_seconds(RECEIVE), EXCHANGE_SECONDS);
        assert_eq!(stream_seconds("unknown"), EXCHANGE_SECONDS);
    }

    #[test]
    fn response_budget_covers_all_fragments_before_delivery() {
        let mut sizes = Vec::new();
        let limit = 64 * 1024 + 7;
        {
            let mut write = bounded_response(limit, |chunk| {
                sizes.push(chunk.len());
                Ok(())
            });
            write(b"").unwrap();
            write(&alloc::vec![0; limit - 1]).unwrap();
            assert_eq!(write(b"xx"), Err(Error::ResponseTooLarge(limit)));
        }
        assert_eq!(sizes, [64 * 1024, 6]);
        assert_eq!(
            collect_response(4, |write| {
                write(b"abc")?;
                write(b"de")
            }),
            Err(Error::ResponseTooLarge(4))
        );
    }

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
