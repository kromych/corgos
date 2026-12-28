//! Smart protocol round trips against the native Git server processes.
//! These tests require no network, no credentials and no global Git setup.
#[path = "../src/host.rs"]
mod host;
#[path = "remote/recurse.rs"]
mod recurse;
#[path = "remote/stream.rs"]
mod stream;
#[path = "remote/upload.rs"]
mod upload;
#[path = "remote/v2.rs"]
mod v2;

use corgos_git::{
    network::{run, Transport},
    Error, Result,
};
use std::{
    env, fs,
    io::Write,
    path::PathBuf,
    process::{Command, Stdio},
    sync::atomic::{AtomicUsize, Ordering},
};

struct Peer {
    path: PathBuf,
    cut: bool,
    rewrite: Option<fn(&mut Vec<u8>)>,
    exchanges: usize,
    last_request: Vec<u8>,
    last_records: Option<u32>,
    concurrent_ref: Option<(PathBuf, String)>,
}

impl Drop for Peer {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.path).unwrap();
    }
}

impl Peer {
    fn new() -> Self {
        static ID: AtomicUsize = AtomicUsize::new(0);
        let path = env::temp_dir().join(format!(
            "git-wire-{}-{}",
            std::process::id(),
            ID.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        let peer = Self {
            path,
            cut: false,
            rewrite: None,
            exchanges: 0,
            last_request: Vec::new(),
            last_records: None,
            concurrent_ref: None,
        };
        peer.git(&["init", "-qb", "main", "source"]);
        peer.git(&["init", "--bare", "-qb", "main", "server"]);
        peer
    }

    fn cmd(&self) -> Command {
        self.command("git")
    }

    fn command(&self, program: &str) -> Command {
        let mut cmd = Command::new(program);
        cmd.current_dir(&self.path)
            .env_clear()
            .env("PATH", env::var_os("PATH").unwrap())
            .env("HOME", &self.path)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_AUTHOR_NAME", "Corgi")
            .env("GIT_AUTHOR_EMAIL", "corgi@example.invalid")
            .env("GIT_COMMITTER_NAME", "Corgi")
            .env("GIT_COMMITTER_EMAIL", "corgi@example.invalid");
        cmd
    }

    fn git(&self, args: &[&str]) -> String {
        let out = self.cmd().args(args).output().unwrap();
        assert!(
            out.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap().trim().to_owned()
    }

    fn commit(&self, step: &str) {
        let mut text = "abcdef".repeat(4096);
        text.push_str(step);
        fs::write(self.path.join("source/file"), text).unwrap();
        self.git(&["-C", "source", "add", "file"]);
        self.git(&["-C", "source", "commit", "-qm", step]);
    }

    fn run(&mut self, args: &[&str]) -> Result<String> {
        self.run_in("", args)
    }

    fn run_in(&mut self, dir: &str, args: &[&str]) -> Result<String> {
        let mut out = Vec::new();
        let path = self.path.join(dir);
        let mut argv = vec!["-C", path.to_str().unwrap()];
        argv.extend(args);
        corgos_git::execute(
            &host::Host,
            &argv,
            self,
            false,
            &mut |_| Ok(0),
            &mut |bytes| {
                out.extend_from_slice(bytes);
                Ok(())
            },
        )?;
        Ok(String::from_utf8(out).unwrap())
    }
}

impl Transport for Peer {
    fn advertise(&mut self, url: &str, service: &str) -> Result<Vec<u8>> {
        let mut wire = Vec::new();
        if url.starts_with("https://") {
            let line = format!("# service={service}\n");
            wire.extend(format!("{:04x}{line}0000", line.len() + 4).as_bytes());
        }
        let ad = self
            .cmd()
            .args([
                &service[4..],
                "--stateless-rpc",
                "--advertise-refs",
                "server",
            ])
            .output()
            .unwrap();
        assert!(ad.status.success());
        wire.extend(ad.stdout);
        Ok(wire)
    }

    fn exchange(
        &mut self,
        _: &str,
        service: &str,
        request: &[u8],
        limit: usize,
    ) -> Result<Vec<u8>> {
        self.exchanges += 1;
        self.last_request = request.to_vec();
        let mut git = self
            .cmd()
            .args([&service[4..], "--stateless-rpc", "server"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        git.stdin.take().unwrap().write_all(request).unwrap();
        let out = git.wait_with_output().unwrap();
        if !out.status.success() {
            return Err(Error::Io);
        }
        assert!(out.stdout.len() <= limit);
        let mut data = out.stdout;
        self.last_records = data
            .windows(12)
            .find(|w| w.starts_with(b"PACK"))
            .map(|w| u32::from_be_bytes(w[8..12].try_into().unwrap()));
        if let Some((path, tip)) = self.concurrent_ref.take() {
            fs::write(path, format!("{tip}\n")).unwrap();
        }
        if let Some(rewrite) = self.rewrite {
            rewrite(&mut data);
        }
        if self.cut {
            data.pop();
        }
        Ok(data)
    }
}

const SSH: &str = "git@server:owner/repo.git";
const HTTPS: &str = "https://server/repo.git";

#[test]
fn upload_receive_checkout_and_verified_force_lease() {
    let mut peer = Peer::new();
    peer.run(&["clone", "--bare", HTTPS, "empty"]).unwrap();
    peer.commit("1");
    let one = peer.git(&["-C", "source", "rev-parse", "HEAD"]);
    peer.git(&["-C", "source", "tag", "-a", "v1", "-m", "first"]);
    let source = peer.path.join("source");
    let src = source.to_str().unwrap();
    let mut command = |args: &[&str]| {
        let mut argv = vec!["-C", src, "push"];
        argv.extend(args);
        run(&host::Host, &argv, &mut peer, &mut |_| Ok(())).unwrap()
    };
    command(&[SSH, "main"]).unwrap();
    command(&[HTTPS, "refs/tags/v1"]).unwrap();
    assert_eq!(
        peer.run(&["ls-remote", HTTPS]).unwrap().trim(),
        peer.git(&["ls-remote", "server"])
    );
    peer.run(&["clone", SSH, "checkout"]).unwrap();
    assert_eq!(peer.git(&["-C", "checkout", "status", "--porcelain"]), "");
    peer.git(&["-C", "checkout", "fsck", "--strict"]);
    peer.commit("2");
    let two = peer.git(&["-C", "source", "rev-parse", "HEAD"]);
    let push = |peer: &mut Peer, dir: &str, args: &[&str]| {
        let root = peer.path.join(dir);
        let mut argv = vec!["-C", root.to_str().unwrap(), "push"];
        argv.extend(args);
        run(&host::Host, &argv, peer, &mut |_| Ok(())).unwrap()
    };
    push(&mut peer, "source", &[HTTPS, "main"]).unwrap();
    let count = peer.exchanges;
    assert!(push(&mut peer, "checkout", &[SSH, "main"]).is_err());
    assert!(push(
        &mut peer,
        "checkout",
        &[&format!("--force-with-lease={one}"), HTTPS, "main"]
    )
    .is_err());
    assert_eq!(peer.exchanges, count);
    peer.run(&["clone", HTTPS, "latest"]).unwrap();
    assert_eq!(peer.git(&["-C", "latest", "rev-parse", "HEAD"]), two);
    push(
        &mut peer,
        "checkout",
        &[&format!("--force-with-lease={two}"), SSH, "main"],
    )
    .unwrap();
    assert_eq!(peer.git(&["-C", "server", "rev-parse", "HEAD"]), one);
    push(&mut peer, "source", &["--force", HTTPS, "main"]).unwrap();
    peer.git(&["-C", "source", "tag", "-f", "v1"]);
    assert!(push(&mut peer, "source", &[SSH, "v1"]).is_err());
    push(&mut peer, "source", &["--force", SSH, "v1"]).unwrap();
    assert_eq!(
        peer.git(&["-C", "server", "rev-parse", "refs/tags/v1"]),
        two
    );
    peer.git(&["-C", "server", "fsck", "--strict"]);
}

#[test]
fn fetch_delta_packs_and_keep_the_old_tip_on_corruption() {
    let mut peer = Peer::new();
    for step in 0..6 {
        peer.commit(&step.to_string());
    }
    peer.git(&["-C", "source", "push", "-q", "../server", "main"]);
    peer.git(&["-C", "server", "repack", "-ad"]);
    peer.git(&["init", "-qb", "main", "."]);
    let id = peer.git(&["-C", "server", "rev-parse", "HEAD"]);
    assert!(peer.run(&["fetch", SSH, "main"]).unwrap().contains(&id));
    let previous = fs::read(peer.path.join(".git/FETCH_HEAD")).unwrap();
    assert_eq!(peer.git(&["rev-parse", "FETCH_HEAD"]), id);
    peer.cut = true;
    assert!(peer.run(&["fetch", HTTPS]).is_err());
    assert!(peer.run(&["clone", HTTPS, "broken"]).is_err());
    assert!(!peer.path.join("broken/.git/HEAD").exists());
    assert_eq!(
        fs::read_dir(peer.path.join("broken/.git/objects/pack"))
            .unwrap()
            .count(),
        0,
    );
    assert_eq!(
        fs::read(peer.path.join(".git/FETCH_HEAD")).unwrap(),
        previous
    );
    peer.cut = false;
    // A checksummed but empty pack cannot satisfy the advertised commit,
    // even when the existing fetch destination already has that object.
    peer.rewrite = Some(|reply| {
        reply.truncate(16);
        reply.extend([0; 4]);
        reply.extend_from_slice(&corgos_sha1::sha1(&reply[8..]));
    });
    for command in [&["fetch", HTTPS][..], &["clone", HTTPS, "incomplete"]] {
        assert_eq!(
            peer.run(command),
            Err(Error::Invalid("incomplete remote object graph"))
        );
    }
    assert!(!peer.path.join("incomplete/.git/HEAD").exists());
    assert!(!peer.path.join("incomplete/.git/refs/heads/main").exists());
    assert_eq!(
        fs::read(peer.path.join(".git/FETCH_HEAD")).unwrap(),
        previous
    );
    peer.rewrite = None;
    peer.run(&["clone", HTTPS, "healthy"]).unwrap();
    peer.git(&["-C", "healthy", "fsck", "--strict"]);
    let counts = peer.git(&["-C", "healthy", "count-objects", "-v"]);
    for line in ["count: 0", "packs: 1", "in-pack: 18"] {
        assert!(counts.lines().any(|item| item == line), "{counts}");
    }
    let dir = peer.path.join("healthy/.git/objects/pack");
    let idx = fs::read_dir(&dir)
        .unwrap()
        .map(|item| item.unwrap().path())
        .find(|path| path.extension().unwrap() == "idx")
        .unwrap();
    let report = peer.git(&["verify-pack", "-v", idx.to_str().unwrap()]);
    assert!(report.lines().any(|s| s.split_whitespace().count() == 7));
    peer.git(&[
        "index-pack",
        "--verify",
        idx.with_extension("pack").to_str().unwrap(),
    ]);

    // Existing repositories retain the old pack and only add missing loose
    // objects. Repeating a fetch must not duplicate objects or publish a pack.
    let fetch = ["fetch", HTTPS, "main"];
    peer.run_in("healthy", &fetch).unwrap();
    assert_eq!(counts, peer.git(&["-C", "healthy", "count-objects", "-v"]));
    peer.commit("new");
    peer.git(&["-C", "source", "push", "-q", "../server", "main"]);
    peer.run_in("healthy", &fetch).unwrap();
    peer.run_in("healthy", &fetch).unwrap();
    assert_eq!(peer.git(&["-C", "healthy", "rev-parse", "HEAD"]), id);
    assert_eq!(
        peer.git(&["-C", "healthy", "rev-parse", "FETCH_HEAD"]),
        peer.git(&["-C", "server", "rev-parse", "HEAD"]),
    );
    let counts = peer.git(&["-C", "healthy", "count-objects", "-v"]);
    assert!(counts.lines().any(|line| line == "count: 3"), "{counts}");
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 2);
    assert!(idx.exists());
    peer.git(&["-C", "healthy", "fsck", "--strict"]);
}

// Append a forward REF_DELTA followed by an OFS_DELTA based on that delta.
// This exercises both the in-progress map and the index reopened from disk.
fn mixed_deltas(reply: &mut Vec<u8>, missing: bool) {
    use corgos_git::{Kind, Object};
    use miniz_oxide::deflate::compress_to_vec_zlib as compress;

    let base = Object {
        kind: Kind::Blob,
        data: b"a".to_vec(),
    }
    .id()
    .unwrap();
    assert!(reply.starts_with(b"0008NAK\nPACK"));
    reply.truncate(reply.len() - 20);
    let n = u32::from_be_bytes(reply[16..20].try_into().unwrap());
    reply[16..20].copy_from_slice(&(n + 3).to_be_bytes());
    let start = reply.len();
    reply.push(0x76);
    reply.extend_from_slice(&base.0);
    reply.extend(compress(&[1, 2, 0x90, 1, 1, b'b'], 6));
    let distance = u8::try_from(reply.len() - start).unwrap();
    reply.extend([0x66, distance]);
    reply.extend(compress(&[2, 3, 0x90, 2, 1, b'c'], 6));
    reply.push(0x31);
    reply.extend(compress(if missing { b"x" } else { b"a" }, 6));
    reply.extend_from_slice(&corgos_sha1::sha1(&reply[8..]));
}

#[test]
fn forward_ref_and_offset_chain_requires_an_in_pack_base() {
    let mut peer = Peer::new();
    peer.commit("root");
    peer.git(&["-C", "source", "push", "-q", "../server", "main"]);
    peer.rewrite = Some(|reply| mixed_deltas(reply, true));
    assert_eq!(
        peer.run(&["clone", "--bare", HTTPS, "missing"]),
        Err(Error::Invalid("pack delta")),
    );
    assert!(!peer.path.join("missing/HEAD").exists());
    assert_eq!(
        fs::read_dir(peer.path.join("missing/objects/pack"))
            .unwrap()
            .count(),
        0
    );

    peer.rewrite = Some(|reply| mixed_deltas(reply, false));
    peer.run(&["clone", "--bare", HTTPS, "mixed"]).unwrap();
    let path = peer.path.join("mixed");
    let object = corgos_git::Object {
        kind: corgos_git::Kind::Blob,
        data: b"abc".to_vec(),
    };
    let id = object.id().unwrap();
    let repo = corgos_git::Repository::open(&host::Host, path.to_str().unwrap()).unwrap();
    assert_eq!(repo.object(id).unwrap(), object);
    assert_eq!(
        peer.git(&["-C", "mixed", "cat-file", "-p", &id.to_string()]),
        "abc"
    );
    peer.git(&["-C", "mixed", "fsck", "--strict"]);
}

#[derive(Default)]
struct Lookups {
    forbidden: Option<PathBuf>,
    loose: std::cell::Cell<usize>,
    packs: std::cell::Cell<usize>,
}

impl corgos_git::Fs for Lookups {
    fn unix_seconds(&self) -> Result<u64> {
        host::Host.unix_seconds()
    }

    fn kind(&self, path: &str) -> Result<Option<corgos_git::Entry>> {
        if path
            .rsplit_once("/objects/")
            .is_some_and(|(_, name)| name.len() == 2 && name.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            self.loose.set(self.loose.get() + 1);
        }
        host::Host.kind(path)
    }

    fn read(&self, path: &str, limit: usize) -> Result<Vec<u8>> {
        if let Some(forbidden) = &self.forbidden {
            assert_ne!(std::path::Path::new(path), forbidden);
        }
        if path.ends_with(".pack") || path.ends_with(".idx") {
            self.packs.set(self.packs.get() + 1);
        }
        host::Host.read(path, limit)
    }

    fn list(&self, path: &str) -> Result<Vec<String>> {
        host::Host.list(path)
    }

    fn mkdir(&self, path: &str) -> Result<()> {
        host::Host.mkdir(path)
    }

    fn create(&self, path: &str, data: &[u8], executable: bool) -> Result<()> {
        host::Host.create(path, data, executable)
    }

    fn rename(&self, from: &str, to: &str) -> Result<()> {
        host::Host.rename(from, to)
    }

    fn remove_file(&self, path: &str) -> Result<()> {
        host::Host.remove_file(path)
    }
}

#[test]
fn only_a_fresh_network_clone_skips_loose_object_probes() {
    let mut peer = Peer::new();
    let subdir = peer.path.join("source/files");
    fs::create_dir(&subdir).unwrap();
    for n in 0..96 {
        fs::write(subdir.join(n.to_string()), [n]).unwrap();
    }
    peer.git(&["-C", "source", "add", "files"]);
    peer.commit("initial");
    peer.git(&["-C", "source", "push", "-q", "../server", "main"]);

    let lookups = Lookups::default();
    let path = peer.path.join("copy");
    let root = path.to_str().unwrap();
    run(
        &lookups,
        &["clone", HTTPS, root],
        &mut peer,
        &mut |_| Ok(()),
    )
    .unwrap()
    .unwrap();
    assert_eq!(lookups.loose.get(), 0);
    assert_eq!(lookups.packs.get(), 0);
    assert_eq!(peer.git(&["-C", "copy", "status", "--porcelain"]), "");
    peer.git(&["-C", "copy", "fsck", "--strict"]);

    // Opening that same repository must restore loose-first lookups even
    // after its pack cache is warm. A corrupt loose copy must be reported.
    let repo = corgos_git::Repository::open(&lookups, root).unwrap();
    let hex = peer.git(&["-C", "copy", "rev-parse", "HEAD:files/0"]);
    let id = hex.parse().unwrap();
    assert_eq!(repo.object(id).unwrap().data, [0]);
    assert_eq!(lookups.loose.get(), 1);
    assert_eq!(lookups.packs.get(), 2);
    let loose = path.join(".git/objects").join(&hex[..2]);
    fs::create_dir(&loose).unwrap();
    let wrong = miniz_oxide::deflate::compress_to_vec_zlib(b"blob 1\0x", 6);
    fs::write(loose.join(&hex[2..]), wrong).unwrap();
    assert_eq!(repo.object(id), Err(Error::Invalid("object checksum")));
    assert_eq!(lookups.loose.get(), 2);
    assert_eq!(lookups.packs.get(), 2);
}

#[test]
fn successive_fetches_offer_only_the_same_source_and_branch() {
    let mut peer = Peer::new();
    let stable = peer.path.join("source/stable");
    fs::create_dir(&stable).unwrap();
    fs::write(stable.join("content"), b"unchanged").unwrap();
    peer.git(&["-C", "source", "add", "stable"]);
    peer.commit("base");
    peer.git(&["-C", "source", "push", "-q", "../server", "main"]);
    peer.git(&["init", "-qb", "main", "client"]);
    let base = peer.git(&["-C", "server", "rev-parse", "HEAD"]);
    let args = ["fetch", HTTPS, "main"];
    peer.run_in("client", &args).unwrap();
    assert_eq!(peer.last_records, Some(5));
    peer.commit("changed");
    peer.git(&["-C", "source", "push", "-q", "../server", "main"]);
    let current = peer.git(&["-C", "server", "rev-parse", "HEAD"]);
    peer.run_in("client", &["fetch", HTTPS]).unwrap();
    assert_eq!(peer.last_records, Some(3));
    let wire = std::str::from_utf8(&peer.last_request).unwrap();
    assert!(
        wire.ends_with(&format!("00000032have {base}\n0009done\n")),
        "{wire:?}"
    );
    assert_eq!(
        peer.git(&["-C", "client", "rev-parse", "FETCH_HEAD"]),
        current
    );
    peer.run_in("client", &args).unwrap();
    assert_eq!(peer.last_records, Some(0));
    peer.git(&["-C", "client", "fsck", "--strict", &current]);
    // The same client contacting a different URL starts from scratch.
    peer.run_in("client", &["fetch", SSH, "main"]).unwrap();
    assert_eq!(peer.last_records, Some(8));
    assert!(!peer.last_request.windows(5).any(|w| w == b"have "));
    peer.run_in("client", &["fetch", SSH, "main"]).unwrap();
    assert_eq!(peer.last_records, Some(0));
    peer.git(&["-C", "server", "branch", "another"]);
    peer.run_in("client", &["fetch", SSH, "another"]).unwrap();
    assert_eq!(peer.last_records, Some(8));
    assert!(!peer.last_request.windows(5).any(|w| w == b"have "));
    let marker = fs::read_to_string(peer.path.join("client/.git/FETCH_HEAD")).unwrap();
    assert!(!marker.contains(SSH));
}

#[test]
fn negotiation_rejects_wrong_ack_and_unacknowledged_local_history() {
    let mut peer = Peer::new();
    peer.commit("base");
    peer.git(&["-C", "source", "push", "-q", "../server", "main"]);
    peer.git(&["init", "-qb", "main", "client"]);
    let args = ["fetch", SSH, "main"];
    peer.run_in("client", &args).unwrap();
    let marker = peer.path.join("client/.git/FETCH_HEAD");
    let previous = fs::read(&marker).unwrap();
    peer.commit("new");
    peer.git(&["-C", "source", "push", "-q", "../server", "main"]);
    peer.git(&["-C", "source", "push", "-q", "../client", "main:private"]);
    peer.rewrite = Some(|reply| {
        assert!(reply.starts_with(b"0031ACK "));
        reply[8..48].fill(b'0');
    });
    assert_eq!(
        peer.run_in("client", &args),
        Err(Error::Invalid("upload-pack negotiation"))
    );
    peer.rewrite = Some(|reply| {
        // Even though the complete new branch happens to exist locally,
        // its tip is outside the agreed base and must be in the response.
        reply.truncate(49);
        reply.extend(b"PACK\0\0\0\x02\0\0\0\0");
        reply.extend(corgos_sha1::sha1(&reply[49..]));
    });
    assert_eq!(
        peer.run_in("client", &args),
        Err(Error::Invalid("incomplete remote object graph"))
    );
    peer.rewrite = Some(|reply| {
        reply.splice(..49, b"0008NAK\n".iter().copied());
    });
    assert_eq!(
        peer.run_in("client", &args),
        Err(Error::Invalid("incomplete remote object graph"))
    );
    assert_eq!(fs::read(&marker).unwrap(), previous);
    peer.rewrite = None;
    peer.run_in("client", &args).unwrap();
    peer.git(&["-C", "client", "fsck", "--strict"]);
}

#[test]
fn incremental_local_fetch_and_push_skip_unchanged_subtrees() {
    use corgos_git::Repository;
    let peer = Peer::new();
    let stable = peer.path.join("source/stable");
    fs::create_dir(&stable).unwrap();
    fs::write(stable.join("content"), b"unchanged").unwrap();
    peer.git(&["-C", "source", "add", "stable"]);
    peer.commit("base");
    let hex = peer.git(&["-C", "source", "rev-parse", "HEAD:stable"]);
    let source = peer.path.join("source");
    let server = peer.path.join("server");
    let client = peer.path.join("client");
    peer.git(&["init", "-qb", "main", "client"]);
    let source = source.to_str().unwrap();
    let server = server.to_str().unwrap();
    let client = client.to_str().unwrap();
    Repository::open(&host::Host, client)
        .unwrap()
        .fetch_local(source, "main")
        .unwrap();
    Repository::open(&host::Host, source)
        .unwrap()
        .push_local(server, "main")
        .unwrap();
    peer.commit("changed");
    let next = peer.git(&["-C", "source", "rev-parse", "HEAD"]);
    let guard = Lookups {
        forbidden: Some(
            peer.path
                .join("source/.git/objects")
                .join(&hex[..2])
                .join(&hex[2..]),
        ),
        ..Lookups::default()
    };
    Repository::open(&guard, client)
        .unwrap()
        .fetch_local(source, "main")
        .unwrap();
    Repository::open(&guard, source)
        .unwrap()
        .push_local(server, "main")
        .unwrap();
    assert_eq!(peer.git(&["-C", "client", "rev-parse", "FETCH_HEAD"]), next);
    assert_eq!(peer.git(&["-C", "server", "rev-parse", "HEAD"]), next);
    for repo in ["client", "server"] {
        peer.git(&["-C", repo, "fsck", "--strict", &next]);
    }
}

#[test]
fn push_to_an_advertised_parent_missing_locally_sends_the_complete_tree() {
    let mut peer = Peer::new();
    peer.commit("base");
    peer.git(&["-C", "source", "push", "-q", "../server", "main"]);
    let parent = peer.git(&["-C", "source", "rev-parse", "HEAD"]);
    peer.commit("changed");
    let next = peer.git(&["-C", "source", "rev-parse", "HEAD"]);
    let loose = peer
        .path
        .join("source/.git/objects")
        .join(&parent[..2])
        .join(&parent[2..]);
    fs::remove_file(loose).unwrap();
    peer.run_in("source", &["push", SSH, "main"]).unwrap();
    assert_eq!(peer.git(&["-C", "server", "rev-parse", "HEAD"]), next);
    peer.git(&["-C", "server", "fsck", "--strict"]);
}

#[test]
fn host_named_remote_fetch_pull_push_and_competing_tracking_lock() {
    let peer = Peer::new();
    peer.commit("initial");
    peer.git(&["-C", "source", "push", "-q", "../server", "main"]);
    let server = peer.path.join("server");
    let remote = server.to_str().unwrap();
    let client = |dir: &str, args: &[&str], success: bool| {
        let out = peer
            .command(env!("CARGO_BIN_EXE_corgit"))
            .args(["-C", dir])
            .args(args)
            .output()
            .unwrap();
        assert_eq!(out.status.success(), success, "{args:?}: {out:?}");
        String::from_utf8(out.stderr).unwrap()
    };
    peer.git(&["init", "-qb", "main", "client"]);
    client("client", &["remote", "add", "upstream", remote], true);
    let first = peer.git(&["-C", "server", "rev-parse", "HEAD"]);
    let resolve = |name| peer.git(&["-C", "client", "rev-parse", "--verify", name]);
    client("client", &["fetch", "upstream", "main"], true);
    assert_eq!(resolve("FETCH_HEAD"), first);
    assert_eq!(resolve("refs/remotes/upstream/main"), first);
    client("client", &["checkout", "-b", "main", "upstream/main"], true);
    peer.git(&["-C", "client", "pack-refs", "--all"]);
    peer.commit("changed");
    peer.git(&["-C", "source", "push", "-q", "../server", "main"]);
    let second = peer.git(&["-C", "server", "rev-parse", "HEAD"]);
    client("client", &["fetch", "upstream"], true);
    assert_eq!(resolve("HEAD"), first);
    assert_eq!(resolve("FETCH_HEAD"), second);
    assert_eq!(resolve("refs/remotes/upstream/main"), second);

    let lock = peer
        .path
        .join("client/.git/refs/remotes/upstream/main.lock");
    fs::write(&lock, b"competing writer").unwrap();
    peer.commit("third");
    peer.git(&["-C", "source", "push", "-q", "../server", "main"]);
    client("client", &["fetch", "upstream", "main"], false);
    assert_eq!(resolve("FETCH_HEAD"), second);
    assert_eq!(resolve("refs/remotes/upstream/main"), second);
    assert_eq!(fs::read(&lock).unwrap(), b"competing writer");
    fs::remove_file(&lock).unwrap();
    client("client", &["pull", "upstream", "main"], true);
    let third = peer.git(&["-C", "server", "rev-parse", "HEAD"]);
    assert_eq!(resolve("HEAD"), third);
    assert_eq!(resolve("refs/remotes/upstream/main"), third);
    peer.git(&["-C", "client", "commit", "--allow-empty", "-qm", "fourth"]);
    let fourth = resolve("HEAD");
    fs::write(&lock, b"competing writer").unwrap();
    let err = client("client", &["push", "upstream", "main"], false);
    assert!(
        err.contains("push succeeded but tracking update failed"),
        "{err}"
    );
    assert_eq!(peer.git(&["-C", "server", "rev-parse", "HEAD"]), fourth);
    assert_eq!(resolve("refs/remotes/upstream/main"), third);
    assert_eq!(fs::read(&lock).unwrap(), b"competing writer");
    fs::remove_file(&lock).unwrap();
    client("client", &["push", "upstream", "main"], true);
    assert_eq!(resolve("refs/remotes/upstream/main"), fourth);
    peer.git(&["-C", "server", "fsck", "--strict"]);
    peer.git(&["-C", "client", "fsck", "--strict"]);
}

#[test]
fn network_fetch_and_push_detect_a_competing_tracking_update() {
    let mut peer = Peer::new();
    peer.commit("root");
    let root = peer.git(&["-C", "source", "rev-parse", "HEAD"]);
    peer.commit("before");
    peer.git(&["-C", "source", "push", "-q", "../server", "main"]);
    peer.run(&["clone", HTTPS, "client"]).unwrap();
    peer.run_in("client", &["fetch"]).unwrap();
    let marker = peer.path.join("client/.git/FETCH_HEAD");
    let old = fs::read(&marker).unwrap();
    let tracking = peer.path.join("client/.git/refs/remotes/origin/main");
    peer.commit("next");
    peer.git(&["-C", "source", "push", "-q", "../server", "main"]);
    peer.concurrent_ref = Some((tracking.clone(), root.clone()));
    assert!(peer.run_in("client", &["fetch"]).is_err());
    assert_eq!(fs::read(&marker).unwrap(), old);
    assert_eq!(
        peer.git(&["-C", "client", "rev-parse", "origin/main"]),
        root
    );
    peer.run_in("client", &["pull"]).unwrap();
    peer.git(&["-C", "client", "commit", "--allow-empty", "-qm", "new"]);
    let tip = peer.git(&["-C", "client", "rev-parse", "HEAD"]);
    peer.concurrent_ref = Some((tracking, root.clone()));
    let e = peer.run_in("client", &["push"]).unwrap_err();
    assert!(e
        .to_string()
        .contains("push succeeded but tracking update failed"));
    assert_eq!(peer.git(&["-C", "server", "rev-parse", "HEAD"]), tip);
    assert_eq!(
        peer.git(&["-C", "client", "rev-parse", "origin/main"]),
        root
    );
    peer.run_in("client", &["fetch"]).unwrap();
    assert_eq!(peer.git(&["-C", "client", "rev-parse", "origin/main"]), tip);
}

#[test]
fn topic_push_uses_the_advertised_ancestor_and_tracks_it() {
    let mut peer = Peer::new();
    let stable = peer.path.join("source/stable");
    fs::create_dir(&stable).unwrap();
    fs::write(stable.join("content"), b"unchanged").unwrap();
    peer.git(&["-C", "source", "add", "stable"]);
    peer.commit("base");
    peer.git(&["-C", "source", "push", "-q", "../server", "main"]);
    peer.run_in("source", &["remote", "add", "upstream", SSH])
        .unwrap();
    peer.git(&["-C", "source", "switch", "-qc", "topic"]);
    peer.commit("one");
    peer.commit("two");
    peer.run_in("source", &["push", "-u", "upstream", "topic"])
        .unwrap();
    let header = peer
        .last_request
        .windows(12)
        .find(|w| w.starts_with(b"PACK"))
        .unwrap();
    // Two commits, each with a new root tree and a single changed blob.
    assert_eq!(u32::from_be_bytes(header[8..12].try_into().unwrap()), 6);
    assert_eq!(
        peer.git(&["-C", "source", "rev-parse", "@{upstream}"]),
        peer.git(&["-C", "server", "rev-parse", "topic"])
    );
    peer.git(&["-C", "server", "fsck", "--strict"]);
}
