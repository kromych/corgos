//! Real protocol v2 exchanges with a local, stateless Git upload-pack.
use super::{fs, host, Error, Peer, Result, Stdio, Transport, Write, HTTPS, SSH};
use corgos_git::PackWriter;

#[derive(Default)]
struct Session {
    v2: bool,
    exchanges: Vec<String>,
    truncate: bool,
    cut_at: Option<usize>,
}

struct Server(Peer, Session);

impl Server {
    fn new() -> Self {
        let peer = Peer::new();
        peer.commit("old");
        peer.git(&["-C", "source", "tag", "-a", "v1", "-m", "first"]);
        peer.git(&["-C", "source", "branch", "other/topic"]);
        peer.commit("middle");
        peer.commit("tip");
        peer.git(&[
            "-C",
            "source",
            "push",
            "-q",
            "../server",
            "main",
            "other/topic",
            "v1",
        ]);
        peer.git(&["-C", "server", "config", "uploadpack.allowFilter", "true"]);
        Self(peer, Session::default())
    }

    fn request(&self, data: Option<&[u8]>) -> Vec<u8> {
        assert!(self.1.v2);
        let mut command = self.0.cmd();
        command
            .env("GIT_PROTOCOL", "version=2")
            .args(["upload-pack", "--stateless-rpc"]);
        if data.is_none() {
            command.arg("--advertise-refs");
        }
        let mut child = command
            .arg("server")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        if let Some(data) = data {
            child.stdin.take().unwrap().write_all(data).unwrap();
        }
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success());
        out.stdout
    }

    fn run(&mut self, args: &[&str]) -> Result<String> {
        self.run_in("", args, b"")
    }

    fn run_in(&mut self, dir: &str, args: &[&str], mut input: &[u8]) -> Result<String> {
        let path = self.0.path.join(dir);
        let mut argv = vec!["-C", path.to_str().unwrap()];
        argv.extend_from_slice(args);
        let mut out = Vec::new();
        let result = corgos_git::execute(
            &host::Host,
            &argv,
            self,
            false,
            &mut |buf| std::io::Read::read(&mut input, buf).map_err(|_| Error::Io),
            &mut |data| {
                out.extend_from_slice(data);
                Ok(())
            },
        );
        assert!(!self.1.v2);
        result.map(|_| String::from_utf8(out).unwrap())
    }

    fn git(&self, repo: &str, args: &[&str]) -> String {
        let out = self
            .0
            .cmd()
            .env("GIT_NO_LAZY_FETCH", "1")
            .env("GIT_ALLOW_PROTOCOL", "")
            .args(["-C", repo])
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap().trim().into()
    }
}

impl Transport for Server {
    fn anonymous_https(&self) -> bool {
        true
    }

    fn protocol_v2(&mut self, enabled: bool) {
        self.1.v2 = enabled;
    }

    fn advertise(&mut self, url: &str, service: &str) -> Result<Vec<u8>> {
        assert_eq!((url, service), (HTTPS, "git-upload-pack"));
        let mut bytes = b"001e# service=git-upload-pack\n0000".to_vec();
        bytes.extend(self.request(None));
        Ok(bytes)
    }

    fn exchange(&mut self, url: &str, service: &str, req: &[u8], _: usize) -> Result<Vec<u8>> {
        assert_eq!((url, service), (HTTPS, "git-upload-pack"));
        self.1
            .exchanges
            .push(String::from_utf8(req.into()).unwrap());
        Ok(self.request(Some(req)))
    }

    fn exchange_stream(
        &mut self,
        url: &str,
        service: &str,
        req: &[u8],
        limit: usize,
        write: &mut PackWriter<'_>,
    ) -> Result<()> {
        let mut data = self.exchange(url, service, req, limit)?;
        if self.1.truncate || self.1.cut_at == Some(self.1.exchanges.len()) {
            data.pop();
        }
        for chunk in data.chunks(3) {
            write(chunk)?;
        }
        Ok(())
    }
}

#[test]
fn list_and_clone_preserve_symbolic_head_and_peeled_tags() {
    let mut server = Server::new();
    let ad = server.run(&["ls-remote", HTTPS]).unwrap();
    assert_eq!(
        ad.trim().replace('\t', " "),
        server.git("server", &["show-ref", "--head", "--dereference"])
    );
    server.run(&["clone", HTTPS, "full"]).unwrap();
    assert_eq!(
        server.git("full", &["symbolic-ref", "HEAD"]),
        "refs/heads/main"
    );
    server.git("full", &["fsck", "--strict"]);
    assert_eq!(
        server.git("full", &["show-ref", "--heads", "--tags"]),
        server.git("server", &["show-ref"])
    );
}

#[test]
fn depth_selects_only_head_and_allows_history_shorter_than_requested() {
    let mut server = Server::new();
    server
        .run(&["clone", "--depth", "2", HTTPS, "short"])
        .unwrap();
    let history = server.git("short", &["rev-list", "HEAD"]);
    assert_eq!(history.lines().count(), 2);
    assert_eq!(
        history,
        server
            .0
            .run_in("short", &["rev-list", "HEAD"])
            .unwrap()
            .trim()
    );
    assert_eq!(
        server
            .git("short", &["show-ref", "--heads", "--tags"])
            .lines()
            .count(),
        1
    );
    server.git("short", &["fsck", "--strict"]);
    server
        .run(&["clone", "--bare", "--depth=20", HTTPS, "long"])
        .unwrap();
    assert_eq!(server.git("long", &["rev-list", "--count", "HEAD"]), "3");
    assert!(!server.0.path.join("long/shallow").exists());
}

#[test]
fn shallow_boundaries_hide_even_locally_present_parents() {
    let mut server = Server::new();
    server.run(&["clone", HTTPS, "work"]).unwrap();
    let tip = server.git("work", &["rev-parse", "HEAD"]);
    let parent = server.git("work", &["rev-parse", "HEAD^"]);
    fs::write(server.0.path.join("work/.git/shallow"), format!("{tip}\n")).unwrap();
    assert_eq!(
        server
            .0
            .run_in("work", &["rev-list", "HEAD"])
            .unwrap()
            .trim(),
        tip
    );
    assert!(server.0.run_in("work", &["rev-parse", "HEAD~1"]).is_err());
    assert!(server.0.run_in("work", &["rev-parse", "HEAD^"]).is_err());
    assert_eq!(
        server
            .0
            .run_in("work", &["rev-parse", &parent])
            .unwrap()
            .trim(),
        parent
    );
}

#[test]
fn fetching_a_revert_across_a_shallow_boundary_gets_the_old_blob() {
    let mut server = Server::new();
    server.run(&["clone", "--depth=1", HTTPS, "work"]).unwrap();
    let tip = server.git("work", &["rev-parse", "HEAD"]);
    server.0.commit("old");
    server
        .0
        .git(&["-C", "source", "push", "-q", "../server", "main"]);
    server
        .0
        .run_in("work", &["pull", "origin", "main"])
        .unwrap();
    assert!(String::from_utf8_lossy(&server.0.last_request).contains(&format!("shallow {tip}\n")));
    assert_eq!(server.git("work", &["rev-list", "--count", "HEAD"]), "2");
    assert_eq!(
        fs::read(server.0.path.join("work/file")).unwrap(),
        fs::read(server.0.path.join("source/file")).unwrap()
    );
    server.git("work", &["fsck", "--strict"]);
}

#[test]
fn filtered_checkout_fetches_only_tip_blobs_and_marks_promises() {
    let mut server = Server::new();
    server
        .run(&["clone", "--filter=blob:none", HTTPS, "partial"])
        .unwrap();
    assert_eq!(server.1.exchanges.len(), 3);
    assert!(server.1.exchanges[1].contains("filter blob:none\n"));
    let tip = server.git("server", &["rev-parse", "HEAD:file"]);
    let old = server.git("server", &["rev-parse", "HEAD~1:file"]);
    assert!(server.1.exchanges[2].contains(&format!("want {tip}\n")));
    assert!(!server.1.exchanges[2].contains(&old));
    assert_eq!(
        fs::read(server.0.path.join("partial/file")).unwrap(),
        fs::read(server.0.path.join("source/file")).unwrap()
    );
    assert!(server
        .git(
            "partial",
            &["rev-list", "--objects", "--missing=print", "HEAD"]
        )
        .contains(&format!("?{old}")));
    assert_eq!(
        server.git("partial", &["config", "remote.origin.promisor"]),
        "true"
    );
    assert_eq!(
        server.git("partial", &["config", "remote.origin.partialclonefilter"]),
        "blob:none"
    );
    assert!(server.git("partial", &["status", "--porcelain"]).is_empty());
    server.git("partial", &["fsck", "--strict"]);

    server
        .run(&[
            "clone",
            "--filter=blob:none",
            "--depth",
            "1",
            "--bare",
            HTTPS,
            "bare",
        ])
        .unwrap();
    assert_eq!(server.1.exchanges.len(), 5);
    assert_eq!(server.git("bare", &["config", "remote.origin.url"]), HTTPS);
    assert!(server
        .git(
            "bare",
            &["rev-list", "--objects", "--missing=print", "HEAD"]
        )
        .contains(&format!("?{tip}")));
    server.git("bare", &["fsck", "--strict"]);
}

#[test]
fn requested_limits_never_silently_turn_into_a_full_clone() {
    let mut server = Server::new();
    for args in [
        &["clone", "--depth", "0", HTTPS, "bad"][..],
        &["clone", "--depth=2147483648", HTTPS, "bad"],
        &["clone", "--filter=tree:0", HTTPS, "bad"],
        &["clone", "--depth", "1", SSH, "bad"],
    ] {
        assert!(server.run(args).is_err());
    }
    // A v0 advertisement still works for ordinary clones. No implicit
    // full-history fallback when a limited transfer was requested.
    assert!(matches!(
        server.0.run(&["clone", "--depth", "1", HTTPS, "bad"]),
        Err(Error::Unsupported(_))
    ));
    server
        .0
        .git(&["-C", "server", "config", "uploadpack.allowFilter", "false"]);
    assert!(matches!(
        server.run(&["clone", "--filter=blob:none", HTTPS, "bad"]),
        Err(Error::Unsupported(_))
    ));
    assert!(!server.0.path.join("bad").exists());
    assert!(server.1.exchanges.is_empty());
    server.1.truncate = true;
    assert!(server.run(&["clone", HTTPS, "cut"]).is_err());
    assert!(!server.0.path.join("cut/.git/HEAD").exists());
    assert_eq!(
        fs::read_dir(server.0.path.join("cut/.git/objects/pack"))
            .unwrap()
            .count(),
        0
    );
}

#[test]
fn fresh_full_and_filtered_checkouts_do_not_reread_decoded_blobs() {
    use super::stream::{source_with_bytes, ReadProbe, StreamFs};
    use corgos_git::{network::run, Repository};
    use std::sync::{atomic::Ordering, Arc};

    // Larger than the data windows, so the second lookup cannot be served
    // by a page left over from loading the commit or its tree.
    let peer = source_with_bytes(1320 * 1024);
    let data = fs::read(peer.path.join("source/large")).unwrap();
    fs::write(peer.path.join("source/alias"), &data).unwrap();
    peer.git(&["-C", "source", "add", "alias"]);
    peer.git(&["-C", "source", "update-index", "--chmod=+x", "alias"]);
    peer.commit("alias");
    peer.git(&["-C", "source", "push", "-q", "../server", "main"]);
    peer.git(&["-C", "server", "config", "uploadpack.allowFilter", "true"]);
    let mut server = Server(peer, Session::default());
    let id = server
        .git("server", &["rev-parse", "HEAD:large"])
        .parse()
        .unwrap();
    let root = server.0.path.to_str().unwrap().to_owned();
    for dir in ["full", "filtered"] {
        let probe = Arc::new(ReadProbe::default());
        let mut adapter = StreamFs::default();
        adapter.probe = Some(probe.clone());
        let mut args = vec!["-C", &root, "clone"];
        if dir == "filtered" {
            args.push("--filter=blob:none");
        }
        args.extend([HTTPS, dir]);
        run(&adapter, &args, &mut server, &mut |_| Ok(()))
            .unwrap()
            .unwrap();
        assert!(probe.checkout.load(Ordering::Relaxed));
        assert_eq!(probe.bytes.load(Ordering::Relaxed), 0);
        let work = server.0.path.join(dir);
        for name in ["alias", "large"] {
            assert_eq!(fs::read(work.join(name)).unwrap(), data);
        }
        assert!(server.git(dir, &["status", "--porcelain"]).is_empty());
        // The same ID in a reopened repository must take the normal path.
        let repo = Repository::open(&adapter, work.to_str().unwrap()).unwrap();
        assert_eq!(repo.object(id).unwrap().data, data);
        assert!(probe.bytes.load(Ordering::Relaxed) >= data.len());
    }
}

#[test]
fn filtered_checkout_reuses_an_earlier_batch_and_joins_on_late_transfer_failure() {
    let peer = Peer::new();
    let git_input = |args: &[&str], input: &[u8]| {
        let mut cmd = peer
            .cmd()
            .args(["-C", "server"])
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        cmd.stdin.take().unwrap().write_all(input).unwrap();
        let out = cmd.wait_with_output().unwrap();
        assert!(out.status.success());
        String::from_utf8(out.stdout).unwrap().trim().to_owned()
    };
    let first = git_input(&["hash-object", "-w", "--stdin"], b"first");
    let last = git_input(&["hash-object", "-w", "--stdin"], b"last");
    // Fill the deferred writer's byte limit before the last file. Earlier
    // queued paths must drain to the ordinary writer before this one.
    let large = git_input(&["hash-object", "-w", "--stdin"], &vec![42; 4 << 20]);
    let mut entries = Vec::new();
    for i in 0..8192 {
        let id = if i == 8190 { &large } else { &first };
        writeln!(entries, "100644 blob {id}\ta{i:04}").unwrap();
    }
    writeln!(entries, "100644 blob {last}\tb0").unwrap();
    writeln!(entries, "100755 blob {first}\tb1").unwrap();
    let tree = git_input(&["mktree"], &entries);
    let tip = git_input(&["commit-tree", &tree], b"repeated");
    peer.git(&["-C", "server", "update-ref", "refs/heads/main", &tip]);
    peer.git(&["-C", "server", "config", "uploadpack.allowFilter", "true"]);
    let mut server = Server(peer, Session::default());
    server
        .run(&["clone", "--filter=blob:none", HTTPS, "good"])
        .unwrap();
    assert_eq!(server.1.exchanges.len(), 4);
    assert!(server.1.exchanges[2].contains(&format!("want {first}\n")));
    assert!(!server.1.exchanges[2].contains(&format!("want {last}\n")));
    assert!(server.1.exchanges[3].contains(&format!("want {last}\n")));
    assert!(!server.1.exchanges[3].contains(&format!("want {first}\n")));
    assert_eq!(fs::read(server.0.path.join("good/b1")).unwrap(), b"first");
    assert!(server.git("good", &["status", "--porcelain"]).is_empty());
    server.git("good", &["fsck", "--strict"]);

    server.1.exchanges.clear();
    server.1.cut_at = Some(4);
    assert!(server
        .run(&["clone", "--filter=blob:none", HTTPS, "cut"])
        .is_err());
    let cut = server.0.path.join("cut");
    // The first batch was accepted. Its worker is joined even when the
    // second response contains the entire pack but lacks its final flush.
    assert_eq!(fs::read(cut.join("a8189")).unwrap(), b"first");
    assert_eq!(fs::metadata(cut.join("a8190")).unwrap().len(), 4 << 20);
    assert_eq!(fs::read(cut.join("a8191")).unwrap(), b"first");
    for name in [
        "b0",
        "b1",
        ".git/HEAD",
        ".git/index",
        ".git/refs/heads/main",
        ".git/objects/pack/corgit-incoming.lock",
    ] {
        assert!(!cut.join(name).exists(), "{name}");
    }
}

#[test]
fn historical_blob_reads_are_typed_batched_and_available_offline() {
    let mut server = Server::new();
    server
        .run(&["clone", "--filter=blob:none", HTTPS, "work"])
        .unwrap();
    let middle = server.git("server", &["rev-parse", "HEAD~1:file"]);
    let oldest = server.git("server", &["rev-parse", "HEAD~2:file"]);
    let want = server.git("server", &["show", "HEAD~1:file"]);
    server.1.exchanges.clear();
    server.1.truncate = true;
    assert!(server
        .run_in("work", &["show", "HEAD~1:file"], b"")
        .is_err());
    assert!(server.1.exchanges[0].contains(&format!("want {middle}\n")));
    assert!(!server.1.exchanges[0].contains(&oldest));
    assert!(!server
        .0
        .path
        .join("work/.git/objects/pack/corgit-incoming.lock")
        .exists());
    server.1.truncate = false;
    assert_eq!(
        server
            .run_in("work", &["show", "HEAD~1:file"], b"")
            .unwrap(),
        want
    );
    assert_eq!(
        server
            .run_in("work", &["cat-file", "-p", &middle], b"")
            .unwrap(),
        want
    );
    assert_eq!(server.1.exchanges.len(), 2);
    server
        .run(&["clone", "--filter=blob:none", "--bare", HTTPS, "bare"])
        .unwrap();
    server.1.exchanges.clear();
    let lines = format!("HEAD~1:file\n{oldest}\n{middle}\nHEAD:nope\n");
    let result = server
        .run_in(
            "bare",
            &["cat-file", "--batch-check", "--buffer"],
            lines.as_bytes(),
        )
        .unwrap();
    let old = server.git("source", &["show", "HEAD~2:file"]);
    let len = want.len();
    assert_eq!(
        result,
        format!(
            "{middle} blob {len}\n{oldest} blob {}\n{middle} blob {len}\nHEAD:nope missing\n",
            old.len()
        )
    );
    assert_eq!(server.1.exchanges.len(), 1);
    assert_eq!(server.1.exchanges[0].matches("want ").count(), 2);
    assert_eq!(
        server
            .run_in("bare", &["cat-file", "--batch"], b"HEAD~2:file\n")
            .unwrap(),
        format!("{oldest} blob {}\n{old}\n", old.len())
    );
    assert_eq!(server.1.exchanges.len(), 1);
    server.git("bare", &["fsck", "--strict"]);
}

#[test]
fn switching_to_a_filtered_tree_fetches_once_before_worktree_or_ref_changes() {
    let mut server = Server::new();
    fs::write(server.0.path.join("source/extra"), b"another file").unwrap();
    server.0.git(&["-C", "source", "add", "extra"]);
    server.0.commit("another");
    server.0.git(&[
        "-C",
        "source",
        "push",
        "-q",
        "../server",
        "HEAD:refs/heads/extra",
    ]);
    server
        .run(&["clone", "--filter=blob:none", HTTPS, "work"])
        .unwrap();
    server.1.exchanges.clear();
    let path = server.0.path.join("work");
    let before = fs::read(path.join(".git/index")).unwrap();
    let old = fs::read(path.join("file")).unwrap();
    server.1.truncate = true;
    assert!(server.run_in("work", &["switch", "extra"], b"").is_err());
    assert_eq!(
        server.git("work", &["symbolic-ref", "HEAD"]),
        "refs/heads/main"
    );
    assert_eq!(fs::read(path.join(".git/index")).unwrap(), before);
    assert_eq!(fs::read(path.join("file")).unwrap(), old);
    assert!(!path.join("extra").exists());
    server.1.truncate = false;
    server.run_in("work", &["checkout", "extra"], b"").unwrap();
    assert_eq!(server.1.exchanges.len(), 2);
    assert_eq!(server.1.exchanges[1].matches("want ").count(), 2);
    assert_eq!(fs::read(path.join("extra")).unwrap(), b"another file");
    server.run_in("work", &["switch", "main"], b"").unwrap();
    server.run_in("work", &["switch", "extra"], b"").unwrap();
    assert_eq!(server.1.exchanges.len(), 2);
    assert!(server.git("work", &["status", "--porcelain"]).is_empty());
    server.git("work", &["fsck", "--strict"]);
}

#[test]
fn lazy_reads_do_not_use_authentication_or_follow_non_https_origins() {
    let mut server = Server::new();
    server
        .run(&["clone", "--filter=blob:none", HTTPS, "work"])
        .unwrap();
    server.1.exchanges.clear();
    let path = server.0.path.join("work");
    let args = ["-C", path.to_str().unwrap(), "show", "HEAD^:file"];
    assert!(corgos_git::execute(
        &host::Host,
        &args,
        &mut server,
        true,
        &mut |_| Ok(0),
        &mut |_| Ok(())
    )
    .is_err());
    assert!(server
        .0
        .run_in("work", &["cat-file", "-p", "HEAD^:file"])
        .is_err());
    assert!(server.0.last_request.is_empty());
    for url in [SSH, "../server", "https://user:token@example.invalid/repo"] {
        server
            .0
            .git(&["-C", "work", "config", "remote.origin.url", url]);
        assert!(server.run_in("work", &["show", "HEAD^:file"], b"").is_err());
    }
    assert!(server.1.exchanges.is_empty());
}
