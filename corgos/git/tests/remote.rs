//! Smart protocol round trips against the native Git server processes.
//! These tests require no network, no credentials and no global Git setup.
#[path = "../src/host.rs"]
mod host;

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
    exchanges: usize,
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
            exchanges: 0,
        };
        peer.git(&["init", "-qb", "main", "source"]);
        peer.git(&["init", "--bare", "-qb", "main", "server"]);
        peer
    }

    fn cmd(&self) -> Command {
        let mut cmd = Command::new("git");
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
        let mut out = Vec::new();
        let dir = self.path.to_str().unwrap().to_owned();
        let mut argv = vec!["-C", &dir];
        argv.extend(args);
        run(&host::Host, &argv, self, &mut |bytes| {
            out.extend_from_slice(bytes);
            Ok(())
        })
        .unwrap()?;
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
        fs::read(peer.path.join(".git/FETCH_HEAD")).unwrap(),
        previous
    );
    peer.cut = false;
    peer.run(&["clone", HTTPS, "healthy"]).unwrap();
    peer.git(&["-C", "healthy", "fsck", "--strict"]);
}
