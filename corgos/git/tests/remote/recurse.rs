//! Two independent upload-pack servers. Check both discovery and the pack
//! request so that even a rejected submodule cannot contact another origin.
use super::{fs, host, Peer, Result, Transport, SSH};

const HTTPS: &str = "https://server/owner/repo.git";

struct Pair {
    parent: Peer,
    child: Peer,
    source: &'static str,
    allowed: Option<&'static str>,
    anonymous: bool,
}

impl Pair {
    fn new(url: Option<&str>) -> Self {
        let child = Peer::new();
        child.commit("pinned");
        let pin = child.git(&["-C", "source", "rev-parse", "HEAD"]);
        child.commit("new tip");
        child.git(&["-C", "source", "push", "-q", "../server", "main"]);

        // Use a real checkout source for the local refusal test. An absent
        // repository could give the expected error even if access were allowed.
        let local = child.path.join("server");
        let url = url.unwrap_or_else(|| local.to_str().unwrap());
        let parent = Peer::new();
        fs::write(
            parent.path.join("source/.gitmodules"),
            format!("[submodule \"library\"]\npath = libs/dep\nurl = {url}\n"),
        )
        .unwrap();
        parent.git(&["-C", "source", "add", ".gitmodules"]);
        parent.git(&[
            "-C",
            "source",
            "update-index",
            "--add",
            "--cacheinfo",
            &format!("160000,{pin},libs/dep"),
        ]);
        parent.commit("superproject");
        parent.git(&["-C", "source", "push", "-q", "../server", "main"]);
        Self {
            parent,
            child,
            source: HTTPS,
            allowed: None,
            anonymous: true,
        }
    }

    fn route(&mut self, url: &str) -> &mut Peer {
        if url == self.source {
            return &mut self.parent;
        }
        assert_eq!(Some(url), self.allowed, "unexpected submodule request");
        &mut self.child
    }

    fn checkout(&mut self, auth: bool) -> Result<()> {
        let dir = self.parent.path.clone();
        corgos_git::execute(
            &host::Host,
            &[
                "-C",
                dir.to_str().unwrap(),
                "clone",
                "--recurse",
                self.source,
                "work",
            ],
            self,
            auth,
            &mut |_| Ok(0),
            &mut |_| Ok(()),
        )
    }
}

impl Transport for Pair {
    fn anonymous_https(&self) -> bool {
        self.anonymous
    }

    fn advertise(&mut self, url: &str, service: &str) -> Result<Vec<u8>> {
        self.route(url).advertise(url, service)
    }

    fn exchange(&mut self, url: &str, service: &str, req: &[u8], limit: usize) -> Result<Vec<u8>> {
        self.route(url).exchange(url, service, req, limit)
    }
}

#[test]
fn sibling_uses_the_parent_authority_and_the_gitlink_commit() {
    for (source, sibling) in [
        (HTTPS, "https://server/owner/child"),
        (SSH, "git@server:owner/child"),
    ] {
        let mut pair = Pair::new(Some("../child"));
        pair.source = source;
        pair.allowed = Some(sibling);
        pair.anonymous = source == HTTPS;
        pair.checkout(false).unwrap();
        assert_eq!(pair.child.exchanges, 1);
        let sub = "work/libs/dep";
        assert_eq!(
            pair.parent.git(&["-C", sub, "rev-parse", "HEAD"]),
            pair.child.git(&["-C", "server", "rev-parse", "HEAD^"])
        );
        assert_eq!(
            pair.parent
                .git(&["-C", sub, "rev-parse", "--abbrev-ref", "HEAD"]),
            "HEAD"
        );
        assert_eq!(
            pair.parent.git(&["-C", sub, "show", ":file"]),
            pair.child.git(&["-C", "server", "show", "HEAD^:file"])
        );
        assert_eq!(
            pair.parent.git(&["-C", "work", "status", "--porcelain"]),
            ""
        );
        pair.parent.git(&["-C", sub, "fsck", "--strict"]);
    }
}

#[test]
fn remote_gitlinks_cannot_select_a_local_source_or_another_authority() {
    for url in [
        None,
        Some("https://other/child"),
        Some("https://server:8443/child"),
    ] {
        let mut pair = Pair::new(url);
        assert!(pair.checkout(false).is_err(), "{url:?}");
        assert_eq!(pair.parent.exchanges, 1);
    }
}

#[test]
fn a_credentialed_transport_never_receives_a_submodule_request() {
    for auth in [false, true] {
        let mut pair = Pair::new(Some("../child"));
        pair.anonymous = false;
        assert!(pair.checkout(auth).is_err());
        assert_eq!(pair.child.exchanges, 0);
    }
}
