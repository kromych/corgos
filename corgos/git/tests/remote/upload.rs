//! Fail before and after the native Git server accepts a spooled upload.
use super::{fs, host, Error, Peer, Result, Transport, HTTPS};
use corgos_git::network::Request;

enum Stop {
    DuringWrite,
    EarlyStatus,
    LostReply,
}

struct Upload {
    peer: Peer,
    stop: Stop,
    attempts: usize,
}

impl Transport for Upload {
    fn advertise(&mut self, url: &str, service: &str) -> Result<Vec<u8>> {
        self.peer.advertise(url, service)
    }

    fn exchange(&mut self, _: &str, _: &str, _: &[u8], _: usize) -> Result<Vec<u8>> {
        panic!("a spooled push must never retry with a buffered POST")
    }

    fn upload(&mut self, url: &str, request: &mut Request<'_>, limit: usize) -> Result<Vec<u8>> {
        self.attempts += 1;
        assert_eq!(limit, 65536);
        let mut buf = [0; 257];
        let total = request.remaining();
        let n = request.read(&mut buf[..1])?;
        assert_eq!(n, 1);
        assert_eq!(request.remaining(), total - 1);
        match self.stop {
            Stop::DuringWrite => return Err(Error::Io),
            Stop::EarlyStatus => return Ok(b"000eunpack ok\n0017ok refs/heads/main\n0000".to_vec()),
            Stop::LostReply => (),
        }
        let mut bytes = buf[..n].to_vec();
        loop {
            let n = request.read(&mut buf)?;
            if n == 0 {
                break;
            }
            bytes.extend_from_slice(&buf[..n]);
        }
        assert_eq!(bytes.len() as u64, total);
        self.peer.exchange(url, "git-receive-pack", &bytes, limit)?;
        Err(Error::Io)
    }
}

#[test]
fn spooled_push_never_replays_or_steals_a_lock() {
    let peer = Peer::new();
    peer.commit("old");
    peer.git(&["-C", "source", "push", "-q", "../server", "main"]);
    let old = peer.git(&["-C", "server", "rev-parse", "HEAD"]);
    let branch = "refs/remotes/origin/main";
    peer.git(&["-C", "source", "remote", "add", "origin", HTTPS]);
    peer.git(&["-C", "source", "update-ref", branch, &old]);
    let path = peer.path.join("source");
    fs::write(path.join("data"), vec![42u8; 1024 * 1024]).unwrap();
    peer.git(&["-C", "source", "add", "data"]);
    peer.commit("new");
    let new = peer.git(&["-C", "source", "rev-parse", "HEAD"]);
    let lock = path.join(".git/objects/pack/corgit-outgoing.lock");
    let mut target = Upload {
        peer,
        stop: Stop::DuringWrite,
        attempts: 0,
    };
    let push = |target: &mut Upload| {
        corgos_git::execute(
            &host::Host,
            &["-C", path.to_str().unwrap(), "push", "origin", "main"],
            target,
            false,
            &mut |_| Ok(0),
            &mut |_| Ok(()),
        )
    };
    fs::write(&lock, b"other writer").unwrap();
    assert_eq!(push(&mut target), Err(Error::Exists));
    assert_eq!(fs::read(&lock).unwrap(), b"other writer");
    assert_eq!(target.attempts, 0);
    fs::remove_file(&lock).unwrap();
    for (i, stop) in [Stop::DuringWrite, Stop::EarlyStatus, Stop::LostReply]
        .into_iter()
        .enumerate()
    {
        target.stop = stop;
        assert!(push(&mut target).is_err());
        assert_eq!(target.attempts, i + 1);
        assert!(!lock.exists());
        assert_eq!(target.peer.git(&["-C", "source", "rev-parse", branch]), old);
        let actual = target.peer.git(&["-C", "server", "rev-parse", "HEAD"]);
        assert_eq!(actual, if i == 2 { &new } else { &old }.as_str());
    }
    // Explicitly checking the advertisement again reconciles tracking
    // without submitting another update to the remote.
    push(&mut target).unwrap();
    assert_eq!(target.attempts, 3);
    assert_eq!(target.peer.git(&["-C", "source", "rev-parse", branch]), new);
    target.peer.git(&["-C", "server", "fsck", "--strict"]);
}
