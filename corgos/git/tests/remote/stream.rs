//! The native Git server creates the real pack. Cross the disk spooling
//! threshold even when the server delta-compresses all other records.
use super::{fs, host, mixed_deltas, run, Error, Peer, Result, HTTPS, SSH};
use corgos_git::{Entry, Fs, PackReader, PackWriter};
use std::path::Path;

fn source() -> Peer {
    let peer = Peer::new();
    let mut x = 1234567u32;
    let data: Vec<u8> = (0..320 * 1024)
        .map(|_| {
            x = x.wrapping_mul(1664525).wrapping_add(1013904223);
            (x >> 24) as u8
        })
        .collect();
    fs::write(peer.path.join("source/large"), data).unwrap();
    peer.git(&["-C", "source", "add", "large"]);
    peer.commit("large");
    peer.git(&["-C", "source", "push", "-q", "../server", "main"]);
    peer
}

#[test]
fn disk_index_handles_forward_and_offset_deltas_and_rejects_incomplete_families() {
    let mut peer = source();
    peer.rewrite = Some(|data| mixed_deltas(data, true));
    assert_eq!(
        peer.run(&["clone", "--bare", HTTPS, "missing"]),
        Err(Error::Invalid("pack delta"))
    );
    assert!(!peer.path.join("missing/HEAD").exists());
    assert_eq!(
        fs::read_dir(peer.path.join("missing/objects/pack"))
            .unwrap()
            .count(),
        0
    );
    peer.rewrite = Some(|data| mixed_deltas(data, false));
    peer.run(&["clone", HTTPS, "copy"]).unwrap();
    let dir = peer.path.join("copy/.git/objects/pack");
    let pack = fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| p.extension().unwrap() == "pack")
        .unwrap();
    assert!(pack.metadata().unwrap().len() > 256 * 1024);
    peer.git(&["index-pack", "--verify", pack.to_str().unwrap()]);
    peer.git(&["-C", "copy", "fsck", "--strict"]);
    // A second URL has no negotiated base and can send the identical pair.
    peer.run_in("copy", &["fetch", SSH, "main"]).unwrap();
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 2);
    assert_eq!(
        peer.git(&["-C", "copy", "rev-parse", "FETCH_HEAD"]),
        peer.git(&["-C", "server", "rev-parse", "HEAD"])
    );
}

#[test]
fn interrupted_upload_and_malformed_pack_leave_the_fetch_marker_and_locks_alone() {
    let mut peer = source();
    peer.git(&["init", "-qb", "main", "client"]);
    let git = peer.path.join("client/.git");
    let dir = git.join("objects/pack");
    let lock = dir.join("corgit-incoming.lock");
    let marker = git.join("FETCH_HEAD");
    fs::write(&marker, b"old\n").unwrap();
    fs::write(&lock, b"owner").unwrap();
    let args = ["fetch", HTTPS, "main"];
    assert_eq!(peer.run_in("client", &args), Err(Error::Exists));
    assert_eq!(fs::read(&lock).unwrap(), b"owner");
    fs::remove_file(lock).unwrap();
    peer.cut = true;
    assert!(peer.run_in("client", &args).is_err());
    peer.cut = false;
    for rewrite in [
        (|r: &mut Vec<u8>| *r.last_mut().unwrap() ^= 1) as fn(&mut Vec<u8>),
        |r| r[16..20].copy_from_slice(&u32::MAX.to_be_bytes()),
        |r| {
            r.truncate(r.len() - 20);
            r.push(1);
            r.extend(corgos_sha1::sha1(&r[8..]));
        },
        |r| r[4] = b'!',
    ] {
        peer.rewrite = Some(rewrite);
        assert!(peer.run_in("client", &args).is_err());
        assert_eq!(fs::read(&marker).unwrap(), b"old\n");
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 0);
    }
}

struct RenameFault;

impl Fs for RenameFault {
    fn kind(&self, path: &str) -> Result<Option<Entry>> {
        host::Host.kind(path)
    }
    fn read(&self, path: &str, limit: usize) -> Result<Vec<u8>> {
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
    fn remove_file(&self, path: &str) -> Result<()> {
        host::Host.remove_file(path)
    }
    fn open_pack(&self, path: &str) -> Result<Box<dyn PackReader>> {
        host::Host.open_pack(path)
    }
    fn create_pack(
        &self,
        path: &str,
        populate: impl FnOnce(&mut PackWriter<'_>) -> Result<()>,
    ) -> Result<()> {
        host::Host.create_pack(path, populate)
    }
    fn rename(&self, from: &str, to: &str) -> Result<()> {
        if to.ends_with(".idx") {
            let other = Path::new(to).with_file_name("corgit-incoming.lock");
            host::Host.create(other.to_str().unwrap(), b"other", false)?;
            return Err(Error::NoSpace);
        }
        host::Host.rename(from, to)
    }
}

#[test]
fn lost_index_rename_rolls_back_only_this_pack() {
    let mut peer = source();
    let repo = peer.path.join("failed");
    let result = run(
        &RenameFault,
        &["clone", "--bare", HTTPS, repo.to_str().unwrap()],
        &mut peer,
        &mut |_| Ok(()),
    )
    .unwrap();
    assert_eq!(result, Err(Error::NoSpace));
    assert!(!repo.join("HEAD").exists());
    let dir = repo.join("objects/pack");
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
    assert_eq!(
        fs::read(dir.join("corgit-incoming.lock")).unwrap(),
        b"other"
    );
}
