//! The native Git server creates the real pack. Cross the disk spooling
//! threshold even when the server delta-compresses all other records.
use super::{fs, host, mixed_deltas, run, Error, Peer, Result, HTTPS, SSH};
use corgos_git::{network::Transport, Entry, Fs, PackReader, PackWriter, Progress};
use std::{
    cell::{Cell, RefCell},
    path::Path,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc,
    },
};

fn source() -> Peer {
    source_with_bytes(320 * 1024)
}

pub(super) fn source_with_bytes(size: usize) -> Peer {
    let peer = Peer::new();
    let mut x = 1234567u32;
    let data: Vec<u8> = (0..size)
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
fn receive_and_checkout_cross_page_and_batch_boundaries() {
    let mut peer = source_with_bytes(1300 * 1024);
    let root = peer.path.join("source");
    let parent = peer.git(&["-C", "source", "rev-parse", "HEAD"]);
    let dir = root.join("nested");
    fs::create_dir(&dir).unwrap();
    for i in 0..530 {
        fs::write(dir.join(format!("item-{i:03}")), format!("file {i}\n")).unwrap();
    }
    #[cfg(unix)]
    std::os::unix::fs::symlink("item-001", dir.join("item-256-link")).unwrap();
    peer.git(&["-C", "source", "add", "nested"]);
    peer.git(&[
        "-C",
        "source",
        "update-index",
        "--add",
        "--cacheinfo",
        &format!("160000,{parent},nested/item-300-submodule"),
    ]);
    peer.commit("many files");
    peer.git(&["-C", "source", "push", "-q", "../server", "main"]);

    // A complete scan must still wait for, and check, the final trailer.
    peer.cut = true;
    assert!(peer.run(&["clone", HTTPS, "short"]).is_err());
    let git = peer.path.join("short/.git");
    assert!(!git.join("HEAD").exists());
    assert_eq!(fs::read_dir(git.join("objects/pack")).unwrap().count(), 0);

    peer.cut = false;
    peer.run(&["clone", HTTPS, "work"]).unwrap();
    assert!(peer.path.join("work/nested/item-300-submodule").is_dir());
    assert_eq!(
        peer.git(&["-C", "source", "ls-files", "--stage"]),
        peer.git(&["-C", "work", "ls-files", "--stage"])
    );
    assert!(peer
        .git(&["-C", "work", "status", "--porcelain"])
        .is_empty());
    peer.git(&["-C", "work", "fsck", "--strict"]);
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

#[derive(Default)]
pub(super) struct StreamFs {
    pub(super) probe: Option<Arc<ReadProbe>>,
    fail_rename: bool,
    ms: Cell<u64>,
    pub(super) progress: RefCell<Vec<u8>>,
}

#[derive(Default)]
pub(super) struct ReadProbe {
    pub(super) checkout: AtomicBool,
    pub(super) bytes: AtomicUsize,
}

struct Counted(Box<dyn PackReader>, Arc<ReadProbe>);

impl PackReader for Counted {
    fn len(&self) -> u64 {
        self.0.len()
    }
    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<()> {
        self.0.read_at(offset, buf)?;
        if self.1.checkout.load(Ordering::Relaxed) {
            self.1.bytes.fetch_add(buf.len(), Ordering::Relaxed);
        }
        Ok(())
    }
}

impl Progress for StreamFs {
    fn now_ms(&self) -> u64 {
        self.ms.set(self.ms.get() + 1000);
        self.ms.get()
    }

    fn write_status(&self, bytes: &[u8]) -> bool {
        if let Some(probe) = &self.probe {
            if String::from_utf8_lossy(bytes).contains("Checking out files") {
                probe.checkout.store(true, Ordering::Relaxed);
            }
        }
        self.progress.borrow_mut().extend_from_slice(bytes);
        true
    }
}

impl Fs for StreamFs {
    fn clone_progress(&self) -> Option<&dyn Progress> {
        Some(self)
    }
    fn unix_seconds(&self) -> Result<u64> {
        Ok(1_700_000_000)
    }
    fn kind(&self, path: &str) -> Result<Option<Entry>> {
        host::Host.kind(path)
    }
    fn read(&self, path: &str, limit: usize) -> Result<Vec<u8>> {
        if self.probe.is_some() && path.ends_with(".pack") {
            return Err(Error::TooLarge); // Force the file-backed reader.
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
    fn symlink(&self, target: &str, path: &str) -> Result<()> {
        host::Host.symlink(target, path)
    }
    fn checkout_files<T>(
        &self,
        anchor: &str,
        populate: impl FnOnce(&mut corgos_git::CheckoutWriter<'_>) -> Result<T>,
    ) -> Result<T> {
        host::Host.checkout_files(anchor, populate)
    }
    fn remove_file(&self, path: &str) -> Result<()> {
        host::Host.remove_file(path)
    }
    fn open_pack(&self, path: &str) -> Result<Box<dyn PackReader>> {
        if let Some(probe) = &self.probe {
            if path.ends_with(".pack") {
                return Ok(Box::new(Counted(
                    host::Host.open_pack(path)?,
                    probe.clone(),
                )));
            }
        }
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
        if self.fail_rename && to.ends_with(".idx") {
            let other = Path::new(to).with_file_name("corgit-incoming.lock");
            assert!(other.with_file_name("corgit-install.lock").exists());
            host::Host.create(other.to_str().unwrap(), b"other", false)?;
            return Err(Error::NoSpace);
        }
        host::Host.rename(from, to)
    }
}

#[test]
fn streamed_clone_reports_phases_separately_from_command_output() {
    let mut peer = source();
    let fs = StreamFs::default();
    let mut out = Vec::new();
    let path = peer.path.to_str().unwrap().to_owned();
    run(
        &fs,
        &["-C", &path, "clone", HTTPS, "copy"],
        &mut peer,
        &mut |chunk| {
            out.extend_from_slice(chunk);
            Ok(())
        },
    )
    .unwrap()
    .unwrap();
    assert_eq!(
        String::from_utf8(out).unwrap(),
        format!("Cloned into {path}/copy\n")
    );
    let updates = String::from_utf8(fs.progress.into_inner()).unwrap();
    assert!(updates.starts_with("Cloning repo...\n\rDiscovering remote refs..."));
    let mut rest = updates.as_str();
    for phase in [
        "Waiting for pack",
        "Receiving pack",
        "Saving pack",
        "Indexing objects",
        "Resolving objects",
        "Verifying object graph",
        "Writing index",
        "Reading checkout tree",
        "Checking out files",
        "Writing refs",
    ] {
        rest = rest
            .split_once(phase)
            .unwrap_or_else(|| panic!("missing {phase} in {rest:?}"))
            .1;
    }
    assert!(!updates.contains(HTTPS) && !updates.contains(&path));
    let root = peer.path.join("copy");
    let pack = fs::read_dir(root.join(".git/objects/pack"))
        .unwrap()
        .map(|item| item.unwrap().path())
        .find(|p| p.extension().unwrap() == "pack")
        .unwrap();
    let kib = |n: u64| format!("{}.{} KiB", n / 1024, n % 1024 * 10 / 1024);
    let network = kib(fs::metadata(pack).unwrap().len());
    let checkout = kib(fs::metadata(root.join("large")).unwrap().len()
        + fs::metadata(root.join("file")).unwrap().len());
    let line = updates.lines().last().unwrap();
    assert_eq!(updates.matches("Clone stats: ").count(), 1);
    assert!(
        line.contains(&format!("{network} network (packs)")),
        "{line}"
    );
    assert!(
        line.contains(&format!("written ({checkout} checked out), 2 files")),
        "{line}"
    );
}

#[test]
fn lost_index_rename_rolls_back_only_this_pack() {
    let mut peer = source();
    let repo = peer.path.join("failed");
    let result = run(
        &StreamFs {
            fail_rename: true,
            ..Default::default()
        },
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

struct Fragments(Peer);
impl Transport for Fragments {
    fn advertise(&mut self, url: &str, service: &str) -> Result<Vec<u8>> {
        self.0.advertise(url, service)
    }
    fn exchange(&mut self, _: &str, _: &str, _: &[u8], _: usize) -> Result<Vec<u8>> {
        panic!("fetch must stream")
    }
    fn exchange_stream(
        &mut self,
        url: &str,
        service: &str,
        request: &[u8],
        limit: usize,
        write: &mut PackWriter<'_>,
    ) -> Result<()> {
        let bytes = self.0.exchange(url, service, request, limit)?;
        assert!(bytes.starts_with(b"0031ACK "));
        assert!(bytes.len() > 4 * 1024 * 1024);
        // Split every byte of the v0 negotiation and pack header, then
        // cross page and write-buffer boundaries with an odd chunk size.
        for byte in &bytes[..64] {
            write(core::slice::from_ref(byte))?;
        }
        for chunk in bytes[64..].chunks(4093) {
            write(chunk)?;
        }
        Ok(())
    }
}

#[test]
fn streamed_ack_preserves_tracking_on_busy_install_then_reopens_during_pull() {
    let mut peer = source();
    peer.run(&["clone", HTTPS, "copy"]).unwrap();
    let base = peer.git(&["-C", "copy", "rev-parse", "origin/main"]);
    let mut seed = 1234u32;
    let data: Vec<_> = (0..(5 << 20))
        .map(|_| {
            seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
            (seed >> 24) as u8
        })
        .collect();
    fs::write(peer.path.join("source/big"), &data).unwrap();
    peer.git(&["-C", "source", "add", "big"]);
    peer.commit("second");
    peer.git(&["-C", "source", "push", "-q", "../server", "main"]);
    let mut transport = Fragments(peer);
    let root = transport.0.path.join("copy");
    let dir = root.join(".git/objects/pack");
    let lock = dir.join("corgit-install.lock");
    fs::write(&lock, b"other owner").unwrap();
    let pull = |transport: &mut Fragments| {
        corgos_git::execute(
            &host::Host,
            &["-C", root.to_str().unwrap(), "pull"],
            transport,
            false,
            &mut |_| Ok(0),
            &mut |_| Ok(()),
        )
    };
    assert_eq!(pull(&mut transport), Err(Error::Exists));
    assert_eq!(fs::read(&lock).unwrap(), b"other owner");
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 3);
    assert!(!root.join(".git/FETCH_HEAD").exists());
    assert_eq!(
        transport.0.git(&["-C", "copy", "rev-parse", "origin/main"]),
        base
    );
    fs::remove_file(lock).unwrap();
    pull(&mut transport).unwrap();
    assert_eq!(fs::read(root.join("big")).unwrap(), data);
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 4);
    transport.0.git(&["-C", "copy", "fsck", "--strict"]);
}
