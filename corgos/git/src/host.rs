use corgos_git::{
    CheckoutWriter, Entry, Error, Fs, IndexedWriter, PackReader, PackWriter, Progress, Result,
};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, IsTerminal, Read, Write},
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        mpsc::{sync_channel, RecvTimeoutError},
        Arc, OnceLock,
    },
    thread,
    time::{Duration, Instant},
};

#[path = "host_batch.rs"]
mod batch;

pub struct Host;

impl Progress for Host {
    fn now_ms(&self) -> u64 {
        static START: OnceLock<Instant> = OnceLock::new();
        START.get_or_init(Instant::now).elapsed().as_millis() as u64
    }

    fn write_status(&self, bytes: &[u8]) -> bool {
        io::stderr().lock().write_all(bytes).is_ok()
    }

    // curl and ssh can block in a pipe read before there is a single
    // packet to count. Keep terminal I/O off the helper's timeout thread.
    fn start_timer(&self, phase: &'static str) -> Option<Box<dyn FnOnce()>> {
        let (stop, cancel) = sync_channel::<()>(0);
        let worker = thread::Builder::new()
            .spawn(move || {
                let start = Instant::now();
                while let Err(RecvTimeoutError::Timeout) =
                    cancel.recv_timeout(Duration::from_secs(1))
                {
                    let elapsed = start.elapsed().as_secs();
                    if write!(io::stderr().lock(), "\r{phase}  {elapsed}s").is_err() {
                        break;
                    }
                }
            })
            .ok()?;
        Some(Box::new(move || {
            drop(stop);
            let _ = worker.join();
        }))
    }
}

// On macOS sync_all includes a device-wide F_FULLFSYNC. Wait for each
// file's fsync first and request the device flush once after all workers
// have drained. The checkout contract requires a single filesystem.
#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
fn flush_data(file: &File) -> Result<()> {
    use std::os::fd::AsRawFd;
    loop {
        // SAFETY: file owns this descriptor for the duration of fsync.
        // The call takes no pointers and cannot transfer ownership.
        if unsafe { libc::fsync(file.as_raw_fd()) } == 0 {
            return Ok(());
        }
        let e = io::Error::last_os_error();
        if e.kind() != io::ErrorKind::Interrupted {
            return Err(err(e));
        }
    }
}

#[derive(Clone)]
struct Reader {
    file: Arc<File>,
    size: u64,
}

impl PackReader for Reader {
    #[cfg(unix)]
    fn fork(&self) -> Option<Box<dyn PackReader>> {
        // Positional I/O leaves the cursor untouched and needs no extra fd.
        Some(Box::new(self.clone()))
    }

    fn len(&self) -> u64 {
        self.size
    }

    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<()> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::FileExt;
            self.file.read_exact_at(buf, offset).map_err(err)
        }
        #[cfg(not(unix))]
        {
            use std::io::{Seek, SeekFrom};
            let file = Arc::get_mut(&mut self.file).ok_or(Error::Io)?;
            file.seek(SeekFrom::Start(offset)).map_err(err)?;
            file.read_exact(buf).map_err(err)
        }
    }
}

pub fn err(e: io::Error) -> Error {
    match e.kind() {
        io::ErrorKind::NotFound => Error::NotFound,
        io::ErrorKind::AlreadyExists => Error::Exists,
        io::ErrorKind::StorageFull => Error::NoSpace,
        io::ErrorKind::QuotaExceeded => Error::Quota,
        io::ErrorKind::OutOfMemory => Error::OutOfMemory,
        _ => Error::Io,
    }
}

impl Fs for Host {
    fn clone_summary(&self) -> Option<&dyn Progress> {
        Some(self)
    }

    fn clone_progress(&self) -> Option<&dyn Progress> {
        (io::stdout().is_terminal() && io::stderr().is_terminal()).then_some(self)
    }

    fn batch_reader(
        &self,
        repo: &corgos_git::Repository<'_, Self>,
    ) -> Option<Box<dyn corgos_git::BatchReader>> {
        batch::start(repo)
    }
    fn absolute(&self, path: &str) -> Result<Option<String>> {
        std::path::absolute(path)
            .map_err(err)?
            .into_os_string()
            .into_string()
            .map(Some)
            .map_err(|_| Error::Invalid("filename"))
    }
    fn kind(&self, path: &str) -> Result<Option<Entry>> {
        match fs::symlink_metadata(path) {
            Ok(m) if m.is_file() => Ok(Some(Entry::File)),
            Ok(m) if m.is_dir() => Ok(Some(Entry::Directory)),
            Ok(_) => Ok(Some(Entry::Other)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(err(e)),
        }
    }

    fn read(&self, path: &str, limit: usize) -> Result<Vec<u8>> {
        let file = File::open(path).map_err(err)?;
        if file.metadata().map_err(err)?.len() > limit as u64 {
            return Err(Error::TooLarge);
        }
        let mut buf = Vec::new();
        file.take(limit as u64 + 1)
            .read_to_end(&mut buf)
            .map_err(err)?;
        if buf.len() > limit {
            return Err(Error::TooLarge);
        }
        Ok(buf)
    }

    fn list(&self, path: &str) -> Result<Vec<String>> {
        let mut entries = Vec::new();
        for entry in fs::read_dir(path).map_err(err)? {
            if entries.len() == 16_384 {
                return Err(Error::TooLarge);
            }
            entries.push(
                entry
                    .map_err(err)?
                    .file_name()
                    .into_string()
                    .map_err(|_| Error::Invalid("filename"))?,
            );
        }
        Ok(entries)
    }

    fn mkdir(&self, path: &str) -> Result<()> {
        fs::create_dir(path).map_err(err)
    }

    fn reserve(&self, path: &str) -> Result<()> {
        File::create_new(path).map(drop).map_err(err)
    }

    #[cfg(unix)]
    fn symlink(&self, target: &str, path: &str) -> Result<()> {
        std::os::unix::fs::symlink(target, path).map_err(err)
    }

    #[cfg(unix)]
    fn read_link(&self, path: &str) -> Result<String> {
        fs::read_link(path)
            .map_err(err)?
            .into_os_string()
            .into_string()
            .map_err(|_| Error::Invalid("link target"))
    }

    fn open_pack(&self, path: &str) -> Result<Box<dyn PackReader>> {
        if self.kind(path)? != Some(Entry::File) {
            return Err(Error::Invalid("pack file type"));
        }
        let file = File::open(path).map_err(err)?;
        let size = file.metadata().map_err(err)?.len();
        Ok(Box::new(Reader {
            file: Arc::new(file),
            size,
        }))
    }

    #[cfg(unix)]
    fn growing_pack(&self, path: &str) -> Option<Box<dyn PackReader>> {
        self.open_pack(path).ok()
    }

    fn create_pack(
        &self,
        path: &str,
        populate: impl FnOnce(&mut PackWriter<'_>) -> Result<()>,
    ) -> Result<()> {
        let mut file = File::create_new(path).map_err(err)?;
        let result = populate(&mut |data| file.write_all(data).map_err(err))
            .and_then(|_| file.sync_all().map_err(err));
        if result.is_err() {
            drop(file);
            // Preserve the transfer failure if removing the incomplete
            // pack also fails. A later exclusive create still sees the lock.
            let _ = self.remove_file(path);
        }
        result
    }

    fn create(&self, path: &str, data: &[u8], executable: bool) -> Result<()> {
        write_file(path, data, executable, |file| file.sync_all().map_err(err))
    }

    fn checkout_files<T>(
        &self,
        anchor: &str,
        populate: impl FnOnce(&mut CheckoutWriter<'_>) -> Result<T>,
    ) -> Result<T> {
        self.checkout_with_stats(anchor, |create| {
            populate(&mut |path, data, exec| create(path, data, exec).map(drop))
        })
    }

    fn checkout_with_stats<T>(
        &self,
        _anchor: &str,
        populate: impl FnOnce(&mut IndexedWriter<'_>) -> Result<T>,
    ) -> Result<T> {
        // Keep small checkouts synchronous. For larger ones, overlap sync_all
        // with decoding and writing, with at most one queued file per worker.
        const WORKERS: usize = 8;
        thread::scope(|scope| {
            let mut workers = Vec::new();
            let mut count = 0;
            #[cfg(target_os = "macos")]
            let mut barrier = None;
            let mut result = populate(&mut |path, data, exec| {
                count += 1;
                if count <= WORKERS {
                    return write_synced(path, data, exec);
                }
                while workers.len() < WORKERS {
                    let (send, recv) = sync_channel::<File>(1);
                    let handle = thread::Builder::new()
                        .spawn_scoped(scope, move || {
                            for file in recv {
                                #[cfg(target_os = "macos")]
                                flush_data(&file)?;
                                #[cfg(not(target_os = "macos"))]
                                file.sync_all().map_err(err)?;
                            }
                            Ok(())
                        })
                        .map_err(err)?;
                    workers.push((send, handle));
                }
                write_file(path, data, exec, |file| {
                    #[cfg(target_os = "macos")]
                    if barrier.is_none() {
                        barrier = Some(file.try_clone().map_err(err)?);
                    }
                    let stamp = file.metadata().ok().and_then(stat_words);
                    workers[count % WORKERS]
                        .0
                        .send(file)
                        .map_err(|_| Error::Io)?;
                    Ok(stamp)
                })
            });
            // All accepted files are now known to the caller's rollback log.
            // Drain and join every worker even after a write or spawn failure.
            for (send, handle) in workers {
                drop(send);
                if let Err(e) = handle.join().unwrap_or(Err(Error::Io)) {
                    result = Err(e);
                }
            }
            #[cfg(target_os = "macos")]
            if let Some(file) = barrier {
                file.sync_all().map_err(err)?;
            }
            result
        })
    }

    fn checkout_during<'a, T>(
        &self,
        batch: &corgos_git::CheckoutBatch<'a, '_>,
        next: impl FnOnce(&dyn Fn() -> bool) -> Result<T>,
    ) -> Result<(T, corgos_git::CheckoutResult<'a>)> {
        let failed = AtomicBool::new(false);
        let done = AtomicUsize::new(0);
        let notify = self.clone_progress().map(|_| sync_channel(1));
        thread::scope(|scope| {
            let (send, recv) = notify.unzip();
            let signal = &failed;
            let completed = &done;
            let Ok(worker) = thread::Builder::new().spawn_scoped(scope, move || {
                let result = batch.write(self, |count| {
                    if send.is_some() {
                        completed.store(count, Ordering::Relaxed);
                    }
                    Ok(())
                });
                if result.is_err() {
                    signal.store(true, Ordering::Release);
                }
                if let Some(send) = send {
                    let _ = send.send(());
                }
                result
            }) else {
                let written = batch.write_serial(self)?;
                return Ok((next(&|| false)?, written));
            };
            let result = next(&|| failed.load(Ordering::Acquire));
            if let Some(recv) = recv.filter(|_| !worker.is_finished()) {
                batch.with_progress(self, |update| {
                    while let Err(RecvTimeoutError::Timeout) =
                        recv.recv_timeout(Duration::from_secs(1))
                    {
                        update(done.load(Ordering::Relaxed));
                    }
                });
            }
            let written = worker.join().map_err(|_| Error::Io)??;
            Ok((result?, written))
        })
    }

    fn rename(&self, from: &str, to: &str) -> Result<()> {
        fs::rename(from, to).map_err(err)
    }

    #[cfg(unix)]
    fn executable(&self, path: &str) -> Result<bool> {
        use std::os::unix::fs::MetadataExt;
        Ok(fs::symlink_metadata(path).map_err(err)?.mode() & 0o100 != 0)
    }

    #[cfg(unix)]
    fn index_stat(&self, path: &str) -> Result<Option<[u32; 10]>> {
        match fs::symlink_metadata(path) {
            Ok(m) => Ok(stat_words(m)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(err(e)),
        }
    }

    fn unix_seconds(&self) -> Result<u64> {
        use std::time::{SystemTime, UNIX_EPOCH};
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .map_err(|_| Error::Io)
    }

    fn remove_dir(&self, path: &str) -> Result<()> {
        fs::remove_dir(path).map_err(err)
    }

    fn remove_file(&self, path: &str) -> Result<()> {
        fs::remove_file(path).map_err(err)
    }
}

#[cfg(not(unix))]
fn stat_words(_m: fs::Metadata) -> Option<[u32; 10]> {
    None
}

#[cfg(unix)]
fn stat_words(m: fs::Metadata) -> Option<[u32; 10]> {
    use std::os::unix::fs::MetadataExt;
    if !m.is_file() || m.len() > u32::MAX as u64 {
        return None;
    }
    let (Ok(ctime), Ok(mtime)) = (u32::try_from(m.ctime()), u32::try_from(m.mtime())) else {
        return None;
    };
    if m.ctime_nsec() == 0 || m.mtime_nsec() == 0 {
        return None;
    }
    Some([
        ctime,
        m.ctime_nsec() as u32,
        mtime,
        m.mtime_nsec() as u32,
        m.dev() as u32,
        m.ino() as u32,
        if m.mode() & 0o100 != 0 {
            0o100755
        } else {
            0o100644
        },
        m.uid(),
        m.gid(),
        m.len() as u32,
    ])
}

fn write_synced(path: &str, data: &[u8], executable: bool) -> Result<Option<[u32; 10]>> {
    write_file(path, data, executable, |file| {
        let stamp = file.metadata().ok().and_then(stat_words);
        file.sync_all().map_err(err)?;
        Ok(stamp)
    })
}

fn write_file<T>(
    path: &str,
    data: &[u8],
    executable: bool,
    finish: impl FnOnce(File) -> Result<T>,
) -> Result<T> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(if executable { 0o755 } else { 0o644 });
    }
    #[cfg(not(unix))]
    if executable {
        return Err(Error::Unsupported("executable files"));
    }
    let mut file = opts.open(path).map_err(err)?;
    let result = file
        .write_all(data)
        .map_err(err)
        .and_then(|()| finish(file));
    if result.is_err() {
        // No successful callback means this path isn't in the rollback log.
        fs::remove_file(path).map_err(err)?;
    }
    result
}
