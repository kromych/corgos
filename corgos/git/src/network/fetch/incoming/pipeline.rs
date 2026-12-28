//! The staging file is the queue. The receiver never waits for CPU work
//! during a download, nor does a slow scanner pin a pack's worth of buffers.
//! Publish a byte count only after the full write has succeeded.
use super::{
    pack::stream::{self, Incoming, Scanned},
    Error, Meter, Oid, Result,
};
use crate::PackReader;
use alloc::{boxed::Box, sync::Arc};
use core::sync::atomic::{AtomicUsize, Ordering};
use std::{
    sync::{
        mpsc::{self, Receiver, RecvTimeoutError, TryRecvError},
        Condvar, Mutex,
    },
    thread::{self, JoinHandle},
    time::Duration,
};

#[derive(Default)]
struct State {
    written: u64,
    finished: bool,
    cancelled: bool,
}

#[derive(Default)]
struct Shared {
    state: Mutex<State>,
    ready: Condvar,
    scanned: AtomicUsize,
}

struct Cursor {
    file: Box<dyn PackReader>,
    at: u64,
    shared: Arc<Shared>,
}

impl Cursor {
    /// The last 20 bytes could still be the trailer. Only release them to
    /// the scanner after enough new data has arrived to rule that out.
    fn available(&self, requested: usize) -> Result<usize> {
        let mut state = self.shared.state.lock().map_err(|_| Error::Io)?;
        loop {
            if state.cancelled {
                return Err(Error::Io);
            }
            let available = state.written.saturating_sub(self.at + 20);
            if state.finished || available >= requested as u64 {
                return Ok(available.min(requested as u64) as usize);
            }
            state = self.shared.ready.wait(state).map_err(|_| Error::Io)?;
        }
    }
}

impl Incoming for Cursor {
    fn next(&mut self, page: &mut [u8]) -> Result<usize> {
        let n = self.available(page.len())?;
        self.file.read_at(self.at, &mut page[..n])?;
        self.at += n as u64;
        Ok(n)
    }

    fn finish(&mut self) -> Result<Oid> {
        if self.available(1)? != 0 {
            return Err(Error::Invalid("pack"));
        }
        let mut hash = Oid([0; 20]);
        self.file.read_at(self.at, &mut hash.0)?;
        Ok(hash)
    }
}

pub(super) struct Job {
    shared: Arc<Shared>,
    total: usize,
    result: Receiver<Result<Scanned>>,
    worker: Option<JoinHandle<()>>,
}

impl Job {
    pub(super) fn start(
        file: Box<dyn PackReader>,
        total: usize,
        plan: stream::Plan,
    ) -> Option<Self> {
        if thread::available_parallelism().ok()?.get() < 2 {
            return None;
        }
        let shared = Arc::new(Shared::default());
        let state = shared.clone();
        let (tx, result) = mpsc::sync_channel(1);
        let worker = thread::Builder::new()
            .spawn(move || {
                let mut input = Cursor {
                    file,
                    at: 0,
                    shared: state.clone(),
                };
                let mut meter = Meter::new(None, "Indexing objects");
                meter.scanned = Some(&state.scanned);
                let _ = tx.send(stream::scan_pack(&mut input, plan, &mut meter));
            })
            .ok()?;
        Some(Self {
            shared,
            total,
            result,
            worker: Some(worker),
        })
    }

    pub(super) fn advance(&self, written: usize) -> Result<()> {
        match self.result.try_recv() {
            Err(TryRecvError::Empty) => (),
            Ok(Err(error)) => return Err(error),
            _ => return Err(Error::Io),
        }
        self.shared.state.lock().map_err(|_| Error::Io)?.written = written as u64;
        self.shared.ready.notify_one();
        Ok(())
    }

    pub(super) fn count(&self) -> (usize, usize) {
        (self.shared.scanned.load(Ordering::Relaxed), self.total)
    }

    pub(super) fn finish(self, written: usize, progress: &mut Meter<'_>) -> Result<Scanned> {
        {
            let mut state = self.shared.state.lock().map_err(|_| Error::Io)?;
            state.written = written as u64;
            state.finished = true;
        }
        self.shared.ready.notify_one();
        progress.stage("Indexing objects");
        loop {
            match self.result.recv_timeout(Duration::from_secs(1)) {
                Ok(result) => return result,
                Err(RecvTimeoutError::Disconnected) => return Err(Error::Io),
                Err(RecvTimeoutError::Timeout) => progress.count(self.count().0, self.total),
            }
        }
    }
}

impl Drop for Job {
    fn drop(&mut self) {
        // Network, disk or protocol failure may leave the scanner parked.
        // Signal before joining, even when the staging file was unlinked.
        self.shared
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .cancelled = true;
        self.shared.ready.notify_one();
        if let Some(handle) = self.worker.take() {
            let _ = handle.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;
    struct Bytes(Vec<u8>);

    impl PackReader for Bytes {
        fn len(&self) -> u64 {
            self.0.len() as u64
        }
        fn read_at(&mut self, off: u64, buf: &mut [u8]) -> Result<()> {
            buf.copy_from_slice(&self.0[off as usize..off as usize + buf.len()]);
            Ok(())
        }
    }

    #[test]
    fn pages_never_include_trailer_even_at_exact_page_boundary() {
        let shared = Arc::new(Shared::default());
        let mut data = alloc::vec![5; 65536];
        data.extend_from_slice(&[99; 20]);
        let mut reader = Cursor {
            file: Box::new(Bytes(data)),
            at: 0,
            shared: shared.clone(),
        };
        let writer = thread::spawn(move || {
            for n in [1, 65536, 65537, 65556] {
                shared.state.lock().unwrap().written = n;
                shared.ready.notify_one();
            }
            shared.state.lock().unwrap().finished = true;
            shared.ready.notify_one();
        });
        let mut buf = alloc::vec![0;65536];
        assert_eq!(reader.next(&mut buf).unwrap(), buf.len());
        assert!(buf.iter().all(|b| *b == 5));
        assert_eq!(reader.finish().unwrap(), Oid([99; 20]));
        writer.join().unwrap();
    }

    #[test]
    fn dropping_an_unfinished_job_interrupts_the_first_read() {
        if let Some(job) = Job::start(
            Box::new(Bytes(Vec::new())),
            1,
            stream::Plan {
                graph: crate::pack::Graph::Complete,
                checkout: false,
            },
        ) {
            drop(job);
        }
    }
}
