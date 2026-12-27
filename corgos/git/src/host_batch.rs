//! Independent pack cursors for buffered object reads. The caller owns all
//! stdin/stdout and drains results in request order, including errors.
use super::Host;
use corgos_git::{BatchReader, Error, Object, Oid, Repository, Result};
use std::{
    sync::mpsc::{sync_channel, Receiver, SyncSender},
    thread::{self, JoinHandle},
};

struct Worker {
    requests: SyncSender<Vec<Oid>>,
    replies: Receiver<Vec<Result<Object>>>,
}

#[derive(Default)]
struct Pool {
    workers: Vec<Worker>,
    threads: Vec<JoinHandle<()>>,
}

impl Drop for Pool {
    fn drop(&mut self) {
        // Release both sides before joining, including on output errors.
        self.workers.clear();
        for worker in self.threads.drain(..) {
            let _ = worker.join();
        }
    }
}

fn serve(
    read: impl Fn(Oid) -> Result<Object>,
    requests: Receiver<Vec<Oid>>,
    replies: SyncSender<Vec<Result<Object>>>,
) {
    for ids in requests {
        let mut pending = Vec::new();
        let mut bytes = 0;
        for (n, &id) in ids.iter().enumerate() {
            let object = read(id);
            if let Ok(obj) = &object {
                // A tiny loose result can retain a large inflate allocation.
                bytes += obj.data.capacity();
            }
            pending.push(object);
            // The unbuffered handoff permits one partial MiB per worker
            // plus one object that takes it past the threshold.
            if bytes >= 1024 * 1024 || n + 1 == ids.len() {
                if replies.send(std::mem::take(&mut pending)).is_err() {
                    return;
                }
                bytes = 0;
            }
        }
    }
}

pub(super) fn start(repo: &Repository<'_, Host>) -> Option<Box<dyn BatchReader>> {
    let count = thread::available_parallelism().ok()?.get().min(4);
    if count < 2 {
        return None;
    }
    let mut pool = Pool::default();
    for _ in 0..count {
        let read = repo.batch_worker(&Host)?;
        let (requests, rx) = sync_channel(0);
        let (tx, replies) = sync_channel(0);
        pool.threads.push(
            thread::Builder::new()
                .spawn(move || serve(read, rx, tx))
                .ok()?,
        );
        pool.workers.push(Worker { requests, replies });
    }
    Some(Box::new(pool))
}

impl BatchReader for Pool {
    fn read(
        &mut self,
        ids: &[Oid],
        emit: &mut dyn FnMut(Result<Object>) -> Result<()>,
    ) -> Result<()> {
        // Disconnect every channel on error, even if the caller keeps
        // this reader alive. A later call cannot consume stale replies.
        let workers = std::mem::take(&mut self.workers);
        if workers.is_empty() {
            return Err(Error::Io);
        }
        let split = ids.len().div_ceil(workers.len()).max(1);
        let jobs = workers.iter().zip(ids.chunks(split));
        for (worker, part) in jobs.clone() {
            worker.requests.send(part.to_vec()).map_err(|_| Error::Io)?;
        }
        for (worker, part) in jobs {
            let mut count = 0;
            while count < part.len() {
                let group = worker.replies.recv().map_err(|_| Error::Io)?;
                count += group.len();
                for obj in group {
                    emit(obj)?;
                }
            }
        }
        self.workers = workers;
        Ok(())
    }
}
