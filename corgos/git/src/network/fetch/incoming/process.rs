//! On CorgOS the receiver keeps the TLS / SSH state in a forked process.
//! The parent scans the growing file, so neither the wire bytes nor the
//! resulting (potentially very large) object table need to cross IPC.
use super::{pack::stream, Error, Graph, Meter, Oid, Result};
use crate::{PackConsumer, PackReader};
use alloc::boxed::Box;
use core::sync::atomic::Ordering;

struct Cursor<'a> {
    file: Box<dyn PackReader>,
    transfer: &'a dyn PackConsumer,
    at: usize,
    report: &'a mut dyn FnMut(usize),
}

impl stream::Incoming for Cursor<'_> {
    fn next(&mut self, page: &mut [u8]) -> Result<usize> {
        // Never feed a candidate checksum to the object decoder. A short
        // page means EOF and is legal only after the receiver succeeded.
        let after = self.at + 20;
        let (written, done) = self.transfer.available(after + page.len())?;
        let n = written.saturating_sub(after).min(page.len());
        if n < page.len() && !done {
            return Err(Error::Io);
        }
        // Only one process owns the terminal. After a fast receiver has
        // exited keep reporting a long scan, sampled once per MiB.
        if done && self.at.is_multiple_of(1 << 20) && written > after + n {
            (self.report)(self.transfer.scanned().load(Ordering::Relaxed));
        }
        self.file.read_at(self.at as u64, &mut page[..n])?;
        self.at += n;
        Ok(n)
    }

    fn finish(&mut self) -> Result<Oid> {
        // An exact page boundary still needs a verified transport end.
        // Asking for one more byte also detects a trailing payload early.
        let end = self.at + 20;
        let (written, done) = self.transfer.available(end + 1)?;
        if !done || written != end {
            return Err(Error::Invalid("pack"));
        }
        let mut hash = Oid([0; 20]);
        self.file.read_at(self.at as u64, &mut hash.0)?;
        Ok(hash)
    }
}

pub(super) fn scan(
    file: Box<dyn PackReader>,
    transfer: Box<dyn PackConsumer>,
    graph: Graph,
    total: usize,
    progress: &mut Meter<'_>,
) -> Result<(stream::Scanned, usize)> {
    let mut resumed = false;
    let result = {
        let mut input = Cursor {
            file,
            transfer: &*transfer,
            at: 0,
            report: &mut |indexed| {
                if !resumed {
                    progress.resume("Indexing objects");
                    resumed = true;
                }
                progress.count(indexed, total);
            },
        };
        let mut meter = Meter::new(None, "Indexing objects");
        meter.scanned = Some(transfer.scanned());
        stream::scan_pack(&mut input, graph, &mut meter).map(|scan| (scan, input.at + 20))
    };
    // Also cancel and reap the receiver on parser errors before taking
    // back the terminal or allowing the owner to unlink the staging file.
    drop(transfer);
    let phase = if result.is_ok() {
        "Saving pack"
    } else {
        "Stopping transfer"
    };
    if resumed {
        progress.stage(phase);
    } else {
        progress.resume(phase);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pack::stream::Incoming;
    use alloc::{vec, vec::Vec};
    use core::{cell::Cell, sync::atomic::AtomicUsize};

    struct Bytes(Vec<u8>);

    impl PackReader for Bytes {
        fn len(&self) -> u64 {
            self.0.len() as u64
        }
        fn read_at(&mut self, at: u64, buf: &mut [u8]) -> Result<()> {
            buf.copy_from_slice(&self.0[at as usize..at as usize + buf.len()]);
            Ok(())
        }
    }

    struct Transfer {
        size: usize,
        result: Result<()>,
        joined: Cell<bool>,
    }

    impl PackConsumer for Transfer {
        fn available(&self, target: usize) -> Result<(usize, bool)> {
            if !self.joined.get() && target <= self.size {
                return Ok((target, false));
            }
            self.joined.set(true);
            self.result.clone().map(|_| (self.size, true))
        }
        fn scanned(&self) -> &AtomicUsize {
            static COUNT: AtomicUsize = AtomicUsize::new(256);
            &COUNT
        }
    }

    fn cursor<'a>(transfer: &'a Transfer, report: &'a mut dyn FnMut(usize)) -> Cursor<'a> {
        let mut bytes = vec![5; transfer.size - 20];
        bytes.extend_from_slice(&[99; 20]);
        Cursor {
            file: Box::new(Bytes(bytes)),
            transfer,
            at: 0,
            report,
        }
    }

    #[test]
    fn exact_and_partial_pages_wait_for_the_verified_end() {
        for size in [65536 + 20, 65536 + 19] {
            let transfer = Transfer {
                size,
                result: Ok(()),
                joined: Cell::new(false),
            };
            let mut reject = |_| panic!("no backlog");
            let mut input = cursor(&transfer, &mut reject);
            let mut page = vec![0; 65536];
            let n = input.next(&mut page).unwrap();
            assert_eq!(n, size - 20);
            assert!(page[..n].iter().all(|&byte| byte == 5));
            assert_eq!(input.finish(), Ok(Oid([99; 20])));
            assert!(transfer.joined.get());
        }
    }

    #[test]
    fn a_complete_page_cannot_hide_a_late_transport_error_or_extra_byte() {
        let mut transfer = Transfer {
            size: 65536 + 20,
            result: Err(Error::Quota),
            joined: Cell::new(false),
        };
        let mut reject = |_| panic!("receiver still owns the terminal");
        let mut input = cursor(&transfer, &mut reject);
        let mut page = vec![0; 65536];
        assert_eq!(input.next(&mut page), Ok(page.len()));
        assert_eq!(input.finish(), Err(Error::Quota));
        drop(input);
        transfer.size += 1;
        transfer.result = Ok(());
        transfer.joined.set(false);
        let mut input = cursor(&transfer, &mut reject);
        assert_eq!(input.next(&mut page), Ok(page.len()));
        assert_eq!(input.finish(), Err(Error::Invalid("pack")));
    }

    #[test]
    fn the_parent_reports_a_backlog_only_after_the_receiver_exits() {
        let transfer = Transfer {
            size: (1 << 20) + 2 * 65536 + 20,
            result: Ok(()),
            joined: Cell::new(false),
        };
        let reported = Cell::new(None);
        let mut report = |n| reported.set(Some(n));
        let mut input = cursor(&transfer, &mut report);
        let mut page = vec![0; 65536];
        for _ in 0..16 {
            assert_eq!(input.next(&mut page), Ok(page.len()));
        }
        assert_eq!(reported.get(), None);
        transfer.joined.set(true);
        assert_eq!(input.next(&mut page), Ok(page.len()));
        assert_eq!(reported.get(), Some(256));
    }
}
