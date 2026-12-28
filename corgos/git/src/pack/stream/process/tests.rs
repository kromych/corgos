use super::*;
use crate::pack::stream::{index, Reader, Scanned, MIN_RECORDS, MISSING};
use crate::{Error, Progress};
use alloc::string::String;
use core::cell::RefCell;
use corgos_sha1::sha1;
use miniz_oxide::deflate::compress_to_vec_zlib;

#[derive(Clone, Copy)]
enum Mode {
    Serial,
    Reverse,
    Truncate,
    LoseFrame,
    DuplicatePosition,
    FallbackAfterWork,
}

struct File {
    bytes: Vec<u8>,
    mode: Mode,
}

impl PackReader for File {
    fn len(&self) -> u64 {
        self.bytes.len() as u64
    }

    fn read_at(&mut self, at: u64, dst: &mut [u8]) -> Result<()> {
        let at = at as usize;
        dst.copy_from_slice(&self.bytes[at..at + dst.len()]);
        Ok(())
    }

    // Exercise the actual process protocol without an OS fork. Deliver the
    // frames out of order, as when a second worker finishes its group first.
    fn resolve_deltas(&mut self, job: &mut dyn DeltaJob, budget: u64) -> Result<bool> {
        if matches!(self.mode, Mode::Serial) {
            return Ok(false);
        }
        let mut frames = Vec::new();
        job.work(
            self,
            &AtomicUsize::new(0),
            &AtomicU64::new(budget),
            &mut |frame| {
                assert!(!frame.is_empty() && frame.len() <= FRAME);
                frames.push(frame.to_vec());
                Ok(())
            },
        )?;
        assert!(frames.len() >= 2);
        match self.mode {
            Mode::Truncate => {
                frames[0].pop();
            }
            Mode::LoseFrame => {
                frames.remove(0);
            }
            Mode::DuplicatePosition => {
                // Keep both IDs intact, but give the second definition
                // the first definition's node position.
                assert_ne!(frames[0][0] & DEFINITION, 0);
                assert_ne!(frames[0][29] & DEFINITION, 0);
                frames[0].copy_within(21..25, 29 + 21);
            }
            _ => (),
        }
        for frame in frames.iter().rev() {
            job.accept(frame)?;
        }
        Ok(!matches!(self.mode, Mode::FallbackAfterWork))
    }
}

#[derive(Default)]
struct Terminal(RefCell<String>);

impl Progress for Terminal {
    fn now_ms(&self) -> u64 {
        0
    }
    fn write_status(&self, bytes: &[u8]) -> bool {
        self.0
            .borrow_mut()
            .push_str(core::str::from_utf8(bytes).unwrap());
        true
    }
}

fn pair(pack: &mut Vec<u8>, kind: u8, a: &[u8], b: &[u8]) -> u64 {
    let start = pack.len();
    let header = |pack: &mut Vec<u8>, kind: u8, n: usize| {
        if n < 16 {
            pack.push(kind << 4 | n as u8);
        } else {
            pack.extend([0x80 | kind << 4 | (n as u8 & 15), (n >> 4) as u8]);
        }
    };
    header(pack, kind, a.len());
    pack.extend(compress_to_vec_zlib(a, 1));
    let mut delta = alloc::vec![a.len() as u8, b.len() as u8, b.len() as u8];
    delta.extend_from_slice(b);
    let distance = pack.len() - start;
    assert!(distance < 128 && a.len() < 128 && b.len() < 128);
    header(pack, 6, delta.len());
    pack.push(distance as u8);
    pack.extend(compress_to_vec_zlib(&delta, 1));
    (a.len() + delta.len() + b.len()) as u64
}

// Repeated links are eligible for worker-local deduplication. The bad
// variant gives a repeated blob ID a different type on the last delta.
fn pack(bad: bool) -> (File, u64) {
    let mut bytes = b"PACK\0\0\0\x02".to_vec();
    bytes.extend_from_slice(&(MIN_RECORDS as u32).to_be_bytes());
    let mut work = 0;
    let blob = |n: u32| Object {
        kind: Kind::Blob,
        data: n.to_le_bytes().to_vec(),
    };
    let common = blob(0).id().unwrap();
    let tree = |item: &Object, wrong: bool| {
        let mut data = b"100644 a\0".to_vec();
        data.extend(item.id().unwrap().0);
        data.extend_from_slice(if wrong { b"40000 b\0" } else { b"100644 b\0" });
        data.extend(common.0);
        data
    };
    for i in 0..MIN_RECORDS / 4 {
        let a = blob(2 * i as u32);
        let b = blob(2 * i as u32 + 1);
        work += pair(&mut bytes, 3, &a.data, &b.data);
        work += pair(
            &mut bytes,
            2,
            &tree(&a, false),
            &tree(&b, bad && i + 1 == MIN_RECORDS / 4),
        );
    }
    bytes.extend(sha1(&bytes));
    (
        File {
            bytes,
            mode: Mode::Serial,
        },
        work,
    )
}

fn run(file: &mut File, mode: Mode, budget: u64) -> Result<Vec<u8>> {
    let terminal = Terminal::default();
    let mut progress = Meter::new(Some(&terminal), "test");
    file.mode = mode;
    let plan = crate::pack::stream::Plan {
        graph: Graph::Complete,
        checkout: true,
    };
    let mut scan = Scanned::read(Reader::File(file), plan.clone(), &mut progress)?;
    scan.remaining = budget;
    let (hash, table) = index(
        file,
        &[],
        plan,
        &mut progress,
        |missing| {
            assert!(missing.is_empty());
            Ok(())
        },
        Some(scan),
    )?;
    assert_eq!(
        terminal.0.borrow().contains("Resolving deltas in parallel"),
        !matches!(mode, Mode::Serial)
    );
    let mut index = Vec::new();
    table.write(hash, &mut |bytes| {
        index.extend_from_slice(bytes);
        Ok(())
    })?;
    Ok(index)
}

#[test]
fn reordered_process_frames_match_serial_with_one_decode_budget() {
    let (mut file, cost) = pack(false);
    let expected = run(&mut file, Mode::Serial, cost).unwrap();
    assert_eq!(run(&mut file, Mode::Reverse, cost).unwrap(), expected);
    assert_eq!(
        run(&mut file, Mode::Reverse, cost - 1),
        Err(Error::TooLarge)
    );
}

#[test]
fn missing_or_incomplete_worker_results_never_publish_or_replay() {
    let (mut file, cost) = pack(false);
    for mode in [
        Mode::Truncate,
        Mode::LoseFrame,
        Mode::DuplicatePosition,
        Mode::FallbackAfterWork,
    ] {
        assert_eq!(run(&mut file, mode, cost), Err(DELTA));
    }
}

#[test]
fn repeated_links_still_check_the_target_type() {
    let (mut file, cost) = pack(true);
    assert_eq!(run(&mut file, Mode::Serial, cost), Err(MISSING));
    assert_eq!(run(&mut file, Mode::Reverse, cost), Err(MISSING));
}
