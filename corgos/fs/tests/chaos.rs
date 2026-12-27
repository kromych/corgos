//! Repeatable partial write, eviction and barrier failures on a memory disk.
use corgos_abi::posix::{EIO, ENOSPC};
use corgos_fs::{BlockDevice, CachedBlockDev, BLOCK_SIZE};
use std::cell::RefCell;
use std::rc::Rc;

const BLOCKS: usize = 64;
struct Media {
    pending: Vec<[u8; BLOCK_SIZE]>,
    durable: Vec<[u8; BLOCK_SIZE]>,
    writes_until_failure: Option<usize>,
    fail_sync: bool,
    borrow_pages: bool,
}

fn new_media(borrow_pages: bool) -> Rc<RefCell<Media>> {
    Rc::new(RefCell::new(Media {
        pending: vec![[0; BLOCK_SIZE]; BLOCKS],
        durable: vec![[0; BLOCK_SIZE]; BLOCKS],
        writes_until_failure: None,
        fail_sync: false,
        borrow_pages,
    }))
}

struct Disk(Rc<RefCell<Media>>);
impl BlockDevice for Disk {
    fn block_count(&self) -> u64 {
        BLOCKS as u64
    }

    fn read_block(&self, block: u32, buf: &mut [u8; BLOCK_SIZE]) -> Result<(), i32> {
        *buf = self.0.borrow().pending[block as usize];
        Ok(())
    }

    fn write_block(&mut self, block: u32, data: &[u8; BLOCK_SIZE]) -> Result<(), i32> {
        let mut m = self.0.borrow_mut();
        if let Some(left) = m.writes_until_failure {
            if left == 0 {
                m.writes_until_failure = None;
                return Err(-ENOSPC);
            }
            m.writes_until_failure = Some(left - 1);
        }
        m.pending[block as usize] = *data;
        Ok(())
    }

    fn write_cached_runs(
        &mut self,
        runs: &[(u32, usize)],
        pages: &[&[u8; BLOCK_SIZE]],
    ) -> Option<Result<(), i32>> {
        if !self.0.borrow().borrow_pages {
            return None;
        }
        let mut pages = pages.iter();
        for &(first, count) in runs {
            for i in 0..count {
                if let Err(e) = self.write_block(first + i as u32, pages.next().unwrap()) {
                    return Some(Err(e));
                }
            }
        }
        assert!(pages.next().is_none());
        Some(Ok(()))
    }

    fn flush(&mut self) -> Result<(), i32> {
        let mut m = self.0.borrow_mut();
        if std::mem::take(&mut m.fail_sync) {
            return Err(-EIO);
        }
        m.durable = m.pending.clone();
        Ok(())
    }
}

#[test]
fn chaos_cache_preserves_dirty_data_across_eviction_and_failed_barriers() {
    let seed: u64 = std::env::var("CORGOS_CHAOS_SEED")
        .map(|s| s.parse().expect("decimal CORGOS_CHAOS_SEED"))
        .unwrap_or(731);
    let mut state = seed;
    let mut draw = || {
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
        (state >> 32) as usize
    };
    let mut expected = vec![[0; BLOCK_SIZE]; BLOCKS];
    let media = new_media(false);
    let mut cache = CachedBlockDev::new(Disk(media.clone()), 16);
    for step in 1..=256 {
        media.borrow_mut().writes_until_failure = Some(draw() % 8);
        for _ in 0..24 {
            let b = draw() % BLOCKS;
            let data = [draw() as u8; BLOCK_SIZE];
            if let Err(e) = cache.write_block(b as u32, &data) {
                assert_eq!(e, -ENOSPC, "seed={seed} step={step}");
                cache.write_block(b as u32, &data).unwrap();
            }
            expected[b] = data;
        }
        media.borrow_mut().fail_sync = true;
        if cache.flush_all() == Err(-ENOSPC) {
            assert!(cache.has_dirty(), "seed={seed} step={step}");
            assert_eq!(cache.flush_all(), Err(-EIO));
        }
        assert!(!media.borrow().fail_sync);
        assert!(cache.needs_device_flush(), "seed={seed} step={step}");
        cache.flush_all().unwrap();
        assert!(!cache.needs_device_flush());
        assert_eq!(cache.dirty_count(), 0);
        assert!(
            media.borrow().durable == expected,
            "seed={seed} step={step}"
        );
    }
}

#[test]
fn retry_every_partial_batch_with_eviction_and_rewrites() {
    // Twenty disjoint pairs straddle the 16-run submission limit. Budget
    // 39 pages so one page is still queued even in the last failing batch.
    for borrowed in [false, true] {
        for cut in 0..39 {
            let media = new_media(borrowed);
            let mut cache = CachedBlockDev::new(Disk(media.clone()), 40);
            let mut expected = vec![[0; BLOCK_SIZE]; BLOCKS];
            let pairs = (0..20).map(|i| [3 * i, 3 * i + 1]);
            // Reverse the pairs so the first eviction victim belongs to the
            // tail even when the first submission has already succeeded.
            for pair in pairs.clone().rev() {
                for b in pair {
                    expected[b] = [b as u8 + 1; BLOCK_SIZE];
                }
                cache
                    .write_blocks(pair[0] as u32, &expected[pair[0]..=pair[1]])
                    .unwrap();
            }
            media.borrow_mut().writes_until_failure = Some(cut);
            assert_eq!(cache.flush_dirty_up_to(39), Err(-ENOSPC));
            let dirty = if cut < 32 { 40 } else { 8 };
            assert_eq!(cache.dirty_count(), dirty);
            for (i, b) in pairs.flatten().enumerate() {
                let value = if i < cut { b as u8 + 1 } else { 0 };
                assert!(
                    media.borrow().pending[b] == [value; BLOCK_SIZE],
                    "cut={cut} b={b}"
                );
            }

            // The device takes page 57 but rejects 58. The failed eviction
            // must not admit 63 or discard the dirty victim.
            media.borrow_mut().writes_until_failure = Some(1);
            assert_eq!(cache.write_block(63, &[99; BLOCK_SIZE]), Err(-ENOSPC));
            assert_eq!(cache.dirty_count(), dirty);
            assert!(media.borrow().pending[57] == expected[57]);
            assert!(media.borrow().pending[58] == [0; BLOCK_SIZE]);
            let mut page = [0; BLOCK_SIZE];
            for b in [57, 58, 63] {
                cache.read_for_scan(b, &mut page).unwrap();
                assert!(page == expected[b as usize], "cut={cut} b={b}");
            }
            // Rewrite both the victim and a page from the first batch.
            for b in [57, 0, 63] {
                expected[b] = [100 + b as u8; BLOCK_SIZE];
                cache.write_block(b as u32, &expected[b]).unwrap();
            }
            let before = cache.dirty_count();
            assert_eq!(cache.flush_dirty_up_to(3), Ok(3));
            assert_eq!(cache.dirty_count(), before - 3);
            cache.writeback().unwrap();
            assert_eq!(cache.dirty_count(), 0);
            assert!(
                media.borrow().pending == expected,
                "borrowed={borrowed} cut={cut}"
            );
            media.borrow_mut().fail_sync = true;
            assert_eq!(cache.flush(), Err(-EIO));
            assert!(cache.needs_device_flush());
            assert!(media.borrow().durable.iter().flatten().all(|&b| b == 0));

            // A barrier retry must include writes made after its failure.
            expected[57] = [200; BLOCK_SIZE];
            cache.write_block(57, &expected[57]).unwrap();
            cache.flush().unwrap();
            assert!(!cache.needs_device_flush());
            assert!(
                media.borrow().durable == expected,
                "borrowed={borrowed} cut={cut}"
            );
        }
    }
}
