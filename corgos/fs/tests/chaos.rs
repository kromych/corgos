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
    let media = Rc::new(RefCell::new(Media {
        pending: expected.clone(),
        durable: expected.clone(),
        writes_until_failure: None,
        fail_sync: false,
    }));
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
