//! One boot-seeded stream, shared across CPUs and never cloned by fork.

use chacha20::{
    rand_core::{Rng, SeedableRng},
    ChaCha20Rng,
};
use spin::Mutex;

static RNG: Mutex<Option<ChaCha20Rng>> = Mutex::new(None);

pub fn init(seed: [u8; 32]) {
    assert!(seed != [0; 32], "Missing boot entropy");
    *RNG.lock() = Some(ChaCha20Rng::from_seed(seed));
}

pub fn fill(out: &mut [u8]) {
    RNG.lock().as_mut().expect("RNG not seeded").fill_bytes(out);
}

pub fn word() -> u64 {
    let mut buf = [0; 8];
    fill(&mut buf);
    u64::from_le_bytes(buf)
}
