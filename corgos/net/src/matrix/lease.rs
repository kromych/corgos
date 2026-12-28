//! Local playback authority. Compare absolute deadlines even when control
//! traffic queued up during a slow handshake. A stopped worker cannot rejoin.

pub const MAX_LEASE_MS: u64 = 15_000;

#[derive(Clone, Copy, Default, Debug, Eq, Hash, PartialEq)]
pub struct Lease {
    owner: u32,
    generation: u64,
    expires: u64,
    stopped: bool,
}

impl Lease {
    pub fn new(owner: u32) -> Self {
        Self {
            owner,
            ..Self::default()
        }
    }
    pub fn owned_by(&self, pid: u32) -> bool {
        pid > 1 && self.owner == pid
    }
    pub fn waiting(&self) -> bool {
        !self.stopped && self.generation == 0
    }
    pub fn active(&self, now: u64) -> bool {
        !self.stopped && self.generation != 0 && self.expires > now
    }
    pub fn stop(&mut self) {
        self.stopped = true;
    }
    pub fn accept(
        &mut self,
        owner: u32,
        generation: u64,
        first: bool,
        expires: u64,
        now: u64,
    ) -> bool {
        if !self.owned_by(owner)
            || generation == 0
            || if first {
                !self.waiting()
            } else {
                !self.active(now) || self.generation != generation
            }
            || expires <= now
            || expires - now > MAX_LEASE_MS
        {
            return false;
        }
        self.generation = generation;
        self.expires = expires;
        true
    }
}
