//! Loader-selected kernel addresses. Each window has a private 16 TiB band.
//! The image lives in the last L0 entry, beyond the recursive slots.
use crate::vm::*;

pub const MAX_IMAGE_SIZE: u64 = 1 << 30;
pub const IMAGE_MIN: u64 = 0xffff_ff80_0000_0000;
const GIB: u64 = 1 << 30;
const STEP: u64 = 2 << 20;
const BAND: u64 = 16 << 40;
const L0: u64 = 512 * GIB;
const RESERVATION: u64 = 1 << 40;

// Keep the link address out of the set of possible run addresses.
pub const fn valid_image_base(base: u64) -> bool {
    base >= IMAGE_MIN && base <= KERNEL_IMAGE_BASE - MAX_IMAGE_SIZE && base.is_multiple_of(STEP)
}

/// No Debug implementation. Never print this structure, even on a failed handoff.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct KernelLayout {
    pub hhdm: u64,
    pub mmio: u64,
    pub percpu: u64,
    pub heap: u64,
    pub kstack: u64,
    pub fb_wc: u64,
    pub image: u64,
}

const fn select(word: u32, count: u64) -> u64 {
    (word as u64 * count) >> 32
}

const fn direct(origin: u64, word: u32) -> u64 {
    origin + (1 + select(word, (BAND - RESERVATION) / GIB)) * GIB
}

const fn valid_direct(origin: u64, base: u64) -> bool {
    base > origin && base <= origin + BAND - RESERVATION && base.is_multiple_of(GIB)
}

// Dynamic mappings must share their L0 branch with every address space,
// including roots cloned before the first mapping. Leave at least 256 GiB
// in the selected branch. The first page is never at the band origin.
const fn sparse(origin: u64, word: u32) -> u64 {
    origin + select(word, (BAND - RESERVATION) / L0) * L0 + (1 + (word as u64 & 0x1ffff)) * STEP
}

const fn valid_sparse(origin: u64, base: u64) -> bool {
    base > origin
        && base <= origin + BAND - RESERVATION
        && base.is_multiple_of(STEP)
        && !base.is_multiple_of(L0)
        && base % L0 <= L0 / 2
}

impl KernelLayout {
    pub fn from_entropy(bytes: [u8; 32]) -> Self {
        let word = |i: usize| u32::from_le_bytes(bytes[i * 4..i * 4 + 4].try_into().unwrap());
        Self::from_words([
            word(0),
            word(1),
            word(2),
            word(3),
            word(4),
            word(5),
            word(6),
        ])
    }

    pub const fn from_words(w: [u32; 7]) -> Self {
        Self {
            hhdm: direct(KERNEL_HHDM_BASE, w[0]),
            mmio: direct(KERNEL_MMIO_BASE, w[1]),
            percpu: sparse(KERNEL_PERCPU_BASE, w[2]),
            heap: sparse(KERNEL_HEAP_BASE, w[3]),
            kstack: sparse(KERNEL_KSTACK_BASE, w[4]),
            fb_wc: sparse(KERNEL_FB_WC_BASE, w[5]),
            image: IMAGE_MIN
                + select(
                    w[6],
                    (KERNEL_IMAGE_BASE - MAX_IMAGE_SIZE - IMAGE_MIN) / STEP + 1,
                ) * STEP,
        }
    }

    pub const fn valid(&self) -> bool {
        valid_direct(KERNEL_HHDM_BASE, self.hhdm)
            && valid_direct(KERNEL_MMIO_BASE, self.mmio)
            && valid_sparse(KERNEL_PERCPU_BASE, self.percpu)
            && valid_sparse(KERNEL_HEAP_BASE, self.heap)
            && valid_sparse(KERNEL_KSTACK_BASE, self.kstack)
            && valid_sparse(KERNEL_FB_WC_BASE, self.fb_wc)
            && valid_image_base(self.image)
    }

    pub const fn boot_stack_base(&self) -> u64 {
        self.percpu + PAGE_SIZE as u64
    }

    pub const fn boot_stack_top(&self) -> u64 {
        self.boot_stack_base() + (BOOT_STACK_PAGES * PAGE_SIZE) as u64
    }

    pub const fn phys_to_hhdm(&self, pa: u64) -> u64 {
        self.hhdm.wrapping_add(pa)
    }

    pub const fn hhdm_to_phys(&self, va: u64) -> u64 {
        va.wrapping_sub(self.hhdm)
    }
}

/// Each possible processor gets its own 1 GiB lane following the BSP stack.
/// Its 64 KiB slot is chosen independently. Leave a page guard on both sides.
pub const CPU_COUNT: usize = 64;
pub const CPU_SLOT: u64 = 64 << 10;
pub const fn cpu_va(layout: &KernelLayout, cpu: usize, random: u64) -> u64 {
    assert!(cpu < CPU_COUNT);
    layout.percpu
        + (1 + cpu as u64) * GIB
        + (random % (GIB / CPU_SLOT)) * CPU_SLOT
        + PAGE_SIZE as u64
}

/// Thread, fault and secondary boot stack IDs are stable logical owners.
/// Placement changes on each allocation. The index and bitmap stay bounded
/// even on a long-lived system with heavy thread churn.
pub const STACK_OWNERS: usize = AP_STACK_SLOT_BASE as usize + CPU_COUNT;
pub const STACK_SLOTS: usize = 4096;
pub struct StackSlots {
    owner: [u16; STACK_OWNERS],
    used: [u64; STACK_SLOTS / 64],
}

impl StackSlots {
    pub const EMPTY: Self = Self {
        owner: [0; STACK_OWNERS],
        used: [0; STACK_SLOTS / 64],
    };

    pub fn offset(&self, owner: u32) -> Option<u64> {
        self.owner
            .get(owner as usize)?
            .checked_sub(1)
            .map(|i| u64::from(i) * KERNEL_KSTACK_STRIDE)
    }

    pub fn reserve(&mut self, owner: u32, random: u64) -> Option<u64> {
        let entry = self.owner.get_mut(owner as usize)?;
        if *entry != 0 {
            return None;
        }
        // At most STACK_OWNERS - 1 other slots can be live.
        for step in 0..STACK_OWNERS {
            let index = (random as usize).wrapping_add(step) % STACK_SLOTS;
            let word = &mut self.used[index / 64];
            let bit = 1 << (index % 64);
            if *word & bit == 0 {
                *word |= bit;
                *entry = (index + 1) as u16;
                return Some(index as u64 * KERNEL_KSTACK_STRIDE);
            }
        }
        None
    }

    pub fn release(&mut self, owner: u32) -> Option<()> {
        let entry = self.owner.get_mut(owner as usize)?;
        let i = entry.checked_sub(1)? as usize;
        self.used[i / 64] &= !(1 << (i % 64));
        *entry = 0;
        Some(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn independent_draws_and_invalid_handoffs() {
        let low = KernelLayout::from_entropy([0; 32]);
        let high = KernelLayout::from_entropy([255; 32]);
        let fields =
            |l: KernelLayout| [l.hhdm, l.mmio, l.percpu, l.heap, l.kstack, l.fb_wc, l.image];
        for i in 0..7 {
            let mut seed = [0; 32];
            seed[i * 4..i * 4 + 4].fill(255);
            let layout = KernelLayout::from_entropy(seed);
            assert!(layout.valid());
            let mut expected = fields(low);
            assert_ne!(expected[i], fields(high)[i]);
            expected[i] = fields(high)[i];
            assert_eq!(fields(layout), expected);
        }
        for invalid in [
            KernelLayout {
                hhdm: KERNEL_HHDM_BASE,
                ..low
            },
            KernelLayout {
                mmio: high.mmio + GIB,
                ..low
            },
            KernelLayout {
                percpu: low.heap,
                ..low
            },
            KernelLayout {
                heap: low.heap + 4096,
                ..low
            },
            KernelLayout {
                kstack: KERNEL_KSTACK_BASE + L0 - STEP,
                ..low
            },
            KernelLayout {
                fb_wc: KERNEL_RECURSIVE_FOREIGN_BASE,
                ..low
            },
            KernelLayout {
                image: KERNEL_IMAGE_BASE,
                ..low
            },
            KernelLayout {
                image: IMAGE_MIN - STEP,
                ..low
            },
            KernelLayout {
                image: high.image + STEP,
                ..low
            },
            KernelLayout {
                image: u64::MAX,
                ..low
            },
        ] {
            assert!(!invalid.valid());
        }
    }

    #[test]
    fn repeated_owner_churn_preserves_live_stacks() {
        let mut pool = StackSlots::EMPTY;
        let mut occupied = [false; STACK_SLOTS];
        let mut random = u64::MAX;
        for turn in 0..32_768 {
            random = random.wrapping_mul(6364136223846793005).wrapping_add(1);
            let owner = ((random >> 32) % STACK_OWNERS as u64) as u32;
            if let Some(offset) = pool.offset(owner) {
                assert_eq!(pool.reserve(owner, random), None);
                let i = (offset / KERNEL_KSTACK_STRIDE) as usize;
                assert!(occupied[i]);
                occupied[i] = false;
                assert_eq!(pool.release(owner), Some(()));
                assert_eq!(pool.release(owner), None);
            } else {
                let draw = if turn % 2 == 0 { u64::MAX } else { random };
                let offset = pool.reserve(owner, draw).unwrap();
                assert_eq!(pool.offset(owner), Some(offset));
                let i = (offset / KERNEL_KSTACK_STRIDE) as usize;
                assert!(!occupied[i]);
                occupied[i] = true;
            }
        }
    }
}
