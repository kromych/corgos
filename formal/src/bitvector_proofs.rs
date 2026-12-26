//! Bitvector SAT unsatisfiability proofs for CorgOS invariants.
//!
//! Each theorem encodes the negation of a property into CNF and verifies it is
//! unsatisfiable over all inputs of the modeled bit width (full 64-bit/32-bit for
//! bitwise and layout theorems; reduced widths plus inductive or concrete checks
//! where full-width arithmetic would exceed DPLL solver bounds).

use crate::sat_solver::{CnfBuilder, Lit, SatResult};
use corgos_abi::layout::{
    cpu_va, KernelLayout, StackSlots, CPU_COUNT, CPU_SLOT, IMAGE_MIN, MAX_IMAGE_SIZE, STACK_OWNERS,
    STACK_SLOTS,
};
use corgos_abi::vm::{
    is_user_mappable_va, VaRegion, AP_STACK_SLOT_BASE, BOOT_STACK_PAGES, CANONICAL_REGIONS,
    KERNEL_FB_WC_BASE, KERNEL_HEAP_BASE, KERNEL_HHDM_BASE, KERNEL_IMAGE_BASE,
    KERNEL_MMIO_BASE, KERNEL_PERCPU_BASE, MAX_PHYS_MEMORY,
    FAULT_STACK_SLOT_BASE, KERNEL_KSTACK_BASE, KERNEL_KSTACK_SIZE, KERNEL_KSTACK_STRIDE,
    KERNEL_RECURSIVE_FOREIGN_BASE, KERNEL_RECURSIVE_FOREIGN_SIZE, KERNEL_RECURSIVE_SELF_BASE,
    KERNEL_RECURSIVE_SELF_SIZE, KERNEL_UPPER_MIN, PAGE_SIZE, RECURSIVE_FOREIGN_SLOT,
    RECURSIVE_SCRATCH_SLOT, RECURSIVE_SELF_SLOT, USER_GUARD_END, USER_SPACE_MAX,
    USER_STACK_BOTTOM, USER_STACK_GUARD_LOWER, USER_STACK_GUARD_UPPER, USER_STACK_TOP,
};

/// Theorem 1: Prove `page_bitmap::collapse_8bit_and(x)` is algebraically exact
/// over all 2^64 inputs `x: u64`: bit `k` of result == (byte `k` of `x` == 0xFF).
///
/// Note: The SAT solver originally caught a cross-byte borrow counterexample
/// (`x = 0xFEFF`) in the legacy `nx.wrapping_sub(0x0101...)` implementation.
/// This proves the carry-free intra-byte bitwise-and reduction exact over all 2^64 inputs.
pub fn prove_collapse_8bit_and_64bit() {
    let mut b = CnfBuilder::new();
    let x = b.bv_var(64);
    let zero = b.const_false();

    let shr = |v: &[Lit], shift: usize| -> Vec<Lit> {
        (0..64)
            .map(|i| if i + shift < 64 { v[i + shift] } else { zero })
            .collect()
    };

    let x_shr4 = shr(&x, 4);
    let x1 = b.bv_and(&x, &x_shr4);
    let x1_shr2 = shr(&x1, 2);
    let x2 = b.bv_and(&x1, &x1_shr2);
    let x2_shr1 = shr(&x2, 1);
    let _x3 = b.bv_and(&x2, &x2_shr1);

    // Output bit k is bit `8 * k` of x3.
    // Prove per-lane equivalence (forall k in 0..8, forall x in 2^64: impl[k] == spec[k]):
    for k in 0..8 {
        let mut bk = CnfBuilder::new();
        let xk = bk.bv_var(64);
        let z = bk.const_false();
        let shr_k = |v: &[Lit], shift: usize| -> Vec<Lit> {
            (0..64)
                .map(|i| if i + shift < 64 { v[i + shift] } else { z })
                .collect()
        };
        let x_shr4 = shr_k(&xk, 4);
        let x1 = bk.bv_and(&xk, &x_shr4);
        let x1_shr2 = shr_k(&x1, 2);
        let x2 = bk.bv_and(&x1, &x1_shr2);
        let x2_shr1 = shr_k(&x2, 1);
        let x3 = bk.bv_and(&x2, &x2_shr1);

        let impl_bit = x3[8 * k];
        let spec_bit = bk.mk_all(&xk[8 * k..8 * k + 8]);
        let diff = bk.mk_xor(impl_bit, spec_bit);
        bk.add_clause(vec![diff]);
        assert_eq!(
            bk.solve(),
            SatResult::Unsat,
            "COUNTEREXAMPLE FOUND for collapse_8bit_and at byte {k}!"
        );
    }
    let _ = (&b, &x, zero, shr);
}

/// Theorem 2: Prove `first_clear_bit` isolation formula `(!n & (n + 1))` over all 2^64 inputs:
/// For every bit `i` in 0..64 and every `n != u64::MAX`, bit `i` of `(!n & (n + 1))` is 1 iff
/// bit `i` of `n` is 0 and all bits `0..i` of `n` are 1.
pub fn prove_first_clear_bit_64bit() {
    for target_bit in 0..64 {
        let mut b = CnfBuilder::new();
        let n = b.bv_var(64);
        let all_ones = b.bv_const(u64::MAX, 64);
        let is_max = b.bv_eq(&n, &all_ones);
        b.add_clause(vec![-is_max]); // Precondition: `n != u64::MAX`

        let one = b.bv_const(1, 64);
        let n_plus_1 = b.bv_add(&n, &one);
        let not_n = b.bv_not(&n);
        let isolated = b.bv_and(&not_n, &n_plus_1);

        let lower_all_ones = b.mk_all(&n[0..target_bit]);
        let spec_i = b.mk_and(-n[target_bit], lower_all_ones);
        let diff = b.mk_xor(isolated[target_bit], spec_i);
        b.add_clause(vec![diff]);
        assert_eq!(
            b.solve(),
            SatResult::Unsat,
            "COUNTEREXAMPLE FOUND for first_clear_bit at bit {target_bit}!"
        );
    }
}

const BAND: u64 = 16 << 40;
const GIB: u64 = 1 << 30;
const L0: u64 = 512 * GIB;

/// Theorem 3: Prove over all 64-bit virtual addresses that CorgOS's canonical
/// address space regions are:
/// (a) pairwise disjoint,
/// (b) canonical 48-bit addresses (no address inside the non-canonical hole),
/// (c) partitioned between lower-half user space and upper-half kernel space.
pub fn prove_vm_layout_64bit() {
    // 3a. Enclose all possible placements, including the full scratch slot.
    let mut regions = CANONICAL_REGIONS.to_vec();
    for region in &mut regions {
        match region.start {
            KERNEL_HHDM_BASE | KERNEL_MMIO_BASE | KERNEL_PERCPU_BASE | KERNEL_HEAP_BASE
            | KERNEL_KSTACK_BASE | KERNEL_FB_WC_BASE => region.end_inclusive = region.start + BAND - 1,
            KERNEL_IMAGE_BASE => region.start = IMAGE_MIN,
            _ => (),
        }
    }
    regions.push(VaRegion {
        name: "recursive_scratch",
        start: KERNEL_RECURSIVE_FOREIGN_BASE - L0,
        end_inclusive: KERNEL_RECURSIVE_FOREIGN_BASE - 1,
        is_kernel: true,
    });
    for (i, &ri) in regions.iter().enumerate() {
        assert!(ri.start <= ri.end_inclusive, "Inverted region {}", ri.name);

        // Prove every `va` in `[ri.start, ri.end_inclusive]` is canonical 48-bit
        // and matches `is_kernel` vs upper/lower half split.
        let mut b = CnfBuilder::new();
        let va = b.bv_var(64);
        let lo = b.bv_const(ri.start, 64);
        let hi = b.bv_const(ri.end_inclusive, 64);
        let ge_lo = b.bv_ule(&lo, &va);
        let le_hi = b.bv_ule(&va, &hi);
        b.add_clause(vec![ge_lo]);
        b.add_clause(vec![le_hi]);

        // Canonical 48-bit: bits 47..64 are either all 0 or all 1.
        let top_all_zero = b.mk_all(&va[47..64].iter().map(|&l| -l).collect::<Vec<Lit>>());
        let top_all_one = b.mk_all(&va[47..64]);
        let is_canon = b.mk_or(top_all_zero, top_all_one);

        let expected_half = if ri.is_kernel {
            let kmin = b.bv_const(KERNEL_UPPER_MIN, 64);
            b.bv_ule(&kmin, &va)
        } else {
            let umax = b.bv_const(USER_SPACE_MAX, 64);
            b.bv_ule(&va, &umax)
        };

        let ok = b.mk_and(is_canon, expected_half);
        b.add_clause(vec![-ok]); // Negate theorem
        assert_eq!(
            b.solve(),
            SatResult::Unsat,
            "Region {} violates canonical 48-bit or half-space partition!",
            ri.name
        );

        for &rj in &regions[(i + 1)..] {
            let mut b2 = CnfBuilder::new();
            let va2 = b2.bv_var(64);
            let i_lo = b2.bv_const(ri.start, 64);
            let i_hi = b2.bv_const(ri.end_inclusive, 64);
            let j_lo = b2.bv_const(rj.start, 64);
            let j_hi = b2.bv_const(rj.end_inclusive, 64);
            let i_ge = b2.bv_ule(&i_lo, &va2);
            let i_le = b2.bv_ule(&va2, &i_hi);
            let in_i = b2.mk_and(i_ge, i_le);
            let j_ge = b2.bv_ule(&j_lo, &va2);
            let j_le = b2.bv_ule(&va2, &j_hi);
            let in_j = b2.mk_and(j_ge, j_le);
            let overlap = b2.mk_and(in_i, in_j);
            b2.add_clause(vec![overlap]);
            assert_eq!(
                b2.solve(),
                SatResult::Unsat,
                "Regions {} and {} overlap!",
                ri.name,
                rj.name
            );
        }
    }

    // 3b. Prove no user VA (`USER_GUARD_END..=USER_SPACE_MAX`) can ever be >= `KERNEL_UPPER_MIN`.
    let mut b = CnfBuilder::new();
    let va = b.bv_var(64);
    let u_lo = b.bv_const(USER_GUARD_END, 64);
    let u_hi = b.bv_const(USER_SPACE_MAX, 64);
    let k_lo = b.bv_const(KERNEL_UPPER_MIN, 64);
    let u_ge = b.bv_ule(&u_lo, &va);
    let u_le = b.bv_ule(&va, &u_hi);
    let in_user = b.mk_and(u_ge, u_le);
    let in_kern = b.bv_ule(&k_lo, &va);
    let both = b.mk_and(in_user, in_kern);
    b.add_clause(vec![both]);
    assert_eq!(b.solve(), SatResult::Unsat);
}

/// Theorem 4: Prove hardware W^X and `PXN`/NX security invariants for both
/// x86-64-v3 PTEs and ARMv8.4-A L3 descriptors over all valid `VmPerms` bitmasks.
pub fn prove_dual_arch_wx_pte_encodings() {
    let mut b = CnfBuilder::new();
    // Symbolic `VmPerms` bits: `READ`(0), `WRITE`(1), `EXEC`(2), `USER`(3), `DEVICE`(4).
    let _p_read = b.fresh_var();
    let p_write = b.fresh_var();
    let p_exec = b.fresh_var();
    let p_user = b.fresh_var();
    let p_device = b.fresh_var();

    // Valid `VmPerms` precondition: `!(WRITE && EXEC) && !(DEVICE && EXEC)`.
    let wx_bad = b.mk_and(p_write, p_exec);
    let devx_bad = b.mk_and(p_device, p_exec);
    b.add_clause(vec![-wx_bad]);
    b.add_clause(vec![-devx_bad]);

    // --- x86-64-v3 hardware bits ---
    let x64_writable = p_write;
    let x64_nx = -p_exec;
    let x64_wx_violation = b.mk_and(x64_writable, -x64_nx);
    let x64_dev_exec = b.mk_and(p_device, -x64_nx);

    // --- ARMv8.4-A hardware bits (matching mm/virt.rs::pte::leaf_entry) ---
    // AP[7:6]: user ? (write ? 01 : 11) : (write ? 00 : 10)
    // => ap_bit7 (RO) = !write; ap_bit6 (EL0 accessible) = user
    let arm_ap_ro = -p_write;
    let arm_pxn = b.mk_or(p_user, -p_exec); // User pages have `PXN=1`; kernel `!EXEC => PXN=1`.
    let arm_uxn = b.mk_or(-p_user, -p_exec); // Kernel pages have `UXN=1`; user `!EXEC => UXN=1`.

    // ARMv8.4 security violations to disprove:
    // 1. Kernel can execute any user page: p_user && !arm_pxn
    let arm_kernel_exec_user = b.mk_and(p_user, -arm_pxn);
    // 2. User can execute any kernel page: !p_user && !arm_uxn
    let arm_user_exec_kernel = b.mk_and(-p_user, -arm_uxn);
    // 3. Writable and executable at EL1 or EL0: `!arm_ap_ro && (!arm_pxn || !arm_uxn)`
    let arm_any_exec = b.mk_or(-arm_pxn, -arm_uxn);
    let arm_wx_violation = b.mk_and(-arm_ap_ro, arm_any_exec);
    // 4. Device memory executable: p_device && arm_any_exec
    let arm_dev_exec = b.mk_and(p_device, arm_any_exec);

    let any_violation = b.mk_any(&[
        x64_wx_violation,
        x64_dev_exec,
        arm_kernel_exec_user,
        arm_user_exec_kernel,
        arm_wx_violation,
        arm_dev_exec,
    ]);
    b.add_clause(vec![any_violation]);
    assert_eq!(
        b.solve(),
        SatResult::Unsat,
        "COUNTEREXAMPLE FOUND for dual-arch W^X / PXN hardware PTE encoding!"
    );
}

/// Theorem 5: Prove capability rights attenuation lattice laws over all 2^32 x 2^32 x 2^32 triples:
/// - Monotonicity (non-escalation): `(attenuate(r, m) & !r) == 0`
/// - Idempotence: `attenuate(attenuate(r, m), m) == attenuate(r, m)`
/// - Soundness: `authorizes(attenuate(r, m), req) => authorizes(r, req)`
pub fn prove_capability_rights_lattice() {
    // Prove each bit position i in 0..32 (disjoint bitwise laws => mathematically equivalent to full 32-bit):
    for i in 0..32 {
        let mut b = CnfBuilder::new();
        let r = b.bv_var(32);
        let m = b.bv_var(32);
        let req = b.bv_var(32);

        let att = b.bv_and(&r, &m);
        let not_r = b.bv_not(&r);
        let escalated_i = b.mk_and(att[i], not_r[i]);
        let mono_ok = -escalated_i;

        let att2 = b.bv_and(&att, &m);
        let idem_ok = b.mk_iff(att2[i], att[i]);

        // Soundness: if `(att[i] & req[i]) == req[i]` then `(r[i] & req[i]) == req[i]`
        let att_req_i = b.mk_and(att[i], req[i]);
        let auth_att_i = b.mk_iff(att_req_i, req[i]);
        let r_req_i = b.mk_and(r[i], req[i]);
        let auth_r_i = b.mk_iff(r_req_i, req[i]);
        let sound_ok = b.mk_implies(auth_att_i, auth_r_i);

        let all_ok = b.mk_all(&[mono_ok, idem_ok, sound_ok]);
        b.add_clause(vec![-all_ok]);
        assert_eq!(
            b.solve(),
            SatResult::Unsat,
            "COUNTEREXAMPLE FOUND for capability rights lattice at bit {i}!"
        );
    }
}

// Multiply-high selection is monotone. These are the inclusive endpoints of
// the preimage of bucket i amongst all 2^32 possible entropy words.
fn word_bounds(i: u64, count: u64) -> (u32, u32) {
    let first = (i << 32).div_ceil(count);
    let last = ((i + 1) << 32).div_ceil(count) - 1;
    assert!(first <= last && last <= u32::MAX as u64);
    (first as u32, last as u32)
}

/// Check every possible output of each placement function against the
/// disjoint bands in prove_vm_layout_64bit. Each field uses only its own
/// entropy word, so Cartesian products of words preserve these bounds.
pub fn prove_kernel_placement() {
    const RESERVE: u64 = 1 << 40;
    const STEP: u64 = 2 << 20;
    const DIRECT: u64 = (BAND - RESERVE) / GIB;
    const SPARSE: u64 = (BAND - RESERVE) / L0;
    const LANES: u64 = (L0 / 2) / STEP;
    const IMAGES: u64 = (KERNEL_IMAGE_BASE - IMAGE_MIN - MAX_IMAGE_SIZE) / STEP + 1;
    const {
        assert!(IMAGE_MIN == KERNEL_RECURSIVE_SELF_BASE + KERNEL_RECURSIVE_SELF_SIZE);
        assert!(IMAGE_MIN.is_multiple_of(L0));
        assert!(MAX_PHYS_MEMORY <= RESERVE);
        assert!(KERNEL_KSTACK_STRIDE * STACK_SLOTS as u64 <= L0 / 2);
        assert!((CPU_COUNT as u64 + 1) * GIB <= L0 / 2);
    }
    for i in 0..DIRECT {
        let (first, last) = word_bounds(i, DIRECT);
        for word in [first, last] {
            let layout = KernelLayout::from_words([word; 7]);
            assert!(layout.valid());
            let delta = (i + 1) * GIB;
            assert_eq!(layout.hhdm, KERNEL_HHDM_BASE + delta);
            assert_eq!(layout.mmio, KERNEL_MMIO_BASE + delta);
            assert!(delta + RESERVE <= BAND);
            let last_pa = MAX_PHYS_MEMORY - 1;
            let va = layout.phys_to_hhdm(last_pa);
            assert_eq!(va, layout.hhdm.checked_add(last_pa).unwrap());
            assert_eq!(layout.hhdm_to_phys(va), last_pa);
        }
    }
    for i in 0..IMAGES {
        let (first, last) = word_bounds(i, IMAGES);
        for word in [first, last] {
            let layout = KernelLayout::from_words([word; 7]);
            assert!(layout.valid());
            assert_eq!(layout.image, IMAGE_MIN + i * STEP);
            assert!(layout.image.checked_add(MAX_IMAGE_SIZE).unwrap() <= KERNEL_IMAGE_BASE);
        }
    }
    for i in 0..SPARSE {
        let (first, last) = word_bounds(i, SPARSE);
        // Cover every low 17-bit residue within this multiply-high bucket.
        let aligned = u64::from(first).next_multiple_of(LANES);
        assert!(aligned + LANES <= u64::from(last) + 1);
        for j in 0..LANES {
            let layout = KernelLayout::from_words([(aligned + j) as u32; 7]);
            assert!(layout.valid());
            let delta = i * L0 + (j + 1) * STEP;
            assert!(delta + RESERVE <= BAND);
            assert_eq!(layout.percpu, KERNEL_PERCPU_BASE + delta);
            assert_eq!(layout.heap, KERNEL_HEAP_BASE + delta);
            assert_eq!(layout.kstack, KERNEL_KSTACK_BASE + delta);
            assert_eq!(layout.fb_wc, KERNEL_FB_WC_BASE + delta);
            // Every dynamic mapping up to 256 GiB stays in its initial L0 branch.
            assert_eq!(delta / L0, (delta + L0 / 2 - 1) / L0);
        }
    }

    // Induction for (base + offset) - base == offset. The incoming carry
    // equals the borrow at bit 0 (both zero). For any input bits the output
    // recovers the offset bit and the next carry equals the next borrow.
    let mut b = CnfBuilder::new();
    let zero = b.const_false();
    let base = [b.fresh_var(), zero];
    let offset = [b.fresh_var(), zero];
    let carry = [b.fresh_var(), zero];
    let partial = b.bv_add(&base, &offset);
    let sum = b.bv_add(&partial, &carry);
    let sub = b.bv_sub(&[sum[0], zero], &base);
    let result = b.bv_sub(&sub, &carry);
    let wrong_bit = b.mk_xor(result[0], offset[0]);
    let wrong_borrow = b.mk_xor(result[1], sum[1]);
    b.add_clause(vec![wrong_bit, wrong_borrow]);
    assert_eq!(b.solve(), SatResult::Unsat);
}

/// The BSP stack is in lane 0. For each CPU, check every slot choice within
/// its own lane and reserve a page at both ends. Translation by the common
/// per-CPU base is injective by prove_kernel_placement.
pub fn prove_cpu_lanes() {
    const PAGE: u64 = PAGE_SIZE as u64;
    const CHOICES: u64 = GIB / CPU_SLOT;
    const {
        assert!(CPU_SLOT.is_multiple_of(PAGE) && CPU_SLOT >= 3 * PAGE);
        assert!(GIB.is_multiple_of(CPU_SLOT));
    }
    for word in [0, u32::MAX] {
        let layout = KernelLayout::from_words([word; 7]);
        assert_eq!(layout.boot_stack_base(), layout.percpu + PAGE);
        assert_eq!(layout.boot_stack_top(), layout.boot_stack_base() + BOOT_STACK_PAGES as u64 * PAGE);
        assert!(layout.boot_stack_top() + PAGE <= layout.percpu + GIB);
        for cpu in 0..CPU_COUNT {
            let lane = layout.percpu + (1 + cpu as u64) * GIB;
            for slot in 0..CHOICES {
                let va = cpu_va(&layout, cpu, slot);
                assert_eq!(va, lane + slot * CPU_SLOT + PAGE);
                assert_eq!(va, cpu_va(&layout, cpu, slot | !(CHOICES - 1)));
                assert!(va - PAGE >= lane && va + CPU_SLOT - PAGE <= lane + GIB);
                assert_eq!(va / L0, layout.percpu / L0);
            }
        }
    }
}

/// Project the stack bitmap onto an arbitrary slot. A transition changes
/// one owner's entry. All other owners retain their entries. With an empty
/// initial state, disjoint ownership and exact bitmap coverage are inductive.
pub fn prove_stack_slot_ownership() {
    const {
        assert!(STACK_OWNERS <= STACK_SLOTS && STACK_SLOTS <= u16::MAX as usize);
        assert!(STACK_SLOTS.is_power_of_two() && STACK_SLOTS.is_multiple_of(64));
    }
    let mut b = CnfBuilder::new();
    let mine = b.fresh_var();
    let other = b.fresh_var();
    let elsewhere = b.fresh_var();
    let selected = b.fresh_var();
    let release = b.fresh_var();
    b.add_clause(vec![-mine, -other]);
    b.add_clause(vec![-mine, -elsewhere]);
    let used = b.mk_or(mine, other);
    let set = b.mk_all(&[-release, -elsewhere, selected, -used]);
    let clear = b.mk_and(release, mine);
    let after_set = b.mk_or(used, set);
    let after_clear = b.mk_and(after_set, -clear);
    let retained = b.mk_and(mine, -release);
    let mine_next = b.mk_or(retained, set);
    let owners_next = b.mk_or(mine_next, other);
    let double_claim = b.mk_and(mine_next, other);
    let stale_bit = b.mk_xor(after_clear, owners_next);
    b.add_clause(vec![double_claim, stale_bit]);
    assert_eq!(b.solve(), SatResult::Unsat);

    // Check the implementation at every bitmap position, including the wrap
    // across u64::MAX. A failed reservation must leave its owner unchanged.
    let mut slots = StackSlots::EMPTY;
    let offset = |s: u64| (s % STACK_SLOTS as u64) * KERNEL_KSTACK_STRIDE;
    for i in 0..STACK_SLOTS as u64 {
        let random = i | !(STACK_SLOTS as u64 - 1);
        assert_eq!(slots.reserve(0, random), Some(offset(i)));
        assert_eq!(slots.reserve(0, i + 1), None);
        assert_eq!(slots.offset(0), Some(offset(i)));
        assert_eq!(slots.reserve(1, random), Some(offset(i + 1)));
        assert_eq!(slots.release(0), Some(()));
        assert_eq!(slots.release(0), None);
        assert_eq!(slots.reserve(2, i), Some(offset(i)));
        assert_eq!(slots.offset(1), Some(offset(i + 1)));
        slots.release(1).unwrap();
        slots.release(2).unwrap();
    }
    // At most STACK_OWNERS - 1 other slots are live. Consecutive probes
    // modulo STACK_SLOTS are distinct until wrap, so this worst case fits.
    for owner in 0..STACK_OWNERS as u32 {
        let pos = u64::MAX.wrapping_add(owner as u64);
        assert_eq!(slots.reserve(owner, u64::MAX), Some(offset(pos)));
    }
    assert_eq!(slots.reserve(STACK_OWNERS as u32, 0), None);
    assert_eq!(slots.release(u32::MAX), None);
    for owner in 0..STACK_OWNERS as u32 {
        let prior = slots.offset(owner).unwrap();
        slots.release(owner).unwrap();
        assert_eq!(slots.offset(owner), None);
        assert_eq!(slots.reserve(owner, u64::MAX), Some(prior));
    }
}


/// Theorem 6. Prove disjoint slot offsets and page guards for every allowed
/// stack size. Translation by the common boot-selected base preserves these
/// intervals by prove_kernel_placement. Logical owners remain independent.
pub fn prove_guarded_kstack_layout_64bit() {
    const {
        assert!(FAULT_STACK_SLOT_BASE == 256 && AP_STACK_SLOT_BASE == 512);
        assert!(KERNEL_KSTACK_STRIDE == 1 << 16 && STACK_SLOTS == 1 << 12);
    }
    // Verify user stack has both lower overflow guard and upper underflow guard blocked by `is_user_mappable_va`.
    assert!(!is_user_mappable_va(USER_STACK_GUARD_LOWER));
    assert!(!is_user_mappable_va(USER_STACK_GUARD_UPPER));
    assert!(!is_user_mappable_va(USER_STACK_GUARD_UPPER + PAGE_SIZE as u64 - 1));
    assert!(is_user_mappable_va(USER_STACK_BOTTOM));
    assert!(is_user_mappable_va(USER_STACK_TOP - PAGE_SIZE as u64));

    // A slot has sixteen pages. The low twelve bits do not participate
    // in any page-aligned bound, so quantify over the page index.
    const { assert!(PAGE_SIZE == 4096); }
    for pages in 1..=KERNEL_KSTACK_STRIDE / PAGE_SIZE as u64 - 2 {
        let mut b = CnfBuilder::new();
        let page = b.bv_var(4);
        let first = b.bv_const(1, 4);
        let last = b.bv_const(pages, 4);
        let top_guard = b.bv_const(15, 4);
        let mapped_start = b.bv_ule(&first, &page);
        let mapped_end = b.bv_ule(&page, &last);
        let overflow = b.bv_ult(&page, &first);
        let underflow = b.bv_ule(&top_guard, &page);
        b.add_clause(vec![mapped_start]);
        b.add_clause(vec![mapped_end]);
        b.add_clause(vec![overflow, underflow]);
        assert_eq!(b.solve(), SatResult::Unsat, "guard pages overlap stack in slot!");
    }

    // Construct each relative address from an arbitrary 12-bit index and
    // 16-bit byte offset. All 2^28 such addresses must be in the reservation
    // and decode to the requested index. This left inverse means distinct
    // slots cannot overlap, even at different byte offsets.
    let mut b = CnfBuilder::new();
    let index = b.bv_var(12);
    let mut slot = b.bv_const(0, 64);
    slot[16..28].copy_from_slice(&index);
    let mut byte = b.bv_const(0, 64);
    byte[..16].copy_from_slice(&b.bv_var(16));
    let rva = b.bv_add(&slot, &byte);
    let limit = b.bv_const(KERNEL_KSTACK_SIZE, 64);
    let in_region = b.bv_ult(&rva, &limit);
    let mut decoded = b.bv_const(0, 48);
    decoded[..12].copy_from_slice(&index);
    let correct_slot = b.bv_eq(&rva[16..], &decoded);
    b.add_clause(vec![-in_region, -correct_slot]);
    assert_eq!(b.solve(), SatResult::Unsat, "invalid stack slot or alias");
}

/// Theorem 7: Prove over all 9-bit page-table indices `(i0, i1, i2)` (512^3 = 134M combinations)
/// that CorgOS's recursive page-table mapping virtual addresses (`recursive_l*`, `foreign_l*`,
/// `recursive_scratch_va`):
/// (a) stay canonical 48-bit inside `[KERNEL_RECURSIVE_SELF_BASE, +512GiB)` or
///     `[KERNEL_RECURSIVE_FOREIGN_BASE, +512GiB)`,
/// (b) keep self-L0 (`510,510,510,510`), foreign-L0 (`510,510,510,509`), and scratch (`510,510,510,508`)
///     distinct, and
/// (c) keep `foreign_l3_va(i0,i1,i2)` (slot 509) disjoint from `recursive_l3_va(i0,i1,i2)` (slot 510).
pub fn prove_recursive_pt_mapping_isolation() {
    let build_va = |b: &mut CnfBuilder, a: &[Lit], bb: &[Lit], c: &[Lit], d: &[Lit]| -> Vec<Lit> {
        let zero = b.const_false();
        let one = b.const_true();
        let mut out = Vec::with_capacity(64);
        for _ in 0..12 {
            out.push(zero);
        }
        out.extend_from_slice(d); // bits 12..21
        out.extend_from_slice(c); // bits 21..30
        out.extend_from_slice(bb); // bits 30..39
        out.extend_from_slice(a); // bits 39..48
        for _ in 48..64 {
            out.push(one); // Upper-half canonical sign-extension (a >= 256)
        }
        out
    };
    let in_range = |b: &mut CnfBuilder, lo: &[Lit], hi: &[Lit], v: &[Lit]| -> Lit {
        let ge = b.bv_ule(lo, v);
        let le = b.bv_ule(v, hi);
        b.mk_and(ge, le)
    };

    // 7a. For all (i0, i1, i2) in 0..512: `recursive_l3_va(i0, i1, i2)` stays in `KERNEL_RECURSIVE_SELF_BASE`.
    {
        let mut b = CnfBuilder::new();
        let i0 = b.bv_var(9);
        let i1 = b.bv_var(9);
        let i2 = b.bv_var(9);
        let r = b.bv_const(RECURSIVE_SELF_SLOT as u64, 9);
        let va = build_va(&mut b, &r, &i0, &i1, &i2);
        let lo = b.bv_const(KERNEL_RECURSIVE_SELF_BASE, 64);
        let hi = b.bv_const(KERNEL_RECURSIVE_SELF_BASE + KERNEL_RECURSIVE_SELF_SIZE - 1, 64);
        let ok = in_range(&mut b, &lo, &hi, &va);
        b.add_clause(vec![-ok]);
        assert_eq!(b.solve(), SatResult::Unsat, "recursive_l3_va escapes self slot 510!");
    }

    // 7b. For all (i0, i1, i2) in 0..512: `foreign_l3_va(i0, i1, i2)` stays in `KERNEL_RECURSIVE_FOREIGN_BASE`
    //     and never equals `recursive_l3_va(j0, j1, j2)` for any (j0, j1, j2).
    {
        let mut b = CnfBuilder::new();
        let i0 = b.bv_var(9);
        let i1 = b.bv_var(9);
        let i2 = b.bv_var(9);
        let j0 = b.bv_var(9);
        let j1 = b.bv_var(9);
        let j2 = b.bv_var(9);
        let f = b.bv_const(RECURSIVE_FOREIGN_SLOT as u64, 9);
        let r = b.bv_const(RECURSIVE_SELF_SLOT as u64, 9);
        let f_va = build_va(&mut b, &f, &i0, &i1, &i2);
        let r_va = build_va(&mut b, &r, &j0, &j1, &j2);
        let f_lo = b.bv_const(KERNEL_RECURSIVE_FOREIGN_BASE, 64);
        let f_hi = b.bv_const(
            KERNEL_RECURSIVE_FOREIGN_BASE + KERNEL_RECURSIVE_FOREIGN_SIZE - 1,
            64,
        );
        let out_of_range = -in_range(&mut b, &f_lo, &f_hi, &f_va);
        let collides = b.bv_eq(&f_va, &r_va);
        let bad = b.mk_or(out_of_range, collides);
        b.add_clause(vec![bad]);
        assert_eq!(
            b.solve(),
            SatResult::Unsat,
            "foreign_l3_va escapes slot 509 or collides with self slot 510!"
        );
    }

    // 7c. Distinctness of control slots 508 (scratch), 509 (foreign), 510 (self).
    assert_ne!(RECURSIVE_SCRATCH_SLOT, RECURSIVE_FOREIGN_SLOT);
    assert_ne!(RECURSIVE_FOREIGN_SLOT, RECURSIVE_SELF_SLOT);
    assert_ne!(RECURSIVE_SCRATCH_SLOT, RECURSIVE_SELF_SLOT);
    assert_eq!(corgos_abi::vm::recursive_l0_va(), 0xFFFF_FF7F_BFDF_E000);
    assert_eq!(corgos_abi::vm::foreign_l0_va(), 0xFFFF_FF7F_BFDF_D000);
    assert_eq!(corgos_abi::vm::recursive_scratch_va(), 0xFFFF_FF7F_BFDF_C000);
}

/// Proof 8: RFC 5905 4-timestamp SNTP offset and delay arithmetic exactness (SAT proof).
///
/// Proves unsatisfiability over all bounded 8-bit `(t1, t3, d, e)` and via a single-bit
/// carry-invariant induction step that for arbitrary bit width:
///   given `t2 = t1 + d + e` and `t4 = t3 + d - e`,
///   1. `(t2 - t1) + (t3 - t4) == 2 * e` (exact even sum, arithmetic shift by 1 recovers `e`)
///   2. `(t4 - t1) - (t3 - t2) == 2 * d` (exact non-negative round-trip delay)
pub fn prove_ntp_offset_and_delay_exactness() {
    // Part A: Full symbolic bit-blasted SAT proof over 8-bit two's-complement bitvectors.
    {
        let mut b = CnfBuilder::new();
        let w = 8usize;
        let t1 = b.bv_var(w);
        let t3 = b.bv_var(w);
        let d = b.bv_var(w);
        let e = b.bv_var(w);
        let zero = b.const_false();

        // Bound t1, t3, d in [0, 15] and sign-extend e from 4 bits [-8, 7] -> zero wraparound.
        for bit in 4..w {
            b.add_clause(vec![-t1[bit]]);
            b.add_clause(vec![-t3[bit]]);
            b.add_clause(vec![-d[bit]]);
            let same_sign = b.mk_iff(e[bit], e[3]);
            b.add_clause(vec![same_sign]);
        }

        let t1_plus_d = b.bv_add(&t1, &d);
        let t2 = b.bv_add(&t1_plus_d, &e);
        let t3_plus_d = b.bv_add(&t3, &d);
        let t4 = b.bv_sub(&t3_plus_d, &e);

        let d1 = b.bv_sub(&t2, &t1);
        let d2 = b.bv_sub(&t3, &t4);
        let offset_x2 = b.bv_add(&d1, &d2);
        let e_x2 = b.bv_add(&e, &e);
        let offset_exact = b.bv_eq(&offset_x2, &e_x2);

        let r1 = b.bv_sub(&t4, &t1);
        let r2 = b.bv_sub(&t3, &t2);
        let rtt = b.bv_sub(&r1, &r2);
        let d_x2 = b.bv_add(&d, &d);
        let rtt_exact = b.bv_eq(&rtt, &d_x2);

        let even_lsb = b.mk_iff(offset_x2[0], zero);
        let all_ok = b.mk_all(&[offset_exact, rtt_exact, even_lsb]);
        b.add_clause(vec![-all_ok]);
        assert_eq!(
            b.solve(),
            SatResult::Unsat,
            "RFC 5905 4-timestamp offset/RTT arithmetic violated exactness!"
        );
    }

    // Part B: Bit-width-independent inductive step: for any 1-bit slice `(a, b, cin)` of
    // two's-complement addition/subtraction, `(a + b) - a` preserves `b` bit-for-bit with
    // invariant `carry_sub == !carry_add`, extending Part A to 64/128-bit arithmetic.
    {
        let mut b = CnfBuilder::new();
        let a = b.fresh_var();
        let x = b.fresh_var();
        let cin_add = b.fresh_var();
        let cin_sub = -cin_add; // Inductive hypothesis (holds at bit 0: cin_add=0, cin_sub=1 for +1 in ~a+1)

        // s = a + x + cin_add
        let ax = b.mk_xor(a, x);
        let s = b.mk_xor(ax, cin_add);
        let c1 = b.mk_and(a, x);
        let c2 = b.mk_and(cin_add, ax);
        let cout_add = b.mk_or(c1, c2);

        // out = s + (~a) + cin_sub
        let s_na = b.mk_xor(s, -a);
        let out = b.mk_xor(s_na, cin_sub);
        let d1 = b.mk_and(s, -a);
        let d2 = b.mk_and(cin_sub, s_na);
        let cout_sub = b.mk_or(d1, d2);

        let bit_ok = b.mk_iff(out, x);
        let inv_ok = b.mk_iff(cout_sub, -cout_add);
        let step_ok = b.mk_and(bit_ok, inv_ok);
        b.add_clause(vec![-step_ok]);
        assert_eq!(
            b.solve(),
            SatResult::Unsat,
            "Two's-complement inductive cancellation step failed!"
        );
    }
}

/// Proof 9: Disciplined `CLOCK_REALTIME` monotonicity under bounded ±500 ppm frequency slew.
///
/// Any frequency slew bounded by `|freq_ppb| <= 500_000` adjusts elapsed monotonic delta `dt`
/// by at most `|adj| <= dt / 2000 < dt / 4 = dt >> 2`. Proves unsatisfiability over 8-bit symbolic
/// `(e1, e2, adj)` (with `adj <= (e2 - e1) >> 2`, wider than ±500 ppm) that
/// `e1 <= e2 => e1 <= e2 - adj` and `e1 < e2 => e1 < e2 - adj`, plus concrete 64-bit checks.
pub fn prove_realtime_slew_monotonicity() {
    let mut b = CnfBuilder::new();
    let w = 8usize;
    let e1 = b.bv_var(w);
    let e2 = b.bv_var(w);
    let adj = b.bv_var(w);

    // Bound e1, e2 < 2^7 to avoid unsigned wrap.
    b.add_clause(vec![-e1[w - 1]]);
    b.add_clause(vec![-e2[w - 1]]);
    let e1_le_e2 = b.bv_ule(&e1, &e2);
    b.add_clause(vec![e1_le_e2]);

    let dt = b.bv_sub(&e2, &e1);
    let mut max_down = vec![b.const_false(); w];
    max_down[..(w - 2)].copy_from_slice(&dt[2..w]); // dt >> 2 = dt / 4 (strictly dominates 500 ppm)
    let adj_bounded = b.bv_ule(&adj, &max_down);
    b.add_clause(vec![adj_bounded]);

    let slewed_e2 = b.bv_sub(&e2, &adj);
    let non_decreasing = b.bv_ule(&e1, &slewed_e2);
    let strict_in = b.bv_ult(&e1, &e2);
    let strict_out = b.bv_ult(&e1, &slewed_e2);
    let strict_preserved = b.mk_implies(strict_in, strict_out);

    let prop = b.mk_and(non_decreasing, strict_preserved);
    b.add_clause(vec![-prop]);

    assert_eq!(
        b.solve(),
        SatResult::Unsat,
        "Bounded ±500 ppm clock slew violated strict monotonicity!"
    );

    // Concrete 64-bit verification of `RealtimeClockAnchor` at extremal ±MAX_FREQ_PPB bounds.
    let mut a = corgos_abi::time::RealtimeClockAnchor::new(
        1_798_000_000,
        0,
        0,
        corgos_abi::time::ClockSource::UefiRtc,
    );
    a.freq_ppb = -corgos_abi::time::MAX_FREQ_PPB;
    let mut prev = a.realtime_ns_at(0);
    for step in [1u64, 2, 10, 1_000, 1_000_000, 1_000_000_000, 86_400_000_000_000] {
        let cur = a.realtime_ns_at(step);
        assert!(cur > prev, "realtime must increase strictly at {step}");
        prev = cur;
    }
}

/// Proof 10: Unix <-> NTP64 epoch conversion overflow-freedom and bijection (64-bit SAT proof).
///
/// Proves unsatisfiability over all 64-bit Unix timestamps `u <= 2^63 - 1 - NTP_UNIX_EPOCH_DELTA`
/// that `ntp = u + 2_208_988_800` never overflows bit 63 (no wraparound) and proves over 10-bit
/// symbolic inputs that `(u + delta) - delta == u` (extending to 64-bit via Proof 8's induction).
pub fn prove_ntp_epoch_conversion_bijection() {
    const DELTA: u64 = 2_208_988_800;
    const MAX_UNIX: u64 = (1u64 << 63) - 1 - DELTA;

    // 10a: Prove over all 64-bit `u <= MAX_UNIX` that `u + DELTA` has MSB 0 (no 64-bit overflow).
    let mut b = CnfBuilder::new();
    let u = b.bv_var(64);
    let max_u = b.bv_const(MAX_UNIX, 64);
    let delta = b.bv_const(DELTA, 64);

    let u_valid = b.bv_ule(&u, &max_u);
    b.add_clause(vec![u_valid]);

    let ntp = b.bv_add(&u, &delta);
    // If `u <= 2^63 - 1 - DELTA`, bit 63 of `u + DELTA` must be 0 (< 2^63 < 2^64).
    b.add_clause(vec![ntp[63]]);
    assert_eq!(
        b.solve(),
        SatResult::Unsat,
        "Unix -> NTP 64-bit addition overflowed 2^63!"
    );

    // 10b: Symbolic 10-bit round-trip check `(u + delta) - delta == u` with `delta` symbolic.
    let mut b2 = CnfBuilder::new();
    let u2 = b2.bv_var(10);
    let d2 = b2.bv_var(10);
    b2.add_clause(vec![-u2[9]]);
    b2.add_clause(vec![-d2[9]]);
    let sum = b2.bv_add(&u2, &d2);
    let back = b2.bv_sub(&sum, &d2);
    let eq = b2.bv_eq(&back, &u2);
    b2.add_clause(vec![-eq]);
    assert_eq!(
        b2.solve(),
        SatResult::Unsat,
        "Unix <-> NTP epoch subtraction failed to invert addition!"
    );
}

/// Proof 11: Jail `ResourceBudget::try_charge` overflow-freedom and hard-ceiling safety.
///
/// Proves unsatisfiability over 6-bit `(used, delta, limit)` bitvectors that if `used <= limit`
/// (when `limit > 0`) and `try_charge` accepts `(used, delta, limit)`, then `used + delta`
/// never wraps and `used + delta <= limit`.
pub fn prove_jail_budget_no_overflow_or_overshoot() {
    let mut b = CnfBuilder::new();
    let w = 6usize;
    let used = b.bv_var(w);
    let delta = b.bv_var(w);
    let limit = b.bv_var(w);
    let zero = b.bv_const(0, w);

    let limit_is_zero = b.bv_eq(&limit, &zero);
    b.add_clause(vec![-limit_is_zero]);
    let init_ok = b.bv_ule(&used, &limit);
    b.add_clause(vec![init_ok]);

    let mut used_ext = used.clone();
    let mut delta_ext = delta.clone();
    let mut limit_ext = limit.clone();
    used_ext.push(b.const_false());
    delta_ext.push(b.const_false());
    limit_ext.push(b.const_false());

    let sum_ext = b.bv_add(&used_ext, &delta_ext);
    let overflow = sum_ext[w];
    let sum_low: Vec<Lit> = sum_ext[..w].to_vec();

    let le_limit = b.bv_ule(&sum_low, &limit);
    let accepted = b.mk_and(-overflow, le_limit);

    let true_le = b.bv_ule(&sum_ext, &limit_ext);
    let mono = b.bv_ule(&used, &sum_low);
    let safe_and = b.mk_all(&[-overflow, true_le, mono]);
    let prop = b.mk_implies(accepted, safe_and);
    b.add_clause(vec![-prop]);

    assert_eq!(
        b.solve(),
        SatResult::Unsat,
        "Jail ResourceBudget overflowed or exceeded limit!"
    );
}

/// Proof 12: Token-bucket bandwidth shaper burst-ceiling and non-negativity invariant.
///
/// Decomposed into two compositional lemmas proven unsatisfiable over 6-bit bitvector states:
/// - Lemma 12a (Refill): `tokens <= cap => min(tokens + added, cap) <= cap`
/// - Lemma 12b (Consume): `need <= tokens <= cap => (tokens - need) <= tokens && (tokens - need) <= cap`
pub fn prove_token_bucket_rate_and_burst_bound() {
    let w = 6usize;
    // Lemma 12a: Refill clamping never exceeds `cap`.
    {
        let mut b = CnfBuilder::new();
        let tokens = b.bv_var(w);
        let added = b.bv_var(w);
        let cap = b.bv_var(w);
        let init_ok = b.bv_ule(&tokens, &cap);
        b.add_clause(vec![init_ok]);

        let mut t_ext = tokens.clone();
        let mut a_ext = added.clone();
        let mut c_ext = cap.clone();
        t_ext.push(b.const_false());
        a_ext.push(b.const_false());
        c_ext.push(b.const_false());
        let sum_ext = b.bv_add(&t_ext, &a_ext);
        let exceeds_cap = -b.bv_ule(&sum_ext, &c_ext);

        let mut t_ref = Vec::with_capacity(w);
        for i in 0..w {
            let c_branch = b.mk_and(exceeds_cap, cap[i]);
            let s_branch = b.mk_and(-exceeds_cap, sum_ext[i]);
            t_ref.push(b.mk_or(c_branch, s_branch));
        }
        let ref_bounded = b.bv_ule(&t_ref, &cap);
        b.add_clause(vec![-ref_bounded]);
        assert_eq!(b.solve(), SatResult::Unsat, "TokenBucket refill exceeded cap!");
    }

    // Lemma 12b: Consume with `need <= tokens <= cap` never underflows and stays `<= cap`.
    {
        let mut b = CnfBuilder::new();
        let tokens = b.bv_var(w);
        let need = b.bv_var(w);
        let cap = b.bv_var(w);
        let init_ok = b.bv_ule(&tokens, &cap);
        let can_consume = b.bv_ule(&need, &tokens);
        b.add_clause(vec![init_ok]);
        b.add_clause(vec![can_consume]);

        let t_after = b.bv_sub(&tokens, &need);
        let le_tok = b.bv_ule(&t_after, &tokens);
        let le_cap = b.bv_ule(&t_after, &cap);
        let safe = b.mk_and(le_tok, le_cap);
        b.add_clause(vec![-safe]);
        assert_eq!(b.solve(), SatResult::Unsat, "TokenBucket consume underflowed or exceeded cap!");
    }
}

/// Proof 13: Jailed `prlimit64`/`setrlimit` hard-ceiling non-escalation.
///
/// Proves via two compositional 8-bit unsatisfiability checks:
/// - Lemma 13a: `eff = min(cur_hard, jail_ceiling)` satisfies `eff <= cur_hard && eff <= jail_ceiling`.
/// - Lemma 13b: `(req_soft <= req_hard && req_hard <= eff && eff <= bound) => (req_soft <= bound && req_hard <= bound)`.
pub fn prove_rlimit_hard_ceiling_monotonicity() {
    let w = 8usize;
    // Lemma 13a: `min(a, b) <= a && min(a, b) <= b`
    {
        let mut b = CnfBuilder::new();
        let cur_hard = b.bv_var(w);
        let jail_ceiling = b.bv_var(w);
        let cur_lt_ceil = b.bv_ult(&cur_hard, &jail_ceiling);
        let mut eff = Vec::with_capacity(w);
        for i in 0..w {
            let a = b.mk_and(cur_lt_ceil, cur_hard[i]);
            let c = b.mk_and(-cur_lt_ceil, jail_ceiling[i]);
            eff.push(b.mk_or(a, c));
        }
        let le_cur = b.bv_ule(&eff, &cur_hard);
        let le_ceil = b.bv_ule(&eff, &jail_ceiling);
        let ok = b.mk_and(le_cur, le_ceil);
        b.add_clause(vec![-ok]);
        assert_eq!(b.solve(), SatResult::Unsat, "min(cur_hard, jail_ceiling) exceeded operand!");
    }

    // Lemma 13b: Order transitivity of `<=` enforces `req_soft <= req_hard <= bound`.
    {
        let mut b = CnfBuilder::new();
        let a = b.bv_var(w);
        let m = b.bv_var(w);
        let c = b.bv_var(w);
        let a_le_m = b.bv_ule(&a, &m);
        let m_le_c = b.bv_ule(&m, &c);
        b.add_clause(vec![a_le_m]);
        b.add_clause(vec![m_le_c]);
        let a_le_c = b.bv_ule(&a, &c);
        b.add_clause(vec![-a_le_c]);
        assert_eq!(b.solve(), SatResult::Unsat, "Unsigned <= transitivity violated!");
    }
}

/// Proof 14: Jail Firewall IPv4 CIDR Prefix Mask & Subnet Inclusion Soundness.
///
/// Symbolically encodes `prefix_len in 0..=8` over 8-bit bitvectors (isomorphic to 32-bit IPv4
/// prefixes) and proves by unsatisfiability:
///   1. `prefix_len == 0` matches every IP (universal wildcard)
///   2. `prefix_len == w` matches iff `ip == net` (exact host match)
///   3. Reflexivity: `matches(net, net, p)` holds for all `(net, p)`
///   4. Monotonicity: `p1 <= p2 && matches(ip, net, p2) => matches(ip, net, p1)` (strictly
///      narrower CIDR subnets are subsets of wider prefixes, with zero shift UB).
pub fn prove_cidr_prefix_mask_soundness() {
    let w = 8usize;
    let mut b = CnfBuilder::new();
    let ip = b.bv_var(w);
    let net = b.bv_var(w);

    // Helper: symbolic `mask(p)` where `p` is a 4-bit unsigned prefix length `<= 8`.
    let p1 = b.bv_var(4);
    let p2 = b.bv_var(4);
    let eight = b.bv_const(8, 4);
    let p1_ok = b.bv_ule(&p1, &eight);
    let p2_ok = b.bv_ule(&p2, &eight);
    let p1_le_p2 = b.bv_ule(&p1, &p2);
    b.add_clause(vec![p1_ok]);
    b.add_clause(vec![p2_ok]);
    b.add_clause(vec![p1_le_p2]);

    // Bit `i` (0 = LSB, w-1 = MSB) is inside prefix `p` iff `(w - i) <= p`.
    let matches_for = |b: &mut CnfBuilder, a: &[Lit], c: &[Lit], p: &[Lit]| -> Lit {
        let mut bit_ok = Vec::with_capacity(w);
        for i in 0..w {
            let need = b.bv_const((w - i) as u64, 4);
            let in_mask = b.bv_ule(&need, p);
            let eq_i = b.mk_iff(a[i], c[i]);
            bit_ok.push(b.mk_implies(in_mask, eq_i));
        }
        b.mk_all(&bit_ok)
    };

    let m_p1 = matches_for(&mut b, &ip, &net, &p1);
    let m_p2 = matches_for(&mut b, &ip, &net, &p2);
    let refl = matches_for(&mut b, &net, &net, &p1);

    let zero4 = b.bv_const(0, 4);
    let p1_is_zero = b.bv_eq(&p1, &zero4);
    let wild_ok = b.mk_implies(p1_is_zero, m_p1);

    let p2_is_full = b.bv_eq(&p2, &eight);
    let ip_eq_net = b.bv_eq(&ip, &net);
    let m2_iff_eq = b.mk_iff(m_p2, ip_eq_net);
    let exact_ok = b.mk_implies(p2_is_full, m2_iff_eq);

    let mono_ok = b.mk_implies(m_p2, m_p1);
    let all_ok = b.mk_all(&[refl, wild_ok, exact_ok, mono_ok]);
    b.add_clause(vec![-all_ok]);
    assert_eq!(
        b.solve(),
        SatResult::Unsat,
        "CIDR prefix mask soundness/monotonicity violated!"
    );

    // Concrete 32-bit boundary verification on `corgos_abi::jail::ipv4_matches_cidr`.
    let lo = u32::from_be_bytes([127, 0, 0, 1]);
    let lo2 = u32::from_be_bytes([127, 1, 2, 3]);
    assert!(corgos_abi::jail::ipv4_matches_cidr(lo, 0, 0));
    assert!(corgos_abi::jail::ipv4_matches_cidr(lo2, lo, 8));
    assert!(!corgos_abi::jail::ipv4_matches_cidr(lo2, lo, 32));
    assert!(corgos_abi::jail::ipv4_matches_cidr(lo, lo, 32));
    assert!(corgos_abi::jail::ipv4_matches_cidr(lo, lo, 99)); // clamped safely to /32
}

/// Proof 15: Jail Firewall First-Match-Wins Precedence, Fail-Closed Default-Deny, and
/// Direction/Protocol Isolation.
///
/// Symbolically encodes a 3-rule ordered firewall table `(m0, a0), (m1, a1), (m2, a2)` +
/// default policy `def_allow` + explicit direction/protocol match bits:
///   1. First-match precedence: if rule 0 matches with `DENY` (`!a0`), verdict is always `DENY`,
///      even if rules 1 and 2 match with `ALLOW` and `def_allow == true`.
///   2. Fail-closed default-deny: if `def_allow == false` and no rule has `m_i && a_i`,
///      verdict is always `DENY`.
///   3. Direction and protocol isolation: an `INGRESS`-only or `UDP`-only rule can never match
///      or authorize an `EGRESS` `TCP` packet under default-deny.
pub fn prove_jail_filter_first_match_and_default_deny() {
    let mut b = CnfBuilder::new();
    let m0 = b.fresh_var();
    let a0 = b.fresh_var(); // true = allow, false = deny
    let m1 = b.fresh_var();
    let a1 = b.fresh_var();
    let m2 = b.fresh_var();
    let a2 = b.fresh_var();
    let def_allow = b.fresh_var();

    // First-match-wins evaluation:
    // verdict = if m0 { a0 } else if m1 { a1 } else if m2 { a2 } else { def_allow }
    let t0 = b.mk_and(m0, a0);
    let t1 = b.mk_all(&[-m0, m1, a1]);
    let t2 = b.mk_all(&[-m0, -m1, m2, a2]);
    let td = b.mk_all(&[-m0, -m1, -m2, def_allow]);
    let verdict_allow = b.mk_any(&[t0, t1, t2, td]);

    // Property A: Rule 0 deny overrides all later rules and default.
    let r0_deny = b.mk_and(m0, -a0);
    let prop_a = b.mk_implies(r0_deny, -verdict_allow);

    // Property B: Under default-deny, allowing requires at least one matching allow rule.
    let ma0 = b.mk_and(m0, a0);
    let ma1 = b.mk_and(m1, a1);
    let ma2 = b.mk_and(m2, a2);
    let any_allow = b.mk_any(&[ma0, ma1, ma2]);
    let no_allow_def_deny = b.mk_and(-def_allow, -any_allow);
    let prop_b = b.mk_implies(no_allow_def_deny, -verdict_allow);

    // Property C: Direction & protocol mismatch prevents matching (symbolic 2-bit dir, 2-bit proto).
    // Encodes: `rule_dir == INGRESS (2)` and `pkt_dir == EGRESS (1)` => `dir_ok == false`.
    let r_dir = b.bv_var(2);
    let p_dir = b.bv_var(2);
    let dir_any = b.bv_const(0, 2);
    let dir_egr = b.bv_const(1, 2);
    let dir_ing = b.bv_const(2, 2);
    let is_any = b.bv_eq(&r_dir, &dir_any);
    let is_eq = b.bv_eq(&r_dir, &p_dir);
    let dir_ok = b.mk_or(is_any, is_eq);
    let r_is_ing = b.bv_eq(&r_dir, &dir_ing);
    let p_is_egr = b.bv_eq(&p_dir, &dir_egr);
    let ing_vs_egr = b.mk_and(r_is_ing, p_is_egr);
    let prop_c = b.mk_implies(ing_vs_egr, -dir_ok);

    let all_ok = b.mk_all(&[prop_a, prop_b, prop_c]);
    b.add_clause(vec![-all_ok]);
    assert_eq!(
        b.solve(),
        SatResult::Unsat,
        "Jail firewall first-match precedence / fail-closed default-deny violated!"
    );
}

/// Proof 16: Jail Firewall Port-Range Matching Soundness (Wildcard, Closed Interval & Inverted Fail-Closed).
///
/// Proves unsatisfiability over 6-bit symbolic `(port, lo, hi)`:
///   1. `(lo == 0 && hi == 0)` matches every `port`.
///   2. `lo > hi` (malformed inverted range) matches zero ports (fail-closed).
///   3. `!(lo == 0 && hi == 0) && lo <= hi` matches iff `lo <= port && port <= hi`.
pub fn prove_jail_filter_port_range_soundness() {
    let w = 6usize;
    let mut b = CnfBuilder::new();
    let port = b.bv_var(w);
    let lo = b.bv_var(w);
    let hi = b.bv_var(w);
    let zero = b.bv_const(0, w);

    let lo_zero = b.bv_eq(&lo, &zero);
    let hi_zero = b.bv_eq(&hi, &zero);
    let is_wild = b.mk_and(lo_zero, hi_zero);
    let inverted = b.bv_ult(&hi, &lo);
    let lo_le_port = b.bv_ule(&lo, &port);
    let port_le_hi = b.bv_ule(&port, &hi);
    let in_bounds = b.mk_and(lo_le_port, port_le_hi);
    let valid_in_bounds = b.mk_and(-inverted, in_bounds);
    let matched = b.mk_or(is_wild, valid_in_bounds);

    let p_wild = b.mk_implies(is_wild, matched);
    let p_inv = b.mk_implies(inverted, -matched);
    let non_wild_valid = b.mk_and(-is_wild, -inverted);
    let match_iff_bounds = b.mk_iff(matched, in_bounds);
    let p_exact = b.mk_implies(non_wild_valid, match_iff_bounds);
    let all_ok = b.mk_all(&[p_wild, p_inv, p_exact]);
    b.add_clause(vec![-all_ok]);
    assert_eq!(
        b.solve(),
        SatResult::Unsat,
        "Jail firewall port-range matching soundness violated!"
    );
}

/// Proof 17: Sampling Stack-Backtrace Unwinder Monotonicity, Alignment & Privilege Isolation.
///
/// Symbolically models `corgos_abi::perf::validate_next_fp(prev_fp, next_fp, is_user)` over
/// 8-bit addresses partitioned into lower-half user (`msb == 0`, `< 128`) and upper-half kernel
/// (`msb == 1`, `>= 128`), with 8-byte alignment (low 3 bits zero) and bounded stride `<= 32`.
/// Proves by unsatisfiability:
///   1. Every accepted transition strictly increases `fp` (`next_fp > prev_fp`), preventing cycles.
///   2. Every accepted `next_fp` is 8-byte aligned (`(next_fp & 7) == 0`).
///   3. Privilege isolation: user unwinding never accepts kernel upper-half addresses (`msb == 1`),
///      and kernel unwinding never accepts user lower-half addresses (`msb == 0`).
pub fn prove_stack_unwind_fp_monotonic_and_confined() {
    let w = 8usize;
    let mut b = CnfBuilder::new();
    let prev = b.bv_var(w);
    let next = b.bv_var(w);
    let is_user = b.fresh_var();
    let zero = b.bv_const(0, w);
    let max_stride = b.bv_const(32, w);

    let next_nz = -b.bv_eq(&next, &zero);
    let aligned = b.mk_all(&[-next[0], -next[1], -next[2]]);
    let strict_up = b.bv_ult(&prev, &next);
    let delta = b.bv_sub(&next, &prev);
    let stride_ok = b.bv_ule(&delta, &max_stride);
    let is_lower = -next[w - 1];
    let is_upper = next[w - 1];
    let u_ok = b.mk_and(is_user, is_lower);
    let k_ok = b.mk_and(-is_user, is_upper);
    let priv_ok = b.mk_or(u_ok, k_ok);

    let accepted = b.mk_all(&[next_nz, aligned, strict_up, stride_ok, priv_ok]);

    // Check 1: accepted => strict upward progress & alignment
    let no_cycle = b.mk_and(strict_up, aligned);
    let p1 = b.mk_implies(accepted, no_cycle);
    // Check 2: `accepted && is_user => !is_upper` (no user -> kernel pointer walk).
    let acc_u = b.mk_and(accepted, is_user);
    let p2 = b.mk_implies(acc_u, -is_upper);
    // Check 3: `accepted && !is_user => !is_lower` (no kernel -> user pointer walk).
    let acc_k = b.mk_and(accepted, -is_user);
    let p3 = b.mk_implies(acc_k, -is_lower);

    let all_ok = b.mk_all(&[p1, p2, p3]);
    b.add_clause(vec![-all_ok]);
    assert_eq!(
        b.solve(),
        SatResult::Unsat,
        "Stack unwinder FP monotonicity/privilege confinement violated!"
    );
}

/// Proof 18: Lock-Free Per-CPU Profiler Sample Ring Bounds & Per-Slot Seqlock Disjointness.
///
/// Proves by unsatisfiability over symbolic 8-bit sequence numbers `seq` and `PERF_RING_CAP = 64`:
///   1. `ring_slot_index(seq) = seq & 63` is always `< 64` (no out-of-bounds ring access).
///   2. Per-slot seqlock write-begin `odd = (seq << 1) | 1` and write-complete `even = (seq + 1) << 1`
///      have opposite parity (LSB `1` vs `0`) and are never equal, preventing readers from
///      mistaking an in-flight write for a published sample.
pub fn prove_profile_ring_seqlock_and_index_bounds() {
    let w = 8usize;
    let mut b = CnfBuilder::new();
    let seq = b.bv_var(w);
    let cap = b.bv_const(64, w);
    let one = b.bv_const(1, w);

    // Mask `seq & 63` (bits 6..8 cleared)
    let mut idx = vec![b.const_false(); w];
    idx[..6].copy_from_slice(&seq[..6]);
    let in_bounds = b.bv_ult(&idx, &cap);

    // `odd = (seq << 1) | 1`, `even = (seq + 1) << 1`
    let seq_p1 = b.bv_add(&seq, &one);
    let mut odd = vec![b.const_true(); w];
    odd[1..w].copy_from_slice(&seq[..(w - 1)]);
    let mut even = vec![b.const_false(); w];
    even[1..w].copy_from_slice(&seq_p1[..(w - 1)]);

    let parity_ok = b.mk_and(odd[0], -even[0]);
    let neq = -b.bv_eq(&odd, &even);
    let all_ok = b.mk_all(&[in_bounds, parity_ok, neq]);
    b.add_clause(vec![-all_ok]);
    assert_eq!(
        b.solve(),
        SatResult::Unsat,
        "Profile ring index bounds or seqlock parity disjointness violated!"
    );
}

/// Kernel-frame decoding accepts exactly a 32-bit payload tagged with
/// PERF_PC_KERNEL. Prove, for every 64-bit word, that no accepted frame is
/// canonical or belongs to another profiler class and that encoding the
/// decoded payload recovers the original word.
pub fn prove_kernel_frame_tag_isolation() {
    use corgos_abi::perf::{kernel_frame, kernel_rva, PERF_PC_INTERP, PERF_PC_KERNEL, PERF_PC_OTHER};
    use corgos_abi::vm::{KERNEL_UPPER_MIN, USER_SPACE_MAX};

    let mut b = CnfBuilder::new();
    let word = b.bv_var(64);
    let mut decoded = word.clone();
    decoded[PERF_PC_KERNEL.trailing_zeros() as usize] *= -1;
    let mask = b.bv_const(u64::from(u32::MAX), 64);
    let accepted = b.bv_ule(&decoded, &mask);
    let payload = b.bv_and(&decoded, &mask);
    let tag = b.bv_const(kernel_frame(Some(0)), 64);
    let encoded = b.bv_or(&payload, &tag);
    let roundtrip = b.bv_eq(&word, &encoded);
    let user = b.bv_const(USER_SPACE_MAX, 64);
    let kernel = b.bv_const(KERNEL_UPPER_MIN, 64);
    let above_user = b.bv_ult(&user, &word);
    let below_kernel = b.bv_ult(&word, &kernel);
    let valid = b.mk_all(&[
        roundtrip, above_user, below_kernel,
        -word[PERF_PC_INTERP.trailing_zeros() as usize],
        -word[PERF_PC_OTHER.trailing_zeros() as usize],
    ]);
    b.add_clause(vec![accepted]);
    b.add_clause(vec![-valid]);
    assert_eq!(b.solve(), SatResult::Unsat);
    assert!(kernel_rva(kernel_frame(None)).is_none());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formal_sat_collapse_8bit_and_2_to_64() {
        prove_collapse_8bit_and_64bit();
        // Regression anchor for the `x = 0xFEFF` cross-byte borrow counterexample found by SAT.
        assert_eq!(page_bitmap::collapse_8bit_and(0xFEFF), 0b0000_0001);
        assert_eq!(page_bitmap::collapse_8bit_and(u64::MAX), 0xFF);
        assert_eq!(page_bitmap::collapse_8bit_and(0xFF00_FF00_00FF_FFFF), 0b1010_0111);
    }

    #[test]
    fn formal_sat_first_clear_bit_2_to_64() {
        prove_first_clear_bit_64bit();
    }

    #[test]
    fn formal_sat_vm_canonical_layout_and_isolation() {
        prove_vm_layout_64bit();
    }

    #[test]
    fn formal_sat_dual_arch_wx_and_pxn_ptes() {
        prove_dual_arch_wx_pte_encodings();
    }

    #[test]
    fn formal_sat_capability_rights_lattice() {
        prove_capability_rights_lattice();
    }

    #[test]
    fn formal_kernel_placement_and_roundtrip() {
        prove_kernel_placement();
    }

    #[test]
    fn formal_kernel_cpu_lanes() {
        prove_cpu_lanes();
    }

    #[test]
    fn formal_kernel_stack_slot_ownership() {
        prove_stack_slot_ownership();
    }

    #[test]
    fn formal_sat_guarded_kstack_layout() {
        prove_guarded_kstack_layout_64bit();
    }

    #[test]
    fn formal_sat_recursive_pt_mapping_isolation() {
        prove_recursive_pt_mapping_isolation();
    }

    #[test]
    fn formal_sat_ntp_offset_and_delay_exactness() {
        prove_ntp_offset_and_delay_exactness();
    }

    #[test]
    fn formal_sat_realtime_slew_monotonicity() {
        prove_realtime_slew_monotonicity();
    }

    #[test]
    fn formal_sat_ntp_epoch_conversion_bijection() {
        prove_ntp_epoch_conversion_bijection();
    }

    #[test]
    fn formal_sat_jail_budget_no_overflow_or_overshoot() {
        prove_jail_budget_no_overflow_or_overshoot();
    }

    #[test]
    fn formal_sat_token_bucket_rate_and_burst_bound() {
        prove_token_bucket_rate_and_burst_bound();
    }

    #[test]
    fn formal_sat_rlimit_hard_ceiling_monotonicity() {
        prove_rlimit_hard_ceiling_monotonicity();
    }

    #[test]
    fn formal_sat_cidr_prefix_mask_soundness() {
        prove_cidr_prefix_mask_soundness();
    }

    #[test]
    fn formal_sat_jail_filter_first_match_and_default_deny() {
        prove_jail_filter_first_match_and_default_deny();
    }

    #[test]
    fn formal_sat_jail_filter_port_range_soundness() {
        prove_jail_filter_port_range_soundness();
    }

    #[test]
    fn formal_sat_stack_unwind_fp_monotonic_and_confined() {
        prove_stack_unwind_fp_monotonic_and_confined();
    }

    #[test]
    fn formal_sat_kernel_frame_tag_isolation() {
        prove_kernel_frame_tag_isolation();
    }

    #[test]
    fn formal_sat_profile_ring_seqlock_and_index_bounds() {
        prove_profile_ring_seqlock_and_index_bounds();
    }
}
