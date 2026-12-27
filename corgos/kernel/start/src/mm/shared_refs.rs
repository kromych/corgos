//! Update already shared, contiguous pages without a tree lookup per page.

use alloc::collections::BTreeMap;
use corgos_abi::vm::PAGE_SIZE;

#[derive(Clone, Copy)]
pub(super) enum Change {
    Share,
    Release,
}

/// Caller holds OWNED_STATE throughout. Stop before the first page needing
/// insertion, removal, freeing or special handling. The ordinary per-page
/// loop resumes at the returned index, still under the same lock.
#[inline]
pub(super) fn update_prefix(
    refs: &mut BTreeMap<u64, u32>,
    base: u64,
    pages: usize,
    zero: u64,
    change: Change,
) -> usize {
    if pages < 2 {
        return 0;
    }
    let mut done = 0;
    for (&pa, count) in refs.range_mut(base..).take(pages) {
        if pa != base + (done * PAGE_SIZE) as u64 || pa == zero || pa == 0 {
            break;
        }
        match change {
            Change::Share => *count = count.saturating_add(1),
            Change::Release if *count > 2 => *count -= 1,
            Change::Release => break,
        }
        done += 1;
    }
    done
}

#[cfg(test)]
mod tests {
    use super::*;

    const PAGE: u64 = PAGE_SIZE as u64;

    #[test]
    fn prefix_matches_scalar_updates_and_leaves_the_suffix_untouched() {
        // Exhaust all five-page layouts: implicit owner, last two owners,
        // multiple owners and saturated counts. Include holes, a reserved
        // zero page at every position, and entries outside the request.
        for layout in 0..4usize.pow(5) {
            let mut refs = BTreeMap::from([(PAGE, 3), (7 * PAGE, 3)]);
            for i in 0..5 {
                let count = [1, 2, 3, u32::MAX][(layout >> (2 * i)) & 3];
                if count > 1 {
                    refs.insert((2 + i) * PAGE, count);
                }
            }
            for zero in 1..=7 {
                for change in [Change::Share, Change::Release] {
                    let mut actual = refs.clone();
                    let done = update_prefix(&mut actual, 2 * PAGE, 5, zero * PAGE, change);
                    let mut expected = refs.clone();
                    let mut n = 0;
                    for i in 2..7 {
                        if i == zero {
                            break;
                        }
                        let Some(count) = expected.get_mut(&(i * PAGE)) else {
                            break;
                        };
                        match change {
                            Change::Share => *count = count.saturating_add(1),
                            Change::Release if *count == 2 => break,
                            Change::Release => *count -= 1,
                        }
                        n += 1;
                    }
                    assert_eq!(done, n);
                    assert_eq!(actual, expected);
                }
            }
        }
    }

    #[test]
    fn mapped_ipc_frame_round_trips_across_tree_nodes() {
        for pages in [64, 129] {
            let mut refs: BTreeMap<_, _> = (1..=pages).map(|i| (i as u64 * PAGE, 2)).collect();
            assert_eq!(
                update_prefix(&mut refs, PAGE, pages, 0, Change::Share),
                pages
            );
            assert!(refs.values().all(|&n| n == 3));
            assert_eq!(
                update_prefix(&mut refs, PAGE, pages, 0, Change::Release),
                pages
            );
            assert!(refs.values().all(|&n| n == 2));
            assert_eq!(update_prefix(&mut refs, PAGE, pages, 0, Change::Release), 0);
        }
    }
}
