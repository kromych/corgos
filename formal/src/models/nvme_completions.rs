//! A shared CQ must never release another submission queue's DMA slot.
//! Enumerate the reachable outstanding sets in one queue at a time. Give
//! the peer queue the same CIDs so matching by CID alone cannot pass.
use corgos_nvme::{NvmeCqe, COMMANDS_PER_SQ as WIDTH};

#[test]
fn only_the_matching_live_slot_retires() {
    // Include the u16 wrap and reserved zero without using zero for a
    // live command. An already retired slot contains zero in production.
    let ids: [u16; WIDTH] = std::array::from_fn(|i| if i == 0 { u16::MAX } else { i as u16 });
    for queue in 0..2 {
        let base = queue * WIDTH;
        for count in 1..=WIDTH {
            let len = if queue == 0 && count == WIDTH { 2 * WIDTH } else { base + count };
            for live in 0..1usize << count {
                let mut slots: [u16; 2 * WIDTH] = std::array::from_fn(|i| ids[i % WIDTH]);
                for i in 0..count {
                    if live & (1 << i) == 0 {
                        slots[base + i] = 0;
                    }
                }
                // Exercise every valid, stale and out-of-batch identity.
                for (i, cid) in ids.into_iter().chain([0, u16::MAX - 1]).enumerate() {
                    let cqe = NvmeCqe { sq_id: queue as u16 + 1, cid, ..Default::default() };
                    let mut actual = slots;
                    let mut expected = slots;
                    let retire = live & (1 << i) != 0;
                    if retire {
                        expected[base + i] = 0;
                    }
                    assert_eq!(cqe.retire_io(&mut actual[..len]), retire);
                    assert_eq!(actual, expected);
                }
            }
        }
    }
}
