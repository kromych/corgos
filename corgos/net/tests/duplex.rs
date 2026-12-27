//! Duplex TCP across a shared-memory NIC ring, without a host socket or hardware.
use corgos_abi::posix::SOCK_STREAM;
use corgos_net::stack::CorgosNetStack;
use std::time::Instant;

#[allow(dead_code)]
#[path = "../../user/servers/src/nic_ring.rs"]
mod nic_ring;
use nic_ring::{NicShmRing, NIC_RING_PAGES, NIC_RING_SLOTS};

#[derive(Clone)]
#[repr(align(4096))]
struct Page([u8; 4096]);

const STREAMS: usize = 16;
const PAYLOAD: usize = 128 * 1024;

fn with_ring(test: impl FnOnce(NicShmRing)) {
    let mut pages = vec![Page([0; 4096]); NIC_RING_PAGES];
    assert_eq!(pages[0].0.as_ptr(), pages.as_ptr().cast());
    // SAFETY: Pages are aligned and stay alive, with only this thread using the mapping.
    let ring = unsafe { NicShmRing::from_mapped(pages.as_mut_ptr() as u64) };
    ring.init_header();
    test(ring);
}

#[test]
fn driver_refill_does_not_extend_the_rx_turn() {
    with_ring(|ring| {
        for n in 0..130u8 {
            assert!(ring.push_rx(&[n]));
        }
        let mut next = 0u8;
        ring.drain_rx_batch(|frame| {
            assert_eq!(frame, [next]);
            assert!(ring.push_rx(&[130 + next]));
            next += 1;
        });
        assert_eq!(next, 64);
        for stop in [128, 192, 194] {
            ring.drain_rx_batch(|frame| {
                assert_eq!(frame, [next]);
                next += 1;
            });
            assert_eq!(next, stop);
        }
        ring.drain_rx_batch(|_| panic!("idle ring"));
        assert!(ring.push_rx(&[1]));
        ring.drain_rx_batch(|frame| {
            assert_eq!(frame, [1]);
            assert!(ring.push_rx(&[2]));
        });
        assert_eq!(ring.rx_batch_len(), 1);
    });
}

#[test]
fn full_tx_ring_arms_one_wakeup_and_preserves_order() {
    with_ring(|ring| {
        for n in 0..NIC_RING_SLOTS {
            assert!(ring.push_tx(&n.to_le_bytes()));
        }
        assert!(!ring.take_tx_blocked());
        assert!(!ring.push_tx(&NIC_RING_SLOTS.to_le_bytes()));
        assert_eq!(
            ring.pop_tx_with(|frame| assert_eq!(frame, 0usize.to_le_bytes())),
            Some(())
        );
        assert!(ring.take_tx_blocked());
        assert!(!ring.take_tx_blocked());
        assert!(ring.push_tx(&NIC_RING_SLOTS.to_le_bytes()));
        for n in 1..=NIC_RING_SLOTS {
            assert_eq!(
                ring.pop_tx_with(|frame| assert_eq!(frame, n.to_le_bytes())),
                Some(())
            );
        }
        assert_eq!(ring.tx_used(), 0);
    });
}

#[test]
fn queued_work_resumes_after_drain_and_stops_when_idle_or_disconnected() {
    let mut nic = CorgosNetStack::new([2, 0, 0, 0, 0, 1], [10, 0, 2, 15], [10, 0, 2, 2]);
    nic.poll(0);
    nic.dev.tx_queue.clear();
    nic.set_tx_watermark(1);
    nic.mdns_announce(1);
    nic.mdns_announce(2);
    assert_eq!(nic.dev.tx_queue.len(), 1);
    assert!(!nic.tx_poll_ready());
    for _ in 0..2 {
        let frame = nic.pop_tx_frame().unwrap();
        nic.recycle_frame(frame);
        assert!(nic.tx_poll_ready());
        nic.poll(3);
    }
    assert!(!nic.tx_poll_ready());
    assert!(nic.dev.tx_queue.is_empty());
    nic.mdns_announce(4);
    nic.deactivate_external_link();
    assert!(!nic.tx_poll_ready());
    assert!(nic.dev.tx_queue.is_empty());
}

/// One 64-frame turn. Keep the rest of the sender's backlog for the next turn.
fn deliver(src: &mut CorgosNetStack, dst: &mut CorgosNetStack, ring: NicShmRing) {
    for _ in 0..64 {
        let Some(frame) = src.pop_tx_frame() else {
            break;
        };
        assert!(ring.push_rx(&frame));
        src.recycle_frame(frame);
    }
    ring.drain_rx_batch(|frame| dst.ingest_rx_slice(frame));
    assert_eq!(ring.rx_batch_len(), 0);
}

fn run(ring: NicShmRing, samples: usize, rounds: usize) {
    let a_ip = [10, 0, 2, 15];
    let b_ip = [10, 0, 2, 2];
    let mut a = CorgosNetStack::new([2, 0, 0, 0, 0, 1], a_ip, b_ip);
    let mut b = CorgosNetStack::new([2, 0, 0, 0, 0, 2], b_ip, a_ip);
    a.set_tx_watermark(NIC_RING_SLOTS);
    b.set_tx_watermark(NIC_RING_SLOTS);
    let mut now = 0;
    let mut max_tx = 0;
    let mut turn = |a: &mut CorgosNetStack, b: &mut CorgosNetStack| {
        now += 1_000_000;
        a.poll(now);
        b.poll(now);
        max_tx = max_tx.max(a.dev.tx_queue.len()).max(b.dev.tx_queue.len());
        deliver(a, b, ring);
        deliver(b, a, ring);
        now
    };
    let listener = b.create_socket(SOCK_STREAM).unwrap();
    b.bind(listener, 0, 8080).unwrap();
    b.listen(listener).unwrap();
    let mut pairs = Vec::new();
    let mut at = 0;
    for i in 0..STREAMS {
        let client = a.create_socket(SOCK_STREAM).unwrap();
        a.connect(client, u32::from_be_bytes(b_ip), 8080, at)
            .unwrap();
        for _ in 0..10 {
            at = turn(&mut a, &mut b);
        }
        let peer = b.accept_try(listener).unwrap().expect("handshake");
        let bytes: Vec<_> = (0..PAYLOAD).map(|n| (n ^ (n >> 8) ^ i) as u8).collect();
        pairs.push((client, peer, bytes));
    }
    let mut buf = [0; 16384];
    for sample in 0..=samples {
        let start = Instant::now();
        for _ in 0..rounds {
            for (i, (client, peer, bytes)) in pairs.iter().enumerate() {
                let (stack, sid) = if i % 2 == 0 {
                    (&mut a, client)
                } else {
                    (&mut b, peer)
                };
                assert_eq!(
                    stack.send_data_opt(*sid, 0, 0, bytes, at, false).unwrap().0,
                    PAYLOAD
                );
            }
            let mut received = [0; STREAMS];
            for _ in 0..1000 {
                at = turn(&mut a, &mut b);
                for (i, (client, peer, bytes)) in pairs.iter().enumerate() {
                    let (stack, sid) = if i % 2 == 0 {
                        (&mut b, peer)
                    } else {
                        (&mut a, client)
                    };
                    if let Some((n, _, _)) =
                        stack.try_recv_into_opt(*sid, &mut buf, at, false).unwrap()
                    {
                        assert_ne!(n, 0);
                        assert!(buf[..n] == bytes[received[i]..received[i] + n]);
                        received[i] += n;
                    }
                }
                if received == [PAYLOAD; STREAMS] {
                    break;
                }
            }
            assert_eq!(received, [PAYLOAD; STREAMS], "stalled stream");
        }
        if sample != 0 {
            eprintln!(
                "8+8 TCP {} MiB in {} us",
                (rounds * STREAMS * PAYLOAD) >> 20,
                start.elapsed().as_micros()
            );
        }
    }
    eprintln!("peak queued frames per NIC {max_tx}");
    // One last socket sweep and direct replies to one RX batch may
    // overshoot the watermark, but all fit in the 512-frame pool.
    assert!(max_tx <= NIC_RING_SLOTS + STREAMS + 64);
}

#[test]
fn every_stream_makes_progress_across_bounded_batches() {
    with_ring(|ring| run(ring, 0, 8));
}

#[test]
#[ignore = "local elapsed-time measurements only"]
fn bench_duplex() {
    with_ring(|ring| run(ring, 9, 64));
}
