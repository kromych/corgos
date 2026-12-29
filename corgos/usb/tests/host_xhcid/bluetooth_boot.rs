//! End-to-end boot link tests. Real DMA rings and driver event processing,
//! including completion ordering, without issuing a physical USB transfer.
use super::*;
use corgos_usb::xhci_hcd::TRB_FLAG_ISP;

#[test]
fn same_ub500_keeps_a_static_identity_across_leases() {
    let mut backing = alloc_aligned_dma_backing(64);
    let id = (0x2357, 0x0604);
    let mut h = XhciHost::new(&mut backing, id);
    let first = h.call(wire::attach(id.0, id.1));
    assert_eq!(first.words[0], 0);
    assert!(wire::valid_static(first.words[5]));
    assert_eq!(h.status(wire::detach(first.words[1])), 0);
    let second = h.call(wire::attach(id.0, id.1));
    assert_eq!(second.words[0], 0);
    assert_ne!(first.words[1], second.words[1]);
    assert_eq!(first.words[5], second.words[5]);
    assert_eq!(h.clear_toggles(), wire::IDLE_NS);
    assert_eq!(h.status(wire::detach(second.words[1])), 0);
}

impl XhciHost {
    fn boot(&mut self, program: bool) -> u64 {
        assert_eq!(self.status(wire::controllers(9)), 0);
        let d = self.devices[0];
        assert_ne!(d.bt_id, 0);
        assert_eq!(
            self.status(wire::boot(d.vid, d.pid, d.bt_id + 1, program)),
            -ENODEV
        );
        let reply = self.call(wire::boot(d.vid, d.pid, d.bt_id, program));
        assert_eq!(reply.words[0], 0);
        self.advance();
        reply.words[1]
    }

    fn report(&mut self, generation: u64, expected: u64) -> String {
        let reply = self.call(wire::boot_status(generation, 9));
        assert_eq!(reply.words[..3], [0, generation, expected]);
        String::from_utf8(self.page[..reply.words[3] as usize].to_vec()).unwrap()
    }

    fn control_in(&mut self, bytes: &[u8]) {
        let (_, trb) = self.trb(1, 1);
        assert!(trb.control & TRB_FLAG_ISP != 0);
        assert_eq!(trb.status & 0x1ffff, bytes.len() as u32);
        // SAFETY: The mock DMA PA maps the backing allocation, the Data
        // Stage is live and the copy is bounded by its exact transfer size.
        unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), trb.param as *mut u8, bytes.len()) }
        self.completion(1, CC_SUCCESS, 0);
        self.advance();
    }
}

#[test]
fn rome_short_control_read_cannot_authorize_a_download() {
    for short_status in [false, true] {
        let mut backing = alloc_aligned_dma_backing(64);
        let mut h = XhciHost::new(&mut backing, DELL);
        let generation = h.boot(true);
        assert_eq!(h.trb(1, 2).1.param, (20 << 48) | 0x9c0);
        if short_status {
            let mut version = [0; 20];
            version[..2].copy_from_slice(&[2, 3]);
            h.control_in(&version);
            assert_eq!(h.trb(1, 2).1.param, (1 << 48) | 0x5c0);
        }
        let (trb_pa, data) = h.trb(1, 1);
        let last = h.trb(1, 0).0;
        assert_ne!(data.control & TRB_FLAG_ISP, 0);
        h.pending.push_back(XhciEvent::Transfer {
            trb_pa,
            dci: 1,
            slot_id: 1,
            cc: CC_SHORT_PACKET,
            residual: 1,
        });
        h.advance();
        assert_eq!(h.status(wire::detach(generation)), -EBUSY);
        h.completion(1, CC_SUCCESS, 0);
        h.advance();
        assert_eq!(h.status(wire::boot_status(generation, 9)), -ENODEV);
        assert_eq!(h.trb(1, 0).0, last);
    }
}

#[test]
fn rome_only_advances_after_full_writes_and_timer() {
    let mut backing = alloc_aligned_dma_backing(64);
    let mut h = XhciHost::new(&mut backing, DELL);
    let g = h.boot(true);
    let mut version = [0; 20];
    version[..2].copy_from_slice(&[2, 3]);
    h.control_in(&version);
    h.control_in(&[0]);
    assert_eq!(h.trb(1, 2).1.param, (28 << 48) | 0x140);
    h.report(g, wire::PENDING);
    assert_eq!(h.status(wire::recv(g, 9)), -EBUSY);
    let initial = h.hc.slots[1].rings[4].unwrap().enq;
    sys::TIME.set(5_000_000);
    h.completion(1, CC_SUCCESS, 0);
    assert_eq!(h.advance(), 20_000_000);
    sys::TIME.set(24_999_999);
    assert_eq!(h.advance(), 1);
    assert_eq!(h.hc.slots[1].rings[4].unwrap().enq, initial);
    sys::TIME.set(25_000_000);
    h.advance();
    let (pa, trb) = h.trb(4, 0);
    assert_eq!(trb.status & 0x1ffff, 1024);
    h.advance();
    assert_eq!(h.trb(4, 0).0, pa);
    assert_eq!(h.status(wire::detach(g)), -EBUSY);
    h.completion(4, CC_SUCCESS, 1);
    h.advance();
    assert_eq!(h.status(wire::boot_status(g, 9)), -ENODEV);
}

#[test]
fn intel_split_bulk_event_waits_for_command_completion() {
    let mut backing = alloc_aligned_dma_backing(64);
    let mut h = XhciHost::new(&mut backing, X1);
    let g = h.boot(false);
    let status = h.trb(1, 0).0;
    let version = [14, 13, 1, 5, 0xfc, 0, 0x37, 0xb, 1, 0x23, 1, 1, 1, 1, 0];
    h.input(5, &version[..6]);
    h.advance();
    assert_eq!(h.trb(1, 0).0, status);
    h.completion(1, CC_SUCCESS, 0);
    h.advance();
    h.input(5, &version[6..]);
    h.advance();
    assert_ne!(h.trb(1, 0).0, status);
    h.completion(1, CC_SUCCESS, 0);
    h.input(3, &[14, 10, 1, 9, 16, 0, 1, 2, 3, 4, 5, 6]);
    h.advance();
    let info = h.report(g, wire::COMPLETE);
    assert!(info.contains("steps=3"));
    assert_eq!(h.status(wire::recv(g, 9)), -EBUSY);
    assert_eq!(h.status(wire::detach(g)), 0);
}

#[test]
fn intel_final_events_on_two_pipes_do_not_require_an_extra_interrupt() {
    for ack_pipe in [3, 5] {
        let mut backing = alloc_aligned_dma_backing(64);
        let mut h = XhciHost::new(&mut backing, X1);
        let g = h.boot(true);
        h.completion(1, CC_SUCCESS, 0);
        h.input(3, &[14, 13, 1, 5, 0xfc, 0, 0x37, 11, 2, 6, 7, 9, 4, 20, 0]);
        h.advance();
        let mut params = [0; 28];
        params[..5].copy_from_slice(&[14, 26, 1, 13, 0xfc]);
        params[9] = 5;
        params[11] = 1;
        params[17..23].copy_from_slice(&[1, 2, 3, 4, 5, 6]);
        h.completion(1, CC_SUCCESS, 0);
        h.input(3, &params);
        h.advance();
        let before = h.trb(1, 0).0;
        for n in 1..=2373 {
            h.completion(4, CC_SUCCESS, 0);
            h.input(ack_pipe, &[14, 4, 1, 9, 0xfc, 0]);
            if n == 2373 {
                h.input(8 - ack_pipe, &[0xff, 5, 6, 0, 9, 0xfc, 0]);
                assert_eq!(h.advance(), 1);
                assert_eq!(h.trb(1, 0).0, before);
            }
            h.advance();
        }
        assert_ne!(h.trb(1, 0).0, before);
        assert_eq!(h.trb(1, 2).1.param, (11 << 48) | 0x20);
        h.report(g, wire::PENDING);
        // The optional Command Complete and the boot event can also
        // share one interrupt transfer.
        h.completion(1, CC_SUCCESS, 0);
        h.input(3, &[14, 4, 1, 1, 0xfc, 0, 0xff, 7, 2, 0, 1, 0, 0, 0, 0]);
        assert_eq!(h.advance(), 1);
        h.advance();
        assert_eq!(h.trb(1, 2).1.param, (3 << 48) | 0x20);
        h.report(g, wire::PENDING);
    }
}

#[test]
fn boot_rejects_a_preloaded_reply_to_the_next_request() {
    let mut backing = alloc_aligned_dma_backing(64);
    let mut h = XhciHost::new(&mut backing, X1);
    let g = h.boot(true);
    let before = h.trb(1, 0).0;
    h.completion(1, CC_SUCCESS, 0);
    h.input(
        3,
        &[
            14, 13, 1, 5, 0xfc, 0, 0x37, 11, 2, 0x23, 7, 9, 4, 20, 0, 14, 10, 1, 9, 16, 0, 1, 2, 3,
            4, 5, 6,
        ],
    );
    h.advance();
    assert!(h.report(g, wire::FAILED).contains("trailing"));
    assert_eq!(h.trb(1, 0).0, before);
    assert_eq!(h.hc.slots[1].rings[3].unwrap().enq, 1);
}

#[test]
fn no_splicing_or_retry_on_silent_or_mixed_endpoint_reply() {
    for mixed in [false, true] {
        let mut backing = alloc_aligned_dma_backing(64);
        let mut h = XhciHost::new(&mut backing, X1);
        let g = h.boot(true);
        let last = h.trb(1, 0).0;
        h.completion(1, CC_SUCCESS, 0);
        if mixed {
            h.input(3, &[14, 13, 1, 5, 0xfc, 0]);
            h.input(5, &[0x37, 0xb, 1, 0x23, 1, 1, 1, 1, 0]);
        }
        h.advance();
        h.report(g, wire::PENDING);
        sys::TIME.set(4_000_000_001);
        h.advance();
        assert!(h.report(g, wire::FAILED).contains("timeout"));
        assert_eq!(h.trb(1, 0).0, last);
        assert_eq!(h.status(wire::recv(g, 9)), -EBUSY);
        assert_eq!(h.status(wire::detach(g)), 0);
    }
}

#[test]
fn ub500_download_wraps_the_control_ring_and_requires_readback() {
    let mut backing = alloc_aligned_dma_backing(64);
    let mut h = XhciHost::new(&mut backing, (0x2357, 0x0604));
    let g = h.boot(true);
    let reply = |h: &mut XhciHost, event: &[u8]| {
        h.completion(1, CC_SUCCESS, 0);
        h.input(3, event);
        h.advance();
    };
    reply(
        &mut h,
        &[14, 12, 1, 1, 16, 0, 10, 11, 0, 10, 93, 0, 0x61, 0x87],
    );
    reply(&mut h, &[14, 5, 1, 0x6d, 0xfc, 0, 1]);
    reply(&mut h, &[14, 6, 1, 0x61, 0xfc, 0, 0, 0]);
    let mut total = 0;
    for n in 0..120 {
        let index = if n == 119 { n | 0x80 } else { n };
        let (_, data) = h.trb(1, 1);
        let len = (data.status & 0x1ffff) as usize;
        assert!((4..=256).contains(&len));
        // SAFETY: The mock USB hardware owns this live, bounded command
        // buffer until the Status Stage below. The arena remains mapped.
        let prefix = unsafe { std::slice::from_raw_parts(data.param as *const u8, 4) };
        assert_eq!(prefix, [0x20, 0xfc, (len - 3) as u8, index]);
        total += len - 4;
        reply(&mut h, &[14, 5, 1, 0x20, 0xfc, 0, index]);
    }
    assert_eq!(total, 30_210);
    h.report(g, wire::PENDING);
    reply(
        &mut h,
        &[14, 12, 1, 1, 16, 0, 10, 0xc6, 0xdf, 10, 93, 0, 0x22, 0xd9],
    );
    assert!(h.report(g, wire::COMPLETE).contains("Loaded"));
    assert_eq!(h.status(wire::detach(g)), 0);
}

#[test]
fn repeated_barrot_probes_reuse_toggles_and_wrap_parked_rings() {
    let mut backing = alloc_aligned_dma_backing(64);
    let mut h = XhciHost::new(&mut backing, (0x33fa, 0x0010));
    let baseline = h.arena.used_pages();
    // A single interrupt packet per probe flips the radio's DATA PID.
    // Both sides must keep that toggle, even across all three ring wraps.
    for turn in 0..PAGE_TRBS + 4 {
        let g = h.boot(false);
        if turn != 0 {
            // Model the two IN doorbells restarting their stopped contexts.
            for dci in [3, 5] {
                h.set_ep(1, dci, 1, dci);
            }
        }
        assert_eq!(h.arena.used_pages(), baseline + 4);
        assert_eq!(h.trb(1, 2).1.param, (3 << 48) | 0x20);
        h.completion(1, CC_SUCCESS, 0);
        h.input(3, &[14, 12, 1, 1, 16, 0, 9, 1, 2, 9, 3, 4, 5, 6]);
        h.advance();
        assert!(h.report(g, wire::COMPLETE).contains("manufacturer 0403"));
        h.advance();
        assert_eq!(
            h.hc.slots[1].rings[3].unwrap().enq,
            (turn + 1) % (PAGE_TRBS - 1)
        );
        assert_eq!(h.status(wire::detach(g)), 0);
        assert_eq!(h.arena.used_pages(), baseline + 3);
        assert!(h.pending.is_empty());
    }
    use stop::Command::*;
    assert_eq!(h.commands[0].0, Configure);
    assert!(h.commands[1..]
        .iter()
        .all(|(c, _)| matches!(c, Stop(_) | Park(_))));
    assert_eq!(
        h.commands.iter().filter(|(c, _)| *c == Park(3)).count(),
        PAGE_TRBS + 4
    );
}

#[test]
fn standard_probe_never_emits_vendor_commands_or_a_reset() {
    for program in [false, true] {
        let mut backing = alloc_aligned_dma_backing(64);
        let mut h = XhciHost::new(&mut backing, DONGLE);
        let g = h.boot(program);
        let (_, data) = h.trb(1, 1);
        assert_eq!(h.trb(1, 2).1.param, (3 << 48) | 0x20);
        // SAFETY: The recorded three-byte output is owned by the mock
        // controller and mapped by the live arena at its simulated PA.
        assert_eq!(
            unsafe { std::slice::from_raw_parts(data.param as *const u8, 3) },
            [1, 16, 0]
        );
        h.completion(1, CC_SUCCESS, 0);
        h.input(3, &[14, 12, 1, 1, 16, 0, 9, 1, 2, 9, 3, 4, 5, 6]);
        h.advance();
        // Successful initialization keeps listening even before BOOT_STATUS.
        assert_eq!(
            h.hc.slots[1].rings[3].unwrap().enq,
            1 + usize::from(program)
        );
        let event = [0x0e, 4, 1, 3, 12, 0];
        if program {
            h.input(3, &event);
            h.advance();
        }
        assert!(h.report(g, wire::COMPLETE).contains("manufacturer 0403"));
        if program {
            assert_eq!(h.call(wire::recv(g, 9)).words[..4], [0, g, wire::EVENT, 6]);
            assert_eq!(&h.page[..event.len()], &event);
        }
        assert_eq!(
            h.status(wire::recv(g, 9)),
            if program { -EAGAIN } else { -EBUSY }
        );
        assert_eq!(h.status(wire::detach(g)), 0);
    }
}
