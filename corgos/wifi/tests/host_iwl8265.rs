//! Exercise the userspace driver's INIT probe policy without a PCI device.
extern crate alloc;
#[path = "../../user/servers/src/bin/iwlwifid/probe.rs"]
mod probe;
#[path = "../../user/servers/src/wifi_files/read.rs"]
mod read;

use corgos_wifi::iwl7265_fw as fw;
use corgos_wifi::iwl8265_fw::{
    parse_approved_firmware, FhOperation, FhTransport, APPROVED_FIRMWARE_SIZE,
};
use probe::command::{self, live, Ring, Session};
use probe::{Bus, Result8265, Upload, MS};
use std::cell::{Cell, RefCell};

// Record register writes without reading, altering or executing staged code.
// Model completion after one wait, with a configurable missing completion.
#[derive(Default)]
struct MockBus {
    time: Cell<u64>,
    clock_reads: Cell<u64>,
    interrupts: Cell<u32>,
    status_reads: Cell<usize>,
    pending: Cell<bool>,
    hung: Cell<bool>,
    lost_clock: bool,
    hung_rx: bool,
    hung_master: bool,
    delayed_rx: bool,
    writes: RefCell<Vec<(u32, u32)>>,
    staged_bytes: Cell<usize>,
    sram: Cell<Option<u32>>,
    replies: Vec<Vec<u8>>,
    sent: RefCell<Vec<Vec<u8>>>,
    completed: Cell<Option<u16>>,
    cleared: RefCell<Vec<usize>>,
    staged_tx: RefCell<Vec<(u8, u8, Vec<u8>)>>,
    transmitted: RefCell<Vec<Vec<u8>>>,
    rates: RefCell<Vec<(u8, u8)>>,
}

impl Bus for MockBus {
    fn read(&self, reg: u32) -> Result8265<u32> {
        Ok(match reg {
            fw::CSR_INT => {
                self.status_reads.set(self.status_reads.get() + 1);
                self.interrupts.get()
            }
            fw::CSR_FH_INT_STATUS => 0,
            fw::CSR_HW_REV => 0x230,
            fw::CSR_RESET => {
                if self.hung_master {
                    0
                } else {
                    fw::CSR_RESET_REG_FLAG_MASTER_DISABLED
                }
            }
            fw::FH_MEM_RSSR_RX_STATUS_REG => {
                if self.hung_rx {
                    0
                } else {
                    fw::FH_RSSR_CHNL0_RX_STATUS_CHNL_IDLE
                }
            }
            fw::CSR_GP_CNTRL if self.lost_clock => 0,
            fw::CSR_GP_CNTRL => {
                fw::CSR_GP_CNTRL_REG_FLAG_HW_RF_KILL_SW
                    | fw::CSR_GP_CNTRL_REG_FLAG_MAC_CLOCK_READY
                    | fw::CSR_GP_CNTRL_REG_FLAG_MAC_ACCESS_REQ
            }
            fw::HBUS_TARG_PRPH_RDAT => self.sram.get().unwrap_or(0x50),
            fw::FH_TX_CHICKEN_BITS_REG => 0,
            command::TX_STATUS => {
                if self.hung.get() {
                    0
                } else {
                    command::IDLE
                }
            }
            0x1af0 => self
                .writes
                .borrow()
                .iter()
                .rev()
                .find(|e| e.0 == reg)
                .map_or(0, |e| e.1),
            _ => panic!("unexpected probe read {reg:#x}"),
        })
    }

    fn write(&self, reg: u32, value: u32) {
        self.writes.borrow_mut().push((reg, value));
        if reg == fw::HBUS_TARG_WRPTR && matches!((value >> 8) as u8, live::DATA | live::MGMT) {
            let mut staged = self.staged_tx.borrow_mut();
            if let Some((q, index, _)) = staged.last() {
                assert_eq!(
                    value,
                    (u32::from(*q) << 8) | u32::from(index.wrapping_add(1))
                );
                for (queue, _, frame) in staged.drain(..) {
                    assert_eq!(queue, (value >> 8) as u8);
                    self.transmitted.borrow_mut().push(frame);
                }
            }
        }
        if reg == fw::CSR_INT {
            self.interrupts.set(self.interrupts.get() & !value);
        }
        if reg == probe::SERVICE_CFG && value & fw::FH_TCSR_TX_CONFIG_DMA_ENABLE != 0 {
            assert!(!self.pending.replace(true));
        }
    }

    fn now(&self) -> u64 {
        self.clock_reads.set(self.clock_reads.get() + 1);
        self.time.get()
    }

    fn sleep(&self, ns: u64) {
        assert!(ns > 0 && self.now() <= 6000 * MS);
        self.time.set(self.now() + ns);
        if !self.hung.get() && self.pending.replace(false) {
            self.interrupts.set(fw::CSR_INT_BIT_FH_TX);
        }
    }

    fn stage(&self, data: &[u8]) -> u64 {
        assert!(!self.pending.get());
        self.staged_bytes.set(self.staged_bytes.get() + data.len());
        0x0a_2000_0000
    }
}

impl Ring for MockBus {
    fn closed(&self) -> u16 {
        if let Some(done) = self.completed.get() {
            return done;
        }
        if self.delayed_rx && self.now() < 1000 * MS {
            return 0;
        }
        (self.sent.borrow().len() + self.transmitted.borrow().len()).min(self.replies.len()) as u16
    }
    fn page(&self, index: usize) -> &[u8] {
        &self.replies[index]
    }
    fn clear_rx(&self, index: usize) {
        self.cleared.borrow_mut().push(index);
    }
    fn tx_buffer(&self, q: u8, index: u8) -> Result8265<u64> {
        Ok(0xd_2000_0000 + live::queue_slot(q)? as u64 * 65536 + u64::from(index % 32) * 2048)
    }
    fn stage_tx(&self, p: live::TxPacket<'_>) -> Result8265<()> {
        assert_eq!(&p.header[..4], &[fw::MVM_TX_CMD, 0, p.index, p.queue]);
        assert_eq!(p.count, (p.frame.len() as u16 + 8).div_ceil(4));
        assert_eq!(p.tfd[8], 0x4d);
        if p.frame[0] == 0xd0 {
            assert_eq!(p.queue, live::MGMT);
            assert_eq!(p.tfd[3], 3);
            assert_eq!(p.header[4..6], 33u16.to_le_bytes());
            assert_eq!(p.header[16], 13); // baseline OFDM
            let addr = self.tx_buffer(p.queue, p.index)?;
            for (i, (offset, len)) in [(0, 20), (20, 64), (84, 9)].into_iter().enumerate() {
                let at = 4 + 6 * i;
                let lo = u32::from_le_bytes(p.tfd[at..at + 4].try_into().unwrap());
                let hi = u16::from_le_bytes(p.tfd[at + 4..at + 6].try_into().unwrap());
                assert_eq!(u64::from(lo) | (u64::from(hi & 15) << 32), addr + offset);
                assert_eq!(hi >> 4, len);
            }
        }
        self.staged_tx
            .borrow_mut()
            .push((p.queue, p.index, p.frame.to_vec()));
        self.rates.borrow_mut().push((p.header[16], p.header[54]));
        Ok(())
    }
    fn publish(&self, index: usize, header: [u8; 8], data: &[u8]) -> Result8265<()> {
        let mut sent = self.sent.borrow_mut();
        assert_eq!(index, sent.len());
        sent.push([&header[..], data].concat());
        Ok(())
    }
}

fn transfer() -> FhOperation<'static> {
    FhOperation::Chunk {
        dst_addr: 0x40000,
        data: &[1; 4096],
        extended: true,
    }
}

fn completion(q: u8, index: u8) -> Vec<u8> {
    let mut payload = [0; 44];
    payload[0] = 1;
    payload[36] = 1;
    payload[40] = index.wrapping_add(1);
    packet(fw::MVM_TX_CMD, u16::from_be_bytes([q, index]), &payload)
}

#[test]
fn live_wrap_reposts_consumed_slots_only_and_limits_batches() {
    let bus = MockBus {
        replies: (0..=255).map(|_| packet(0xb1, 0x8000, &[])).collect(),
        ..Default::default()
    };
    let mut session = Session::default();
    session
        .start_live(&bus, "fixture", &calibrated_radio())
        .unwrap();
    bus.completed.set(Some(248));
    assert_eq!(session.pump(&bus), Ok(32));
    assert_eq!(*bus.cleared.borrow(), (0..32).collect::<Vec<_>>());
    assert_eq!(
        bus.writes.borrow().last(),
        Some(&(fw::FH_RSCSR_CHNL0_RBDCB_WPTR_REG, 24))
    );
    while session.pump(&bus).unwrap() != 0 {}
    bus.completed.set(Some(3));
    assert_eq!(session.pump(&bus), Ok(11));
    assert_eq!(session.consumed, 259);
    bus.completed.set(Some(2));
    assert!(session.pump(&bus).is_err());
    bus.completed.set(Some(256));
    assert!(session.pump(&bus).is_err());
}

#[test]
fn station_checks_status_once_per_batch_and_again_after_preemption() {
    let bus = MockBus::default();
    let mut session = Session::default();
    session
        .start_live(&bus, "fixture", &calibrated_radio())
        .unwrap();
    let mut frame = [0u8; 64];
    frame[..2].copy_from_slice(&[8, 0x41]);
    bus.status_reads.set(0);
    let mut batch = live::Batch::begin(&bus).unwrap();
    assert_eq!(batch.irq, 0);
    assert_eq!(batch.drain(&mut session), Ok(0));
    for _ in 0..live::SLOTS - 1 {
        batch.send(session.active().unwrap(), &frame).unwrap();
    }
    assert_eq!(bus.status_reads.get(), 1);
    bus.time.set(bus.time.get() + MS / 4);
    bus.interrupts.set(fw::CSR_INT_BIT_HW_ERR);
    assert!(batch.send(session.active().unwrap(), &frame).is_err());
    assert!(live::Batch::begin(&bus).is_err());
    assert!(batch.flush().is_err());
    assert!(bus.transmitted.borrow().is_empty());
    assert_eq!(bus.staged_tx.borrow().len(), live::SLOTS - 1);
}

#[test]
fn station_data_publish_rechecks_after_preemption_and_never_rings_empty_or_faulted_batches() {
    let bus = MockBus::default();
    let mut session = Session::default();
    session
        .start_live(&bus, "fixture", &calibrated_radio())
        .unwrap();
    let mut frame = [0u8; 64];
    frame[..2].copy_from_slice(&[8, 0x41]);
    let mut batch = live::Batch::begin(&bus).unwrap();
    batch.flush().unwrap();
    let writes = bus.writes.borrow().len();
    batch.send(session.active().unwrap(), &frame).unwrap();
    batch.send(session.active().unwrap(), &frame).unwrap();
    assert_eq!(bus.writes.borrow().len(), writes);
    assert!(bus.transmitted.borrow().is_empty());
    batch.flush().unwrap();
    batch.flush().unwrap();
    assert_eq!(bus.transmitted.borrow().len(), 2);
    assert_eq!(
        &bus.writes.borrow()[writes..],
        &[(fw::HBUS_TARG_WRPTR, 0x402)]
    );
    batch.send(session.active().unwrap(), &frame).unwrap();
    bus.time.set(MS / 4);
    bus.interrupts.set(fw::CSR_INT_BIT_HW_ERR);
    assert!(batch.flush().is_err());
    assert_eq!(bus.transmitted.borrow().len(), 2);
    assert_eq!(bus.writes.borrow().len(), writes + 1);
}

#[test]
fn station_rx_periodic_only_rearms_on_fresh_rx() {
    let bus = MockBus::default();
    let periodic = fw::CSR_INT_BIT_RX_PERIODIC;
    let fh = fw::CSR_INT_BIT_FH_RX;
    for (irq, expected) in [
        (0, &[][..]),
        (fw::CSR_INT_BIT_FH_TX, &[]),
        (periodic, &[0]),
        (fh, &[0, 255]),
        (fw::CSR_INT_BIT_SW_RX, &[0, 255]),
        (fh | periodic, &[0, 255]),
    ] {
        bus.interrupts.set(irq);
        let mut writes = Vec::new();
        live::Batch::begin(&bus)
            .unwrap()
            .pace_rx(|v| writes.push(v));
        assert_eq!(writes, expected);
    }
}

#[test]
fn station_rechecks_late_rx_and_bounds_wait_for_both_tx_queues() {
    for q in [live::DATA, live::MGMT] {
        let bus = MockBus {
            replies: vec![completion(q, 0)],
            ..Default::default()
        };
        let mut session = Session::default();
        session
            .start_live(&bus, "fixture", &calibrated_radio())
            .unwrap();
        let batch = live::Batch::begin(&bus).unwrap();
        assert_eq!(batch.wait_ns(&mut session, 50 * MS), Ok(50 * MS));
        bus.completed.set(Some(0));
        let mut frame = [0; 64];
        if q == live::DATA {
            frame[..2].copy_from_slice(&[8, 0x41]);
        }
        session.active().unwrap().transmit(&bus, q, &frame).unwrap();
        assert_eq!(batch.drain(&mut session), Ok(0));
        assert_eq!(batch.wait_ns(&mut session, 50 * MS), Ok(2 * MS));
        assert_eq!(batch.wait_ns(&mut session, MS / 2), Ok(MS / 2));
        assert_eq!(batch.wait_ns(&mut session, 0), Ok(0));
        bus.completed.set(Some(1));
        assert_eq!(batch.wait_ns(&mut session, 50 * MS), Ok(0));
        assert_eq!(batch.drain(&mut session), Ok(1));
        assert_eq!(batch.wait_ns(&mut session, 50 * MS), Ok(50 * MS));
        bus.completed.set(Some(256));
        assert!(batch.wait_ns(&mut session, 50 * MS).is_err());
    }
}

#[test]
fn station_tx_credit_wrap_duplicate_and_timeout() {
    let bus = MockBus {
        replies: (0..=255)
            .map(|index| completion(live::DATA, index))
            .collect(),
        ..Default::default()
    };
    let mut session = Session::default();
    session
        .start_live(&bus, "fixture", &calibrated_radio())
        .unwrap();
    let mut frame = [0u8; 64];
    frame[..2].copy_from_slice(&[8, 0x41]);
    for batch in 1..=9 {
        let station = session.active().unwrap();
        let mut tx = live::Batch::begin(&bus).unwrap();
        let writes = bus.writes.borrow().len();
        for _ in 0..32 {
            tx.send(station, &frame).unwrap();
        }
        assert_eq!(tx.send(station, &frame), Err("station batch exhausted"));
        tx.flush().unwrap();
        assert_eq!(
            &bus.writes.borrow()[writes..],
            &[(fw::HBUS_TARG_WRPTR, 0x400 | ((u32::from(batch) * 32) & 255))]
        );
        assert!(station.transmit(&bus, live::DATA, &frame).is_err());
        assert!(station.transmit(&bus, live::MGMT, &frame).is_err());
        bus.completed.set(Some((32 * batch) & 255));
        bus.clock_reads.set(0);
        assert_eq!(session.pump(&bus), Ok(32));
        assert_eq!(bus.clock_reads.get(), 1); // one expiry check, no per-reply clock calls
        let q = session.active().unwrap().queue(live::DATA).unwrap();
        assert_eq!(
            (q.pending(), q.acked, q.failed),
            (0, u64::from(batch) * 32, 0)
        );
    }
    bus.completed.set(Some(33));
    assert_eq!(session.pump(&bus), Err("invalid station TX completion"));
    let mut session = Session::default();
    session
        .start_live(&bus, "fixture", &calibrated_radio())
        .unwrap();
    session
        .active()
        .unwrap()
        .transmit(&bus, live::DATA, &frame)
        .unwrap();
    bus.time.set(2000 * MS);
    bus.completed.set(Some(0));
    assert_eq!(session.pump(&bus), Err("station TX timeout"));
}

#[test]
fn delayed_driver_finds_tx_reply_behind_a_full_batch() {
    let mut bus = MockBus {
        replies: vec![packet(0xb1, 0x8000, &[]); probe::RX_PUBLISHED],
        ..Default::default()
    };
    let last = probe::RX_PUBLISHED - 1;
    bus.replies[last] = completion(live::DATA, 0);
    let mut session = Session::default();
    session
        .start_live(&bus, "fixture", &calibrated_radio())
        .unwrap();
    let mut frame = [0; 64];
    frame[..2].copy_from_slice(&[8, 0x41]);
    session
        .active()
        .unwrap()
        .transmit(&bus, live::DATA, &frame)
        .unwrap();
    bus.time.set(2001 * MS);
    bus.completed.set(Some(probe::RX_PUBLISHED as u16));
    assert_eq!(session.pump(&bus), Ok(probe::RX_PUBLISHED));
    assert_eq!(
        session.active().unwrap().queue(live::DATA).unwrap().acked,
        1
    );
}

#[test]
fn extended_transfer_waits_for_completion_and_restores_window() {
    let bus = MockBus::default();
    let mut upload = Upload {
        bus: &bus,
        deadline: 10 * MS,
        chunks: 0,
    };
    upload.execute(transfer()).unwrap();
    assert_eq!(upload.chunks, 1);
    assert_eq!(bus.now(), MS);
    assert_eq!(bus.interrupts.get(), 0);
    let writes = bus.writes.borrow();
    let values = |reg| {
        writes
            .iter()
            .filter(|e| e.0 == reg)
            .map(|e| e.1)
            .collect::<Vec<_>>()
    };
    assert_eq!(values(fw::HBUS_TARG_PRPH_WDAT), [0x51, 0x50]);
    assert_eq!(values(0x19c8), [0x40000]);
    assert_eq!(values(0x1948), [0x2000_0000]);
    assert_eq!(values(0x194c), [0xa000_1000]);
}

#[test]
fn stale_or_failed_completion_never_stages_and_timeout_never_advances() {
    let bus = MockBus::default();
    let mut upload = Upload {
        bus: &bus,
        deadline: 5 * MS,
        chunks: 0,
    };
    for irq in [
        fw::CSR_INT_BIT_FH_TX,
        fw::CSR_INT_BIT_SW_ERR,
        fw::CSR_INT_BIT_HW_ERR,
    ] {
        bus.interrupts.set(irq);
        assert!(upload.execute(transfer()).is_err());
    }
    assert_eq!(bus.staged_bytes.get(), 0);
    assert!(bus.writes.borrow().is_empty());
    bus.interrupts.set(0);
    bus.hung.set(true);
    assert!(upload.execute(transfer()).is_err());
    assert_eq!(bus.now(), 5 * MS);
    assert_eq!(upload.chunks, 0);
    assert!(upload.execute(FhOperation::SectionDone(1)).is_err());
    assert!(!bus.writes.borrow().iter().any(|e| e.0 == 0x1af0));
}

#[test]
fn approved_init_through_mock_driver() {
    let bytes = std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../vendor/firmware/iwlwifi-8265-36.ucode"
    ))
    .unwrap();
    let image = read::read_file(APPROVED_FIRMWARE_SIZE, 65536, |off, dst| {
        let n = dst.len().min(bytes.len() - off);
        dst[..n].copy_from_slice(&bytes[off..off + n]);
        Some(n)
    })
    .unwrap();
    let parsed = parse_approved_firmware(&image).unwrap();
    let bus = MockBus::default();
    let mut upload = Upload {
        bus: &bus,
        deadline: 1000 * MS,
        chunks: 0,
    };
    parsed.init.upload(&mut upload).unwrap();
    assert_eq!(upload.chunks, 11);
    assert_eq!(bus.staged_bytes.get(), 676_972);
    let writes = bus.writes.borrow();
    let values = |reg| {
        writes
            .iter()
            .filter(|e| e.0 == reg)
            .map(|e| e.1)
            .collect::<Vec<_>>()
    };
    assert_eq!(
        values(0x1af0),
        [
            1,
            3,
            7,
            15,
            31,
            0xffff,
            0x1ffff,
            0x3ffff,
            0x7ffff,
            0xfffff,
            u32::MAX
        ]
    );
    assert_eq!(values(fw::CSR_INT_MASK), [fw::CSR_INI_SET_MASK; 2]);
    assert_eq!(
        values(0x19c8),
        [
            0x404000, 0x800000, 0, 0x20000, 0x40000, 0x448000, 0x410000, 0x405000, 0xc0080000,
            0xc0880000, 0x80458000
        ]
    );
    assert_eq!(writes[0], (fw::HBUS_TARG_PRPH_WADDR, 0x0300_300c));
    assert_eq!(writes[1], (fw::HBUS_TARG_PRPH_WDAT, 1 << 24));
}

#[test]
fn command_queue_validates_addresses_and_stops_all_channels() {
    let bus = MockBus::default();
    assert!(command::configure(&bus, 0x123).is_err());
    assert!(command::configure(&bus, (1 << 36) - 4096).is_err());
    assert!(bus.writes.borrow().is_empty());
    command::configure(&bus, 0xd_1234_0000).unwrap();
    assert!(bus.writes.borrow().contains(&(0x19d0, 0x0d12_3400)));
    for (reported, actual) in [
        (0x400000, 0x400100),
        (0x1000, 0x1000),
        (0x467ffc, 0x467ffc),
        (0x400002, 0x400002),
    ] {
        bus.sram.set(Some(actual));
        assert!(command::start(&bus, reported, 0x80000).is_err());
        assert!(!bus
            .writes
            .borrow()
            .iter()
            .any(|(r, _)| *r == fw::HBUS_TARG_MEM_WADDR));
    }
    bus.sram.set(Some(0x400000));
    command::start(&bus, 0x400000, 0x80000).unwrap();
    assert!(bus
        .writes
        .borrow()
        .contains(&(fw::HBUS_TARG_MEM_WADDR, 0x400600)));
    command::stop(&bus).unwrap();
    assert_eq!(bus.now(), 0);
    bus.hung.set(true);
    assert_eq!(command::stop(&bus), Err("TX stop timeout"));
    assert_eq!(bus.now(), 50 * MS);
}

#[test]
fn gen1_tfd_preserves_high_bits_and_splits_first_twenty_bytes() {
    let addr = 0xd_1234_0000;
    let one = command::descriptor(addr, 8).unwrap();
    assert_eq!(&one[..10], &[0, 0, 0, 1, 0, 0, 0x34, 0x12, 0x8d, 0]);
    let two = command::descriptor(addr, 4096).unwrap();
    assert_eq!(
        &two[..16],
        &[0, 0, 0, 2, 0, 0, 0x34, 0x12, 0x4d, 1, 20, 0, 0x34, 0x12, 0xcd, 0xfe]
    );
    for args in [(addr, 7), (addr, 4097), (addr + 1, 32), (1 << 36, 16)] {
        assert!(command::descriptor(args.0, args.1).is_err());
    }
}

fn packet(op: u8, seq: u16, data: &[u8]) -> Vec<u8> {
    let mut b = (data.len() as u32 + 4).to_le_bytes().to_vec();
    b.extend([op, 0]);
    b.extend(seq.to_le_bytes());
    b.extend(data);
    b.resize(b.len().next_multiple_of(64), 0);
    b
}

fn section(seq: u16, id: u16, data: &[u8]) -> Vec<u8> {
    let mut payload = vec![0, 0];
    payload.extend((data.len() as u16).to_le_bytes());
    payload.extend(id.to_le_bytes());
    payload.extend([0, 0]);
    payload.extend(data);
    packet(0x88, seq, &payload)
}

fn nvm() -> MockBus {
    let mut reg = [0; 102];
    reg[0] = 1;
    reg[28] = 1;
    MockBus {
        replies: vec![
            section(0, 1, &[0x42, 0x0a, 0, 0]),
            section(1, 12, &[0, 0, 0, 0x71, 3, 0, 0, 0]),
            section(2, 3, &reg),
            section(3, 11, &[0, 0, 2, 0xcc, 0xaa, 0xff, 0xee, 0]),
            section(4, 10, &[1, 0]),
        ],
        ..Default::default()
    }
}

#[test]
fn missing_x1_override_still_requires_hardware_and_wfmp() {
    let mut bus = nvm();
    // X1 8265 API 36, offset=0, requested len=2048, no echo, status=0x100.
    bus.replies[3] = packet(0x88, 3, &[0, 0, 0, 8, 0, 0, 0, 1]);
    let wfmp = Some([2, 3, 4, 5, 6, 7]);
    let radio = Session::default().radio(&bus, 0x330018, wfmp).unwrap();
    assert!(!radio.mac_override);
    assert_eq!(bus.sent.borrow().len(), 5);
    bus.sent.borrow_mut().clear();
    assert!(Session::default().radio(&bus, 0x330018, None).is_err());
    bus.sent.borrow_mut().clear();
    bus.replies[4][15] = 1;
    assert!(Session::default().radio(&bus, 0x330018, wfmp).is_err());
    bus.sent.borrow_mut().clear();
    bus.replies[3][15] = 2;
    assert!(Session::default().radio(&bus, 0x330018, wfmp).is_err());
    assert_eq!(bus.sent.borrow().len(), 4);
}

#[test]
fn nvm_reads_only_cache_and_validates_mac_source_and_response() {
    let bus = nvm();
    let mut session = Session::default();
    let radio = session
        .radio(&bus, 0x330018, Some([2, 3, 4, 5, 6, 7]))
        .unwrap();
    assert_eq!(
        (radio.phy, radio.version, radio.channels),
        (0x310018, 0x0a42, 2)
    );
    assert!(!radio.mac_override);
    assert_eq!(
        (session.last_op, session.section, session.issued),
        (0x88, 0, 5)
    );
    for (seq, id) in [1, 12, 3, 11, 10].into_iter().enumerate() {
        assert_eq!(
            bus.sent.borrow()[seq],
            [0x88, 1, seq as u8, 0, 8, 0, 0, 0, 0, 0, id, 0, 0, 0, 0, 8]
        );
    }
    assert!(Session::default().radio(&nvm(), 0x330018, None).is_err());
    let mut bus = nvm();
    bus.replies[3] = section(3, 11, &[0, 0, 2, 3, 4, 5, 6, 7]);
    assert!(
        Session::default()
            .radio(&bus, 0x330018, None)
            .unwrap()
            .mac_override
    );
    assert_eq!(bus.sent.borrow().len(), 4);
    let mut bus = nvm();
    for reply in &mut bus.replies {
        reply[12..14].fill(0);
    }
    let mut s = Session::default();
    let radio = s.radio(&bus, 0x330018, Some([2, 3, 4, 5, 6, 7])).unwrap();
    assert_eq!(radio.version, 0x0a42);
    assert_eq!(s.last_rx, Some((0, 0x88, 10)));
    assert!(s.nvm_header.is_none());
    for (offset, byte) in [(5, 2), (6, 1), (8, 1), (10, 7), (14, 1)] {
        let mut bus = nvm();
        bus.replies[0][offset] = byte;
        assert!(Session::default()
            .radio(&bus, 0x330018, Some([2, 3, 4, 5, 6, 7]))
            .is_err());
        assert_eq!(bus.sent.borrow().len(), 1);
    }
}

fn calibrate_page() -> Vec<u8> {
    let mut page = packet(0x6a, 0, &[]);
    for (kind, group) in [(5, 1), (4, 0), (1, 0), (5, 0), (2, 0)] {
        page.extend(packet(0x6b, 0x8000, &[kind, 0, 2, 0, group, 0]));
    }
    page.extend(packet(0x04, 0x8000, &[]));
    page
}

#[test]
fn calibration_keeps_trailing_notifications_and_orders_replay() {
    let bus = MockBus {
        replies: vec![calibrate_page()],
        ..Default::default()
    };
    let mut session = Session::default();
    session.calibrate(&bus, &[0; 12]).unwrap();
    assert_eq!(
        session
            .calibration
            .commands()
            .map(|d| (d[0], d[4]))
            .collect::<Vec<_>>(),
        [(1, 0), (2, 0), (4, 0), (5, 0), (5, 1)]
    );
    for (offset, byte) in [(64 + 12, 0), (64 + 12, 2), (64 + 10, 9), (64 + 8, 3)] {
        let mut page = calibrate_page();
        page[offset] = byte;
        let bus = MockBus {
            replies: vec![page],
            ..Default::default()
        };
        assert!(Session::default().calibrate(&bus, &[0; 12]).is_err());
    }
}

#[test]
fn bounded_commands_abort_on_timeout_fault_and_exhaustion() {
    let bus = MockBus::default();
    assert_eq!(
        Session::default().send(&bus, 0x88, &[]),
        Err("command timeout")
    );
    assert_eq!(bus.now(), 1000 * MS);
    let bus = MockBus {
        replies: vec![packet(0x6a, 0, &[])],
        ..Default::default()
    };
    assert_eq!(
        Session::default().calibrate(&bus, &[0; 12]),
        Err("calibration timeout")
    );
    assert_eq!(bus.now(), 2000 * MS);
    let bus = MockBus {
        replies: vec![packet(0x88, 0, &[])],
        ..Default::default()
    };
    let mut s = Session::default();
    s.send(&bus, 0x88, &[]).unwrap();
    bus.time.set(6000 * MS);
    assert!(s.send(&bus, 0x88, &[]).is_err());
    assert_eq!(bus.sent.borrow().len(), 1);
    let mut s = Session::default();
    bus.interrupts.set(fw::CSR_INT_BIT_HW_ERR);
    assert!(s.send(&bus, 0x88, &[]).is_err());
    bus.interrupts.set(0);
    s.issued = command::COMMANDS;
    assert!(s.send(&bus, 0x88, &[]).is_err());
    assert_eq!(bus.sent.borrow().len(), 1);
}

fn calibrated_radio() -> command::Radio {
    let mut bus = nvm();
    let mut reg = vec![0; 2048];
    for i in [0, 5, 10, 43] {
        reg[2 * i] = 9;
        reg[2 * i + 1] = 1;
    }
    let mut tail = vec![0; 400];
    tail[2 * 0x4c7 - 2048] = 1;
    let mut rest = section(3, 3, &tail);
    rest[8..10].copy_from_slice(&2048u16.to_le_bytes());
    bus.replies.truncate(2);
    bus.replies.extend([
        section(2, 3, &reg),
        rest,
        section(4, 11, &[0, 0, 2, 3, 4, 5, 6, 7]),
    ]);
    let radio = Session::default().radio(&bus, 0x330018, None).unwrap();
    assert_eq!(bus.sent.borrow()[3][12..14], 2048u16.to_le_bytes());
    radio
}

fn listen_bus() -> MockBus {
    let mut dqa = packet(0, 1, &[]);
    dqa[5] = 5;
    let mut profile = vec![0; 16 + 4 * 51];
    profile[12] = 51;
    for i in [0, 5, 10] {
        profile[16 + 4 * i] = 1;
        profile[17 + 4 * i] = 1;
    }
    profile[16 + 4 * 5] |= 16; // radar restricted, skip even though permitted by NVM
    let mut page = packet(0x0d, 7, &[]);
    let mut beacon = [0; 44];
    beacon[0] = 36;
    beacon[4] = 0x80;
    beacon[40] = 3;
    page.extend(packet(0xc1, 0x8000, &beacon));
    beacon[40] = 0; // bad CRC
    page.extend(packet(0xc1, 0x8000, &beacon));
    beacon[0] = 72; // truncated MPDU
    page.extend(packet(0xc1, 0x8000, &beacon));
    let mut complete = [0; 16];
    complete[6] = 1;
    page.extend(packet(0x0f, 0x8000, &complete));
    MockBus {
        replies: vec![
            packet(0x9b, 0, &[]),
            dqa,
            packet(0x1d, 2, &[0, 1, 8, 1]),
            packet(0x18, 3, &[1, 0, 0, 0]),
            packet(0x77, 4, &[]),
            packet(0xc8, 5, &profile),
            packet(0xc, 6, &[]),
            page,
        ],
        ..Default::default()
    }
}

#[test]
fn passive_sweep_intersects_profiles_without_active_probe_data() {
    let bus = listen_bus();
    let mut session = Session::default();
    let radio = calibrated_radio();
    assert_eq!(session.listen(&bus, &radio).unwrap(), Some((2, 1)));
    assert!(session.listen(&bus, &radio).is_err());
    let sent = bus.sent.borrow();
    assert_eq!(sent.len(), 8);
    assert_eq!(sent[1][1], 5);
    assert_eq!(sent[3].len(), 8 + 48);
    assert_eq!(sent[3][8 + 35], 4);
    assert_eq!(&sent[5][8..11], b"ZZ\x10");
    assert_eq!(sent[6][8 + 35], 0);
    assert_eq!(&sent[6][8 + 36..8 + 39], &[1, 11, 0]);
    let body = &sent[7][8..];
    assert_eq!(body.len(), 1684);
    assert_eq!(body[12], 0x0c);
    assert_eq!(body[45], 2);
    assert_eq!(
        &body[48..64],
        &[0, 0, 0, 0, 1, 1, 0, 0, 0, 0, 0, 0, 11, 1, 0, 0]
    );
    assert_eq!(body[466], 1);
    assert!(body[467..].iter().all(|v| *v == 0));
}

#[test]
fn passive_sweep_rejects_unconfirmed_setup_and_stale_completions() {
    let radio = calibrated_radio();
    let skip = Session::default()
        .radio(&nvm(), 0x330018, Some([2, 3, 4, 5, 6, 7]))
        .unwrap();
    let bus = listen_bus();
    assert_eq!(Session::default().listen(&bus, &skip), Ok(None));
    assert!(bus.sent.borrow().is_empty());
    for (index, offset, byte) in [
        (1, 5, 0),
        (2, 9, 0),
        (3, 8, 0),
        (5, 8, 3),
        (5, 20, 52),
        (7, 264, 1),
        (7, 270, 2),
    ] {
        let mut bus = listen_bus();
        bus.replies[index][offset] = byte;
        assert!(Session::default().listen(&bus, &radio).is_err());
        assert_eq!(bus.sent.borrow().len(), index + 1);
    }
    let mut bus = listen_bus();
    bus.replies[6].extend(packet(0xc9, 0x8000, &[]));
    assert!(Session::default().listen(&bus, &radio).is_err());
    assert_eq!(bus.sent.borrow().len(), 7);
    let mut bus = listen_bus();
    bus.replies[7].truncate(64);
    assert_eq!(
        Session::default().listen(&bus, &radio),
        Err("passive scan timeout")
    );
    assert_eq!(bus.now(), 1500 * MS);
}

#[test]
fn late_completions_cannot_advance_upload_or_command() {
    let bus = MockBus {
        delayed_rx: true,
        replies: vec![packet(0x88, 0, &[])],
        ..Default::default()
    };
    let mut session = Session::default();
    assert_eq!(session.send(&bus, 0x88, &[]), Err("command timeout"));
    assert_eq!(session.consumed, 0);
    let bus = MockBus::default();
    let mut upload = Upload {
        bus: &bus,
        deadline: MS,
        chunks: 0,
    };
    assert_eq!(upload.execute(transfer()), Err("FH chunk timeout"));
    assert_eq!(upload.chunks, 0);
}

#[test]
fn every_shutdown_path_disables_pci_even_if_device_stop_failed() {
    for (rev, clock, tx, rx, master, elapsed, error) in [
        (0x230, false, false, false, false, 5, None),
        (
            0x230,
            false,
            true,
            false,
            false,
            55,
            Some("TX stop timeout"),
        ),
        (
            0x230,
            false,
            false,
            true,
            false,
            55,
            Some("RX stop timeout"),
        ),
        (
            0x230,
            true,
            false,
            false,
            false,
            5,
            Some("MAC access lost before RX stop"),
        ),
        (
            0x230,
            false,
            true,
            true,
            true,
            150,
            Some("stop master timeout"),
        ),
        (
            0x240,
            false,
            false,
            false,
            false,
            0,
            Some("hardware changed before stop"),
        ),
    ] {
        let bus = MockBus {
            lost_clock: clock,
            hung_rx: rx,
            hung_master: master,
            ..Default::default()
        };
        bus.hung.set(tx);
        let called = Cell::new(false);
        let (stop, disabled) = probe::quiesce(&bus, rev, true, true, || {
            assert!(!called.replace(true));
            assert_eq!(bus.now(), elapsed * MS);
            false
        });
        assert_eq!(stop.err(), error);
        assert!(called.get() && !disabled);
        let writes = bus.writes.borrow();
        if rev != 0x230 {
            assert!(writes.is_empty());
        } else {
            assert!(writes
                .iter()
                .any(|&(r, v)| r == fw::CSR_RESET && v & fw::CSR_RESET_REG_FLAG_STOP_MASTER != 0));
            assert_eq!(
                writes.contains(&(fw::FH_MEM_RCSR_CHNL0_CONFIG_REG, 0)),
                !clock
            );
        }
    }
    let bus = MockBus::default();
    assert_eq!(
        probe::quiesce(&bus, 0x230, false, false, || true),
        (Ok(()), true)
    );
    assert!(!bus
        .writes
        .borrow()
        .contains(&(fw::FH_MEM_RCSR_CHNL0_CONFIG_REG, 0)));
}

mod station {
    mod block_ack;
    use super::*;
    use command::station::{valid, Station};
    use corgos_wifi::{crypto, ieee80211 as wlan, WifiConfig};
    const AP: [u8; 6] = [2, 0, 0, 0, 0, 1];
    const LOCAL: [u8; 6] = [2, 3, 4, 5, 6, 7];
    fn config() -> WifiConfig {
        WifiConfig {
            ssid: "fixture".into(),
            psk: "example passphrase".into(),
        }
    }
    fn from_ap(kind: u8, flags: u8) -> Vec<u8> {
        let mut f = vec![0; 24];
        f[..2].copy_from_slice(&[kind, flags]);
        f[4..10].copy_from_slice(&LOCAL);
        f[10..16].copy_from_slice(&AP);
        f[16..22].copy_from_slice(&AP);
        f
    }
    fn mpdu(frame: &[u8]) -> Vec<u8> {
        let mut data = (frame.len() as u32).to_le_bytes().to_vec();
        data.extend(frame);
        data.extend([3, 0, 0, 0]);
        packet(fw::MVM_REPLY_RX_MPDU_CMD, 0x8000, &data)
    }
    fn scan(allowed: bool) -> MockBus {
        scan_with_ht(allowed, false)
    }
    fn append_ht(ies: &mut Vec<u8>) {
        ies.extend([45, 26, 12, 0, 0, 255, 255]);
        ies.extend([0; 21]);
        ies.extend([221, 24, 0, 0x50, 0xf2, 2, 1, 1]);
        ies.extend([0; 18]);
    }
    fn scan_with_ht(allowed: bool, ht: bool) -> MockBus {
        let mut bus = listen_bus();
        // Channel 153 is index 43 in the 8000 extended channel map.
        bus.replies[5][8 + 16 + 43 * 4..8 + 18 + 43 * 4]
            .copy_from_slice(&[if allowed { 9 } else { 1 }, 1]);
        let mut beacon = from_ap(0x80, 0);
        beacon.extend([0; 8]);
        beacon.extend([100, 0, 0x11, 0, 0, 7]);
        beacon.extend(b"fixture");
        beacon.extend([1, 3, 0x8c, 0x98, 108]);
        let mut phy = [0; 24];
        phy[22] = 153;
        let mut page = packet(fw::MVM_REPLY_RX_PHY_CMD, 0x8000, &phy);
        page.extend(mpdu(&beacon)); // privacy bit only is insufficient
        beacon.extend(wlan::WPA2_CCMP_RSN_IE);
        if ht {
            append_ht(&mut beacon);
        }
        page.extend(mpdu(&beacon));
        page.extend_from_slice(&bus.replies[7]);
        bus.replies[7] = page;
        bus
    }
    fn updated_profile(bus: &MockBus, seq: u8, change: [u8; 4]) -> Vec<u8> {
        let mut reply = bus.replies[5].clone();
        reply[6] = seq;
        reply[12..14].copy_from_slice(&change[..2]);
        reply[15] = change[2];
        reply
    }

    fn sweep(seq: u8, change: [u8; 4]) -> Vec<u8> {
        let mut page = scan(true).replies[7].clone();
        for p in page.as_chunks_mut::<64>().0 {
            if p[4] == 0x0d {
                p[6] = seq;
            }
        }
        let complete = page.split_off(page.len() - 64);
        page.extend(packet(0xc9, 0x8000, &change));
        page.extend(complete);
        page
    }

    #[test]
    fn refresh_discards_old_candidate_and_rechecks_the_radio_before_tx() {
        let change = [b'S', b'U', 5, 0];
        let mut bus = scan(true);
        bus.replies[7] = sweep(7, change);
        let profile = updated_profile(&bus, 8, change);
        bus.replies
            .extend([profile, packet(0x0c, 9, &[]), sweep(10, change)]);
        let mut session = Session::default();
        let radio = calibrated_radio();
        session.start_live(&bus, "fixture", &radio).unwrap();
        assert_eq!(session.listen(&bus, &radio), Ok(Some((1, 3))));
        assert_eq!(&bus.sent.borrow()[8][8..12], &change);
        let live = session.active().unwrap();
        assert_eq!((live.profile_updates, live.profile_source), (1, Some(5)));
        assert_eq!(live.candidate.as_ref().unwrap().channel, 153);
        assert!(bus.transmitted.borrow().is_empty());
        bus.replies.push(packet(0xc9, 0x8000, &change));
        bus.completed.set(Some(12));
        assert_eq!(session.pump(&bus), Err("regulatory profile changed"));

        let mut bus = scan(true);
        bus.replies[7] = sweep(7, change);
        let mut profile = updated_profile(&bus, 8, change);
        let last = bus.replies[7].len() - 64;
        bus.replies[7][last + 14] = 2; // firmware aborted at channel change
        profile[8 + 16 + 43 * 4] |= 16; // now radar restricted
        bus.replies.push(profile);
        let mut session = Session::default();
        session.start_live(&bus, "fixture", &radio).unwrap();
        assert_eq!(session.listen(&bus, &radio), Ok(None));
        assert!(session.active().unwrap().candidate.is_none());
        assert!(session.configure(&bus, &radio).is_err());
        assert!(bus.transmitted.borrow().is_empty());
    }

    #[test]
    fn invalid_or_unstable_country_hints_do_not_enable_transmission() {
        let radio = calibrated_radio();
        for change in [
            [b'?', b'U', 5, 0],
            [b'S', b'U', 0x11, 0],
            [b'S', b'U', 5, 1],
        ] {
            let mut session = Session::default();
            session
                .start_live(&MockBus::default(), "fixture", &radio)
                .unwrap();
            let mut bus = scan(true);
            bus.replies[7] = sweep(7, change);
            assert_eq!(
                session.listen(&bus, &radio),
                Err("invalid MCC notification")
            );
            assert_eq!(bus.sent.borrow().len(), 8);
            assert!(bus.transmitted.borrow().is_empty());
        }
        let mut bus = scan(true);
        let change = [b'S', b'U', 5, 0];
        let other = [b'A', b'C', 5, 0];
        bus.replies[7] = sweep(7, change);
        let first = updated_profile(&bus, 8, change);
        let second = updated_profile(&bus, 11, other);
        bus.replies.extend([
            first,
            packet(0xc, 9, &[]),
            sweep(10, other),
            second,
            packet(0xc, 12, &[]),
            sweep(13, change),
        ]);
        let mut session = Session::default();
        session.start_live(&bus, "fixture", &radio).unwrap();
        assert_eq!(
            session.listen(&bus, &radio),
            Err("unstable regulatory profile")
        );
        assert_eq!(bus.sent.borrow().len(), 14);
        assert!(session.active().unwrap().candidate.is_none());
        assert!(bus.transmitted.borrow().is_empty());
    }

    fn key_packets() -> (Vec<u8>, Vec<u8>, [u8; 16]) {
        let conf = config();
        let mut ap = wlan::Wpa2Handshake::new(&conf.psk, &conf.ssid, AP, LOCAL, 0);
        ap.snonce = [8; 32];
        let mut e = vec![0; 99];
        e[..9].copy_from_slice(&[2, 3, 0, 95, 2, 0, 0x8a, 0, 16]);
        e[16] = 1;
        e[17..49].fill(9);
        ap.handle_eapol(&e).unwrap();
        let mut f = from_ap(0x08, 2);
        f.extend([0xaa, 0xaa, 3, 0, 0, 0, 0x88, 0x8e]);
        let first = mpdu(&[&f[..], &e].concat());
        let mut kde = wlan::WPA2_CCMP_RSN_IE.to_vec();
        kde.extend([0xdd, 22, 0, 0x0f, 0xac, 1, 1, 0]);
        kde.extend([7; 16]);
        kde.extend([0xdd, 0]);
        let wrapped = crypto::aes_key_wrap(&ap.kek, &kde).unwrap();
        e[2..4].copy_from_slice(&(95 + wrapped.len() as u16).to_be_bytes());
        e[5..7].copy_from_slice(&0x13cau16.to_be_bytes());
        e[16] = 2;
        e[97..99].copy_from_slice(&(wrapped.len() as u16).to_be_bytes());
        e.extend(wrapped);
        let mic = crypto::hmac_sha1(&ap.kck, &e);
        e[81..97].copy_from_slice(&mic[..16]);
        f.extend(e);
        (first, mpdu(&f), ap.tk)
    }

    #[test]
    fn configured_wpa2_only_and_restricted_channel_never_transmits() {
        assert!(!valid(&WifiConfig {
            psk: String::new(),
            ..config()
        }));
        let mut session = Session::default();
        let bus = scan(false);
        let radio = calibrated_radio();
        session.start_live(&bus, "fixture", &radio).unwrap();
        assert_eq!(session.listen(&bus, &radio), Ok(None));
        assert!(session.configure(&bus, &radio).is_err());
        assert!(bus.transmitted.borrow().is_empty());
        let mut session = Session::default();
        let bus = scan(true);
        session.start_live(&bus, "other", &radio).unwrap();
        session.listen(&bus, &radio).unwrap();
        assert!(!session.active().unwrap().matched_ssid);
        assert!(session.configure(&bus, &radio).is_err());
        assert!(bus.transmitted.borrow().is_empty());
    }

    #[test]
    fn only_matching_executed_time_event_start_permits_association() {
        let mut response = [0; 16];
        response[8] = 42;
        let mut notice = [0; 24];
        notice[8] = 42;
        notice[16] = 1;
        notice[20] = 1;
        let mut te = live::AssociationEvent::default();
        assert!(te.response(&response[..12]).is_err());
        response[4] = 1;
        assert!(te.response(&response).is_err());
        response[4] = 0;
        response[0] = 1;
        let uid = te.response(&response).unwrap();
        assert_eq!(te.started(uid), Ok(false));
        assert!(te.notify(&notice[..20]).is_err());
        notice[8] = 41;
        te.notify(&notice).unwrap();
        assert_eq!(te.started(uid), Ok(false));
        notice[8] = 42;
        notice[20] = 0;
        te.notify(&notice).unwrap();
        assert!(te.started(uid).is_err());
        notice[20] = 1;
        te.notify(&notice).unwrap();
        assert_eq!(te.started(uid), Ok(true));
        notice[16] = 2;
        te.notify(&notice).unwrap();
        assert!(te.started(uid).is_err());
    }

    fn exchange(ht: bool) -> (MockBus, Session, Station, wlan::ScannedBss, [u8; 16]) {
        let mut bus = scan_with_ht(true, ht);
        let mut event = [0; 16];
        // The echoed status is only diagnostic. A successful START
        // in this same page must be retained until its UID is known.
        event[8] = 42;
        let mut start = [0; 24];
        start[8] = 42;
        start[16] = 1;
        start[20] = 1;
        let mut auth = from_ap(0xb0, 0);
        auth.extend([0, 0, 2, 0, 0, 0]);
        let mut assoc = from_ap(0x10, 0);
        assoc.extend([0x11, 0, 0, 0, 1, 0xc0]);
        assoc.extend([1, 2, 0x8c, 0x98]);
        if ht {
            append_ht(&mut assoc);
        }
        let (first, third, tk) = key_packets();
        bus.replies.extend([
            packet(8, 8, &[]),
            packet(0x28, 9, &[]),
            packet(0x2b, 10, &[0; 4]),
            packet(0x18, 11, &[1, 0, 0, 0]),
            packet(0x1d, 12, &[0, 0, 8, 5]),
            packet(0x1d, 13, &[0, 0, 0, 4]),
            packet(0x18, 14, &[1, 0, 0, 0]),
            [packet(0x29, 15, &event), packet(0x2a, 0x8000, &start)].concat(),
            [completion(5, 0), mpdu(&auth)].concat(),
            [completion(5, 1), mpdu(&assoc), first].concat(),
            packet(0x18, 16, &[1, 0, 4, 0]),
            packet(0x28, 17, &[]),
            packet(0x2c, 18, &[]),
            packet(0xd0, 19, &[]),
            [completion(4, 0), third.clone()].concat(),
            [completion(4, 1), third].concat(),
        ]);
        let mut session = Session::default();
        let mut radio = calibrated_radio();
        radio.ht = ht;
        session.start_live(&bus, "fixture", &radio).unwrap();
        assert_eq!(session.listen(&bus, &radio), Ok(Some((1, 3))));
        let peer = session.configure(&bus, &radio).unwrap();
        assert!(session.active().unwrap().matched_ssid);
        assert_eq!(peer.channel, 153);
        let station = Station::new(&config(), &peer, LOCAL, [8; 32]).unwrap();
        (bus, session, station, peer, tk)
    }

    fn send_data(
        bus: &MockBus,
        session: &mut Session,
        station: &mut Station,
        eth: &[u8],
    ) -> Result8265<()> {
        let mut batch = live::Batch::begin(bus)?;
        station.transmit(&mut batch, session, eth)?;
        batch.flush()
    }

    #[test]
    fn authorized_station_exchanges_protected_ethernet_after_final_ack() {
        let (mut bus, mut session, mut station, peer, tk) = exchange(false);
        let mut eth = vec![0xff; 6];
        eth.extend(LOCAL);
        eth.extend([8, 6, 1, 2, 3, 4]);
        assert!(send_data(&bus, &mut session, &mut station, &eth).is_err());
        session.associate(&bus, &peer).unwrap();
        station.authorize(&mut session, &bus, &peer).unwrap();
        assert_eq!(
            session.active().unwrap().queue(live::DATA).unwrap().acked,
            2
        );
        send_data(&bus, &mut session, &mut station, &eth).unwrap();
        let tx = bus.transmitted.borrow();
        assert_eq!(tx.len(), 5);
        let sent = &tx[4];
        assert_eq!(sent[1], 0x41);
        let (llc, pn) = crypto::ccmp_decrypt(&tk, &sent[..24], &sent[24..]).unwrap();
        assert_eq!((pn, &llc[6..]), (1, &eth[12..]));
        let mut receive = |frame: &[u8]| {
            session.active().unwrap().incoming.push_back(frame.to_vec());
            let mut dst = None;
            let pushed = station
                .drain_rx(&bus, &mut session, |packet| {
                    dst = Some(packet.to_vec());
                    true
                })
                .unwrap();
            assert_eq!(pushed, dst.is_some());
            dst
        };
        let mut frame = from_ap(8, 0x42);
        let body = crypto::ccmp_encrypt(&tk, &frame, 0, 2, &llc).unwrap();
        frame.extend(body);
        let dst = receive(&frame).unwrap();
        assert_eq!(&dst[12..], &eth[12..]);
        assert_eq!(receive(&frame), None);
        frame[1] = 2;
        assert_eq!(receive(&frame), None);
        let mut group = from_ap(8, 0x42);
        group[4..10].fill(255);
        let body = crypto::ccmp_encrypt(&[7; 16], &group, 1, 1, &llc).unwrap();
        group.extend(body);
        assert_eq!(receive(&group).unwrap().len(), eth.len());
        assert_eq!(receive(&group), None);
        drop(tx);
        // Management, EAPOL and encrypted broadcast stayed at the
        // baseline. The AP confirmed only 6 and 12 Mbps at association.
        assert_eq!(session.active().unwrap().rate.maximum(), 12);
        bus.replies.push(completion(4, 2));
        session.pump(&bus).unwrap();
        eth[0] = 2;
        for i in 3..=10 {
            send_data(&bus, &mut session, &mut station, &eth).unwrap();
            bus.replies.push(completion(4, i));
            session.pump(&bus).unwrap();
        }
        assert_eq!(*bus.rates.borrow(), [(13, 15); 13]);
        send_data(&bus, &mut session, &mut station, &eth).unwrap();
        assert_eq!(bus.rates.borrow().last(), Some(&(5, 2)));
        bus.replies.push(completion(4, 11));
        session.pump(&bus).unwrap();
        send_data(&bus, &mut session, &mut station, &eth).unwrap();
        assert_eq!(bus.rates.borrow().last(), Some(&(5, 4)));
    }
}

#[path = "../../user/servers/src/nic_ring.rs"]
mod nic_ring;

#[test]
fn disconnect_requires_consumer_ack_and_discards_both_directions() {
    use nic_ring::{NicShmRing, NIC_RING_BYTES, NIC_RING_PAGES};
    #[derive(Clone)]
    #[repr(align(4096))]
    struct Page([u8; 4096]);
    let mut pages = vec![Page([0; 4096]); NIC_RING_PAGES];
    assert_eq!(core::mem::size_of_val(&pages[..]), NIC_RING_BYTES);
    assert_eq!(pages[0].0.as_ptr(), pages.as_ptr().cast());
    // SAFETY: page-aligned allocation covers the entire ring and remains
    // exclusively owned by this single-threaded test until its last access.
    let ring = unsafe { NicShmRing::from_mapped(pages.as_mut_ptr() as u64) };
    ring.init_header();
    assert!(!ring.is_link_up());
    ring.publish_mac([2; 6]);
    ring.set_link_up(true);
    assert_eq!(ring.read_mac(), Some([2; 6]));
    assert!(ring.push_rx(&[1, 2]));
    assert!(ring.push_tx(&[3, 4]));
    for _ in 2..nic_ring::NIC_RING_SLOTS {
        assert!(ring.push_tx(&[6]));
    }
    assert!(!ring.finish_disconnect());
    ring.begin_disconnect();
    assert!(!ring.is_link_up());
    assert!(!ring.finish_disconnect());
    assert!(ring.push_tx(&[5])); // a write already in progress in netd
    assert!(!ring.push_tx(&[7])); // full ring requested a wakeup
    ring.acknowledge_disconnect();
    assert_eq!(ring.tx_used(), nic_ring::NIC_RING_SLOTS);
    assert_eq!(ring.peek_tx_len(), Some(2));
    assert!(ring.finish_disconnect());
    assert!(!ring.take_tx_blocked());
    let mut out = [0; 2];
    assert_eq!(ring.pop_rx(&mut out), None);
    assert_eq!(ring.pop_tx(&mut out), None);
    ring.set_link_up(true);
    assert!(ring.push_tx(&[7]));
    assert!(ring.push_rx(&[8]));
    assert_eq!(ring.pop_tx(&mut out), Some(1));
    assert_eq!(out[0], 7);
    assert_eq!(ring.pop_rx_with(|p| assert_eq!(p, &[8])), Some(1));
    for _ in 0..130 {
        assert!(ring.push_rx(&[9]));
    }
    for expected in [64, 64, 2, 0] {
        let mut n = 0;
        ring.drain_rx_batch(|frame| {
            assert_eq!(frame, [9]);
            n += 1;
        });
        assert_eq!(n, expected);
    }
}

#[test]
fn reconnect_backoff_requires_verified_teardown() {
    use command::station::reconnect_delay;
    for reason in [
        "station beacon timeout",
        "AP authentication rejected",
        "WPA2 authentication failed",
        "configured WPA2 network not found",
    ] {
        let link: Result8265<()> = Err(reason);
        assert_eq!(probe::finish(link, Ok(()), true), link);
        assert_eq!(
            [0, 1, 2, 3].map(|n| reconnect_delay(reason, n)),
            [Some(3000 * MS), Some(9000 * MS), Some(27000 * MS), None]
        );
        for (stopped, disabled) in [
            (Err("TX stop timeout"), true),
            (Ok(()), false),
            (Err("stop master timeout"), false),
        ] {
            let final_error = probe::finish(link, stopped, disabled).unwrap_err();
            assert_eq!(reconnect_delay(final_error, 0), None);
        }
    }
    for reason in [
        "unknown failure",
        "firmware or DMA fault",
        "DMA unmap failed, pages pinned",
        "station TX timeout",
        "hardware RF kill",
    ] {
        assert_eq!(reconnect_delay(reason, 0), None);
    }
}
