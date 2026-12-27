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
use probe::{Bus, Result8265, Upload, MS};
use std::cell::{Cell, RefCell};

// Record register writes without reading, altering or executing staged code.
// Model completion after one wait, with a configurable missing completion.
#[derive(Default)]
struct MockBus {
    time: Cell<u64>,
    interrupts: Cell<u32>,
    pending: Cell<bool>,
    hung: Cell<bool>,
    writes: RefCell<Vec<(u32, u32)>>,
    staged_bytes: Cell<usize>,
}

impl Bus for MockBus {
    fn read(&self, reg: u32) -> Result8265<u32> {
        Ok(match reg {
            fw::CSR_INT => self.interrupts.get(),
            fw::CSR_FH_INT_STATUS => 0,
            fw::CSR_GP_CNTRL => {
                fw::CSR_GP_CNTRL_REG_FLAG_HW_RF_KILL_SW | fw::CSR_GP_CNTRL_REG_FLAG_MAC_CLOCK_READY
            }
            fw::HBUS_TARG_PRPH_RDAT => 0x50,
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
        if reg == fw::CSR_INT {
            self.interrupts.set(self.interrupts.get() & !value);
        }
        if reg == probe::SERVICE_CFG && value & fw::FH_TCSR_TX_CONFIG_DMA_ENABLE != 0 {
            assert!(!self.pending.replace(true));
        }
    }

    fn now(&self) -> u64 {
        self.time.get()
    }

    fn sleep(&self, ns: u64) {
        assert!(ns > 0 && self.now() < 2000 * MS);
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

fn transfer() -> FhOperation<'static> {
    FhOperation::Chunk {
        dst_addr: 0x40000,
        data: &[1; 4096],
        extended: true,
    }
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
