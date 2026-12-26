//! x86-64-v3 Synopsys/Intel xHCI USB3 Debug Capability (DbC) kernel console backend.
//!
//! Used on x86_64 machines without physical legacy COM ports.
//! Probes ACPI MCFG PCIe ECAM for an xHCI controller (class 0x0C, subclass 0x03, prog_if 0x30),
//! walks `HCCPARAMS1.xECP` to locate `ID = 0x0A` (DbC), allocates 16 KiB contiguous DMA memory,
//! and activates `corgos_usb::dbc::XhciDbc`.

use crate::mm::phys;
use corgos_abi::acpi::AcpiPlatformInfo;
use corgos_abi::vm::{phys_to_hhdm, KERNEL_MMIO_BASE};
use corgos_usb::dbc::{XhciDbc, DMA_BYTES};
use corgos_usb::xhci::{
    probe_xhci_caps, RawMmio, PCI_CLASS_SERIAL_BUS, PCI_PROGIF_XHCI, PCI_SUBCLASS_USB,
};
use spin::Mutex;

struct DbcState {
    mmio: RawMmio,
    dbc: XhciDbc,
    bar_phys: u64,
    dbc_offset: usize,
    rx_fifo: [u8; 512],
    rx_head: usize,
    rx_tail: usize,
    rx_armed: bool,
    boot_replayed: bool,
}

// SAFETY: `DbcState` is exclusively accessed through `XHCI_DBC: Mutex<Option<DbcState>>`.
unsafe impl Send for DbcState {}

static XHCI_DBC: Mutex<Option<DbcState>> = Mutex::new(None);

fn ecam_read32(ecam_va: u64, bus: u8, dev: u8, func: u8, off: u16) -> u32 {
    let addr = ecam_va as usize
        + ((bus as usize) << 20)
        + ((dev as usize) << 15)
        + ((func as usize) << 12)
        + (off as usize);
    // SAFETY: `ecam_va` is the ACPI MCFG PCIe ECAM base mapped uncached under `KERNEL_MMIO_BASE`.
    unsafe { core::ptr::read_volatile(addr as *const u32) }
}

fn ecam_write16(ecam_va: u64, bus: u8, dev: u8, func: u8, off: u16, val: u16) {
    let addr = ecam_va as usize
        + ((bus as usize) << 20)
        + ((dev as usize) << 15)
        + ((func as usize) << 12)
        + (off as usize);
    // SAFETY: `ecam_va` is the ACPI MCFG PCIe ECAM base mapped uncached under `KERNEL_MMIO_BASE`.
    unsafe { core::ptr::write_volatile(addr as *mut u16, val) }
}

/// Probe whether legacy 16550A COM1 (`0x3F8`) actually exists via its Scratch Register (`+7`).
pub fn probe_com1_present(port: u16) -> bool {
    if port == 0 {
        return false;
    }
    // SAFETY: Kernel runs in Ring 0; probing the 16550A scratch register (`port + 7`) and restoring
    // its original value has no side effects on memory or system devices.
    unsafe {
        let mut orig: u8;
        core::arch::asm!("in al, dx", out("al") orig, in("dx") (port + 7), options(nomem, nostack));
        core::arch::asm!("out dx, al", in("dx") (port + 7), in("al") 0xA5u8, options(nomem, nostack));
        let mut r1: u8;
        core::arch::asm!("in al, dx", out("al") r1, in("dx") (port + 7), options(nomem, nostack));
        core::arch::asm!("out dx, al", in("dx") (port + 7), in("al") 0x5Au8, options(nomem, nostack));
        let mut r2: u8;
        core::arch::asm!("in al, dx", out("al") r2, in("dx") (port + 7), options(nomem, nostack));
        core::arch::asm!("out dx, al", in("dx") (port + 7), in("al") orig, options(nomem, nostack));
        r1 == 0xA5 && r2 == 0x5A
    }
}

/// Discover Synopsys/Intel xHCI controller via ACPI MCFG and bring up USB3 DbC console.
/// Returns `Some((xhci_bar_phys, dbc_offset))` if an xHCI DbC capability is active.
pub fn try_init_from_acpi(platform: &AcpiPlatformInfo) -> Option<(u64, usize)> {
    if platform.ecam_count == 0 {
        return None;
    }
    let ecam_phys = platform.ecams[0].base_phys;
    let ecam_va = KERNEL_MMIO_BASE + ecam_phys;

    for bus in 0..=4u8 {
        for dev in 0..32u8 {
            for func in 0..8u8 {
                let id = ecam_read32(ecam_va, bus, dev, func, 0x00);
                if (id & 0xFFFF) == 0xFFFF {
                    if func == 0 {
                        break;
                    }
                    continue;
                }
                let class_reg = ecam_read32(ecam_va, bus, dev, func, 0x08);
                let class = ((class_reg >> 24) & 0xFF) as u8;
                let subclass = ((class_reg >> 16) & 0xFF) as u8;
                let prog_if = ((class_reg >> 8) & 0xFF) as u8;
                if class != PCI_CLASS_SERIAL_BUS
                    || subclass != PCI_SUBCLASS_USB
                    || prog_if != PCI_PROGIF_XHCI
                {
                    continue;
                }

                // Enable Memory Space + Bus Master on the xHCI controller.
                let cmd = (ecam_read32(ecam_va, bus, dev, func, 0x04) & 0xFFFF) as u16;
                ecam_write16(ecam_va, bus, dev, func, 0x04, cmd | 0x0006);

                let bar0_lo = ecam_read32(ecam_va, bus, dev, func, 0x10);
                let is_64 = ((bar0_lo >> 1) & 0x3) == 2;
                let bar0_hi = if is_64 {
                    ecam_read32(ecam_va, bus, dev, func, 0x14) as u64
                } else {
                    0
                };
                let bar_phys = ((bar0_lo & !0xF) as u64) | (bar0_hi << 32);
                // Match bootloader's `KERNEL_MMIO_BASE` map: up to 512 GiB when 1 GiB pages are active, else 4 GiB.
                let max_mmio = {
                    let mut ext_edx: u32;
                    // SAFETY: `cpuid` leaf `0x8000_0001` is read-only; `rbx` is preserved around the instruction.
                    unsafe {
                        core::arch::asm!(
                            "push rbx",
                            "cpuid",
                            "pop rbx",
                            inout("eax") 0x8000_0001u32 => _,
                            inout("ecx") 0u32 => _,
                            lateout("edx") ext_edx,
                            options(preserves_flags),
                        );
                    }
                    if (ext_edx & (1 << 26)) != 0 {
                        512u64 << 30
                    } else {
                        4u64 << 30
                    }
                };
                if bar_phys == 0 || bar_phys.saturating_add(65536) > max_mmio {
                    continue;
                }

                // SAFETY: `bar_phys` is the validated PCIe BAR0 of the xHCI controller mapped uncached under `KERNEL_MMIO_BASE`.
                let mmio = unsafe { RawMmio::new((KERNEL_MMIO_BASE + bar_phys) as usize, 65536) };
                let Some(caps) = probe_xhci_caps(&mmio) else {
                    continue;
                };
                let Some(dbc_offset) = caps.dbc_offset else {
                    continue;
                };

                let dma_pages = DMA_BYTES / 4096;
                let arena_pa = phys::alloc_contiguous_zeroed_tagged(dma_pages, phys::PageTag::KernelOther)?;
                let arena_va = phys_to_hhdm(arena_pa) as usize;
                // SAFETY: `arena_pa`/`arena_va` is a freshly allocated, zeroed, 4 KiB-aligned `DMA_BYTES`
                // contiguous allocation owned exclusively by `DbcState` in `XHCI_DBC`.
                let dbc = unsafe { XhciDbc::init(&mmio, dbc_offset, arena_va, arena_pa) };

                *XHCI_DBC.lock() = Some(DbcState {
                    mmio,
                    dbc,
                    bar_phys,
                    dbc_offset,
                    rx_fifo: [0; 512],
                    rx_head: 0,
                    rx_tail: 0,
                    rx_armed: false,
                    boot_replayed: false,
                });
                return Some((bar_phys, dbc_offset));
            }
        }
    }
    None
}

pub fn write_console_bytes(bytes: &[u8]) {
    if let Some(mut guard) = XHCI_DBC.try_lock() {
        if let Some(ref mut st) = *guard {
            if !st.boot_replayed && st.dbc.is_connected(&st.mmio) {
                // Replay retained early-boot log lines captured before the host enumerated DbC.
                let mut cur = 0u64;
                let mut tmp = [0u8; 512];
                let mut replayed = false;
                for _ in 0..128 {
                    let (n, next) = crate::console::read_log_nonblocking(cur, &mut tmp);
                    if n == 0 {
                        break;
                    }
                    replayed = true;
                    let _ = st.dbc.write_bytes(&st.mmio, &tmp[..n]);
                    let _ = st.dbc.drain_events(&st.mmio, |_| {});
                    cur = next;
                }
                if replayed {
                    st.boot_replayed = true;
                    return;
                }
            }
            let _ = st.dbc.write_bytes(&st.mmio, bytes);
            let _ = st.dbc.drain_events(&st.mmio, |_| {});
        }
    }
}

pub fn write_bytes(bytes: &[u8]) {
    if let Some(mut guard) = XHCI_DBC.try_lock() {
        if let Some(ref mut st) = *guard {
            st.boot_replayed = true;
            let _ = st.dbc.write_bytes(&st.mmio, bytes);
            let _ = st.dbc.drain_events(&st.mmio, |_| {});
        }
    }
}

/// Non-blocking read of one incoming byte from the xHCI USB3 DbC `Bulk-OUT` ring (for GDB stub).
pub fn try_read_byte() -> Option<u8> {
    let mut guard = XHCI_DBC.try_lock()?;
    let st = guard.as_mut()?;
    if st.rx_head != st.rx_tail {
        let b = st.rx_fifo[st.rx_head];
        st.rx_head = (st.rx_head + 1) % st.rx_fifo.len();
        return Some(b);
    }
    if !st.rx_armed {
        st.dbc.post_rx_buffer(&st.mmio, 0, 512);
        st.rx_armed = true;
    }
    let fifo = &mut st.rx_fifo;
    let tail = &mut st.rx_tail;
    let head = st.rx_head;
    let mut got_rx = false;
    let _ = st.dbc.drain_events(&st.mmio, |chunk| {
        for &b in chunk {
            let next = (*tail + 1) % fifo.len();
            if next != head {
                fifo[*tail] = b;
                *tail = next;
            }
        }
        got_rx = true;
    });
    if got_rx {
        st.rx_armed = false;
        st.dbc.post_rx_buffer(&st.mmio, 0, 512);
        st.rx_armed = true;
    }
    if st.rx_head != st.rx_tail {
        let b = st.rx_fifo[st.rx_head];
        st.rx_head = (st.rx_head + 1) % st.rx_fifo.len();
        Some(b)
    } else {
        None
    }
}

#[allow(dead_code)]
pub fn info() -> Option<(u64, usize)> {
    XHCI_DBC
        .lock()
        .as_ref()
        .map(|s| (s.bar_phys, s.dbc_offset))
}
