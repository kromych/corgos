//! Hardware IRQ router: binds up to `MAX_IRQS` interrupt lines to userspace `Notification`
//! objects so device drivers run outside the kernel.

use crate::ipc;
use crate::percpu::current_cpu;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use corgos_abi::syscall::SysError;

pub const MAX_IRQS: usize = 256;

struct IrqSlot {
    notif_id: AtomicU64,
    badge: AtomicU64,
    target_cpu: AtomicU32,
    bound: AtomicBool,
    masked: AtomicBool,
}

impl IrqSlot {
    const fn new() -> Self {
        Self {
            notif_id: AtomicU64::new(0),
            badge: AtomicU64::new(0),
            target_cpu: AtomicU32::new(0),
            bound: AtomicBool::new(false),
            masked: AtomicBool::new(true),
        }
    }
}

static IRQ_SLOTS: [IrqSlot; MAX_IRQS] = [const { IrqSlot::new() }; MAX_IRQS];

/// Bind hardware IRQ `irq` to a Notification object and route it to `target_cpu`.
pub fn bind(irq: u32, notif_id: u64, badge: u64, target_cpu: u32) -> Result<(), SysError> {
    let idx = irq as usize;
    if idx >= MAX_IRQS {
        return Err(SysError::InvalidArg);
    }
    let slot = &IRQ_SLOTS[idx];
    slot.notif_id.store(notif_id, Ordering::Release);
    slot.badge.store(if badge == 0 { 1 } else { badge }, Ordering::Release);
    slot.target_cpu.store(target_cpu, Ordering::Release);
    slot.bound.store(true, Ordering::Release);
    slot.masked.store(false, Ordering::Release);

    crate::arch::irq_configure_and_unmask(irq, target_cpu);
    Ok(())
}

/// Called directly from the low-level hardware IRQ ISR.
/// Masks the line at IOAPIC/GIC, notifies the bound userspace driver, and returns immediately.
pub fn handle_device_irq(irq: u32) {
    current_cpu().perf.irqs.fetch_add(1, Ordering::Relaxed);
    let idx = irq as usize;
    if idx >= MAX_IRQS {
        return;
    }
    let slot = &IRQ_SLOTS[idx];
    // Mask hardware IRQ until userspace driver finishes servicing and calls SYS_IRQ_ACK.
    crate::arch::irq_mask(irq);
    slot.masked.store(true, Ordering::Release);

    if slot.bound.load(Ordering::Acquire) {
        let notif_id = slot.notif_id.load(Ordering::Acquire);
        let badge = slot.badge.load(Ordering::Acquire);
        ipc::notification_signal(notif_id, badge);
    }
}

/// Re-enable hardware IRQ line after the userspace driver drains its device rings/FIFOs.
pub fn ack(irq: u32) -> Result<(), SysError> {
    let idx = irq as usize;
    if idx >= MAX_IRQS {
        return Err(SysError::InvalidArg);
    }
    let slot = &IRQ_SLOTS[idx];
    if !slot.bound.load(Ordering::Acquire) {
        return Err(SysError::NotFound);
    }
    slot.masked.store(false, Ordering::Release);
    crate::arch::irq_unmask(irq);
    Ok(())
}
