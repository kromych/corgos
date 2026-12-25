//! Shared infrastructure for CorgOS userspace system servers (`init`, `seriald`,
//! `blkdevd`, `netd`, `vfsd`, `posixd`).
//!
//! Defines well-known capability slot indices populated by `init`, the read-only
//! `ServerBootConfig` page layout, and shared server modules (`ext2`, `jail_mgr`,
//! `linux_jail`, `posix_state`, `sntp_client`).

#![no_std]
#![deny(unsafe_op_in_unsafe_fn)]

extern crate alloc;

pub mod ext2;
pub mod jail_mgr;
pub mod linux_jail;
pub mod nic_ring;
pub mod posix_state;
pub mod sntp_client;
pub mod supervisor;

use corgos_abi::cap::CapId;
use corgos_abi::ipc::IpcMsg;
use corgos_abi::syscall::SysError;

/// Well-known capability slots populated by `init` in each server's isolated CSpace.
pub const SLOT_SVC_EP: CapId = 10;
pub const SLOT_HW_REG: CapId = 11; // IoPort (x86_64 serial) or MmioRegion (PL011 / VirtIO BAR)
pub const SLOT_HW_IRQ: CapId = 12; // Irq capability for hardware device
pub const SLOT_BLK_EP: CapId = 13;
pub const SLOT_NET_EP: CapId = 14;
pub const SLOT_SERIAL_EP: CapId = 15;
pub const SLOT_VFS_EP: CapId = 16;
pub const SLOT_POSIX_EP: CapId = 17;
pub const SLOT_WAKE_NOTIF: CapId = 18;
pub const SLOT_CLOCK_CTRL: CapId = 19;
pub const SLOT_JAIL_CTRL: CapId = 20;
pub const SLOT_SERIAL1_EP: CapId = 21;
/// Shared-memory NIC bridge slots for demand-loaded bare-metal drivers (`rtl8168d`, `iwlwifid`).
/// Driver processes receive their own ring/rx-sig/tx-wait in slots 22..=24; `netd` receives
/// NIC 0 (Ethernet) in slots 22..=24 and NIC 1 (Wi-Fi) in slots 25..=27.
pub const SLOT_NIC0_SHM: CapId = 22;
pub const SLOT_NIC0_RX_NOTIF: CapId = 23;
pub const SLOT_NIC0_TX_NOTIF: CapId = 24;
pub const SLOT_NIC1_SHM: CapId = 25;
pub const SLOT_NIC1_RX_NOTIF: CapId = 26;
pub const SLOT_NIC1_TX_NOTIF: CapId = 27;
/// Shared-memory NIC bridge slot for demand-loaded USB Ethernet NICs (`xhcid` -> `netd`).
pub const SLOT_NIC2_SHM: CapId = 28;
pub const SLOT_NIC2_RX_NOTIF: CapId = 29;
pub const SLOT_NIC2_TX_NOTIF: CapId = 30;
/// Block IPC endpoint for USB Mass Storage SCSI drives (`vfsd` -> `xhcid`).
pub const SLOT_USB_BLK_EP: CapId = 31;
/// Badged Notification capability signaled by each daemon once initialization completes.
pub const SLOT_READY_NOTIF: CapId = 32;
/// Block IPC endpoint for PCIe NVMe storage (`vfsd` -> `nvmed`).
pub const SLOT_NVME_EP: CapId = 33;
/// Secondary hardware MMIO and IRQ slots (e.g., second PCIe xHCI controller in `xhcid`).
pub const SLOT_HW_REG1: CapId = 34;
pub const SLOT_HW_IRQ1: CapId = 35;

/// Notify root `/init` that this daemon finished startup and is ready to serve dependents.
pub fn signal_daemon_ready() {
    let _ = libcorgo::sys::notify_signal(SLOT_READY_NOTIF, 0);
}

/// Perform a synchronous IPC `Call`, retrying briefly on `Err(SysError::Revoked)` which
/// occurs when the target daemon exited mid-request and is being restarted by `/init`.
pub fn ipc_call_resilient(ep: CapId, msg: &IpcMsg) -> Result<IpcMsg, SysError> {
    for attempt in 0..40u32 {
        match libcorgo::sys::ipc_call(ep, msg) {
            Ok(rep) => return Ok(rep),
            Err(SysError::Revoked) if attempt + 1 < 40 => {
                libcorgo::sys::thread_sleep_ns(50_000_000);
            }
            Err(e) => return Err(e),
        }
    }
    Err(SysError::Revoked)
}

#[inline]
pub const fn serial_ep_for_tty(tty: u8) -> CapId {
    if tty == 1 {
        SLOT_SERIAL1_EP
    } else {
        SLOT_SERIAL_EP
    }
}

pub const SERVER_CFG_VA: u64 = 0x0000_0003_0000_0000;

/// Read-only configuration page mapped at `SERVER_CFG_VA` for each driver/server.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct ServerBootConfig {
    pub magic: u64,
    pub serial_kind: u32,
    pub irq_num: u32,
    pub target_cpu: u32,
    pub hw_present: u32,
    pub bar_phys: u64,
    pub bar_size: u64,
    pub common_off: u32,
    pub notify_off: u32,
    pub notify_mult: u32,
    pub isr_off: u32,
    pub device_cfg_off: u32,
    pub use_msix: u32,
    pub netconsole_ip: u32,
    pub netconsole_port: u16,
    pub _netconsole_pad: u16,
    pub bar1_phys: u64,
    pub bar1_size: u64,
    pub irq1_num: u32,
    pub use_msix1: u32,
}

pub const SERVER_CFG_MAGIC: u64 = 0x5352_5643_4647_0001;

/// Helper to read `ServerBootConfig` from `arg0`.
pub fn read_boot_config(arg0: u64) -> ServerBootConfig {
    if arg0 == 0 {
        return ServerBootConfig::default();
    }
    // SAFETY: When non-zero, `init` mapped a read-only 4 KiB-aligned `ServerBootConfig` page at `arg0` (`SERVER_CFG_VA`).
    unsafe { *(arg0 as *const ServerBootConfig) }
}
