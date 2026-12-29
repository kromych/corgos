//! Shared infrastructure for CorgOS userspace system servers (`init`, `seriald`,
//! `blkdevd`, `netd`, `vfsd`, `posixd`).
//!
//! Defines well-known capability slot indices populated by `init`, the read-only
//! `ServerBootConfig` page layout, and shared server modules (`ext2`, `jail_mgr`,
//! `linux_jail`, `posix_state`, `sntp_client`).

#![no_std]
#![deny(unsafe_op_in_unsafe_fn)]

extern crate alloc;

pub mod affinity;
mod boot_stats;
pub mod console_lock {
    /// Set the mask of password-backed sessions and their idle timeout.
    pub const CONFIG: u64 = 1;
    /// Copy a pending attempt to a private posixd page, or request a resync.
    pub const TAKE: u64 = 2;
    /// Complete a particular VT's attempt only if its epoch still matches.
    pub const RESULT: u64 = 3;
}
pub mod coredump_mgr;
pub mod desktop_hid;
pub mod ext2;
pub mod input_ring;
pub mod jail_mgr;
pub mod linux_jail;
pub mod net_capture;
pub mod net_fwd;
pub mod nic_ring;
pub mod posix_auth;
pub mod posix_state;
pub mod sntp_client;
pub mod supervisor;
pub mod wifi_files;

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
/// Shared-memory NIC bridge slots for PCIe NIC drivers (`rtl8168d`, `iwlwifid`, `ath10kd`).
/// Driver processes receive their own ring/rx-sig/tx-wait in slots 22..=24; `netd` receives
/// NIC 0 (Ethernet) in slots 22..=24 and NIC 1 (Wi-Fi) in slots 25..=27.
pub const SLOT_NIC0_SHM: CapId = 22;
pub const SLOT_NIC0_RX_NOTIF: CapId = 23;
pub const SLOT_NIC0_TX_NOTIF: CapId = 24;
pub const SLOT_NIC1_SHM: CapId = 25;
pub const SLOT_NIC1_RX_NOTIF: CapId = 26;
pub const SLOT_NIC1_TX_NOTIF: CapId = 27;
/// Shared-memory NIC bridge slot for USB Ethernet NICs (`xhcid` -> `netd`).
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
/// Use reserved slots below CAP_FIRST_FREE so a deferred provider's slot
/// cannot alias a dynamically allocated frame, endpoint or reply.
pub const SLOT_GFX_EP: CapId = corgos_abi::cap::CAP_GFX_ENDPOINT;
/// Lock-free shared-memory hardware input ring (`seriald`/`xhcid` -> `gfxd`).
pub const SLOT_INPUT_SHM: CapId = 37;
pub const SLOT_INPUT_NOTIF: CapId = 38;
/// PS/2 AUX mouse IRQ (`IRQ 12`) routed to `seriald`.
pub const SLOT_AUX_IRQ: CapId = 39;
/// UEFI GOP linear framebuffer MMIO capability for `gfxd` scanout.
pub const SLOT_FB_MMIO: CapId = 40;
/// Notification capability signaling console USB HID keyboard input (`xhcid` -> `seriald`).
pub const SLOT_CON_INPUT_NOTIF: CapId = 41;
pub const CON_INPUT_KEYS: u64 = 1;
/// Deliver Ctrl+Alt+Delete even when the input rings are full or the compositor is busy.
pub const CON_INPUT_REBOOT: u64 = 2;
/// Audio playback & mixer IPC endpoint (`audiod`).
pub const SLOT_AUDIO_EP: CapId = corgos_abi::cap::CAP_AUDIO_ENDPOINT;
/// Additional hardware MMIO and IRQ slots for multi-NIC VirtIO-Net (`eth2`, `eth3` in `netd`).
pub const SLOT_HW_REG2: CapId = 43;
pub const SLOT_HW_IRQ2: CapId = 44;
pub const SLOT_HW_REG3: CapId = 45;
pub const SLOT_HW_IRQ3: CapId = 46;
/// Shared-memory NIC bridge slot for secondary USB Ethernet NIC (`usb1`, `xhcid` -> `netd`).
pub const SLOT_NIC3_SHM: CapId = 47;
pub const SLOT_NIC3_RX_NOTIF: CapId = 48;
pub const SLOT_NIC3_TX_NOTIF: CapId = 49;
/// Scoped 1-byte ACPI Embedded Controller I/O ports granted to `vfsd` for `/proc/battery`
/// when firmware advertises a supported `PNP0C0A` battery.
pub const SLOT_EC_DATA_IO: CapId = 50;
pub const SLOT_EC_CMD_IO: CapId = 51;
/// Private process server control endpoint. USB transport is a separate endpoint.
pub const SLOT_BLUETOOTH_EP: CapId = 53;

/// Keep input responsive when audiod is still probing or has stalled.
/// A timed-out adjustment or mute toggle may already have taken effect, so never retry it.
pub const AUDIO_HOTKEY_TIMEOUT_NS: u64 = 25_000_000;

/// Flush dirty ext2/3/4 blocks directly through `vfsd` (if `has_vfs`) and trigger a hardware
/// platform reset via `SYS_SHUTDOWN(2)`. Only `seriald` handles Ctrl+Alt+Delete since
/// `vfsd` can itself be waiting for a response from `xhcid` or `gfxd`.
pub fn emergency_sync_and_reboot(has_vfs: bool) -> ! {
    let _ = libcorgo::sys::fb_console_set_suspended(corgos_abi::cap::CAP_PERF_READER, false);
    libcorgo::uprintln!("[ctrl+alt+del] Syncing filesystems and rebooting...");
    if has_vfs {
        let req = IpcMsg {
            tag: corgos_abi::posix::PosixOp::Sync as u64,
            ..IpcMsg::default()
        };
        // seriald can receive Ctrl+Alt+Del before vfsd has even started.
        // Give storage a chance to flush, but never wait forever for a receiver.
        if !libcorgo::sys::ipc_call_timeout(SLOT_VFS_EP, &req, 10_000_000_000)
            .is_ok_and(|reply| reply.words[0] == 0)
        {
            libcorgo::uprintln!("[ctrl+alt+del] Filesystem sync failed or timed out");
            libcorgo::sys::shutdown(corgos_abi::syscall::SHUTDOWN_SYNC_FAILED);
        }
    }
    libcorgo::sys::shutdown(2);
}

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

/// Number of virtual consoles (`Alt+1`..`Alt+9` -> VT indices `0..9`).
pub const NUM_VTS: usize = 9;
/// Notification bit in `SLOT_WAKE_NOTIF` for `Ctrl-C` (`SIGINT`) on secondary console (`tty1`).
pub const WAKE_SIGINT_SEC_BIT: u32 = 4;
/// Notification bit in `SLOT_WAKE_NOTIF` for `Ctrl-Z` (`SIGTSTP`) on secondary console (`tty1`).
pub const WAKE_SIGTSTP_SEC_BIT: u32 = 5;
/// Primary seriald has a lock request for posixd.
pub const WAKE_LOCK_BIT: u32 = 6;
/// Base notification bit in `SLOT_WAKE_NOTIF` for VT activation (`bit 8 + vt`, `vt in 0..9`).
pub const WAKE_VT_BASE_BIT: u32 = 8;
/// Base notification bit in `SLOT_WAKE_NOTIF` for `Ctrl-C` (`SIGINT`) on VT `0..9` (`bit 24 + vt`).
pub const WAKE_SIGINT_VT_BASE_BIT: u32 = 24;
/// Base notification bit in `SLOT_WAKE_NOTIF` for `Ctrl-Z` (`SIGTSTP`) on VT `0..9` (`bit 36 + vt`).
pub const WAKE_SIGTSTP_VT_BASE_BIT: u32 = 36;

#[inline]
pub const fn serial_ep_for_tty(tty: u8) -> CapId {
    if tty == 1 {
        SLOT_SERIAL1_EP
    } else {
        SLOT_SERIAL_EP
    }
}

/// Map a `FdKind::SerialTty(tty)` identifier to its `seriald` virtual console index (`0..NUM_VTS`).
///
/// - `tty == 0` -> VT 0 (`Alt+1` / `/dev/tty1` / `/dev/console`)
/// - `tty == 1` -> VT 0 on secondary VirtIO-Console `seriald1` (`/dev/ttyS1`)
/// - `tty == 2..=9` -> VT `1..=8` (`Alt+2`..`Alt+9` / `/dev/tty2`..`/dev/tty9`)
#[inline]
pub const fn serial_vt_for_tty(tty: u8) -> u8 {
    match tty {
        0 | 1 => 0,
        2..=9 => tty - 1,
        _ => 0,
    }
}

/// Inverse of [`serial_vt_for_tty`] for primary-console virtual consoles (`0..NUM_VTS`).
#[inline]
pub const fn tty_for_vt(vt: u8) -> u8 {
    match vt {
        0 => 0,
        1..=8 => vt + 1,
        _ => 0,
    }
}


/// Additional VirtIO-Net PCI Modern device descriptor passed to `netd` (`eth1`..`eth3`).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct VirtioExtraNicCfg {
    pub bar_phys: u64,
    pub bar_size: u64,
    pub common_off: u32,
    pub notify_off: u32,
    pub notify_mult: u32,
    pub isr_off: u32,
    pub device_cfg_off: u32,
    pub irq_num: u32,
    pub use_msix: u32,
    pub target_cpu: u32,
}

/// PCIe Native Hotplug Root Port descriptor for an external/Thunderbolt secondary xHCI
/// controller (e.g. Intel Alpine Ridge behind PCH Root Port `00:1c.4`) that enters D3cold
/// when empty and powers back on when a USB-C/Thunderbolt device is plugged in.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct TbtHotplugCfg {
    pub enabled: u32,
    pub hp_irq_num: u32,
    pub rp_vendor_id: u16,
    pub rp_pcie_cap: u16,
    pub rp_bdf: u16,
    pub sec_bus: u8,
    pub sub_bus: u8,
    pub ecam_bus_count: u8,
    pub _pad: [u8; 3],
    pub xhci_lapic_id: u32,
    pub mem_base: u64,
    pub mem_limit: u64,
}

/// Storage daemons and VFS receive this bit only with a Live RAM root.
pub const STORAGE_LIVE: u32 = 1 << 4;

/// Read-only configuration page mapped at a randomized address for each driver/server.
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
    pub extra_virtio_nics: u32,
    /// Intel Wi-Fi device identity. Reuse the reserved word so offsets stay unchanged.
    pub pci_vendor_id: u16,
    pub pci_device_id: u16,
    pub extra_nics: [VirtioExtraNicCfg; 3],
    pub tbt_hp: TbtHotplugCfg,
    pub battery: corgos_abi::acpi::AcpiBatteryDiscovery,
}

// Keep the existing config page offsets for every driver.
const _: () = assert!(core::mem::offset_of!(ServerBootConfig, extra_nics) == 104);

pub const SERVER_CFG_MAGIC: u64 = 0x5352_5643_4647_0001;

/// Helper to read `ServerBootConfig` from `arg0`.
/// Refuses to proceed if invoked outside `/init`'s supervisor (invalid VA or magic).
pub fn read_boot_config(arg0: u64) -> ServerBootConfig {
    use corgos_elf_posix::elf_loader::{CONFIG_BASE, CONFIG_LIMIT};
    if !(CONFIG_BASE..CONFIG_LIMIT).contains(&arg0) || arg0 & 4095 != 0 {
        libcorgo::uprintln!("[server] refused to start outside /init supervisor (invalid config VA)");
        libcorgo::sys::thread_exit(1);
    }
    // SAFETY: `init` maps a read-only 4 KiB-aligned `ServerBootConfig` page at a randomized address.
    let cfg = unsafe { *(arg0 as *const ServerBootConfig) };
    if cfg.magic != SERVER_CFG_MAGIC {
        libcorgo::uprintln!(
            "[server] refused to start outside /init supervisor (invalid config magic)"
        );
        libcorgo::sys::thread_exit(1);
    }
    cfg
}
