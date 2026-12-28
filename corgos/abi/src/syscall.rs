//! Microkernel syscall numbers and canonical return status codes.

/// a3/a4 optionally name a notification and cancellation mask. Cancellation
/// leaves the notification pending for the caller's event loop.
/// Optional arguments are a notification and mask, or a null cap and
/// relative timeout in nanoseconds. Two zeroes select an ordinary call.
pub const SYS_IPC_CALL: u64 = 1;
pub const SYS_IPC_SEND: u64 = 2;
pub const SYS_IPC_RECV: u64 = 3;
pub const SYS_IPC_REPLY_RECV: u64 = 4;
pub const SYS_IPC_REPLY: u64 = 5;

pub const SYS_NOTIFY_SIGNAL: u64 = 10;
pub const SYS_NOTIFY_WAIT: u64 = 11;
pub const SYS_NOTIFY_WAIT_TIMEOUT: u64 = 12;
pub const SYS_EVENT_WAIT: u64 = 13;

pub const SYS_CAP_CREATE: u64 = 20;
pub const SYS_CAP_DERIVE: u64 = 21;
pub const SYS_CAP_COPY: u64 = 22;
pub const SYS_CAP_DELETE: u64 = 23;
pub const SYS_CAP_REVOKE: u64 = 24;

pub const SYS_VM_MAP: u64 = 30;
pub const SYS_VM_UNMAP: u64 = 31;
pub const SYS_VM_PROTECT: u64 = 32;
pub const SYS_VM_CLONE: u64 = 33;
pub const SYS_DMA_ALLOC: u64 = 34;
pub const SYS_FRAME_ALLOC: u64 = 35;
pub const SYS_FRAME_PHYS: u64 = 36;
pub const SYS_VM_READ: u64 = 37;
pub const SYS_VM_WRITE: u64 = 38;

pub const SYS_THREAD_SPAWN: u64 = 40;
pub const SYS_THREAD_EXIT: u64 = 41;
pub const SYS_THREAD_YIELD: u64 = 42;
pub const SYS_THREAD_SLEEP_NS: u64 = 43;
pub const SYS_THREAD_SET_AFFINITY: u64 = 44;
pub const SYS_THREAD_SELF: u64 = 45;
pub const SYS_THREAD_SET_TLS: u64 = 46;
pub const SYS_THREAD_SET_REGS: u64 = 47;
pub const SYS_THREAD_FORK: u64 = 48;
pub const SYS_PERSONALITY_BIND: u64 = 49;

pub const SYS_IRQ_BIND: u64 = 50;
pub const SYS_IRQ_ACK: u64 = 51;
pub const SYS_MMIO_MAP: u64 = 52;
pub const SYS_IOPORT_IN: u64 = 53;
pub const SYS_IOPORT_OUT: u64 = 54;
pub const SYS_ASPACE_SET_TLS: u64 = 55;

pub const SYS_PERF_READ: u64 = 60;
pub const SYS_SYSINFO: u64 = 61;
pub const SYS_CLOCK_NS: u64 = 62;
pub const SYS_DEBUG_WRITE: u64 = 63;
pub const SYS_SHUTDOWN: u64 = 64;
/// Emergency reboot after an unsuccessful filesystem barrier.
pub const SHUTDOWN_SYNC_FAILED: u64 = 4;
pub const SYS_BOOT_INFO_MAP: u64 = 65;
pub const SYS_CLOCK_REALTIME: u64 = 66;
pub const SYS_CLOCK_SET: u64 = 67;
pub const SYS_JAIL_CONFIG: u64 = 68;
pub const SYS_ASPACE_SET_JAIL: u64 = 69;
pub const SYS_PERF_PROFILE: u64 = 70;
pub const SYS_ASPACE_KILL: u64 = 71;
pub const SYS_CONSOLE_LOG: u64 = 72;
pub const SYS_ASPACE_WATCH: u64 = 73;
pub const SYS_CRASH_LOG: u64 = 74;
pub const SYS_ASPACE_INSPECT: u64 = 75;
pub const SYS_MEM_STATS: u64 = 76;
pub const SYS_ACPI_TABLE: u64 = 77;
pub const SYS_EFI_VAR: u64 = 78;
pub const SYS_RANDOM: u64 = 79;
/// Optional SYS_CAP_COPY argument 3. Restrict a client grant or remove it.
pub const CAP_COPY_CLIENT: u64 = 1;
pub const CAP_COPY_REMOVE: u64 = 2;

pub const INSPECT_OP_FAULT_REGS: u64 = 0;
pub const INSPECT_OP_VM_REGIONS: u64 = 1;
pub const INSPECT_OP_JAIL_CPU_NS: u64 = 2;

pub const CRASH_OP_READ_PREV: u64 = 0;
pub const CRASH_OP_RECORD: u64 = 1;
pub const CRASH_OP_PANIC_REBOOT: u64 = 2;
pub const CRASH_OP_CONSUME_PREV: u64 = 3;
pub const CRASH_OP_TEST_PANIC: u64 = 4;

use crate::cap::CapKind;
use crate::daemon::{DaemonId, SyscallRole};

impl SyscallRole {
    /// Only init assigns a daemon ID. Zero always means an ordinary process.
    /// Decode the entire syscall word before narrowing to a slot index.
    pub fn child_role(self, tag: u64) -> Option<Self> {
        match (self, tag) {
            (Self::Init | Self::Daemon(DaemonId::Posix), 0) => Some(Self::Client),
            (Self::Init, n) => DaemonId::from_index(usize::try_from(n.checked_sub(1)?).ok()?).map(Self::Daemon),
            _ => None,
        }
    }

    /// First gate for native calls. Passing this gate never grants object
    /// rights. The kernel must still validate capabilities and arguments.
    #[inline]
    pub fn permits_native(self, num: u64, a0: u64, a1: u64) -> bool {
        use crate::perf::{PERF_PROF_SET_LAYOUT, PERF_PROF_SET_NAME};
        use DaemonId::*;
        use SyscallRole::{Client, Daemon, Init};

        match num {
            SYS_IPC_CALL | SYS_IPC_SEND | SYS_IPC_RECV | SYS_IPC_REPLY_RECV | SYS_IPC_REPLY
            | SYS_NOTIFY_SIGNAL | SYS_NOTIFY_WAIT | SYS_NOTIFY_WAIT_TIMEOUT | SYS_EVENT_WAIT
            | SYS_CAP_DERIVE | SYS_CAP_DELETE | SYS_CAP_REVOKE | SYS_VM_MAP | SYS_VM_UNMAP
            | SYS_FRAME_ALLOC | SYS_THREAD_EXIT | SYS_THREAD_YIELD | SYS_THREAD_SLEEP_NS
            | SYS_THREAD_SET_AFFINITY | SYS_THREAD_SELF | SYS_THREAD_SET_TLS | SYS_ASPACE_WATCH
            | SYS_SYSINFO | SYS_CLOCK_NS | SYS_CLOCK_REALTIME | SYS_DEBUG_WRITE | SYS_RANDOM
            | SYS_MEM_STATS | SYS_PERF_READ | SYS_ACPI_TABLE | SYS_EFI_VAR
            | SYS_SHUTDOWN => true,
            SYS_THREAD_FORK => self == Client,
            SYS_CAP_CREATE => match u8::try_from(a0).ok().and_then(CapKind::from_u8) {
                Some(CapKind::Endpoint | CapKind::Notification) => true,
                Some(CapKind::AddressSpace) => self.child_role(a1).is_some(),
                Some(CapKind::Irq | CapKind::MmioRegion | CapKind::IoPort
                    | CapKind::ClockControl | CapKind::JailControl) => self == Init,
                _ => false,
            },
            SYS_CRASH_LOG => a1 == CRASH_OP_READ_PREV || self == Init,
            SYS_CONSOLE_LOG => match a1 {
                0 | 2 | 5 => true, // read, clear and geometry require the console capability
                1 => self == Daemon(Net),
                3 | 4 => matches!(self, Daemon(Serial0 | Serial1)),
                6 => matches!(self, Daemon(Gfx | Serial0 | Serial1)),
                7 => self == Daemon(Gfx),
                8 => matches!(self, Daemon(Posix | Serial0 | Serial1)),
                _ => false,
            },
            SYS_BOOT_INFO_MAP => self == Init,
            SYS_CAP_COPY | SYS_VM_WRITE | SYS_VM_PROTECT | SYS_THREAD_SPAWN | SYS_ASPACE_KILL => {
                matches!(self, Init | Daemon(Posix))
            }
            SYS_PERF_PROFILE => !matches!(a0, PERF_PROF_SET_NAME | PERF_PROF_SET_LAYOUT)
                || matches!(self, Init | Daemon(Posix)),
            SYS_VM_CLONE | SYS_VM_READ | SYS_PERSONALITY_BIND | SYS_ASPACE_SET_TLS
            | SYS_JAIL_CONFIG | SYS_ASPACE_SET_JAIL | SYS_ASPACE_INSPECT => self == Daemon(Posix),
            SYS_CLOCK_SET => self == Daemon(Net),
            SYS_IOPORT_IN | SYS_IOPORT_OUT => matches!(self, Init | Daemon(Serial0 | Serial1 | Vfs)),
            SYS_DMA_ALLOC if self == Client => true, // Requires the host diagnostic grant in dispatch.
            SYS_IRQ_BIND | SYS_IRQ_ACK | SYS_MMIO_MAP | SYS_FRAME_PHYS | SYS_DMA_ALLOC => matches!(
                self, Init | Daemon(Serial0 | Serial1 | PrimaryBlk | Xhci | Rtl8168 | IwlWifi
                    | Net | Nvme | Ath10k | Gfx | Audio)
            ),
            // New operations need an explicit policy before they are callable.
            _ => false,
        }
    }
}

/// Kernel syscall error codes (returned as negative `isize` / `i64`).
#[repr(i64)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SysError {
    Ok = 0,
    InvalidSyscall = -1,
    InvalidCap = -2,
    AccessDenied = -3,
    InvalidArg = -4,
    OutOfMemory = -5,
    WouldBlock = -6,
    TimedOut = -7,
    AlreadyBound = -8,
    NotFound = -9,
    WxViolation = -10,
    Fault = -11,
    Revoked = -12,
    QueueFull = -13,
    PeerClosed = -14,
}

impl SysError {
    #[inline]
    pub const fn as_raw(self) -> u64 {
        self as i64 as u64
    }

    pub const fn from_raw(v: u64) -> Result<u64, Self> {
        let signed = v as i64;
        if signed >= 0 {
            return Ok(v);
        }
        Err(match signed {
            -1 => Self::InvalidSyscall,
            -2 => Self::InvalidCap,
            -3 => Self::AccessDenied,
            -4 => Self::InvalidArg,
            -5 => Self::OutOfMemory,
            -6 => Self::WouldBlock,
            -7 => Self::TimedOut,
            -8 => Self::AlreadyBound,
            -9 => Self::NotFound,
            -10 => Self::WxViolation,
            -11 => Self::Fault,
            -12 => Self::Revoked,
            -13 => Self::QueueFull,
            -14 => Self::PeerClosed,
            _ => Self::InvalidArg,
        })
    }
}

/// Optional third output of `SYS_SYSINFO` for init. Indexed by logical CPU ID,
/// including offline slots. Older kernels ignore this output.
pub type CpuHardwareIds = [u64; crate::acpi::MAX_ACPI_CPUS];
pub const CPU_OFFLINE: u64 = u64::MAX;

/// System summary filled by `SYS_SYSINFO`.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct SysInfo {
    pub arch: u32,
    pub cpu_count: u32,
    pub online_cpus: u32,
    pub current_cpu: u32,
    pub total_ram_bytes: u64,
    pub free_ram_bytes: u64,
    pub uptime_ns: u64,
    pub rsdp_phys: u64,
    pub initrd_phys: u64,
    pub initrd_size: u64,
    pub serial_kind: u32,
    pub serial_irq: u32,
    pub serial_base: u64,
    pub cpu_features_lo: u64,
    pub cpu_features_hi: u64,
    pub netconsole_ip: u32,
    pub netconsole_port: u16,
    /// UEFI crash-store generation. Zero disables the firmware fallback.
    pub boot_generation: u16,
    pub boot_flags: u32,
    pub fb_rotation: u32,
    pub fb_phys: u64,
    pub fb_width: u32,
    pub fb_height: u32,
    pub fb_stride: u32,
    pub fb_pixel_format: u32,
}

/// Detailed physical memory accounting and reclamation counters filled by `SYS_MEM_STATS`.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct KernelMemStats {
    /// Total physical RAM reported by UEFI (includes UEFI Boot Services, Loader, and Kernel image).
    pub phys_total_bytes: u64,
    /// Usable physical RAM managed by the kernel page allocator at boot (`boot_usable_pages * 4096`).
    pub usable_ram_bytes: u64,
    /// Non-managed boot and firmware RAM (`phys_total_bytes - usable_ram_bytes`).
    pub boot_reserved_bytes: u64,
    /// Exact currently free RAM (`(bitmap_free_pages + magazine_free_pages) * 4096`).
    pub free_ram_bytes: u64,
    /// Decompressed initrd size in bytes (backed by `other_kernel_pages` when decompressed at boot).
    pub initrd_bytes: u64,
    /// Total 4 KiB pages originally available in `DefaultPageBitmap` at kernel entry.
    pub boot_usable_pages: u64,
    /// Current free 4 KiB pages in `DefaultPageBitmap`.
    pub bitmap_free_pages: u64,
    /// Current free 4 KiB pages cached across all CPUs' local magazines.
    pub magazine_free_pages: u64,
    /// Current live allocated 4 KiB pages (`alloc_pages_total - freed_pages_total`).
    pub live_allocated_pages: u64,
    /// Cumulative 4 KiB pages allocated since boot.
    pub alloc_pages_total: u64,
    /// Cumulative 4 KiB pages freed since boot.
    pub freed_pages_total: u64,
    /// Cumulative single and contiguous allocation calls.
    pub alloc_calls: u64,
    /// Cumulative single and contiguous free calls.
    pub free_calls: u64,
    /// Live 4 KiB pages backing `CapKind::Frame` allocations.
    pub frame_cap_pages: u64,
    /// Live 4 KiB pages backing `CapKind::DmaFrame` allocations.
    pub dma_cap_pages: u64,
    /// Live 4 KiB pages backing private and CoW user anonymous mappings.
    pub user_anon_pages: u64,
    /// Live 4 KiB pages backing kernel and user page tables.
    pub page_table_pages: u64,
    /// Live 4 KiB pages backing `KernelHeap` slabs and large kernel allocations.
    pub kernel_heap_pages: u64,
    /// Live 4 KiB pages backing guarded kernel, fault, and AP stacks.
    pub kernel_stack_pages: u64,
    /// Live 4 KiB pages backing other kernel allocations (decompressed initrd, zero page, DbC).
    pub other_kernel_pages: u64,
    /// Current number of shared-page entries (`refcount >= 2`) in `COW_REFS`.
    pub cow_ref_entries: u64,
    /// Current number of tracked `Frame` / `DmaFrame` physical intervals.
    pub managed_frame_runs: u64,
    /// Current number of live `ProcessAspace` instances.
    pub active_aspaces: u64,
    /// Current number of live `Thread` instances.
    pub active_threads: u64,
    /// Signed conservation delta: `boot_usable_pages - (bitmap_free + magazine_free + live_allocated)`.
    pub conservation_delta_pages: i64,
    /// Signed category delta: `live_allocated - sum(all 7 category page counts)`.
    pub category_delta_pages: i64,
}
