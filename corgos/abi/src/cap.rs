//! Capability types, rights bitmask, and monotone attenuation rules.

use bitflags::bitflags;

pub type CapId = u32;

pub const CAP_NULL: CapId = 0;
pub const MAX_CSPACE_SLOTS: usize = 1024;

/// Well-known bootstrap capability slots placed in every userspace task's CSpace.
pub const CAP_SELF_ASPACE: CapId = 1;
pub const CAP_SELF_THREAD: CapId = 2;
pub const CAP_INIT_ENDPOINT: CapId = 3;
pub const CAP_POSIX_ENDPOINT: CapId = 4;
pub const CAP_PERF_READER: CapId = 5;
pub const CAP_ROOT_CPU_CONTROL: CapId = 6;
/// Wayland-style display/compositor endpoint (`gfxd`) installed in POSIX client CSpaces.
pub const CAP_GFX_ENDPOINT: CapId = 7;
/// Audio playback & mixer IPC endpoint (`audiod`) installed in POSIX client CSpaces.
pub const CAP_AUDIO_ENDPOINT: CapId = 8;
pub const CAP_FIRST_FREE: CapId = 9;

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapKind {
    Empty = 0,
    Endpoint = 1,
    Reply = 2,
    Notification = 3,
    Frame = 4,
    DmaFrame = 5,
    AddressSpace = 6,
    Thread = 7,
    Irq = 8,
    MmioRegion = 9,
    IoPort = 10,
    PerfReader = 11,
    CpuControl = 12,
    ClockControl = 13,
    JailControl = 14,
}

impl CapKind {
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Empty),
            1 => Some(Self::Endpoint),
            2 => Some(Self::Reply),
            3 => Some(Self::Notification),
            4 => Some(Self::Frame),
            5 => Some(Self::DmaFrame),
            6 => Some(Self::AddressSpace),
            7 => Some(Self::Thread),
            8 => Some(Self::Irq),
            9 => Some(Self::MmioRegion),
            10 => Some(Self::IoPort),
            11 => Some(Self::PerfReader),
            12 => Some(Self::CpuControl),
            13 => Some(Self::ClockControl),
            14 => Some(Self::JailControl),
            _ => None,
        }
    }
}

bitflags! {
    /// Fine-grained capability authority rights.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct CapRights: u32 {
        const READ    = 1 << 0;
        const WRITE   = 1 << 1;
        const EXEC    = 1 << 2;
        const SEND    = 1 << 3;
        const RECV    = 1 << 4;
        const SIGNAL  = 1 << 5;
        const WAIT    = 1 << 6;
        const MAP     = 1 << 7;
        const GRANT   = 1 << 8;
        const DERIVE  = 1 << 9;
        const REVOKE  = 1 << 10;
        const CONTROL = 1 << 11;
    }
}

impl CapRights {
    /// Monotone attenuation: the derived rights are strictly a subset of `self`.
    /// Formally proven: `(self.attenuate(mask) & !self) == 0`.
    #[inline]
    pub const fn attenuate(self, mask: CapRights) -> CapRights {
        CapRights::from_bits_truncate(self.bits() & mask.bits())
    }

    /// Check whether `self` authorizes every right in `required`.
    #[inline]
    pub const fn authorizes(self, required: CapRights) -> bool {
        (self.bits() & required.bits()) == required.bits()
    }
}
