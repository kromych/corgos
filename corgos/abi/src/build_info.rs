//! Release identity compiled into the kernel and its matching userland.
use crate::boot::{ARCH_AARCH64_V8_4, ARCH_X86_64_V2, ARCH_X86_64_V3};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const GIT_REV: &str = env!("CORGOS_GIT_REV");
pub const BUILD: &str = concat!(
    "CorgOS v",
    env!("CARGO_PKG_VERSION"),
    ", git ",
    env!("CORGOS_GIT_REV")
);

pub const fn arch_name(arch: u32) -> &'static str {
    match arch {
        ARCH_X86_64_V3 => "x86_64-v3",
        ARCH_X86_64_V2 => "x86_64-v2",
        ARCH_AARCH64_V8_4 => "aarch64-v8.4",
        _ => "unknown",
    }
}
