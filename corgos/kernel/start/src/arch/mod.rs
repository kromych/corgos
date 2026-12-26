//! Architecture abstraction boundary for x86-64-v3 and ARMv8.4-A.

#[cfg(target_arch = "x86_64")]
pub mod x86_64;
#[cfg(target_arch = "x86_64")]
pub use x86_64::*;

#[cfg(target_arch = "aarch64")]
pub mod aarch64;
#[cfg(target_arch = "aarch64")]
pub use aarch64::*;

/// Fatal exceptions can interrupt a console writer. Use the panic path and
/// record only the CPU, trap status and an offset into this image's text.
fn log_exception(pc: u64, status: core::fmt::Arguments<'_>) {
    use core::fmt::Write;
    let cpu = crate::percpu::current_cpu_id();
    let mut out = crate::PanicWriter;
    let _ = write!(out, "[fault] CPU {cpu} {status} pc_rva=");
    let _ = match crate::layout::image_rva(pc) {
        Some(rva) => writeln!(out, "{rva:#x}"),
        None => out.write_str("outside kernel text\n"),
    };
}
