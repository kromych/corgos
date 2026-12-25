//! Build script that links an optional gzip-compressed `initrd.tar.gz` into the
//! kernel's read-only `.initrd` ELF64 section via `CORGOS_EMBEDDED_INITRD`.
//!
//! When `CORGOS_EMBEDDED_INITRD` is unset or empty (for example during standalone
//! `cargo clippy` checks), generates an empty slice accessor so the kernel crate
//! compiles without requiring userspace artifacts first.

use std::env;
use std::fs;
use std::path::PathBuf;

fn main() {
    println!("cargo::rerun-if-changed=build.rs");
    println!("cargo::rerun-if-changed=../../../build/kernel.lds");
    println!("cargo::rerun-if-changed=src/arch/x86_64/trap.S");
    println!("cargo::rerun-if-changed=src/arch/aarch64/vectors.S");
    println!("cargo::rerun-if-env-changed=CORGOS_EMBEDDED_INITRD");

    let out_dir = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR not set"));
    let out_file = out_dir.join("embedded_initrd.rs");

    let generated = match env::var("CORGOS_EMBEDDED_INITRD") {
        Ok(raw) if !raw.trim().is_empty() => {
            let path = fs::canonicalize(raw.trim()).unwrap_or_else(|e| {
                panic!("CORGOS_EMBEDDED_INITRD `{raw}` could not be opened: {e}")
            });
            let meta = fs::metadata(&path).unwrap_or_else(|e| {
                panic!("Failed to stat CORGOS_EMBEDDED_INITRD `{}`: {e}", path.display())
            });
            let len = meta.len() as usize;
            println!("cargo:rerun-if-changed={}", path.display());
            let path_lit = format!("{:?}", path.to_string_lossy());
            // Omit `#[used]` so LLVM does not mark `.initrd` with `SHF_GNU_RETAIN`,
            // which causes lld to stamp `EI_OSABI = ELFOSABI_GNU` (3) and makes LLDB
            // select `posix-dyld` instead of static bare-metal loading. Both the
            // direct reference in `embedded_initrd()` and `KEEP(*(.initrd .initrd.*))`
            // in `build/kernel.lds` preserve the section.
            format!(
                "#[link_section = \".initrd\"]\n\
                 static EMBEDDED_INITRD_BYTES: [u8; {len}] = *include_bytes!({path_lit});\n\n\
                 pub fn embedded_initrd() -> &'static [u8] {{\n\
                     &EMBEDDED_INITRD_BYTES\n\
                 }}\n"
            )
        }
        _ => String::from(
            "pub fn embedded_initrd() -> &'static [u8] {\n\
                 &[]\n\
             }\n",
        ),
    };

    fs::write(&out_file, generated).expect("Failed to write embedded_initrd.rs");
}
