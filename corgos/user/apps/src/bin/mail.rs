//! Compatibility entry point for /bin/pawpost.
#![no_std]
#![no_main]

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(arg0: u64) -> ! {
    corgos_apps::exec_alias(arg0, "pawpost")
}
