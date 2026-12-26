//! Memory usage reporting utility (`/bin/free`).
//!
//! Reads physical RAM totals from `SYS_SYSINFO` and detailed category/reclamation
//! counters from `SYS_MEM_STATS`, reporting in KiB (default), MiB (`-m`),
//! bytes (`-b`), human-readable units (`-h`), or verbose breakdown (`-v`).
//!
//! Limitations: swap is not supported and is always reported as zero.

#![no_std]
#![no_main]

extern crate alloc;

use alloc::format;
use alloc::string::String;
use libcorgo::sys;
use libposix::{self as posix, pprintln};

fn fmt_human(bytes: u64) -> String {
    if bytes >= 1024 * 1024 * 1024 {
        format!("{}.{} GiB", bytes >> 30, ((bytes >> 20) & 1023) * 10 / 1024)
    } else if bytes >= 1024 * 1024 {
        format!("{}.{} MiB", bytes >> 20, ((bytes >> 10) & 1023) * 10 / 1024)
    } else if bytes >= 1024 {
        format!("{} KiB", bytes >> 10)
    } else {
        format!("{bytes} B")
    }
}

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(arg0: u64) -> ! {
    let args = posix::read_args(arg0);
    let mode = args.get(1).map_or("-k", |s| s.as_str());
    let info = match sys::sysinfo() {
        Ok(i) => i,
        Err(_) => {
            pprintln!("free: SYS_SYSINFO failed");
            posix::exit(1);
        }
    };
    let total = info.total_ram_bytes;
    let free = info.free_ram_bytes;
    let used = total.saturating_sub(free);

    match mode {
        "-v" | "--verbose" => {
            let Ok(m) = sys::mem_stats() else {
                pprintln!("free: SYS_MEM_STATS unavailable on this kernel");
                posix::exit(1);
            };
            let os_used = m.usable_ram_bytes.saturating_sub(m.free_ram_bytes);
            pprintln!("{:<18} {:>12} {:>12}", "Summary", "Bytes", "Human");
            pprintln!("{:<18} {:>12} {:>12}", "PhysTotal:", m.phys_total_bytes, fmt_human(m.phys_total_bytes));
            pprintln!("{:<18} {:>12} {:>12}", "BootReserved:", m.boot_reserved_bytes, fmt_human(m.boot_reserved_bytes));
            pprintln!("{:<18} {:>12} {:>12}", "UsableTotal:", m.usable_ram_bytes, fmt_human(m.usable_ram_bytes));
            pprintln!("{:<18} {:>12} {:>12}", "OsUsed:", os_used, fmt_human(os_used));
            pprintln!("{:<18} {:>12} {:>12}", "FreeTotal:", m.free_ram_bytes, fmt_human(m.free_ram_bytes));
            pprintln!("{:<18} {:>12} {:>12}", "  BitmapFree:", m.bitmap_free_pages * 4096, fmt_human(m.bitmap_free_pages * 4096));
            pprintln!("{:<18} {:>12} {:>12}", "  MagazineFree:", m.magazine_free_pages * 4096, fmt_human(m.magazine_free_pages * 4096));
            pprintln!();
            pprintln!("{:<18} {:>10} {:>12}", "Category", "Pages(4K)", "Human");
            pprintln!("{:<18} {:>10} {:>12}", "FrameCaps:", m.frame_cap_pages, fmt_human(m.frame_cap_pages * 4096));
            pprintln!("{:<18} {:>10} {:>12}", "DmaCaps:", m.dma_cap_pages, fmt_human(m.dma_cap_pages * 4096));
            pprintln!("{:<18} {:>10} {:>12}", "UserAnon:", m.user_anon_pages, fmt_human(m.user_anon_pages * 4096));
            pprintln!("{:<18} {:>10} {:>12}", "PageTables:", m.page_table_pages, fmt_human(m.page_table_pages * 4096));
            pprintln!("{:<18} {:>10} {:>12}", "KernelHeap:", m.kernel_heap_pages, fmt_human(m.kernel_heap_pages * 4096));
            pprintln!("{:<18} {:>10} {:>12}", "KernelStacks:", m.kernel_stack_pages, fmt_human(m.kernel_stack_pages * 4096));
            pprintln!(
                "{:<18} {:>10} {:>12} (initrd {})",
                "KernelOther:",
                m.other_kernel_pages,
                fmt_human(m.other_kernel_pages * 4096),
                fmt_human(m.initrd_bytes)
            );
            pprintln!();
            pprintln!(
                "Reclamation: alloc={} freed={} live={} calls={}/{} cow_refs={} runs={}",
                m.alloc_pages_total,
                m.freed_pages_total,
                m.live_allocated_pages,
                m.alloc_calls,
                m.free_calls,
                m.cow_ref_entries,
                m.managed_frame_runs,
            );
            pprintln!(
                "Objects:     aspaces={} threads={} conservation_delta={} category_delta={}",
                m.active_aspaces,
                m.active_threads,
                m.conservation_delta_pages,
                m.category_delta_pages,
            );
        }
        "-h" => {
            pprintln!("{:<8} {:>12} {:>12} {:>12}", "", "total", "used", "free");
            pprintln!(
                "{:<8} {:>12} {:>12} {:>12}",
                "Mem:",
                fmt_human(total),
                fmt_human(used),
                fmt_human(free)
            );
            pprintln!("{:<8} {:>12} {:>12} {:>12}", "Swap:", "0 B", "0 B", "0 B");
        }
        "-m" => {
            pprintln!("{:<8} {:>12} {:>12} {:>12}", "", "total(MiB)", "used(MiB)", "free(MiB)");
            pprintln!("{:<8} {:>12} {:>12} {:>12}", "Mem:", total >> 20, used >> 20, free >> 20);
            pprintln!("{:<8} {:>12} {:>12} {:>12}", "Swap:", 0, 0, 0);
        }
        "-b" => {
            pprintln!("{:<8} {:>14} {:>14} {:>14}", "", "total(B)", "used(B)", "free(B)");
            pprintln!("{:<8} {:>14} {:>14} {:>14}", "Mem:", total, used, free);
            pprintln!("{:<8} {:>14} {:>14} {:>14}", "Swap:", 0, 0, 0);
        }
        _ => {
            pprintln!("{:<8} {:>12} {:>12} {:>12}", "", "total(KiB)", "used(KiB)", "free(KiB)");
            pprintln!("{:<8} {:>12} {:>12} {:>12}", "Mem:", total >> 10, used >> 10, free >> 10);
            pprintln!("{:<8} {:>12} {:>12} {:>12}", "Swap:", 0, 0, 0);
        }
    }
    posix::exit(0);
}
