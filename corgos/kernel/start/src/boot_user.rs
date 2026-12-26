//! Bootstrap loader for the root userspace server (`/init` in `initrd.tar`).
//!
//! Resolves the initrd either from an optional external blob provided by `boot_loader`
//! (e.g., Live ISO `initrd.tar.gz`) or from the gzip-compressed archive linked directly
//! into the kernel's read-only `.initrd` ELF64 section, decompressing and verifying
//! RFC 1952 IEEE CRC32 + ISIZE before mapping it read-only into `/init`.

use crate::cap::CapEntry;
use crate::kprintln;
use crate::mm::phys;
use crate::sched;
use corgos_abi::boot::BootInfo;
use corgos_abi::cap::{CapKind, CapRights, CAP_INIT_ENDPOINT, CAP_PERF_READER};
use corgos_abi::crash::{crc32_finalize, crc32_update};
use corgos_abi::elf64::{Elf64, EM_AARCH64, EM_X86_64, PT_LOAD};
use corgos_abi::tar::TarIter;
use corgos_abi::vm::{
    align_down, align_up, phys_to_hhdm, VmPerms, PAGE_SIZE, USER_STACK_BOTTOM, USER_STACK_PAGES,
    USER_STACK_TOP,
};
use miniz_oxide::inflate::stream::{inflate, InflateState};
use miniz_oxide::{DataFormat, MZFlush, MZStatus};

mod embedded {
    include!(concat!(env!("OUT_DIR"), "/embedded_initrd.rs"));
}

pub const INITRD_USER_MAP_VA: u64 = 0x0000_0002_0000_0000;
pub const CAP_ROOT_CPU_CONTROL: u32 = 6;
const MAX_DECOMPRESSED_INITRD_BYTES: usize = 256 * 1024 * 1024;

fn is_gzip(data: &[u8]) -> bool {
    data.len() >= 18 && data[0] == 0x1F && data[1] == 0x8B && data[2] == 8
}

/// Validate an RFC 1952 gzip header and return the byte offset of the DEFLATE payload.
fn parse_gzip_header(data: &[u8]) -> Result<usize, &'static str> {
    if data.len() < 18 || data[0] != 0x1F || data[1] != 0x8B || data[2] != 8 {
        return Err("invalid gzip header magic or method");
    }
    let flg = data[3];
    if (flg & 0xE0) != 0 {
        return Err("unsupported gzip reserved flag bits");
    }
    let mut pos = 10usize;
    if (flg & 0x04) != 0 {
        if pos + 2 > data.len() {
            return Err("truncated gzip FEXTRA length");
        }
        let xlen = u16::from_le_bytes([data[pos], data[pos + 1]]) as usize;
        pos = pos.checked_add(2 + xlen).ok_or("gzip FEXTRA overflow")?;
    }
    if (flg & 0x08) != 0 {
        while pos < data.len() && data[pos] != 0 {
            pos += 1;
        }
        pos = pos.checked_add(1).ok_or("gzip FNAME overflow")?;
    }
    if (flg & 0x10) != 0 {
        while pos < data.len() && data[pos] != 0 {
            pos += 1;
        }
        pos = pos.checked_add(1).ok_or("gzip FCOMMENT overflow")?;
    }
    if (flg & 0x02) != 0 {
        pos = pos.checked_add(2).ok_or("gzip FHCRC overflow")?;
    }
    if pos + 8 > data.len() {
        return Err("truncated gzip header");
    }
    Ok(pos)
}

/// Inflate a single-member RFC 1952 gzip archive directly into contiguous physical pages
/// and verify both its IEEE CRC32 checksum and uncompressed byte length (`ISIZE`).
fn decompress_gzip_to_phys(gz: &[u8]) -> (u64, usize) {
    let deflate_start = parse_gzip_header(gz).expect("Invalid gzip initrd header");
    let trailer_off = gz.len() - 8;
    let expected_crc = u32::from_le_bytes([
        gz[trailer_off],
        gz[trailer_off + 1],
        gz[trailer_off + 2],
        gz[trailer_off + 3],
    ]);
    let expected_isize = u32::from_le_bytes([
        gz[trailer_off + 4],
        gz[trailer_off + 5],
        gz[trailer_off + 6],
        gz[trailer_off + 7],
    ]) as usize;
    assert!(
        expected_isize > 0 && expected_isize <= MAX_DECOMPRESSED_INITRD_BYTES,
        "Invalid gzip initrd uncompressed size: {expected_isize}"
    );

    let pages = align_up(expected_isize as u64, PAGE_SIZE as u64) as usize / PAGE_SIZE;
    let out_pa = phys::alloc_contiguous_zeroed_tagged(pages, phys::PageTag::KernelOther)
        .unwrap_or_else(|| {
        panic!(
            "OOM allocating {pages} contiguous pages ({} KiB) for decompressed initrd",
            expected_isize / 1024
        )
    });
    // SAFETY: `out_pa..out_pa + pages * PAGE_SIZE` is an exclusively owned contiguous RAM
    // allocation returned by `phys::alloc_contiguous_zeroed` and mapped RW via HHDM.
    let out_buf = unsafe {
        core::slice::from_raw_parts_mut(phys_to_hhdm(out_pa) as *mut u8, pages * PAGE_SIZE)
    };

    let mut state = InflateState::new_boxed(DataFormat::Raw);
    let mut in_pos = deflate_start;
    let mut out_pos = 0usize;
    loop {
        let res = inflate(&mut state, &gz[in_pos..], &mut out_buf[out_pos..], MZFlush::None);
        in_pos += res.bytes_consumed;
        out_pos += res.bytes_written;
        assert!(
            out_pos <= expected_isize,
            "Decompressed initrd exceeded gzip ISIZE ({out_pos} > {expected_isize})"
        );
        match res.status {
            Ok(MZStatus::Ok) => {
                assert!(
                    res.bytes_consumed > 0 || res.bytes_written > 0,
                    "Truncated gzip initrd DEFLATE stream"
                );
            }
            Ok(MZStatus::StreamEnd) => break,
            Ok(MZStatus::NeedDict) => panic!("Unexpected preset dictionary in gzip initrd"),
            Err(e) => panic!("Gzip initrd inflate error: {e:?}"),
        }
    }
    drop(state);

    assert_eq!(
        in_pos + 8,
        gz.len(),
        "Unexpected trailing bytes after gzip initrd stream (in_pos={in_pos}, len={})",
        gz.len()
    );
    assert_eq!(
        out_pos, expected_isize,
        "Gzip initrd ISIZE mismatch: got {out_pos}, expected {expected_isize}"
    );
    let actual_crc = crc32_finalize(crc32_update(0xFFFF_FFFF, &out_buf[..out_pos]));
    assert_eq!(
        actual_crc, expected_crc,
        "Gzip initrd CRC32 mismatch: got {actual_crc:#010x}, expected {expected_crc:#010x}"
    );
    (out_pa, out_pos)
}

fn copy_raw_to_phys(raw: &[u8]) -> (u64, usize) {
    let pages = align_up(raw.len() as u64, PAGE_SIZE as u64) as usize / PAGE_SIZE;
    let out_pa = phys::alloc_contiguous_zeroed_tagged(pages, phys::PageTag::KernelOther)
        .expect("OOM allocating physical pages for raw embedded initrd");
    // SAFETY: `out_pa..out_pa + pages * PAGE_SIZE` is an exclusively owned contiguous RAM
    // allocation mapped RW via HHDM and `raw.len() <= pages * PAGE_SIZE`.
    let dst = unsafe { core::slice::from_raw_parts_mut(phys_to_hhdm(out_pa) as *mut u8, raw.len()) };
    dst.copy_from_slice(raw);
    (out_pa, raw.len())
}

fn resolve_initrd(boot_info: &BootInfo) -> Option<(u64, u64, &'static str)> {
    if boot_info.initrd_phys != 0 && boot_info.initrd_size != 0 {
        // SAFETY: `boot_loader` loaded the external initrd blob into reserved physical RAM
        // `[initrd_phys, +initrd_size)`, which is mapped via HHDM and immutable here.
        let ext = unsafe {
            core::slice::from_raw_parts(
                phys_to_hhdm(boot_info.initrd_phys) as *const u8,
                boot_info.initrd_size as usize,
            )
        };
        if is_gzip(ext) {
            let (pa, len) = decompress_gzip_to_phys(ext);
            kprintln!(
                "[kernel] Decompressed external initrd.tar.gz: {} KiB -> {} KiB (CRC32 ok)",
                ext.len() / 1024,
                len / 1024
            );
            return Some((pa, len as u64, "external-gzip"));
        }
        return Some((boot_info.initrd_phys, boot_info.initrd_size, "external-raw"));
    }

    let emb = embedded::embedded_initrd();
    if emb.is_empty() {
        return None;
    }
    if is_gzip(emb) {
        let (pa, len) = decompress_gzip_to_phys(emb);
        kprintln!(
            "[kernel] Decompressed embedded .initrd: {} KiB -> {} KiB (CRC32 ok)",
            emb.len() / 1024,
            len / 1024
        );
        return Some((pa, len as u64, "embedded-gzip"));
    }
    let (pa, len) = copy_raw_to_phys(emb);
    kprintln!("[kernel] Loaded embedded raw .initrd: {} KiB", len / 1024);
    Some((pa, len as u64, "embedded-raw"))
}

pub fn spawn_root_init(boot_info: &BootInfo) {
    let Some((initrd_phys, initrd_size, initrd_src)) = resolve_initrd(boot_info) else {
        kprintln!("[kernel] WARNING: no initrd loaded; staying in kernel idle loop");
        return;
    };
    crate::set_runtime_initrd(initrd_phys, initrd_size);

    // SAFETY: `resolve_initrd` returned an initialized physical memory region
    // `[initrd_phys, +initrd_size)` mapped via HHDM and immutable for the lifetime of `/init`.
    let initrd_slice = unsafe {
        core::slice::from_raw_parts(phys_to_hhdm(initrd_phys) as *const u8, initrd_size as usize)
    };
    let init_entry = TarIter::find(initrd_slice, "init")
        .or_else(|| TarIter::find(initrd_slice, "sbin/init"))
        .expect("initrd.tar must contain `init` ELF binary");

    let expected_machine = if cfg!(target_arch = "x86_64") {
        EM_X86_64
    } else {
        EM_AARCH64
    };
    let elf = Elf64::parse(init_entry.data, expected_machine)
        .expect("Invalid ELF64 for root /init server");
    let entry_va = elf.header().e_entry;

    let aspace_id = sched::create_aspace(1).expect("Failed to create /init AddressSpace");
    sched::set_root_init_aspace(aspace_id);

    // Map all PT_LOAD segments of /init with strict W^X permissions.
    for i in 0..elf.phdr_count() {
        let ph = elf.phdr(i).expect("Invalid /init phdr");
        if ph.p_type != PT_LOAD || ph.p_memsz == 0 {
            continue;
        }
        let perms = ph.vm_perms(true).expect("/init violates strict W^X");
        let seg_start = align_down(ph.p_vaddr, PAGE_SIZE as u64);
        let seg_end = align_up(ph.p_vaddr + ph.p_memsz, PAGE_SIZE as u64);
        let src = elf.segment_bytes(&ph).expect("/init segment OOB");

        let mut va = seg_start;
        while va < seg_end {
            let pa = phys::alloc_page_zeroed_tagged(phys::PageTag::UserAnon)
                .expect("OOM loading /init");
            // SAFETY: `pa` is a freshly allocated exclusive 4 KiB RAM page mapped RW via HHDM.
            let page_dst =
                unsafe { core::slice::from_raw_parts_mut(phys_to_hhdm(pa) as *mut u8, PAGE_SIZE) };

            let file_start_va = ph.p_vaddr;
            let file_end_va = ph.p_vaddr + ph.p_filesz;
            let page_end_va = va + PAGE_SIZE as u64;
            let copy_start = va.max(file_start_va);
            let copy_end = page_end_va.min(file_end_va);
            if copy_end > copy_start {
                let dst_off = (copy_start - va) as usize;
                let src_off = (copy_start - file_start_va) as usize;
                let len = (copy_end - copy_start) as usize;
                page_dst[dst_off..dst_off + len].copy_from_slice(&src[src_off..src_off + len]);
            }

            sched::with_aspace(aspace_id, |p| p.aspace.map_user_page(va, pa, perms))
                .expect("Failed to map /init segment page");
            va += PAGE_SIZE as u64;
        }
    }

    // Map /init 2 MiB demand-zero user stack (RW, NX).
    sched::with_aspace(aspace_id, |asp| {
        asp.aspace.map_anon_user_range(
            USER_STACK_BOTTOM,
            USER_STACK_PAGES as u64,
            VmPerms::READ | VmPerms::WRITE | VmPerms::USER,
        )
    })
    .expect("Failed to map /init stack");

    // Map initrd read-only into /init in one batched recursive PT update.
    let initrd_pages = align_up(initrd_size, PAGE_SIZE as u64) / PAGE_SIZE as u64;
    sched::with_aspace(aspace_id, |asp| {
        asp.aspace.map_user_range(
            INITRD_USER_MAP_VA,
            initrd_phys,
            initrd_pages,
            VmPerms::READ | VmPerms::USER,
        )?;
        // Grant root CpuControl and full PerfReader capability exclusively to /init.
        let mut cs = asp.cspace.write();
        let _ = cs.insert_at(
            CAP_ROOT_CPU_CONTROL,
            CapEntry {
                kind: CapKind::CpuControl,
                rights: CapRights::all(),
                object_id: 0,
                badge: 0,
                extra: 0,
                generation: 0,
                parent_gen: 0,
            },
        )?;
        let _ = cs.insert_at(
            CAP_PERF_READER,
            CapEntry {
                kind: CapKind::PerfReader,
                rights: CapRights::READ
                    | CapRights::WRITE
                    | CapRights::CONTROL
                    | CapRights::GRANT
                    | CapRights::DERIVE,
                object_id: 0,
                badge: 0,
                extra: 0,
                generation: 0,
                parent_gen: 0,
            },
        )?;
        // Also allocate root init registry endpoint at CAP_INIT_ENDPOINT.
        let endpoint = crate::ipc::create_endpoint()?;
        let _ = cs.insert_at(
            CAP_INIT_ENDPOINT,
            CapEntry {
                kind: CapKind::Endpoint,
                rights: CapRights::all(),
                object_id: endpoint.id,
                badge: 0,
                extra: 0,
                generation: 0,
                parent_gen: 0,
            },
        )?;
        Ok::<(), corgos_abi::syscall::SysError>(())
    })
    .expect("Failed to set up /init bootstrap capabilities");

    let (init_lo, init_hi) = corgos_abi::perf::comm_to_u64s("init");
    sched::set_aspace_name(aspace_id, init_lo, init_hi);

    // x86-64 System V ABI expects `rsp % 16 == 8` on entry to an `extern "C" fn` (as after `call`).
    let init_sp = if cfg!(target_arch = "x86_64") {
        USER_STACK_TOP - 24
    } else {
        USER_STACK_TOP - 16
    };
    let tid = sched::spawn_user_thread(
        aspace_id,
        entry_va,
        init_sp,
        INITRD_USER_MAP_VA,
        0,
    )
    .expect("Failed to spawn /init thread");
    sched::dec_aspace_external_ref(aspace_id);

    kprintln!(
        "[kernel] Spawned root userspace /init (tid={tid}, entry={entry_va:#012x}, initrd={} KiB, source={initrd_src})",
        initrd_size / 1024
    );
}
