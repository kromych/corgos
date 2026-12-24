//! Bootstrap loader for the root userspace server (`/init` in `initrd.tar`).

use crate::cap::CapEntry;
use crate::kprintln;
use crate::mm::phys;
use crate::sched;
use corgos_abi::boot::BootInfo;
use corgos_abi::cap::{CapKind, CapRights, CAP_INIT_ENDPOINT};
use corgos_abi::elf64::{Elf64, EM_AARCH64, EM_X86_64, PT_LOAD};
use corgos_abi::tar::TarIter;
use corgos_abi::vm::{
    align_down, align_up, phys_to_hhdm, VmPerms, PAGE_SIZE, USER_STACK_BOTTOM, USER_STACK_PAGES,
    USER_STACK_TOP,
};

pub const INITRD_USER_MAP_VA: u64 = 0x0000_0002_0000_0000;
pub const CAP_ROOT_CPU_CONTROL: u32 = 6;

pub fn spawn_root_init(boot_info: &BootInfo) {
    if boot_info.initrd_phys == 0 || boot_info.initrd_size == 0 {
        kprintln!("[kernel] WARNING: no initrd loaded; staying in kernel idle loop");
        return;
    }
    // SAFETY: `boot_loader` loaded `initrd.tar` into reserved physical memory `[initrd_phys, +initrd_size)`
    // which is mapped read/write via HHDM and immutable for the lifetime of the kernel.
    let initrd_slice = unsafe {
        core::slice::from_raw_parts(
            phys_to_hhdm(boot_info.initrd_phys) as *const u8,
            boot_info.initrd_size as usize,
        )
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
            let pa = phys::alloc_page_zeroed().expect("OOM loading /init");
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
    let initrd_pages = align_up(boot_info.initrd_size, PAGE_SIZE as u64) / PAGE_SIZE as u64;
    sched::with_aspace(aspace_id, |asp| {
        asp.aspace.map_user_range(
            INITRD_USER_MAP_VA,
            boot_info.initrd_phys,
            initrd_pages,
            VmPerms::READ | VmPerms::USER,
        )?;
        // Grant root CpuControl capability exclusively to /init.
        let mut cs = asp.cspace.lock();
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
        // Also allocate root init registry endpoint at CAP_INIT_ENDPOINT.
        let ep_id = crate::ipc::create_endpoint()?;
        let _ = cs.insert_at(
            CAP_INIT_ENDPOINT,
            CapEntry {
                kind: CapKind::Endpoint,
                rights: CapRights::all(),
                object_id: ep_id,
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
        "[kernel] Spawned root userspace /init (tid={tid}, entry={entry_va:#012x}, initrd={} KiB)",
        boot_info.initrd_size / 1024
    );
}
