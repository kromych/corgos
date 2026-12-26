//! UEFI filesystem loaders for the upper-half kernel ELF64 image and `initrd.tar`.
//!
//! Validate and relocate the static PIE before mapping its RX, R and RW pages.

use corgos_abi::elf64::{EM_AARCH64, EM_X86_64};
use corgos_abi::kernel_image::{KernelImage, MAX_KERNEL_SEGMENTS};
use corgos_abi::vm::{checked_align_up, VmPerms, PAGE_SIZE};
use uefi::boot::{self, AllocateType, MemoryType, OpenProtocolAttributes, OpenProtocolParams};
use uefi::proto::loaded_image::LoadedImage;
use uefi::proto::media::file::{Directory, File, FileAttribute, FileInfo, FileMode};
use uefi::proto::media::fs::SimpleFileSystem;
use uefi::CStr16;

pub const CORGOS_KERNEL_IMAGE_MEMORY_TYPE: u32 = 0x8000_0000;
pub const CORGOS_MEMORY_MAP_MEMORY_TYPE: u32 = 0x8000_0001;
pub const CORGOS_PAGE_BITMAP_MEMORY_TYPE: u32 = 0x8000_0002;
pub const CORGOS_INITRD_MEMORY_TYPE: u32 = 0x8000_0003;
pub const CORGOS_PAGETABLE_MEMORY_TYPE: u32 = 0x8000_0004;
pub const CORGOS_BOOTINFO_MEMORY_TYPE: u32 = 0x8000_0005;

#[derive(Debug, Clone, Copy)]
pub struct LoadedSegment {
    pub vaddr: u64,
    pub paddr: u64,
    pub page_count: u64,
    pub perms: VmPerms,
}

impl LoadedSegment {
    pub const ZERO: Self = Self {
        vaddr: 0,
        paddr: 0,
        page_count: 0,
        perms: VmPerms::empty(),
    };
}

pub struct LoadedKernel {
    pub entry_va: u64,
    pub phys_base: u64,
    pub total_size: u64,
    pub segment_count: usize,
    pub segments: [LoadedSegment; MAX_KERNEL_SEGMENTS],
}

pub struct LoadedBlob {
    pub phys_addr: u64,
    pub size: u64,
}

/// Open the EFI System Partition volume that loaded `boot_loader.efi`, using
/// `GetProtocol` (non-exclusive) so firmware drivers holding the volume do not reject
/// the open with `ACCESS_DENIED`, with fallback to `get_handle_for_protocol`.
pub fn open_boot_esp_root() -> Option<Directory> {
    let agent = boot::image_handle();
    // SAFETY: Non-exclusive `GetProtocol` reads the UEFI `LoadedImage` and `SimpleFileSystem`
    // protocols in the single-threaded bootloader before `ExitBootServices`.
    let dev_handle = unsafe {
        boot::open_protocol::<LoadedImage>(
            OpenProtocolParams {
                handle: agent,
                agent,
                controller: None,
            },
            OpenProtocolAttributes::GetProtocol,
        )
        .ok()
        .and_then(|li| li.device())
    };
    if let Some(handle) = dev_handle {
        // SAFETY: Non-exclusive `GetProtocol` opens the ESP `SimpleFileSystem` on our boot device.
        if let Ok(mut sfs) = unsafe {
            boot::open_protocol::<SimpleFileSystem>(
                OpenProtocolParams {
                    handle,
                    agent,
                    controller: None,
                },
                OpenProtocolAttributes::GetProtocol,
            )
        } {
            if let Ok(root) = sfs.open_volume() {
                return Some(root);
            }
        }
    }
    let sfs_handle = boot::get_handle_for_protocol::<SimpleFileSystem>().ok()?;
    // SAFETY: Non-exclusive `GetProtocol` fallback on the first available `SimpleFileSystem` handle.
    let mut sfs = unsafe {
        boot::open_protocol::<SimpleFileSystem>(
            OpenProtocolParams {
                handle: sfs_handle,
                agent,
                controller: None,
            },
            OpenProtocolAttributes::GetProtocol,
        )
        .ok()?
    };
    sfs.open_volume().ok()
}

fn read_esp_file(paths: &[&CStr16], mem_type: MemoryType) -> Option<(&'static mut [u8], usize)> {
    let mut root = open_boot_esp_root()?;
    let mut opened = None;
    for &path in paths {
        if let Ok(file) = root.open(path, FileMode::Read, FileAttribute::empty()) {
            opened = Some(file);
            break;
        }
    }
    let mut regular = opened?.into_regular_file()?;

    let mut info_buf = [0u8; 512];
    let info = regular.get_info::<FileInfo>(&mut info_buf).ok()?;
    let exact_size = info.file_size() as usize;
    let alloc_size = checked_align_up(exact_size.max(PAGE_SIZE) as u64, PAGE_SIZE as u64)? as usize;
    let pages = alloc_size / PAGE_SIZE;

    let ptr = boot::allocate_pages(AllocateType::MaxAddress(corgos_abi::vm::MAX_PHYS_MEMORY - 1), mem_type, pages).ok()?;
    // SAFETY: `boot::allocate_pages` succeeded for `pages` 4 KiB pages (`alloc_size` bytes) owned exclusively by us.
    let slice = unsafe { core::slice::from_raw_parts_mut(ptr.as_ptr(), alloc_size) };
    slice.fill(0);

    let mut read_total = 0usize;
    while read_total < exact_size {
        match regular.read(&mut slice[read_total..exact_size]) {
            Ok(n) if n > 0 => read_total += n,
            _ => {
                // SAFETY: No reference to these partially read pages escapes on failure.
                let _ = unsafe { boot::free_pages(ptr, pages) };
                return None;
            }
        }
    }
    Some((slice, exact_size))
}

pub fn load_kernel_elf(paths: &[&CStr16], runtime_base: u64) -> LoadedKernel {
    let (elf_buf, exact_size) = read_esp_file(paths, MemoryType::LOADER_DATA)
        .expect("Failed to read /corgos kernel ELF from ESP");
    log::info!("Read kernel ELF ({exact_size} bytes)");

    let expected_machine = if cfg!(target_arch = "x86_64") {
        EM_X86_64
    } else {
        EM_AARCH64
    };
    let image = KernelImage::parse(&elf_buf[..exact_size], expected_machine)
        .expect("Invalid kernel ELF64 image");
    let total_size = image.size();
    let total_pages = (total_size as usize) / PAGE_SIZE;

    let phys_ptr =
        boot::allocate_pages(AllocateType::MaxAddress(corgos_abi::vm::MAX_PHYS_MEMORY - 1), MemoryType::LOADER_DATA, total_pages)
            .expect("Failed to allocate physical pages for kernel image")
            .as_ptr();
    let phys_base = phys_ptr as u64;
    // SAFETY: `boot::allocate_pages` succeeded for `total_pages` 4 KiB pages (`total_size` bytes) exclusively owned here.
    let image_mem = unsafe { core::slice::from_raw_parts_mut(phys_ptr, total_size as usize) };
    let entry_va = image
        .load_into(runtime_base, image_mem)
        .expect("Failed to relocate kernel image");
    let mut segments = [LoadedSegment::ZERO; MAX_KERNEL_SEGMENTS];
    for (i, seg) in image.segments().iter().enumerate() {
        segments[i] = LoadedSegment {
            vaddr: runtime_base + seg.offset,
            paddr: phys_base + seg.offset,
            page_count: seg.page_count,
            perms: seg.perms,
        };
        log::info!(
            "Kernel PT_LOAD[{i}]: pages={} perms={:?}",
            seg.page_count,
            seg.perms
        );
    }
    log::info!(
        "Loaded upper-half kernel: size={total_size} bytes, relative relocations={}",
        image.relocation_count()
    );
    let segment_count = image.segments().len();
    let pages = elf_buf.len() / PAGE_SIZE;
    let ptr = core::ptr::NonNull::from(elf_buf).cast::<u8>();
    // SAFETY: read_esp_file allocated this exact page range. All references
    // into the file have expired and the loaded image owns a separate copy.
    if unsafe { boot::free_pages(ptr, pages) }.is_err() {
        log::warn!("Could not release kernel file buffer before ExitBootServices");
    }

    LoadedKernel {
        entry_va,
        phys_base,
        total_size,
        segment_count,
        segments,
    }
}

pub fn load_initrd(paths: &[&CStr16]) -> Option<LoadedBlob> {
    let (buf, exact_size) = read_esp_file(paths, MemoryType::LOADER_DATA)?;
    let phys_addr = buf.as_ptr() as u64;
    log::info!("Loaded initrd: size={exact_size} bytes");
    Some(LoadedBlob {
        phys_addr,
        size: exact_size as u64,
    })
}
