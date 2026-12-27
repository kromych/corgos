//! Resolve one display name while UEFI boot services and identity mappings
//! are active. Missing or malformed SMBIOS data must not prevent boot.

use corgos_abi::smbios::{Table, NAME_BYTES};
use uefi::boot::{self, MemoryAttribute, MemoryType, PAGE_SIZE};
use uefi::mem::memory_map::MemoryMap;
use uefi_guids::{EFI_SMBIOS3_TABLE_GUID, EFI_SMBIOS_TABLE_GUID};

/// Restrict both pointers to one readable firmware data descriptor each.
/// Exclude free RAM, loader allocations, code, reserved areas and MMIO.
fn reader(
    map: &impl MemoryMap,
    address: u64,
    length: usize,
) -> Option<impl Fn(usize) -> Option<u8> + '_> {
    let end = address.checked_add(length as u64)?;
    if address < PAGE_SIZE as u64 || end > corgos_abi::vm::MAX_PHYS_MEMORY {
        return None;
    }
    map.entries().find(|e| {
        matches!(
            e.ty,
            MemoryType::BOOT_SERVICES_DATA
                | MemoryType::RUNTIME_SERVICES_DATA
                | MemoryType::ACPI_RECLAIM
                | MemoryType::ACPI_NON_VOLATILE
        ) && !e.att.contains(MemoryAttribute::READ_PROTECT)
            && e.phys_start <= address
            && e.page_count
                .checked_mul(PAGE_SIZE as u64)
                .and_then(|n| e.phys_start.checked_add(n))
                .is_some_and(|limit| end <= limit)
    })?;
    Some(move |i| {
        if i >= length {
            return None;
        }
        // SAFETY: Before ExitBootServices, UEFI maps this entire firmware
        // data range identically. No firmware calls intervene. Read only
        // requested bytes, since the 3.x table size is an upper bound.
        Some(unsafe { core::ptr::read_volatile((address + i as u64) as *const u8) })
    })
}

pub fn system_name() -> [u8; NAME_BYTES] {
    let Ok(map) = boot::memory_map(MemoryType::LOADER_DATA) else {
        return [0; NAME_BYTES];
    };
    uefi::system::with_config_table(|tables| {
        for (guid, size) in [(EFI_SMBIOS3_TABLE_GUID, 24), (EFI_SMBIOS_TABLE_GUID, 31)] {
            let Some(entry) = tables.iter().find(|e| e.guid == guid) else {
                continue;
            };
            if let Some(name) = read_name(&map, entry.address as u64, size) {
                return name;
            }
        }
        [0; NAME_BYTES]
    })
}

fn read_name(map: &impl MemoryMap, address: u64, size: usize) -> Option<[u8; NAME_BYTES]> {
    let mut entry = [0; 31];
    let bytes = entry.get_mut(..size)?;
    let read = reader(map, address, size)?;
    for (i, b) in bytes.iter_mut().enumerate() {
        *b = read(i)?;
    }
    let table = Table::parse(bytes)?;
    table.system_name(reader(map, table.address, table.length)?)
}
