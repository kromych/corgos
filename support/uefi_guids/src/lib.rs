//! UEFI configuration table and firmware GUID lookup database (`#![forbid(unsafe_code)]`).
//!
//! Exports standard UEFI 2.11 / EDK2 / CorgOS GUID constants and performs canonical
//! binary-search lookup across the full chunked UEFITool/EDK2 GUID database (`src/all_guids/`).

#![no_std]
#![forbid(unsafe_code)]

use uefi::guid;

pub struct UefiTableGuidName {
    pub guid: uefi::Guid,
    pub name: &'static str,
}

// Standard UEFI 2.11 / EDK2 / CorgOS GUID constants.

pub const EFI_DXE_SERVICES_TABLE_GUID: uefi::Guid = guid!("05ad34ba-6f02-4214-952e-4da0398e2bb9");
pub const MEMORY_STATUS_CODE_RECORD_GUID: uefi::Guid =
    guid!("060cc026-4c0d-4dda-8f41-595fef00a502");
pub const EFI_CONFORMANCE_PROFILES_TABLE_GUID: uefi::Guid =
    guid!("36122546-f7e7-4c8f-bd9b-eb8525b50c0b");
pub const EFI_DEBUG_IMAGE_INFO_TABLE_GUID: uefi::Guid =
    guid!("49152e77-1ada-4764-b7a2-7afefed95e8b");
pub const EFI_MEMORY_TYPE_INFORMATION_GUID: uefi::Guid =
    guid!("4c19049f-4137-4dd3-9c10-8b97a83ffdfa");
pub const EFI_HOB_LIST_GUID: uefi::Guid = guid!("7739f24c-93d7-11d4-9a3a-0090273fc14d");
pub const CORGOS_VENDOR_GUID: uefi::Guid = guid!("7d4a6c21-91f8-4e0c-b23e-5a8d1f4c9031");
pub const EFI_ACPI20_TABLE_GUID: uefi::Guid = guid!("8868e871-e4f1-11d3-bc22-0080c73c8881");
pub const EFI_GLOBAL_VARIABLE_GUID: uefi::Guid = guid!("8be4df61-93ca-11d2-aa0d-00e098032b8c");
pub const EFI_SYSTEM_RESOURCE_TABLE_GUID: uefi::Guid =
    guid!("b122a263-3661-4f68-9929-78f8b0d62180");
pub const EFI_DTB_TABLE_GUID: uefi::Guid = guid!("b1b621d5-f19c-41a5-830b-d9152c69aae0");
pub const EFI_IMAGE_SECURITY_DATABASE_GUID: uefi::Guid =
    guid!("d719b2cb-3d3a-4596-a3bc-dad00e67656f");
pub const EFI_MEMORY_ATTRIBUTES_TABLE_GUID: uefi::Guid =
    guid!("dcfa911d-26eb-469f-a220-38b7dc461220");
pub const EFI_RT_PROPERTIES_TABLE_GUID: uefi::Guid = guid!("eb66918a-7eef-402a-842e-931d21c38ae9");
pub const EFI_ACPI10_TABLE_GUID: uefi::Guid = guid!("eb9d2d30-2d88-11d3-9a16-0090273fc14d");
pub const EFI_SMBIOS_TABLE_GUID: uefi::Guid = guid!("eb9d2d31-2d88-11d3-9a16-0090273fc14d");
pub const LZMA_CUSTOM_DECOMPRESS_GUID: uefi::Guid = guid!("ee4e5898-3914-4259-9d6e-dc7bd79403cf");
pub const EFI_SMBIOS3_TABLE_GUID: uefi::Guid = guid!("f2fd1544-9794-4a2c-992e-e5bbcf20e394");
pub const EFI_CRC32_GUIDED_SECTION_EXTRACTION_GUID: uefi::Guid =
    guid!("fc1bcdb0-7d31-49aa-936a-a4600d9dd083");

/// Canonical UUID field sort key `(time_low, time_mid, time_hi, clock_seq_and_node)`.
///
/// Using explicit decoded fields avoids `uguid::Guid`'s derived `Ord` comparing little-endian
/// `[u8; 2]` slices out of canonical order.
#[inline]
const fn guid_sort_key(g: &uefi::Guid) -> (u32, u16, u16, [u8; 8]) {
    let b = g.to_bytes();
    let p1 = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
    let p2 = u16::from_le_bytes([b[4], b[5]]);
    let p3 = u16::from_le_bytes([b[6], b[7]]);
    let tail = [b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]];
    (p1, p2, p3, tail)
}

/// Core UEFI configuration table GUIDs, kept strictly sorted by [`guid_sort_key`].
#[cfg(not(feature = "all_uefi_table_guids"))]
const UEFI_TABLE_GUIDS: &[UefiTableGuidName] = &[
    UefiTableGuidName {
        guid: EFI_DXE_SERVICES_TABLE_GUID,
        name: "EfiDxeServicesTableGuid",
    },
    UefiTableGuidName {
        guid: MEMORY_STATUS_CODE_RECORD_GUID,
        name: "MemoryStatusCodeRecordGuid",
    },
    UefiTableGuidName {
        guid: EFI_CONFORMANCE_PROFILES_TABLE_GUID,
        name: "EfiConformanceProfilesTableGuid",
    },
    UefiTableGuidName {
        guid: EFI_DEBUG_IMAGE_INFO_TABLE_GUID,
        name: "EfiDebugImageInfoTableGuid",
    },
    UefiTableGuidName {
        guid: EFI_MEMORY_TYPE_INFORMATION_GUID,
        name: "EfiMemoryTypeInformationGuid",
    },
    UefiTableGuidName {
        guid: EFI_HOB_LIST_GUID,
        name: "EfiHobListGuid",
    },
    UefiTableGuidName {
        guid: CORGOS_VENDOR_GUID,
        name: "CorgosVendorGuid",
    },
    UefiTableGuidName {
        guid: EFI_ACPI20_TABLE_GUID,
        name: "EfiAcpi20TableGuid",
    },
    UefiTableGuidName {
        guid: EFI_GLOBAL_VARIABLE_GUID,
        name: "EfiGlobalVariableGuid",
    },
    UefiTableGuidName {
        guid: EFI_SYSTEM_RESOURCE_TABLE_GUID,
        name: "EfiSystemResourceTableGuid",
    },
    UefiTableGuidName {
        guid: EFI_DTB_TABLE_GUID,
        name: "EfiDtbTableGuid",
    },
    UefiTableGuidName {
        guid: EFI_IMAGE_SECURITY_DATABASE_GUID,
        name: "EfiImageSecurityDatabaseGuid",
    },
    UefiTableGuidName {
        guid: EFI_MEMORY_ATTRIBUTES_TABLE_GUID,
        name: "EfiMemoryAttributesTableGuid",
    },
    UefiTableGuidName {
        guid: EFI_RT_PROPERTIES_TABLE_GUID,
        name: "EfiRtPropertiesTableGuid",
    },
    UefiTableGuidName {
        guid: EFI_ACPI10_TABLE_GUID,
        name: "EfiAcpi10TableGuid",
    },
    UefiTableGuidName {
        guid: EFI_SMBIOS_TABLE_GUID,
        name: "EfiSmbiosTableGuid",
    },
    UefiTableGuidName {
        guid: LZMA_CUSTOM_DECOMPRESS_GUID,
        name: "LzmaCustomDecompressGuid",
    },
    UefiTableGuidName {
        guid: EFI_SMBIOS3_TABLE_GUID,
        name: "EfiSmbios3TableGuid",
    },
    UefiTableGuidName {
        guid: EFI_CRC32_GUIDED_SECTION_EXTRACTION_GUID,
        name: "EfiCrc32GuidedSectionExtractionGuid",
    },
];

#[cfg(feature = "all_uefi_table_guids")]
const UEFI_TABLE_GUID_CHUNKS: &[&[UefiTableGuidName]] = &[
    include!("all_guids/chunk_0.irs"),
    include!("all_guids/chunk_1.irs"),
    include!("all_guids/chunk_2.irs"),
    include!("all_guids/chunk_3.irs"),
    include!("all_guids/chunk_4.irs"),
    include!("all_guids/chunk_5.irs"),
    include!("all_guids/chunk_6.irs"),
    include!("all_guids/chunk_7.irs"),
    include!("all_guids/chunk_8.irs"),
];

/// Look up the symbolic name of a UEFI configuration table or firmware GUID.
pub fn get_uefi_table_name(guid: &uefi::Guid) -> &'static str {
    let target = guid_sort_key(guid);
    #[cfg(not(feature = "all_uefi_table_guids"))]
    {
        if let Ok(i) =
            UEFI_TABLE_GUIDS.binary_search_by_key(&target, |x: &UefiTableGuidName| {
                guid_sort_key(&x.guid)
            })
        {
            UEFI_TABLE_GUIDS[i].name
        } else {
            "Unknown table GUID"
        }
    }
    #[cfg(feature = "all_uefi_table_guids")]
    {
        for chunk in UEFI_TABLE_GUID_CHUNKS {
            if let (Some(first), Some(last)) = (chunk.first(), chunk.last()) {
                let first_k = guid_sort_key(&first.guid);
                let last_k = guid_sort_key(&last.guid);
                if target < first_k {
                    break;
                }
                if target <= last_k {
                    if let Ok(i) =
                        chunk.binary_search_by_key(&target, |x: &UefiTableGuidName| {
                            guid_sort_key(&x.guid)
                        })
                    {
                        return chunk[i].name;
                    }
                    break;
                }
            }
        }
        "Unknown table GUID"
    }
}

/// Total number of known UEFI GUIDs compiled into this crate.
pub fn get_uefi_known_guids_count() -> usize {
    #[cfg(not(feature = "all_uefi_table_guids"))]
    {
        UEFI_TABLE_GUIDS.len()
    }
    #[cfg(feature = "all_uefi_table_guids")]
    {
        let mut total = 0;
        let mut i = 0;
        while i < UEFI_TABLE_GUID_CHUNKS.len() {
            total += UEFI_TABLE_GUID_CHUNKS[i].len();
            i += 1;
        }
        total
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_all_guids_strictly_sorted_and_resolvable() {
        let count = get_uefi_known_guids_count();
        #[cfg(feature = "all_uefi_table_guids")]
        {
            assert!(count > 12_000, "expected full UEFITool GUID database, got {count}");
            let mut prev: Option<(u32, u16, u16, [u8; 8])> = None;
            for chunk in UEFI_TABLE_GUID_CHUNKS {
                for entry in *chunk {
                    let k = guid_sort_key(&entry.guid);
                    if let Some(p) = prev {
                        assert!(p < k, "GUID database not strictly sorted at {}", entry.name);
                    }
                    prev = Some(k);
                    assert_eq!(get_uefi_table_name(&entry.guid), entry.name);
                }
            }
        }
        #[cfg(not(feature = "all_uefi_table_guids"))]
        {
            assert!(count >= 15);
            for w in UEFI_TABLE_GUIDS.windows(2) {
                assert!(guid_sort_key(&w[0].guid) < guid_sort_key(&w[1].guid));
            }
        }
        assert_ne!(get_uefi_table_name(&EFI_ACPI20_TABLE_GUID), "Unknown table GUID");
        assert_ne!(get_uefi_table_name(&EFI_ACPI10_TABLE_GUID), "Unknown table GUID");
        assert_ne!(get_uefi_table_name(&EFI_SMBIOS3_TABLE_GUID), "Unknown table GUID");
        assert_ne!(get_uefi_table_name(&EFI_DTB_TABLE_GUID), "Unknown table GUID");
        assert_ne!(get_uefi_table_name(&EFI_RT_PROPERTIES_TABLE_GUID), "Unknown table GUID");
        assert_ne!(get_uefi_table_name(&EFI_MEMORY_ATTRIBUTES_TABLE_GUID), "Unknown table GUID");
        assert_eq!(get_uefi_table_name(&CORGOS_VENDOR_GUID), "CorgosVendorGuid");
        assert_eq!(
            get_uefi_table_name(&guid!("ffffffff-ffff-ffff-ffff-fffffffffff0")),
            "Unknown table GUID"
        );
    }
}
