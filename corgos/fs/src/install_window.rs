//! Restricted whole-disk view for the Live installer. Ordinary block requests
//! retain the driver's root-partition coordinates. A separate BlkInfo request
//! opens a read-only preview or asks the driver to re-plan a specific target.
//! Its reply tag pins the plan for subsequent read, write and flush requests.
#![forbid(unsafe_code)]

use crate::gpt::{
    crc32_ieee, plan_uefi_install_at, read_disk_table, GptPartitionBounds, GptTable, InstallRoot,
    RootInstallTarget, MIN_INSTALL_ROOT_BYTES,
};

pub const PREVIEW: u64 = 1 << 63;
const GAP: u64 = 1 << 32;
const WRITER: u64 = 1 << 62;

/// The numbers are 1-based GPT slots or gaps. An explicit target is required
/// for a write descriptor. Bare device names can only inspect the disk.
pub fn parse_node(path: &str) -> Option<(&'static str, u64)> {
    let rest = path.strip_prefix("/dev/install-")?;
    let (disk, args) = rest.split_once('-').unwrap_or((rest, ""));
    let disk = match disk {
        "sda" => "/dev/sda",
        "nvme0n1" => "/dev/nvme0n1",
        _ => return None,
    };
    if args.is_empty() && !rest.ends_with('-') {
        return Some((disk, PREVIEW));
    }
    let number = |s: &str| {
        if s.starts_with('0') || !s.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        s.parse::<u16>().ok().map(u64::from)
    };
    let (esp, target) = args.strip_prefix('e')?.split_once('-')?;
    let (flag, part) = if let Some(p) = target.strip_prefix('p') {
        (0, p)
    } else {
        (GAP, target.strip_prefix('g')?)
    };
    Some((disk, PREVIEW | flag | (number(esp)? << 16) | number(part)?))
}

/// The installer rewrites canonical GPT 1.0 tables. Decline a stale backup,
/// nonstandard layout or disagreement, even if the primary alone is bootable.
fn backup_matches(
    table: &GptTable,
    sectors: u64,
    mut read: impl FnMut(u64, &mut [u8]) -> bool,
) -> bool {
    let h = table.header;
    let count = table.raw_entries.len().div_ceil(512) as u64;
    let last = h.alternate_lba;
    if last != sectors - 1 || table.disk_guid == [0; 16] {
        return false;
    }
    let mut primary = [0; 512];
    let mut backup = [0; 512];
    if !read(1, &mut primary)
        || !read(last, &mut backup)
        || primary[12..16] != 92u32.to_le_bytes()
        || crate::gpt::parse_gpt_header(&primary) != Some(h)
        || primary[56..72] != table.disk_guid
    {
        return false;
    }
    let base = last - count; // checked by read_disk_table
    primary[16..20].fill(0);
    primary[24..32].copy_from_slice(&last.to_le_bytes());
    primary[32..40].copy_from_slice(&1u64.to_le_bytes());
    primary[72..80].copy_from_slice(&base.to_le_bytes());
    let crc = crc32_ieee(&primary[..92]);
    primary[16..20].copy_from_slice(&crc.to_le_bytes());
    if primary[..92] != backup[..92] {
        return false;
    }
    let mut buf = alloc::vec![0; 64 * 1024];
    for (i, expected) in table.raw_entries.chunks(64 * 1024).enumerate() {
        let end = expected.len().next_multiple_of(512);
        if !read(base + i as u64 * 128, &mut buf[..end]) || &buf[..expected.len()] != expected {
            return false;
        }
    }
    true
}

struct Grant {
    id: u64,
    root: GptPartitionBounds,
    esp: GptPartitionBounds,
    // (first primary entry sector, first backup entry sector, entry sectors).
    tables: Option<(u64, u64, u64)>,
}

impl Grant {
    fn allows(&self, start: u64, count: u64) -> bool {
        let Some(end) = start.checked_add(count) else {
            return false;
        };
        let inside = |b: GptPartitionBounds| start >= b.first_lba && end <= b.last_lba + 1;
        count != 0
            && (inside(self.root)
                || inside(self.esp)
                || self.tables.is_some_and(|(primary, backup, n)| {
                    (start == 1 && count == 1)
                        || (start >= primary && end <= primary + n)
                        || (start >= backup && end <= backup + n + 1)
                }))
    }
}

#[derive(Default)]
pub struct InstallWindow {
    grant: Option<Grant>,
}

impl InstallWindow {
    /// Only drivers explicitly started in Live mode on 512-byte media call
    /// this method. New writer opens revoke older writers. Stat and preview
    /// reads never grant write access or disturb the current descriptor.
    pub fn open(
        &mut self,
        request: u64,
        now: u64,
        sectors: u64,
        mut read: impl FnMut(u64, &mut [u8]) -> bool,
    ) -> Option<u64> {
        if request == PREVIEW {
            return Some(PREVIEW);
        }
        if request & !(GAP | u32::MAX as u64) != PREVIEW {
            return None;
        }
        let esp = ((request >> 16) & 0xffff) as usize;
        let n = (request & 0xffff) as usize;
        if esp == 0 || n == 0 {
            return None;
        }
        let choice = if request & GAP != 0 {
            InstallRoot::Gap(n)
        } else {
            InstallRoot::Partition(n)
        };
        let table = read_disk_table(sectors, &mut read).ok()?;
        if !backup_matches(&table, sectors, read) {
            return None;
        }
        let plan = plan_uefi_install_at(&table, Some(esp), choice, MIN_INSTALL_ROOT_BYTES).ok()?;
        let (root, tables) = match plan.root {
            RootInstallTarget::UseExistingPartition { bounds, .. } => (bounds, None),
            RootInstallTarget::CreateInUnallocatedSpace { bounds, .. } => {
                let count = table.raw_entries.len().div_ceil(512) as u64;
                (
                    bounds,
                    Some((table.header.part_entry_lba, sectors - 1 - count, count)),
                )
            }
        };
        let id = PREVIEW | WRITER | now;
        if self.grant.as_ref().is_some_and(|g| g.id >= id) {
            return None;
        }
        self.grant = Some(Grant {
            id,
            root,
            esp: plan.esp_bounds,
            tables,
        });
        Some(id)
    }

    pub fn active(&self, id: u64) -> bool {
        id == PREVIEW || self.grant.as_ref().is_some_and(|g| g.id == id)
    }

    pub fn permits(&self, id: u64, write: bool, start: u64, count: u64) -> bool {
        if !write {
            return self.active(id);
        }
        self.grant
            .as_ref()
            .is_some_and(|g| g.id == id && g.allows(start, count))
    }
}
