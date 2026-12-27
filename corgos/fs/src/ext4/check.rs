//! Read-only startup audit for a quiescent, classic ext2 root.
//!
//! Account for allocation metadata, then check names, links and permissions
//! against the same inode snapshot. Never replay a journal or modify the disk.

use super::*;
use alloc::collections::BTreeMap;
use core::fmt::{self, Write};

mod groups;
mod inodes;
mod permissions;

const MAX_READS: u32 = 16_384;
const MAX_DETAILS: usize = 32;
const MAX_ENTRIES: usize = 131_072;
const MAX_NAME_BYTES: usize = 2 * 1024 * 1024;

#[derive(Default)]
pub struct Report {
    pub errors: u32,
    pub warnings: u32,
    pub inodes: u32,
    pub directories: u32,
    pub paths: u32,
    pub reads: u32,
    pub complete: bool,
    pub details: String,
    permission_errors: u32,
    omitted: u32,
    deadline: Option<(fn() -> u64, u64)>,
}

impl Report {
    fn error(&mut self, message: fmt::Arguments<'_>) {
        self.errors = self.errors.saturating_add(1);
        self.log("error", message);
    }

    fn permission_error(&mut self, message: fmt::Arguments<'_>) {
        self.permission_errors = self.permission_errors.saturating_add(1);
        self.error(message);
    }

    fn warn(&mut self, message: fmt::Arguments<'_>) {
        self.warnings = self.warnings.saturating_add(1);
        self.log("warning", message);
    }

    fn log(&mut self, level: &str, message: fmt::Arguments<'_>) {
        if self.errors.saturating_add(self.warnings) as usize > MAX_DETAILS {
            self.omitted = self.omitted.saturating_add(1);
        } else {
            let _ = writeln!(self.details, "{level} {message}");
        }
    }

    fn check_time(&self) -> Result<(), i32> {
        if self.deadline.is_some_and(|(now, limit)| now() >= limit) {
            return Err(-ETIMEDOUT);
        }
        Ok(())
    }

    fn read<D: BlockDevice>(
        &mut self,
        fs: &ExtFs<D>,
        block: u32,
        dst: &mut [u8; BLOCK_SIZE],
    ) -> Result<(), i32> {
        if self.reads >= MAX_READS {
            return Err(-ETIMEDOUT);
        }
        if self.reads.is_multiple_of(16) {
            self.check_time()?;
        }
        if block >= fs.sb.blocks_count {
            self.error(format_args!("block {block} outside filesystem"));
            return Err(-EINVAL);
        }
        self.reads += 1;
        fs.dev.read_for_scan(block, dst).map_err(|e| {
            // Keep the device errno in the diagnostic. It may coincide with
            // a scan limit such as ETIMEDOUT or ENOMEM.
            self.error(format_args!("block {block} read failed ({e})"));
            -EIO
        })
    }

    pub fn status(&self) -> &'static str {
        if !self.complete {
            "incomplete"
        } else if self.errors != 0 {
            "errors"
        } else if self.warnings != 0 {
            "warnings"
        } else {
            "clean"
        }
    }
}

impl fmt::Display for Report {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(
            f,
            "status={} errors={} warnings={} inodes={} directories={} paths={} reads={} omitted={}",
            self.status(),
            self.errors,
            self.warnings,
            self.inodes,
            self.directories,
            self.paths,
            self.reads,
            self.omitted
        )?;
        f.write_str(&self.details)
    }
}

#[derive(Default)]
struct Node {
    mode: u16,
    uid: u32,
    gid: u32,
    links_count: u16,
    references: u32,
    parent: Option<u32>,
    reached: bool,
}

impl Node {
    fn file_type(&self) -> u8 {
        match self.mode as u32 & S_IFMT {
            S_IFREG => 1,
            S_IFDIR => 2,
            S_IFCHR => 3,
            S_IFBLK => 4,
            S_IFIFO => 5,
            S_IFSOCK => 6,
            S_IFLNK => 7,
            _ => 0,
        }
    }
}

#[derive(Default)]
struct Tree {
    nodes: BTreeMap<u32, Node>,
    entries: BTreeMap<u32, BTreeMap<Vec<u8>, u32>>,
    names: usize,
    name_bytes: usize,
}

impl Tree {
    fn inode(&self, ino: u32) -> Option<&Node> {
        self.nodes.get(&ino)
    }

    fn entry(&self, dir: u32, name: &[u8]) -> Option<u32> {
        self.entries.get(&dir)?.get(name).copied()
    }

    fn directory_block(
        &mut self,
        dir: u32,
        data: &[u8; BLOCK_SIZE],
        has_type: bool,
        report: &mut Report,
    ) -> Result<(), i32> {
        let mut off = 0;
        while off < BLOCK_SIZE {
            let raw = &data[off..];
            if raw.len() < 8 {
                report.error(format_args!("directory {dir} truncated entry at {off}"));
                break;
            }
            let ino = r32(raw, 0);
            let len = r16(raw, 4) as usize;
            let n = raw[6] as usize;
            if len < 8 || !len.is_multiple_of(4) || len > raw.len() || n + 8 > len {
                report.error(format_args!("directory {dir} invalid record at {off}"));
                break;
            }
            off += len;
            if ino == 0 {
                continue;
            }
            let name = &raw[8..8 + n];
            if n == 0 || name.contains(&0) || name.contains(&b'/') || (!has_type && raw[7] != 0) {
                report.error(format_args!("directory {dir} invalid name for inode {ino}"));
                continue;
            }
            self.names += 1;
            self.name_bytes += n;
            if self.names > MAX_ENTRIES || self.name_bytes > MAX_NAME_BYTES {
                return Err(-ENOMEM);
            }
            let entries = self.entries.entry(dir).or_default();
            if entries.contains_key(name) {
                report.error(format_args!(
                    "directory {dir} duplicate name at inode {ino}"
                ));
                continue;
            }
            entries.insert(name.to_vec(), ino);
            let Some(node) = self.nodes.get_mut(&ino) else {
                report.error(format_args!(
                    "directory {dir} references unavailable inode {ino}"
                ));
                continue;
            };
            node.references += 1;
            if has_type && raw[7] != 0 && raw[7] != node.file_type() {
                report.error(format_args!("directory {dir} wrong type for inode {ino}"));
            }
            if node.file_type() == 2
                && name != b"."
                && name != b".."
                && (ino == EXT_ROOT_INO || node.parent.replace(dir).is_some())
            {
                report.error(format_args!(
                    "directory {ino} has an extra parent link in {dir}"
                ));
            }
        }
        Ok(())
    }

    fn directory<D: BlockDevice>(
        &mut self,
        fs: &ExtFs<D>,
        maps: &groups::Maps,
        inode: &ExtInode,
        report: &mut Report,
    ) -> Result<(), i32> {
        let dir = inode.ino;
        if inode.size == 0 || !inode.size.is_multiple_of(BLOCK_SIZE as u64) {
            report.error(format_args!("directory {dir} invalid size {}", inode.size));
            return Ok(());
        }
        // Match the directory size limit of read_dir_entries. Read the
        // single indirect block once, accounting for it in the scan budget.
        let blocks = inode.directory_blocks().map_err(|_| -EOPNOTSUPP)?;
        if inode.uses_extents() {
            return Err(-EOPNOTSUPP);
        }
        let valid = |b| b != 0 && b < fs.sb.blocks_count && maps.block(b) && !maps.metadata(b);
        let mut table = [0; BLOCK_SIZE];
        if blocks > DIRECT_LIMIT {
            if !valid(inode.indirect()) {
                report.error(format_args!("directory {dir} invalid indirect block"));
                return Ok(());
            }
            report.read(fs, inode.indirect(), &mut table)?;
        }
        let mut buf = [0; BLOCK_SIZE];
        for i in 0..blocks {
            let b = if i < DIRECT_LIMIT {
                inode.direct(i)
            } else {
                r32(&table, (i - DIRECT_LIMIT) * 4)
            };
            if !valid(b) {
                report.error(format_args!("directory {dir} invalid data block {b}"));
                continue;
            }
            report.read(fs, b, &mut buf)?;
            let typed = fs.sb.features.incompat & EXT2_FEATURE_INCOMPAT_FILETYPE != 0;
            self.directory_block(dir, &buf, typed, report)?;
        }
        report.directories += 1;
        Ok(())
    }

    fn validate(&mut self, report: &mut Report) -> Result<(), i32> {
        let mut work = Vec::new();
        work.try_reserve_exact(self.entries.len())
            .map_err(|_| -ENOMEM)?;
        if let Some(root) = self
            .nodes
            .get_mut(&EXT_ROOT_INO)
            .filter(|node| node.file_type() == 2)
        {
            root.reached = true;
            root.parent = Some(EXT_ROOT_INO);
            work.push(EXT_ROOT_INO);
        } else {
            report.error(format_args!("missing or invalid root directory"));
        }
        // Iterative traversal handles disconnected cycles without recursion.
        while let Some(dir) = work.pop() {
            let Some(entries) = self.entries.get(&dir) else {
                continue;
            };
            for (name, ino) in entries {
                if name == b"." || name == b".." {
                    continue;
                }
                if let Some(node) = self.nodes.get_mut(ino) {
                    if !node.reached && node.file_type() == 2 {
                        work.push(*ino);
                    }
                    node.reached = true;
                }
            }
        }
        for (&ino, node) in &self.nodes {
            if !node.reached {
                report.error(format_args!("inode {ino} unreachable from root"));
            }
            if node.references != node.links_count as u32 {
                report.error(format_args!(
                    "inode {ino} links {} expected {}",
                    node.links_count, node.references
                ));
            }
            if node.file_type() == 2 {
                if self.entry(ino, b".") != Some(ino) {
                    report.error(format_args!("directory {ino} missing or incorrect . entry"));
                }
                if node.parent.is_none() || self.entry(ino, b"..") != node.parent {
                    report.error(format_args!(
                        "directory {ino} missing or incorrect .. entry"
                    ));
                }
            }
        }
        Ok(())
    }
}

impl<D: BlockDevice> ExtFs<crate::CachedBlockDev<D>> {
    /// Before exposing the root, fence writes on corrupt or unreadable
    /// metadata even if the scan later exceeded its budget. Permission
    /// findings alone must leave the administrator able to correct them.
    pub fn check_and_protect_root(&self, deadline: Option<(fn() -> u64, u64)>) -> Report {
        let report = self.check_root_until(deadline);
        if report.errors > report.permission_errors {
            self.device().make_read_only();
        }
        report
    }
}

impl<D: BlockDevice> ExtFs<D> {
    /// Audit an idle CorgOS root without writing to it. Budget expiry and
    /// unsupported layouts are explicitly incomplete, never reported clean.
    pub fn check_root(&self) -> Report {
        self.check_root_until(None)
    }

    pub fn check_root_until(&self, deadline: Option<(fn() -> u64, u64)>) -> Report {
        self.audit(deadline, true)
    }

    /// Check an offline data volume without requiring the CorgOS system paths.
    pub fn check_volume(&self) -> Report {
        self.audit(None, false)
    }

    fn audit(&self, deadline: Option<(fn() -> u64, u64)>, root: bool) -> Report {
        let mut r = Report {
            deadline,
            ..Report::default()
        };
        match self.scan(&mut r, root) {
            Ok(()) => r.complete = true,
            // Invalid geometry and failed I/O already include a precise diagnostic.
            Err(e) if e == -EINVAL || e == -EIO => {}
            Err(e) if e == -ENOMEM => {
                r.warn(format_args!("memory or filesystem size limit reached"))
            }
            Err(e) if e == -ETIMEDOUT => {
                r.warn(format_args!("time or metadata read limit reached"))
            }
            Err(e) if e == -EOPNOTSUPP => {
                r.warn(format_args!("unsupported ext layout or feature flags"))
            }
            Err(e) => r.error(format_args!("scan stopped ({e})")),
        }
        r
    }

    fn scan(&self, report: &mut Report, root: bool) -> Result<(), i32> {
        let f = self.features();
        if f.compat & !(0x8 | 0x10 | 0x20) != 0
            || f.incompat & !EXT2_FEATURE_INCOMPAT_FILETYPE != 0
            || f.ro_compat & !7 != 0
        {
            return Err(-EOPNOTSUPP);
        }
        if self.sb.blocks_count > 16_777_216
            || self.sb.inodes_count > 4_194_304
            || self.groups.len() > 512
        {
            return Err(-ENOMEM);
        }
        let maps = groups::check(self, report)?;
        let mut tree = Tree::default();
        let mut dirs = Vec::new();
        inodes::scan(self, &maps, report, |inode, _| {
            tree.nodes.insert(
                inode.ino,
                Node {
                    mode: inode.mode,
                    uid: inode.uid,
                    gid: inode.gid,
                    links_count: inode.links_count,
                    ..Node::default()
                },
            );
            if inode.mode as u32 & S_IFMT == S_IFDIR {
                dirs.try_reserve(1).map_err(|_| -ENOMEM)?;
                dirs.push(*inode);
            }
            Ok(())
        })?;
        for dir in &dirs {
            tree.directory(self, &maps, dir, report)?;
        }
        report.check_time()?;
        tree.validate(report)?;
        if root {
            permissions::check(&tree, report);
        }
        report.check_time()
    }
}

#[cfg(test)]
type TestDev = crate::mkfs::tests::SparseBlockDev;

#[cfg(test)]
fn fixture() -> ExtFs<TestDev> {
    let mut dev = TestDev::new(4096);
    crate::mkfs::format_ext2(&mut dev, "CORGOS", 1_798_010_000).unwrap();
    ExtFs::mount(dev).unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::cell::Cell;

    fn root() -> ExtFs<TestDev> {
        let mut fs = fixture();
        fs.mkdir("/etc", 0o755).unwrap();
        fs.mkdir("/bin", 0o755).unwrap();
        fs.create_file("/bin/sh", 0o755).unwrap();
        fs.create_file("/etc/rc.sh", 0o644).unwrap();
        fs.write_file("/etc/rc.sh", 0, b"echo ready\n").unwrap();
        fs
    }

    #[test]
    fn mount_fences_invalid_indirect_references_but_keeps_diagnostics_readable() {
        let mut disk = root();
        let rc = disk.resolve_path("/etc/rc.sh").unwrap();
        let occupied = disk.read_inode(rc).unwrap().direct(0);
        let ino = disk.create_file("/broken", 0o644).unwrap();
        disk.write_file("/broken", DIRECT_LIMIT * BLOCK_SIZE, b"tail")
            .unwrap();
        let table = disk.read_inode(ino).unwrap().indirect();
        let mut raw = [0; BLOCK_SIZE];
        w32(&mut raw, 0, occupied);
        w32(&mut raw, 4, u32::MAX);
        disk.dev.write_block(table, &raw).unwrap();

        let mut fs = ExtFs::mount(crate::CachedBlockDev::new(disk.into_device(), 16)).unwrap();
        let report = fs.check_and_protect_root(None);
        assert!(report.details.contains("duplicate block"), "{report}");
        assert!(report.details.contains("out of range"), "{report}");
        assert!(fs.device().is_read_only());
        assert_eq!(fs.truncate_file("/broken"), Err(-EROFS));
        assert_eq!(fs.create_file("/new", 0o600), Err(-EROFS));
        assert_eq!(fs.write_file("/etc/rc.sh", 0, b"x"), Err(-EROFS));
        assert!(fs.resolve_path("/bin/sh").is_ok());
        assert_eq!(fs.read_file("/etc/rc.sh", 0, 32).unwrap(), b"echo ready\n");
        assert!(!fs.device().needs_device_flush());
    }

    #[test]
    fn budget_and_permission_findings_do_not_fence_root() {
        let mut disk = root();
        disk.chmod("/etc/rc.sh", 0o666).unwrap();
        let mut fs = ExtFs::mount(crate::CachedBlockDev::new(disk.into_device(), 16)).unwrap();
        let limited = fs.check_and_protect_root(Some((|| 7, 7)));
        assert_eq!(limited.status(), "incomplete");
        assert!(!fs.device().is_read_only());
        let report = fs.check_and_protect_root(None);
        assert_eq!(report.status(), "errors", "{report}");
        assert!(!fs.device().is_read_only());
        fs.chmod("/etc/rc.sh", 0o644).unwrap();
        assert_eq!(fs.check_root().status(), "clean");
    }

    #[test]
    fn freshly_provisioned_root_and_data_volume_use_distinct_policies() {
        let fs = fixture();
        assert_eq!(fs.check_volume().status(), "clean");
        assert!(fs
            .check_root()
            .details
            .contains("missing required path /bin"));
        let mut fs = root();
        let report = fs.check_root();
        assert_eq!(report.status(), "clean", "{report}");
        assert!(report.paths >= 5);
        fs.chmod("/etc/rc.sh", 0o666).unwrap();
        let report = fs.check_root();
        assert_eq!(report.status(), "errors", "{report}");
        assert!(report.details.contains("permissions /etc/rc.sh"));
        assert_eq!(fs.stat_path("/etc/rc.sh").unwrap().st_mode & 0o777, 0o666);
    }

    #[test]
    fn audit_handles_directory_damage_without_following_cycles() {
        let mut fs = root();
        let ino = fs.mkdir("/etc/subdir", 0o700).unwrap();
        let block = fs.read_inode(ino).unwrap().direct(0);
        let mut dir = [0; BLOCK_SIZE];
        fs.dev.read_block(block, &mut dir).unwrap();
        w32(&mut dir, 12, ino);
        fs.dev.write_block(block, &dir).unwrap();
        let report = fs.check_root();
        assert!(report.details.contains("incorrect .."), "{report}");
        assert!(report.details.contains("links "), "{report}");
        w16(&mut dir, 4, 0);
        fs.dev.write_block(block, &dir).unwrap();
        assert!(fs.check_root().details.contains("invalid record"));
    }

    #[test]
    fn invalid_geometry_is_reported_once() {
        let mut fs = root();
        fs.groups[0].inode_bitmap = fs.groups[0].block_bitmap;
        let r = fs.check_root();
        assert_eq!(r.status(), "incomplete");
        assert_eq!((r.errors, r.warnings), (1, 0), "{r}");
        assert!(r.details.contains("group 0 metadata"));
    }

    #[test]
    fn audit_diagnostic_limit_does_not_hide_total_or_claim_completion() {
        let mut report = Report::default();
        for _ in 0..1000 {
            report.error(format_args!("bad entry"));
        }
        assert_eq!(report.errors, 1000);
        assert_eq!(report.details.lines().count(), MAX_DETAILS);
        assert_eq!(report.omitted as usize, 1000 - MAX_DETAILS);
        let mut fs = root();
        let r = fs.check_root_until(Some((|| 7, 7)));
        assert_eq!((r.status(), r.reads), ("incomplete", 0));
        assert_eq!((r.errors, r.warnings), (0, 1), "{r}");
        fs.sb.features.compat |= EXT3_FEATURE_COMPAT_HAS_JOURNAL;
        assert_eq!(fs.check_root().status(), "incomplete");
        assert_eq!(fs.check_root().paths, 0);
    }

    struct FaultDisk<'a> {
        disk: TestDev,
        reads: &'a Cell<u32>,
        fail: &'a Cell<u32>,
        errno: i32,
    }

    impl BlockDevice for FaultDisk<'_> {
        fn block_count(&self) -> u64 {
            self.disk.block_count()
        }

        fn read_block(&self, b: u32, buf: &mut [u8; BLOCK_SIZE]) -> Result<(), i32> {
            self.reads.set(self.reads.get() + 1);
            if self.reads.get() == self.fail.get() {
                return Err(-self.errno);
            }
            self.disk.read_block(b, buf)
        }

        fn write_block(&mut self, _: u32, _: &[u8; BLOCK_SIZE]) -> Result<(), i32> {
            panic!("startup audit attempted a write")
        }
    }

    #[test]
    fn metadata_io_failure_fences_root_even_if_the_next_scan_succeeds() {
        let reads = Cell::new(0);
        let fail = Cell::new(0);
        let disk = FaultDisk {
            disk: root().into_device(),
            reads: &reads,
            fail: &fail,
            errno: EIO,
        };
        let fs = ExtFs::mount(crate::CachedBlockDev::new(disk, 16)).unwrap();
        fail.set(reads.get() + 1);
        let report = fs.check_and_protect_root(None);
        assert_eq!(report.status(), "incomplete");
        assert!(report.details.contains("read failed"), "{report}");
        assert_eq!(fs.check_and_protect_root(None).status(), "clean");
        assert!(fs.device().is_read_only());
    }

    #[test]
    fn chaos_each_metadata_read_can_fail_and_retry_cleanly() {
        let mut fs = root();
        fs.write_file("/bin/sh", DOUBLE_IND_LIMIT * BLOCK_SIZE, b"tail")
            .unwrap();
        let reads = Cell::new(0);
        let fail_at = Cell::new(0);
        let mut audit = ExtFs::mount(FaultDisk {
            disk: fs.into_device(),
            reads: &reads,
            fail: &fail_at,
            errno: EIO,
        })
        .unwrap();
        let clean = audit.check_root();
        assert_eq!(clean.status(), "clean", "{clean}");
        assert!(clean.reads >= 8);
        for errno in [EIO, ETIMEDOUT, ENOMEM, EOPNOTSUPP] {
            audit.dev.errno = errno;
            for fail in 1..=clean.reads {
                reads.set(0);
                fail_at.set(fail);
                let r = audit.check_root();
                assert_eq!(r.status(), "incomplete", "read {fail}: {r}");
                assert_eq!((r.errors, r.warnings), (1, 0), "{r}");
                assert!(r.details.contains(&format!("read failed (-{errno})")));
                let r = audit.check_root();
                assert_eq!(r.status(), "clean", "retry {fail}: {r}");
            }
        }
    }
}
