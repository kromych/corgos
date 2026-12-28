//! Read allocated inode records and account for every block, without reading file contents.

use super::*;

const BAD_BLOCKS_INO: u32 = 1;
const RESIZE_INO: u32 = 7;
const RESIZE_INODE: u32 = 0x0010;
const EXT_ATTR: u32 = 0x0008;

struct Walker<'a, D: BlockDevice> {
    fs: &'a ExtFs<D>,
    maps: &'a groups::Maps,
    report: &'a mut Report,
    claimed: Vec<u8>,
}

impl<D: BlockDevice> Walker<'_, D> {
    // Never follow an indirect pointer to an unallocated, reserved or previously
    // visited block. In particular, a cycle cannot multiply the metadata reads.
    fn claim(&mut self, ino: u32, block: u32, resize_gdt: bool) -> bool {
        if block >= self.fs.sb.blocks_count {
            self.report
                .error(format_args!("inode {ino} block {block} out of range"));
        } else if !self.maps.block(block) {
            self.report
                .error(format_args!("inode {ino} references free block {block}"));
        } else if resize_gdt && !self.maps.resize_gdt(block) {
            self.report.error(format_args!(
                "resize inode references non-GDT block {block}"
            ));
        } else if !resize_gdt && self.maps.metadata(block) {
            self.report.error(format_args!(
                "inode {ino} references metadata block {block}"
            ));
        } else {
            let slot = &mut self.claimed[block as usize / 8];
            let bit = 1 << (block % 8);
            if *slot & bit == 0 {
                *slot |= bit;
                return true;
            }
            self.report
                .error(format_args!("inode {ino} duplicate block {block}"));
        }
        false
    }

    fn data(&mut self, inode: &ExtInode, block: u32, logical: usize) {
        if self.claim(inode.ino, block, inode.ino == RESIZE_INO)
            && inode.ino != BAD_BLOCKS_INO
            && logical as u64 * BLOCK_SIZE as u64 >= inode.size
        {
            self.report
                .error(format_args!("inode {} block {block} past EOF", inode.ino));
        }
    }

    /// Only three levels of indirection are possible. Count the tables in
    /// i_blocks, including the resize inode's primary and backup GDT blocks.
    fn indirect(
        &mut self,
        inode: &ExtInode,
        block: u32,
        level: u32,
        base: usize,
    ) -> Result<u64, i32> {
        if !self.claim(inode.ino, block, inode.ino == RESIZE_INO && level == 1) {
            return Ok(1);
        }
        let mut table = [0; BLOCK_SIZE];
        self.report.read(self.fs, block, &mut table)?;
        let mut count = 1;
        let stride = PTRS_PER_BLOCK.pow(level - 1);
        for slot in 0..PTRS_PER_BLOCK {
            let next = r32(&table, slot * 4);
            if next == 0 {
                continue;
            }
            let logical = base + slot * stride;
            if level == 1 {
                self.data(inode, next, logical);
                count += 1;
            } else {
                count += self.indirect(inode, next, level - 1, logical)?;
            }
        }
        Ok(count)
    }

    fn check_blocks(&mut self, inode: &ExtInode) -> Result<(), i32> {
        let ino = inode.ino;
        if inode.uses_extents() {
            self.report
                .error(format_args!("inode {ino} unexpected extent tree on ext2"));
            return Ok(());
        }
        let kind = inode.mode as u32 & S_IFMT;
        let inline_link = kind == S_IFLNK && inode.blocks_512 <= inode.xattr_sectors();
        if inline_link && inode.size > inode.raw_block.len() as u64 {
            self.report
                .error(format_args!("inode {ino} oversized inline symlink"));
        }
        // Device numbers and fast symlink bytes are not physical block numbers.
        let mut count = u64::from(inode.file_acl != 0);
        if ino == BAD_BLOCKS_INO || (matches!(kind, S_IFREG | S_IFDIR | S_IFLNK) && !inline_link) {
            let max_blocks = DOUBLE_IND_LIMIT + TRIPLE_IND_SPAN;
            if inode.size > max_blocks as u64 * BLOCK_SIZE as u64 {
                self.report
                    .error(format_args!("inode {ino} size exceeds pointer tree"));
            }
            for slot in 0..DIRECT_LIMIT {
                let block = inode.direct(slot);
                if block != 0 {
                    self.data(inode, block, slot);
                    count += 1;
                }
            }
            for (block, level, base) in [
                (inode.indirect(), 1, DIRECT_LIMIT),
                (inode.double_indirect(), 2, SINGLE_IND_LIMIT),
                (inode.triple_indirect(), 3, DOUBLE_IND_LIMIT),
            ] {
                if block != 0 {
                    count += self.indirect(inode, block, level, base)?;
                }
            }
        }
        let sectors = count * SECTORS_PER_BLOCK as u64;
        if ino != BAD_BLOCKS_INO && inode.blocks_512 as u64 != sectors {
            self.report.error(format_args!(
                "inode {ino} i_blocks={} expected {sectors}",
                inode.blocks_512
            ));
        }
        Ok(())
    }

    /// An external attribute block is charged once per referencing inode but
    /// must only be claimed once. This vector has at most one entry per inode.
    fn attributes(&mut self, refs: &mut [(u32, u32)]) -> Result<(), i32> {
        refs.sort_unstable();
        let mut buf = [0; BLOCK_SIZE];
        let mut start = 0;
        while start < refs.len() {
            let (block, ino) = refs[start];
            let mut end = start + 1;
            while end < refs.len() && refs[end].0 == block {
                end += 1;
            }
            if self.claim(ino, block, false) {
                self.report.read(self.fs, block, &mut buf)?;
                if self.fs.sb.features.compat & EXT_ATTR == 0
                    || r32(&buf, 0) != 0xea02_0000
                    || r32(&buf, 8) != 1
                {
                    self.report
                        .error(format_args!("inode {ino} invalid xattr block {block}"));
                } else if r32(&buf, 4) as usize != end - start {
                    self.report.error(format_args!(
                        "xattr block {block} refcount={} expected {}",
                        r32(&buf, 4),
                        end - start
                    ));
                }
            }
            start = end;
        }
        Ok(())
    }

    fn check_unclaimed(&mut self) {
        let mut first = None;
        let mut count = 0;
        for (idx, &byte) in self.maps.blocks.iter().enumerate() {
            let unused = byte & !self.maps.metadata[idx] & !self.claimed[idx];
            if unused != 0 {
                first.get_or_insert(idx * 8 + unused.trailing_zeros() as usize);
                count += unused.count_ones();
            }
        }
        if let Some(block) = first {
            self.report.error(format_args!(
                "{count} unreferenced allocated blocks, first {block}"
            ));
        }
    }
}

pub(super) fn scan<D: BlockDevice>(
    fs: &ExtFs<D>,
    maps: &groups::Maps,
    report: &mut Report,
    mut visit: impl FnMut(&ExtInode, &mut Report) -> Result<(), i32>,
) -> Result<(), i32> {
    let claimed = groups::bitmap(fs.sb.blocks_count)?;
    let mut walker = Walker {
        fs,
        maps,
        report,
        claimed,
    };
    let mut refs = Vec::new();
    let mut dirs = vec![0u16; fs.groups.len()];
    // Batch adjacent populated inode-table blocks without probing an
    // unallocated page or crossing a group. Keep the buffer off the stack.
    let mut table = scan_buffer()?;
    let mut loaded = 0..0;
    let per_block = (BLOCK_SIZE / usize::from(fs.sb.inode_size)) as u32;
    for ino in 1..=fs.sb.inodes_count {
        if !maps.inode(ino) {
            continue;
        }
        let reserved = ino < maps.first_ino && ino != EXT_ROOT_INO;
        let resize = ino == RESIZE_INO && fs.sb.features.compat & RESIZE_INODE != 0;
        if reserved && ino != BAD_BLOCKS_INO && !resize {
            continue;
        }
        let group = ((ino - 1) / fs.sb.inodes_per_group) as usize;
        let index = (ino - 1) % fs.sb.inodes_per_group;
        let offset = index as usize * fs.sb.inode_size as usize;
        let block = fs.groups[group].inode_table + (offset / BLOCK_SIZE) as u32;
        if !loaded.contains(&block) {
            let end = (group as u32 + 1) * fs.sb.inodes_per_group + 1;
            let mut next = ino - index % per_block + per_block;
            let mut count = 1;
            while count < SCAN_BATCH && next < end {
                if !(next..(next + per_block).min(end)).any(|n| maps.inode(n)) {
                    break;
                }
                count += 1;
                next += per_block;
            }
            walker.report.read_run(fs, block, &mut table[..count])?;
            loaded = block..block + count as u32;
        }
        let page = &table[(block - loaded.start) as usize];
        let raw = &page[offset % BLOCK_SIZE..];
        let inode = ExtFs::<D>::decode_inode(ino, raw);
        if !reserved {
            walker.report.inodes += 1;
            if inode.links_count == 0 || r32(raw, 20) != 0 {
                walker
                    .report
                    .error(format_args!("allocated inode {ino} deleted or unlinked"));
                continue;
            }
            match inode.mode as u32 & S_IFMT {
                S_IFDIR => dirs[group] += 1,
                S_IFREG | S_IFLNK | S_IFBLK | S_IFCHR | S_IFIFO | S_IFSOCK => {}
                _ => {
                    walker
                        .report
                        .error(format_args!("inode {ino} invalid type"));
                    continue;
                }
            }
            visit(&inode, walker.report)?;
        }
        if inode.file_acl != 0 {
            refs.try_reserve(1).map_err(|_| -ENOMEM)?;
            refs.push((inode.file_acl, ino));
        }
        walker.check_blocks(&inode)?;
    }
    for (index, actual) in dirs.into_iter().enumerate() {
        let recorded = fs.groups[index].used_dirs_count;
        if recorded != actual {
            walker.report.error(format_args!(
                "group {index} directory count={recorded} expected {actual}"
            ));
        }
    }
    walker.attributes(&mut refs)?;
    walker.check_unclaimed();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn audit(fs: &ExtFs<impl BlockDevice>) -> Report {
        let mut report = Report::default();
        let maps = groups::check(fs, &mut report).unwrap();
        scan(fs, &maps, &mut report, |_, _| Ok(())).unwrap();
        report
    }

    #[test]
    fn counts_sparse_indirect_trees_and_ignores_encoded_device_numbers() {
        let mut fs = fixture();
        let ino = fs.create_file("/sparse", 0o644).unwrap();
        for slot in [0, DIRECT_LIMIT, SINGLE_IND_LIMIT, DOUBLE_IND_LIMIT] {
            fs.write_file("/sparse", slot * BLOCK_SIZE, b"x").unwrap();
        }
        let special = fs.create_file("/device", 0o600).unwrap();
        let mut device = fs.read_inode(special).unwrap();
        device.mode = (S_IFCHR | 0o600) as u16;
        device.set_direct(0, u32::MAX);
        fs.write_inode(&device).unwrap();
        let report = audit(&fs);
        assert_eq!(report.errors, 0, "{}", report.details);
        let inode = fs.read_inode(ino).unwrap();
        assert_eq!(inode.blocks_512, 10 * SECTORS_PER_BLOCK);

        let mut table = [0; BLOCK_SIZE];
        w32(&mut table, 0, inode.triple_indirect());
        fs.dev.write_block(inode.triple_indirect(), &table).unwrap();
        let report = audit(&fs);
        assert!(
            report.details.contains("duplicate block"),
            "{}",
            report.details
        );
        assert!(
            report.details.contains("unreferenced allocated"),
            "{}",
            report.details
        );
    }

    #[test]
    fn shared_xattr_is_charged_to_both_owners_including_inline_symlink() {
        let mut fs = fixture();
        fs.sb.features.compat |= EXT_ATTR;
        let owner = fs.create_file("/owner", 0o600).unwrap();
        let link = fs.create_symlink("/link", "/owner").unwrap();
        let attr = fs.alloc_block().unwrap();
        let mut header = [0; BLOCK_SIZE];
        w32(&mut header, 0, 0xea02_0000);
        w32(&mut header, 4, 2);
        w32(&mut header, 8, 1);
        fs.dev.write_block(attr, &header).unwrap();
        for ino in [owner, link] {
            let mut inode = fs.read_inode(ino).unwrap();
            inode.file_acl = attr;
            inode.blocks_512 = SECTORS_PER_BLOCK;
            fs.write_inode(&inode).unwrap();
        }
        let report = audit(&fs);
        assert_eq!(report.errors, 0, "{}", report.details);

        let mut inode = fs.read_inode(owner).unwrap();
        inode.blocks_512 = 0;
        fs.write_inode(&inode).unwrap();
        w32(&mut header, 4, 1);
        fs.dev.write_block(attr, &header).unwrap();
        let report = audit(&fs);
        assert_eq!(report.errors, 2, "{}", report.details);
        assert!(report.details.contains("i_blocks=0 expected 8"));
        assert!(report.details.contains("refcount=1 expected 2"));
    }

    #[test]
    fn detects_deleted_inode_and_rejects_invalid_indirect_blocks_before_reading() {
        let mut fs = fixture();
        let ino = fs.create_file("/bad", 0o600).unwrap();
        let mut inode = fs.read_inode(ino).unwrap();
        inode.set_indirect(fs.sb.blocks_count - 1);
        inode.set_double_indirect(fs.groups[0].inode_table);
        inode.set_triple_indirect(u32::MAX);
        fs.write_inode(&inode).unwrap();
        let report = audit(&fs);
        for message in ["free block", "metadata block", "out of range"] {
            assert!(report.details.contains(message), "{}", report.details);
        }
        inode.links_count = 0;
        fs.write_inode(&inode).unwrap();
        let report = audit(&fs);
        assert!(report.details.contains("deleted or unlinked"));
    }

    #[test]
    fn resize_inode_owns_a_double_indirect_table_and_reserved_gdt_blocks() {
        let mut fs = fixture();
        // Reserve one block immediately after the GDT, moving the block bitmap.
        let reserved = fs.groups[0].block_bitmap;
        let bitmap = fs.alloc_block().unwrap();
        let top = fs.alloc_block().unwrap();
        let mut buf = [0; BLOCK_SIZE];
        fs.dev.read_block(reserved, &mut buf).unwrap();
        fs.dev.write_block(bitmap, &buf).unwrap();
        fs.groups[0].block_bitmap = bitmap;
        fs.sb.features.compat |= RESIZE_INODE;
        fs.dev.read_block(0, &mut buf).unwrap();
        w16(&mut buf, 1024 + 206, 1);
        fs.dev.write_block(0, &buf).unwrap();

        let mut inode = fs.read_inode(RESIZE_INO).unwrap();
        inode.mode = (S_IFREG | 0o600) as u16;
        inode.links_count = 1;
        inode.size = (DOUBLE_IND_LIMIT * BLOCK_SIZE) as u64;
        inode.set_double_indirect(top);
        inode.blocks_512 = 2 * SECTORS_PER_BLOCK;
        fs.write_inode(&inode).unwrap();
        buf.fill(0);
        fs.dev.write_block(reserved, &buf).unwrap();
        w32(&mut buf, 4, reserved);
        fs.dev.write_block(top, &buf).unwrap();
        let report = audit(&fs);
        assert_eq!(report.errors, 0, "{}", report.details);
        w32(&mut buf, 4, bitmap);
        fs.dev.write_block(top, &buf).unwrap();
        assert!(audit(&fs).details.contains("non-GDT block"));
    }
}
