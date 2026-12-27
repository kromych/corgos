//! Seed a sparse 32 GiB guest test disk with large regular files. Unlike
//! tools/mkext2.py this uses the guest implementation of triple indirection
//! and only keeps a bounded cache while copying the input directory.
#![forbid(unsafe_code)]

use corgos_fs::{mkfs::format_ext2, BlockDevice, CachedBlockDev, ExtFs, BLOCK_SIZE};
use std::{
    env,
    fs::{self, File},
    io::{Read, Seek, SeekFrom, Write},
    os::unix::fs::PermissionsExt,
    path::Path,
};

struct Image(File);
const SIZE: u64 = 32 << 30;

impl BlockDevice for Image {
    fn block_count(&self) -> u64 {
        SIZE / BLOCK_SIZE as u64
    }

    fn read_block(&self, block: u32, dst: &mut [u8; BLOCK_SIZE]) -> Result<(), i32> {
        assert!(u64::from(block) < self.block_count());
        let mut f = &self.0;
        f.seek(SeekFrom::Start(u64::from(block) * BLOCK_SIZE as u64))
            .unwrap();
        f.read_exact(dst).unwrap();
        Ok(())
    }

    fn write_block(&mut self, block: u32, data: &[u8; BLOCK_SIZE]) -> Result<(), i32> {
        self.write_blocks(block, core::slice::from_ref(data))
    }

    fn write_blocks(&mut self, block: u32, data: &[[u8; BLOCK_SIZE]]) -> Result<(), i32> {
        assert!(u64::from(block) + data.len() as u64 <= self.block_count());
        self.0
            .seek(SeekFrom::Start(u64::from(block) * BLOCK_SIZE as u64))
            .unwrap();
        self.0.write_all(data.as_flattened()).unwrap();
        Ok(())
    }
}

fn populate(fs: &mut ExtFs<impl BlockDevice>, source: &Path, parent: &str, buf: &mut [u8]) {
    for item in fs::read_dir(source).unwrap() {
        let item = item.unwrap();
        let path = item.path();
        let name = format!("{parent}/{}", item.file_name().to_str().unwrap());
        let meta = item.metadata().unwrap();
        let mode = meta.permissions().mode() & 0o7777;
        if meta.is_dir() {
            fs.mkdir(&name, mode).unwrap();
            populate(fs, &path, &name, buf);
        } else if meta.is_symlink() {
            fs.create_symlink(&name, fs::read_link(path).unwrap().to_str().unwrap())
                .unwrap();
        } else {
            assert!(meta.is_file());
            let mut file = File::open(path).unwrap();
            fs.create_file(&name, mode).unwrap();
            let mut offset = 0;
            loop {
                let n = file.read(buf).unwrap();
                if n == 0 {
                    break;
                }
                assert_eq!(fs.write_file(&name, offset, &buf[..n]).unwrap(), n);
                offset += n;
            }
            assert_eq!(offset as u64, meta.len());
        }
    }
}

fn main() {
    let args: Vec<_> = env::args_os().collect();
    assert_eq!(args.len(), 3, "usage: seed_ext2 ROOT NEW-IMAGE");
    let mut image = Image(
        File::options()
            .create_new(true)
            .read(true)
            .write(true)
            .open(&args[2])
            .unwrap(),
    );
    image.0.set_len(SIZE).unwrap();
    format_ext2(&mut image, "CorgOS-Test", 0).unwrap();
    let mut fs = ExtFs::mount(CachedBlockDev::new(image, 4096)).unwrap();
    populate(&mut fs, Path::new(&args[1]), "", &mut vec![0; 256 * 1024]);
    fs.device().flush_all().unwrap();
}
