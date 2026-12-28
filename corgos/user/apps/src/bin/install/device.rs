//! Borrowed, bounded 4 KiB block view of an open disk or partition.
use corgos_abi::posix::{EIO, SEEK_SET};
use corgos_fs::{BlockDevice, BLOCK_SIZE};
use libposix as posix;

pub const SECTOR_SIZE: usize = 512;
pub const SECTORS_PER_BLOCK: u64 = (BLOCK_SIZE / SECTOR_SIZE) as u64;

pub struct FdBlockDev {
    fd: i32,
    start_lba: u64,
    total_blocks: u64,
}

impl FdBlockDev {
    pub fn new(fd: i32, start_lba: u64, sectors: u64) -> Self {
        Self {
            fd,
            start_lba,
            total_blocks: sectors / SECTORS_PER_BLOCK,
        }
    }

    fn byte_offset(&self, blk_num: u32, count: usize) -> Result<u64, i32> {
        let start = blk_num as u64;
        let end = start.checked_add(count as u64).ok_or(-EIO)?;
        if end > self.total_blocks {
            return Err(-EIO);
        }
        self.start_lba
            .checked_mul(SECTOR_SIZE as u64)
            .and_then(|b| b.checked_add(start.checked_mul(BLOCK_SIZE as u64)?))
            .ok_or(-EIO)
    }
}

impl BlockDevice for FdBlockDev {
    fn block_count(&self) -> u64 {
        self.total_blocks
    }

    fn read_block(&self, blk_num: u32, dst: &mut [u8; BLOCK_SIZE]) -> Result<(), i32> {
        read_exact_at(self.fd, self.byte_offset(blk_num, 1)?, dst)
    }

    fn write_block(&mut self, blk_num: u32, src: &[u8; BLOCK_SIZE]) -> Result<(), i32> {
        self.write_blocks(blk_num, core::slice::from_ref(src))
    }

    fn write_blocks(&mut self, start_blk: u32, blocks: &[[u8; BLOCK_SIZE]]) -> Result<(), i32> {
        if blocks.is_empty() {
            return Ok(());
        }
        let off = self.byte_offset(start_blk, blocks.len())?;
        write_exact_at(self.fd, off, blocks.as_flattened())
    }

    fn flush(&mut self) -> Result<(), i32> {
        flush(self.fd)
    }
}

pub fn read_exact_at(fd: i32, byte_off: u64, dst: &mut [u8]) -> Result<(), i32> {
    let off = i64::try_from(byte_off).map_err(|_| -EIO)?;
    if posix::lseek(fd, off, SEEK_SET) != off {
        return Err(-EIO);
    }
    let mut got = 0usize;
    while got < dst.len() {
        let n = posix::read(fd, &mut dst[got..]);
        if n <= 0 {
            return Err(-EIO);
        }
        got += n as usize;
    }
    Ok(())
}

pub fn write_exact_at(fd: i32, byte_off: u64, src: &[u8]) -> Result<(), i32> {
    let off = i64::try_from(byte_off).map_err(|_| -EIO)?;
    if posix::lseek(fd, off, SEEK_SET) != off {
        return Err(-EIO);
    }
    let mut sent = 0usize;
    while sent < src.len() {
        let n = posix::write(fd, &src[sent..]);
        if n <= 0 {
            return Err(-EIO);
        }
        sent += n as usize;
    }
    Ok(())
}

pub fn flush(fd: i32) -> Result<(), i32> {
    match posix::fsync(fd) {
        0 => Ok(()),
        err => Err(err),
    }
}
