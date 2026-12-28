//! Display the startup audit or check an offline ext2 image read-only.
#![no_std]
#![no_main]

use corgos_abi::posix::{EIO, EROFS, O_RDONLY, SEEK_END, SEEK_SET};
use corgos_fs::{BlockDevice, ExtFs, BLOCK_SIZE};
use libposix::{self as posix, pprintln};

struct Image {
    fd: i32,
    blocks: u64,
}

impl Drop for Image {
    fn drop(&mut self) {
        posix::close(self.fd);
    }
}

impl BlockDevice for Image {
    fn block_count(&self) -> u64 {
        self.blocks
    }

    fn read_block(&self, block: u32, buf: &mut [u8; BLOCK_SIZE]) -> Result<(), i32> {
        let off = block as i64 * BLOCK_SIZE as i64;
        if u64::from(block) >= self.blocks || posix::lseek(self.fd, off, SEEK_SET) != off {
            return Err(-EIO);
        }
        let mut dst = &mut buf[..];
        while !dst.is_empty() {
            let n = posix::read(self.fd, dst);
            if n <= 0 || n as usize > dst.len() {
                return Err(-EIO);
            }
            dst = &mut dst[n as usize..];
        }
        Ok(())
    }

    fn write_block(&mut self, _: u32, _: &[u8; BLOCK_SIZE]) -> Result<(), i32> {
        Err(-EROFS)
    }
}

fn check_image(path: &str, root: bool) -> Result<i32, i32> {
    let fd = posix::open(path, O_RDONLY, 0);
    if fd < 0 {
        return Err(fd);
    }
    let bytes = posix::lseek(fd, 0, SEEK_END);
    if bytes < 0 {
        posix::close(fd);
        return Err(bytes as i32);
    }
    let fs = ExtFs::mount(Image { fd, blocks: bytes as u64 / BLOCK_SIZE as u64 })?;
    let report = if root {
        fs.check_root()
    } else {
        fs.check_volume()
    };
    pprintln!("e2fsck read-only {report}");
    Ok(if !report.complete {
        8
    } else if report.errors > 0 {
        4
    } else {
        0
    })
}

fn startup() -> Result<i32, i32> {
    let text = posix::read_file_to_string("/proc/e2fsck")?;
    pprintln!("e2fsck startup {text}");
    Ok(match text.split_ascii_whitespace().next() {
        Some("status=clean" | "status=warnings") => 0,
        Some("status=errors") => 4,
        _ => 8,
    })
}

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(arg0: u64) -> ! {
    let args = posix::read_args(arg0);
    let result = match args.get(1..).unwrap_or_default() {
        [] => startup(),
        [opt, path] if opt == "-n" || opt == "--root" => check_image(path, opt == "--root"),
        _ => {
            pprintln!("Usage: e2fsck  (startup report) | e2fsck -n IMAGE | e2fsck --root IMAGE");
            posix::exit(if matches!(args[1].as_str(), "-h" | "--help") {
                0
            } else {
                16
            });
        }
    };
    posix::exit(result.unwrap_or_else(|e| {
        pprintln!("e2fsck: cannot read report or mount image (err={e})");
        8
    }));
}
