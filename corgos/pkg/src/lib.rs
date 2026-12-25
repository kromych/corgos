//! `no_std + alloc` Debian `.deb` and Fedora `.rpm` package resolver, SHA-256 verifier,
//! and streaming jail-confined `ar`/`tar`/`cpio` + `gzip`/`bzip2`/`xz`/`zstd` extractor for CorgOS.
//!
//! Built with `#![forbid(unsafe_code)]`. Every extracted path is resolved and checked against
//! `jail_root` via `corgos_elf_posix::jail::{resolve_in_jail, is_confined_to_jail}`.

#![cfg_attr(not(test), no_std)]
#![deny(unsafe_op_in_unsafe_fn)]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod archive;
pub mod bzip2;
pub mod debian;
pub mod decompress;
pub mod pci_ids;
pub mod rpm;

use alloc::string::String;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PkgError {
    InvalidFormat(String),
    DecompressError(String),
    ChecksumMismatch,
    JailEscapeBlocked(String),
    IoError(String),
}

/// Streaming uncompressed byte source for tar/cpio/Packages extraction.
pub trait ByteSource {
    fn read(&mut self, dst: &mut [u8]) -> Result<usize, PkgError>;

    fn read_exact_or_eof(&mut self, dst: &mut [u8]) -> Result<usize, PkgError> {
        let mut got = 0usize;
        while got < dst.len() {
            let n = self.read(&mut dst[got..])?;
            if n == 0 {
                break;
            }
            got += n;
        }
        Ok(got)
    }

    fn skip_exact(&mut self, mut remaining: u64) -> Result<(), PkgError> {
        let mut scratch = [0u8; 4096];
        while remaining > 0 {
            let want = (remaining as usize).min(scratch.len());
            let n = self.read(&mut scratch[..want])?;
            if n == 0 {
                return Err(PkgError::InvalidFormat(String::from("unexpected EOF while skipping")));
            }
            remaining -= n as u64;
        }
        Ok(())
    }
}

/// Filesystem target sink receiving jail-confined directories, streamed regular files,
/// symlinks, and hardlinks during `.deb` / `.rpm` / `.tar.*` extraction.
pub trait FsSink {
    type FileHandle;

    fn mkdir_p(&mut self, host_path: &str, mode: u32) -> Result<(), PkgError>;
    fn create_file(&mut self, host_path: &str, mode: u32) -> Result<Self::FileHandle, PkgError>;
    fn write_file(&mut self, handle: &mut Self::FileHandle, data: &[u8]) -> Result<(), PkgError>;
    fn finish_file(&mut self, handle: Self::FileHandle) -> Result<(), PkgError>;
    fn create_symlink(&mut self, host_path: &str, target: &str) -> Result<(), PkgError>;
    fn create_hard_link(&mut self, existing_host_path: &str, new_host_path: &str) -> Result<(), PkgError>;
}
