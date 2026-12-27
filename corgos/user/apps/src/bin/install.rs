//! UEFI-only Live Media installer (`/bin/install`).
//!
//! Installs CorgOS onto a UEFI/GPT target disk without shrinking partitions.
//! An explicitly selected root partition is reformatted. Requires a pre-existing
//! FAT32 EFI System Partition with enough space for the loader and kernel, plus
//! either a pre-created Linux/CorgOS GPT partition (`--root-part N`) or at least
//! 64 MiB of unallocated GPT free space. Replaces the architecture's fallback
//! loader by default. With `--shared-esp`, write only under `/EFI/CORGOS`.
//!
//! Usage:
//!   `install --list`
//!   `install --disk /dev/vda [--esp-part N] [--root-part N] [--shared-esp] [--hostname NAME] [--user NAME [--group NAME]] [--yes]`
//!   `install` (interactive mode)

#![no_std]
#![no_main]

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::cell::Cell;
use corgos_abi::elf64::{EM_AARCH64, EM_X86_64};
use corgos_abi::kernel_image::KernelImage;
use corgos_abi::posix::{
    validate_hostname, EEXIST, EIO, ENOENT, EROFS, O_RDONLY, O_RDWR, SEEK_SET, S_IFBLK, S_IFDIR, S_IFLNK,
    S_IFMT, S_IFREG,
};
use corgos_elf_posix::auth::install::{self, Accounts};
use corgos_elf_posix::auth::{live, PBKDF2_SALT_LEN};
use corgos_fs::gpt::{
    encode_add_gpt_partition, plan_uefi_install, read_disk_table, GptPartitionBounds, GptTable,
    InstallPlanError, RootInstallTarget, CORGOS_ROOT_LABEL, LINUX_FS_TYPE_GUID,
    MIN_INSTALL_ROOT_BYTES,
};
use corgos_fs::mkfs::format_ext2;
use corgos_fs::{BlockDevice, CachedBlockDev, ExtFs, Fat32Fs, BLOCK_SIZE};
use libcorgo::sys;
use libposix::{self as posix, pprint, pprintln};

const SECTOR_SIZE: usize = 512;
const SECTORS_PER_BLOCK: u64 = (BLOCK_SIZE / SECTOR_SIZE) as u64;
// Only these nodes expose writable whole disks. AHCI and NVMe export a
// partition window or, for an unselected NVMe namespace, read-only data.
const CANDIDATE_DISKS: [&str; 9] = [
    "/dev/vda",
    "/dev/usb0",
    "/dev/usb1",
    "/dev/usb2",
    "/dev/usb3",
    "/dev/usb4",
    "/dev/usb5",
    "/dev/usb6",
    "/dev/usb7",
];

/// Bounded 4 KiB-block view over a single validated GPT partition inside a raw disk fd.
struct PartitionFdBlockDev {
    fd: i32,
    start_lba: u64,
    total_blocks: u64,
}

impl PartitionFdBlockDev {
    fn new(fd: i32, bounds: GptPartitionBounds) -> Self {
        Self {
            fd,
            start_lba: bounds.first_lba,
            total_blocks: bounds.sector_count / SECTORS_PER_BLOCK,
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

impl BlockDevice for PartitionFdBlockDev {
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
        match posix::fsync(self.fd) {
            0 => Ok(()),
            err => Err(err),
        }
    }
}

fn read_exact_at(fd: i32, byte_off: u64, dst: &mut [u8]) -> Result<(), i32> {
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

fn write_exact_at(fd: i32, byte_off: u64, src: &[u8]) -> Result<(), i32> {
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

fn mounted_sources() -> Vec<String> {
    let mut out = Vec::new();
    if let Ok(text) = posix::read_file_to_string("/proc/mounts") {
        for line in text.lines() {
            if let Some(src) = line.split_whitespace().next() {
                if src.starts_with("/dev/") {
                    out.push(String::from(src));
                }
            }
        }
    }
    out
}

fn check_uefi_boot() -> Option<String> {
    let text = posix::read_file_to_string("/proc/uefi").ok()?;
    if !text.contains("uefi=1") {
        return None;
    }
    for tok in text.split_whitespace() {
        if let Some(arch) = tok.strip_prefix("arch=") {
            return Some(String::from(arch));
        }
    }
    None
}

fn read_open_gpt(fd: i32, total_sectors: u64) -> Result<GptTable, &'static str> {
    read_disk_table(total_sectors, |lba, dst| {
        lba.checked_mul(SECTOR_SIZE as u64)
            .is_some_and(|off| read_exact_at(fd, off, dst).is_ok())
    })
}

fn open_disk_gpt(dev: &str, flags: u32) -> Result<(i32, u64, GptTable), String> {
    let st = posix::stat(dev).map_err(|e| format!("cannot stat {dev} (err={e})"))?;
    if st.st_mode & S_IFMT != S_IFBLK || st.st_blksize != SECTOR_SIZE as i64 {
        return Err(format!("{dev} must be a block device with 512-byte sectors"));
    }
    let total_bytes = st.st_size.max(0) as u64;
    let total_sectors = total_bytes / (SECTOR_SIZE as u64);
    if total_sectors < 2048 {
        return Err(format!("{dev} is too small ({total_bytes} bytes)"));
    }
    let fd = posix::open(dev, flags, 0);
    if fd < 0 {
        return Err(format!("cannot open {dev} (err={fd})"));
    }
    match read_open_gpt(fd, total_sectors) {
        Ok(table) => Ok((fd, total_sectors, table)),
        Err(e) => {
            posix::close(fd);
            Err(format!("{dev}: {e}"))
        }
    }
}

/// Bound advisory discovery even when reading a long or cyclic FAT chain.
/// Charge cache hits too, since the FAT reader builds directory entries in memory.
struct EspProbe {
    dev: CachedBlockDev<PartitionFdBlockDev>,
    reads_left: Cell<usize>,
}

impl BlockDevice for EspProbe {
    fn block_count(&self) -> u64 {
        self.dev.block_count()
    }

    fn read_block(&self, blk_num: u32, dst: &mut [u8; BLOCK_SIZE]) -> Result<(), i32> {
        self.reads_left.set(self.reads_left.get().checked_sub(1).ok_or(-EIO)?);
        self.dev.read_block(blk_num, dst)
    }

    fn write_block(&mut self, _blk_num: u32, _src: &[u8; BLOCK_SIZE]) -> Result<(), i32> {
        Err(-EROFS)
    }
}

/// Names are hints only. Never print a vendor-supplied path or follow it outside /EFI.
fn report_boot_managers(fd: i32, bounds: GptPartitionBounds) {
    let probe = EspProbe {
        dev: CachedBlockDev::new(PartitionFdBlockDev::new(fd, bounds), 32),
        reads_left: Cell::new(512),
    };
    let Ok(mut fat) = Fat32Fs::mount(probe) else {
        return;
    };
    if u64::from(fat.bpb().total_sectors) > fat.device().block_count() * SECTORS_PER_BLOCK {
        return;
    }
    if fat.stat_path("/EFI/Microsoft/Boot/bootmgfw.efi").is_ok_and(|st| st.st_mode & S_IFMT == S_IFREG) {
        pprintln!("      Windows Boot Manager found");
    }

    // Search EFI, vendor directories and one further level, skipping the fallback directory.
    let mut dirs = vec![String::from("/EFI")];
    let mut i = 0;
    while i < dirs.len() {
        let path = &dirs[i];
        let Ok(entries) = fat.list_dir(path) else {
            i += 1;
            continue;
        };
        let descend = path.matches('/').count() < 3;
        for (_, kind, name) in entries {
            if kind == 1 && ["grubx64.efi", "grubaa64.efi", "grubia32.efi", "grub.efi"]
                .iter().any(|file| name.eq_ignore_ascii_case(file))
            {
                pprintln!("      GRUB found");
                return;
            }
            if kind == 2 && descend && dirs.len() < 32 && name.len() <= 64
                && !matches!(name.as_str(), "" | "." | "..")
                && !(i == 0 && name.eq_ignore_ascii_case("BOOT"))
                && name.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_. ".contains(&b))
            {
                dirs.push(format!("{}/{name}", dirs[i]));
            }
        }
        i += 1;
    }
}

fn list_disks() {
    let mounts = mounted_sources();
    pprintln!("VirtIO and USB disks (UEFI/GPT scan, no partition shrinking):");
    let mut found = 0usize;
    for &dev in &CANDIDATE_DISKS {
        let Ok(st) = posix::stat(dev) else {
            continue;
        };
        found += 1;
        let mib = (st.st_size.max(0) as u64) >> 20;
        let in_use = mounts.iter().any(|m| m == dev);
        let status = if in_use { "MOUNTED" } else { "available" };
        pprintln!("  {dev}  ({mib} MiB, {status})");
        match open_disk_gpt(dev, O_RDONLY) {
            Ok((fd, _, tbl)) => {
                let mut probes_left = 4;
                for p in &tbl.partitions {
                    let pmib = p.size_bytes() >> 20;
                    pprintln!(
                        "    part {}: {:<15} {:>6} MiB  LBA {}..={}  {:?}",
                        p.part_num,
                        p.type_label(),
                        pmib,
                        p.first_lba,
                        p.last_lba,
                        p.name
                    );
                    if p.is_esp() && probes_left > 0 {
                        report_boot_managers(fd, p.bounds());
                        probes_left -= 1;
                    }
                }
                posix::close(fd);
                let gaps = tbl.find_free_gaps(2048);
                let max_gap_mib = gaps
                    .iter()
                    .map(|g| g.size_bytes() >> 20)
                    .max()
                    .unwrap_or(0);
                pprintln!("    unallocated GPT free space (largest gap): {max_gap_mib} MiB");
            }
            Err(msg) => {
                pprintln!("    {msg}");
            }
        }
    }
    if found == 0 {
        pprintln!("  (no VirtIO or USB disks found)");
    }
}

fn read_line_prompt(prompt: &str) -> String {
    pprint!("{prompt}");
    let mut line = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        let n = posix::read(0, &mut byte);
        if n <= 0 || matches!(byte[0], 3 | 4 | 26) || line.len() > 256 {
            pprintln!("install: cancelled or invalid input");
            posix::exit(1);
        }
        if byte[0] == b'\n' || byte[0] == b'\r' {
            break;
        }
        line.push(byte[0]);
    }
    String::from_utf8_lossy(&line).trim().into()
}

/// Authentication and home directories belong to the target. A persistent
/// Live USB can have its own local users, SSH keys and test configuration.
fn should_skip_path(path: &str) -> bool {
    [
        "/etc/ssh/", "/etc/ssl/private/", "/etc/pki/tls/private/",
        "/etc/.shadow-init-", "/etc/.account-init-", "/var/run/", "/var/cores/",
        "/var/log/corgos-crash.log",
    ].iter().any(|prefix| path.starts_with(prefix)) || matches!(
        path,
        "/etc/rc.sh"
            | live::MARKER
            | "/etc/passwd"
            | "/etc/group"
            | "/etc/shadow"
            | "/etc/host_secret"
            | "/etc/wifi.conf"
            | "/etc/wifi.ini"
            | "/etc/ddns.conf"
    )
}

fn prepare_account(
    user: Option<String>,
    group: Option<String>,
    assume_yes: bool,
) -> Result<Option<Accounts>, &'static str> {
    let user = match user {
        Some(user) => user,
        None if group.is_some() => return Err("--group requires --user"),
        None if assume_yes => return Ok(None),
        None => {
            let name = read_line_prompt("New administrator username (empty for root only): ");
            if name.is_empty() {
                return Ok(None);
            }
            name
        }
    };
    install::validate_names(&user, "")?;
    let group = match group {
        Some(name) if name.is_empty() => return Err("empty --group"),
        Some(name) => name,
        None if assume_yes => String::new(),
        None => read_line_prompt(&format!("Primary group [{user}]: ")),
    };
    install::validate_names(&user, &group)?;
    let primary = if group.is_empty() { &user } else { &group };
    pprintln!("  Account     : {user}, primary group {primary}, sudo with own password");
    pprintln!("  Direct root password login will be locked on the installed system.");
    let mut salt = [0; PBKDF2_SALT_LEN];
    sys::random_bytes(&mut salt);
    posix::prompt_new_password(|password| install::create_accounts(&user, &group, password, &salt))
        .map_err(|_| "passwords must match and be entered on a terminal")?
        .map(Some)
}

fn write_account(
    ext: &mut ExtFs<CachedBlockDev<PartitionFdBlockDev>>,
    account: &Accounts,
) -> Result<(), i32> {
    ext.mkdir_owned(&account.home, 0o700, account.uid, account.gid)?;
    for (path, mode, text) in [
        ("/etc/shadow", 0o600, &account.shadow),
        ("/etc/passwd", 0o644, &account.passwd),
        ("/etc/group", 0o644, &account.group),
    ] {
        ext.create_file_owned(path, mode, 0, 0)?;
        if ext.write_file(path, 0, text.as_bytes())? != text.len() {
            return Err(-EIO);
        }
    }
    Ok(())
}

fn copy_tree_to_ext(
    ext: &mut ExtFs<CachedBlockDev<PartitionFdBlockDev>>,
    src_dir: &str,
    files_copied: &mut usize,
    bytes_copied: &mut u64,
    depth: usize,
) -> Result<(), String> {
    if depth > 24 {
        return Err(format!("source directory nesting exceeds limit: {src_dir}"));
    }
    let st = match posix::lstat(src_dir) {
        Ok(s) => s,
        Err(e) if depth == 0 && e == -ENOENT && !matches!(src_dir, "/etc" | "/usr" | "/bin") => return Ok(()),
        Err(e) => return Err(format!("stat {src_dir} failed (err={e})")),
    };
    if (st.st_mode & S_IFMT) != S_IFDIR {
        return Err(format!("{src_dir} is not a directory"));
    }
    let dir_mode = st.st_mode & 0o7777;
    ext.mkdir_owned(src_dir, dir_mode, st.st_uid, st.st_gid)
        .and_then(|_| ext.chmod(src_dir, dir_mode))
        .map_err(|e| format!("mkdir {src_dir} failed (err={e})"))?;

    let ents = posix::getdents(src_dir).map_err(|e| format!("getdents {src_dir} failed ({e})"))?;
    let mut buf = vec![0u8; 65536];
    for e in ents {
        let name = core::str::from_utf8(&e.d_name[..e.d_namlen as usize]).unwrap_or("");
        if name.is_empty() || name == "." || name == ".." {
            continue;
        }
        let child = format!("{src_dir}/{name}");
        if should_skip_path(&child) {
            continue;
        }
        let cst = posix::lstat(&child).map_err(|e| format!("stat {child} failed (err={e})"))?;
        let ftype = cst.st_mode & S_IFMT;
        let perm = cst.st_mode & 0o7777;
        if ftype == S_IFDIR {
            copy_tree_to_ext(ext, &child, files_copied, bytes_copied, depth + 1)?;
        } else if ftype == S_IFLNK {
            let target = posix::readlink(&child).map_err(|e| format!("readlink {child} failed (err={e})"))?;
            ext.create_symlink_owned(&child, &target, cst.st_uid, cst.st_gid)
                .map_err(|e| format!("symlink {child} failed (err={e})"))?;
            *files_copied += 1;
        } else if ftype == S_IFREG {
            ext.create_file_owned(&child, perm, cst.st_uid, cst.st_gid)
                .map_err(|err| format!("create_file {child} failed (err={err})"))?;
            let sfd = posix::open(&child, O_RDONLY, 0);
            if sfd < 0 {
                return Err(format!("cannot read source file {child} (err={sfd})"));
            }
            let mut off = 0usize;
            loop {
                let n = posix::read(sfd, &mut buf);
                if n < 0 {
                    posix::close(sfd);
                    return Err(format!("read error on {child} (err={n})"));
                }
                if n == 0 {
                    break;
                }
                let chunk = &buf[..n as usize];
                if ext.write_file(&child, off, chunk) != Ok(chunk.len()) {
                    posix::close(sfd);
                    return Err(format!("incomplete write to {child}"));
                }
                off += chunk.len();
                *bytes_copied += chunk.len() as u64;
            }
            posix::close(sfd);
            if off as i64 != cst.st_size {
                return Err(format!("incomplete copy of {child}"));
            }
            ext.chmod(&child, perm).map_err(|e| format!("chmod {child} failed (err={e})"))?;
            *files_copied += 1;
        }
    }
    Ok(())
}

fn fat_write_whole(
    fat: &mut Fat32Fs<CachedBlockDev<PartitionFdBlockDev>>,
    path: &str,
    data: &[u8],
) -> Result<(), String> {
    if fat.stat_path(path).is_ok() {
        fat.truncate_file(path)
            .map_err(|e| format!("ESP truncate {path} failed (err={e})"))?;
    } else {
        fat.create_file(path)
            .map_err(|e| format!("ESP create {path} failed (err={e})"))?;
    }
    let mut off = 0usize;
    while off < data.len() {
        let end = (off + 65536).min(data.len());
        let w = fat
            .write_file(path, off, &data[off..end])
            .map_err(|e| format!("ESP write {path} failed (err={e})"))?;
        if w == 0 {
            return Err(format!("ESP short write on {path}"));
        }
        off += w;
    }
    Ok(())
}

type EspFs = Fat32Fs<CachedBlockDev<PartitionFdBlockDev>>;

#[derive(Clone, Copy)]
struct BootTarget {
    efi_name: &'static str,
    ini_name: &'static str,
    pe_machine: u16,
    elf_machine: u16,
    shared_esp: bool,
}

impl BootTarget {
    fn directories(&self) -> impl Iterator<Item = &'static str> {
        ["/EFI", "/EFI/CORGOS"].into_iter().chain((!self.shared_esp).then_some("/EFI/BOOT"))
    }

    fn fallback_path(&self) -> Option<String> {
        (!self.shared_esp).then(|| format!("/EFI/BOOT/{}", self.efi_name))
    }
}

struct PreparedEsp {
    fat: EspFs,
    target: BootTarget,
    efi_bytes: Vec<u8>,
    kern_bytes: Vec<u8>,
    ini_bytes: Vec<u8>,
}

fn boot_payload(path: &str) -> Result<Vec<u8>, String> {
    let size = posix::stat(path)
        .map_err(|e| format!("missing live boot payload {path} (err={e})"))?
        .st_size;
    let data = posix::read_file_bytes(path)
        .map_err(|e| format!("cannot read live boot payload {path} (err={e})"))?;
    if size <= 0 || data.len() as i64 != size {
        return Err(format!("empty or incomplete live boot payload {path}"));
    }
    Ok(data)
}

/// Check the PE32+ EFI application header, section bounds and executable entry point.
fn check_efi_loader(data: &[u8], machine: u16) -> Option<()> {
    let word = |at: usize| Some(u16::from_le_bytes(*data.get(at..)?.first_chunk()?));
    let dword = |at: usize| Some(u32::from_le_bytes(*data.get(at..)?.first_chunk()?) as usize);
    let pe = dword(0x3c)?;
    let opt = pe + 24; // PE signature and COFF header
    let opt_size = word(pe + 20)? as usize;
    if !data.starts_with(b"MZ")
        || pe < 64
        || data.get(pe..pe + 4)? != b"PE\0\0"
        || word(pe + 4)? != machine
        || word(pe + 22)? & 2 == 0 // IMAGE_FILE_EXECUTABLE_IMAGE
        || opt_size < 112
        || word(opt)? != 0x20b // PE32+
        || word(opt + 68)? != 10 // EFI application
    {
        return None;
    }
    let entry = dword(opt + 16)?;
    let mut executable = false;
    for i in 0..word(pe + 6)? as usize {
        let section = opt + opt_size + i * 40;
        let start = dword(section + 12)?;
        let size = dword(section + 16)?;
        let offset = dword(section + 20)?;
        if offset + size > data.len() {
            return None;
        }
        let mapped = size.min(dword(section + 8)?);
        executable |= dword(section + 36)? & 0x2000_0000 != 0
            && (start..start + mapped).contains(&entry);
    }
    executable.then_some(())
}

/// Validate and retain the exact files and FAT volume before changing GPT or formatting.
fn prepare_esp(
    fd: i32,
    esp_bounds: GptPartitionBounds,
    target: BootTarget,
    now_unix: u32,
    root_guid: [u8; 16],
) -> Result<PreparedEsp, String> {
    let efi_src = format!("/usr/share/corgos-boot/{}", target.efi_name);
    let kern_src = "/usr/share/corgos-boot/corgos";
    let ini_src = format!("/usr/share/corgos-boot/{}", target.ini_name);

    let efi_bytes = boot_payload(&efi_src)?;
    check_efi_loader(&efi_bytes, target.pe_machine).ok_or("invalid EFI loader image")?;
    let kern_bytes = boot_payload(kern_src)?;
    KernelImage::parse(&kern_bytes, target.elf_machine).map_err(|_| "invalid kernel ELF image")?;
    let config = boot_payload(&ini_src)?;
    let guid = corgos_abi::efi::format_guid(&root_guid);
    let guid = core::str::from_utf8(&guid).unwrap();
    let mut ini_bytes = format!("root_part_guid = {guid}\n").into_bytes();
    ini_bytes.extend_from_slice(&config);
    if ini_bytes.len() > 4096 || ini_bytes.contains(&0) || core::str::from_utf8(&config).is_err() {
        return Err(String::from("invalid boot INI"));
    }
    // The loader rejects malformed trailing settings and duplicate root selectors.
    let mut parser = ini_file::Parser::new(ini_bytes.as_slice());
    let mut selector = None;
    while let Some(entry) = parser.parse().map_err(|_| "invalid live boot INI template")? {
        if entry.key == b"root_part_guid" && selector.replace(entry.value).is_some() {
            return Err(String::from("duplicate root_part_guid in boot INI"));
        }
    }
    if root_guid == [0; 16] || selector != Some(guid.as_bytes()) {
        return Err(String::from("invalid boot INI root selector"));
    }

    let esp_dev = PartitionFdBlockDev::new(fd, esp_bounds);
    let cached = CachedBlockDev::new(esp_dev, 512);
    let mut fat = Fat32Fs::mount(cached)
        .map_err(|e| format!("target ESP is not a valid FAT32 filesystem (err={e})"))?;
    fat.set_now(now_unix);

    if u64::from(fat.bpb().total_sectors) > fat.device().block_count() * SECTORS_PER_BLOCK {
        return Err(String::from("FAT32 volume exceeds ESP bounds"));
    }
    for path in target.directories() {
        match fat.stat_path(path) {
            Ok(st) if st.st_mode & S_IFMT == S_IFDIR => {}
            Err(e) if e == -ENOENT => {}
            _ => return Err(format!("invalid ESP directory {path}")),
        }
    }
    for path in [
        format!("/EFI/CORGOS/{}", target.efi_name),
        format!("/EFI/CORGOS/{}", target.ini_name),
        String::from("/EFI/CORGOS/corgos"),
    ].into_iter().chain(target.fallback_path()) {
        match fat.stat_path(&path) {
            Ok(st) if st.st_mode & S_IFMT == S_IFREG && st.st_mode & 0o200 != 0 => {}
            Err(e) if e == -ENOENT => {}
            _ => return Err(format!("invalid or unwritable ESP path {path}")),
        }
    }
    let loader_copies = if target.shared_esp { 1 } else { 2 };
    let need_bytes = (efi_bytes.len() * loader_copies + kern_bytes.len() + ini_bytes.len()) as u64
        + 2 * 1024 * 1024;
    let free_bytes = fat
        .count_free_bytes()
        .map_err(|e| format!("failed querying target ESP free space (err={e})"))?;
    if free_bytes < need_bytes {
        return Err(format!(
            "target ESP has {} MiB free, need at least {} MiB",
            free_bytes >> 20,
            need_bytes.div_ceil(1024 * 1024)
        ));
    }

    Ok(PreparedEsp { fat, target, efi_bytes, kern_bytes, ini_bytes })
}

fn install_to_esp(esp: PreparedEsp) -> Result<(), String> {
    let PreparedEsp { mut fat, target, efi_bytes, kern_bytes, ini_bytes } = esp;
    for dir in target.directories() {
        match fat.mkdir(dir) {
            Ok(()) => {}
            Err(e) if e == -EEXIST => {}
            Err(e) => return Err(format!("ESP mkdir {dir} failed (err={e})")),
        }
    }

    let corgos_efi = format!("/EFI/CORGOS/{}", target.efi_name);
    let corgos_ini = format!("/EFI/CORGOS/{}", target.ini_name);
    fat_write_whole(&mut fat, &corgos_efi, &efi_bytes)?;
    fat_write_whole(&mut fat, "/EFI/CORGOS/corgos", &kern_bytes)?;
    fat_write_whole(&mut fat, &corgos_ini, &ini_bytes)?;

    let fallback_efi = target.fallback_path();
    if let Some(path) = &fallback_efi {
        fat_write_whole(&mut fat, path, &efi_bytes)?;
    }
    fat.device_mut()
        .flush_all()
        .map_err(|e| format!("ESP flush failed (err={e})"))?;
    if let Some(path) = fallback_efi {
        pprintln!("  Installed default UEFI loader: {path}");
    }
    Ok(())
}

fn format_plan_error(dev: &str, err: InstallPlanError) -> String {
    match err {
        InstallPlanError::NoEfiSystemPartition => format!(
            "{dev} has no EFI System Partition (C12A7328-F81F-11D2-BA4B-00A0C93EC93B). CorgOS requires UEFI."
        ),
        InstallPlanError::InvalidEspPartition(n) => {
            format!("partition {n} on {dev} is not a valid EFI System Partition")
        }
        InstallPlanError::InvalidRootPartition(n) => {
            format!("partition {n} on {dev} does not exist or overlaps the ESP")
        }
        InstallPlanError::RootPartitionWrongType(n) => format!(
            "partition {n} on {dev} is not a Linux/CorgOS filesystem partition; refusing to overwrite"
        ),
        InstallPlanError::RootPartitionTooSmall {
            part_num,
            size_bytes,
            required_bytes,
        } => format!(
            "partition {part_num} on {dev} is {} MiB, below required {} MiB (installer does not shrink or resize partitions)",
            size_bytes >> 20,
            required_bytes >> 20
        ),
        InstallPlanError::InsufficientUnallocatedSpace {
            largest_gap_bytes,
            required_bytes,
        } => format!(
            "{dev} has only {} MiB of unallocated GPT space (need {} MiB). Partition shrinking is not supported; create free space or a Linux/CorgOS partition beforehand.",
            largest_gap_bytes >> 20,
            required_bytes >> 20
        ),
        InstallPlanError::NoFreeGptSlot => {
            format!("{dev} has no unused GPT partition entries remaining")
        }
    }
}

fn partition_number(value: &str) -> usize {
    value.parse::<usize>().ok().filter(|n| *n > 0).unwrap_or_else(|| {
        pprintln!("install: invalid partition number '{value}'");
        posix::exit(1);
    })
}

fn usage() {
    pprintln!("Usage: install [options]");
    pprintln!("  --list                 List VirtIO and USB disks, partitions, boot managers and free space");
    pprintln!("  --disk <dev>           Target GPT disk (/dev/vda or /dev/usb0 through /dev/usb7)");
    pprintln!("  --esp-part <N>         1-based GPT partition number of existing FAT32 ESP");
    pprintln!("  --root-part <N>        1-based GPT partition number of pre-created Linux/CorgOS partition");
    pprintln!("                         (omit to allocate a new partition in existing unallocated GPT space)");
    pprintln!("  --hostname <name>      Hostname for the installed system (default: corgos)");
    pprintln!("  --user <name>          Create a sudo administrator and prompt for a password");
    pprintln!("  --group <name>         New primary group for --user (defaults to the username)");
    pprintln!("  --default-boot         Replace this architecture's fallback EFI loader (default)");
    pprintln!("  --shared-esp           Write only to /EFI/CORGOS on the ESP, keeping the fallback loader");
    pprintln!("  --yes                  Skip disk confirmation and optional questions, keep password prompts");
    pprintln!("");
    pprintln!("Requirements: UEFI/GPT systems only. Existing partitions are never shrunk or moved.");
    pprintln!("Installation formats the selected root. With --shared-esp, add a firmware entry or use GRUB.");
}

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(arg0: u64) -> ! {
    let args = posix::read_args(arg0);
    let mut do_list = false;
    let mut disk: Option<String> = None;
    let mut esp_part: Option<usize> = None;
    let mut root_part: Option<usize> = None;
    let mut hostname = String::from("corgos");
    let mut user = None;
    let mut group = None;
    let mut assume_yes = false;
    let mut shared_esp = false;
    let mut default_boot = false;

    let mut i = 1usize;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                usage();
                posix::exit(0);
            }
            "--list" => do_list = true,
            "--disk" if i + 1 < args.len() => {
                disk = Some(args[i + 1].clone());
                i += 1;
            }
            "--esp-part" if i + 1 < args.len() => {
                esp_part = Some(partition_number(&args[i + 1]));
                i += 1;
            }
            "--root-part" if i + 1 < args.len() => {
                root_part = Some(partition_number(&args[i + 1]));
                i += 1;
            }
            "--hostname" if i + 1 < args.len() => {
                hostname = args[i + 1].clone();
                i += 1;
            }
            "--user" if user.is_none() && i + 1 < args.len() => {
                i += 1;
                user = Some(args[i].clone());
            }
            "--group" if group.is_none() && i + 1 < args.len() => {
                i += 1;
                group = Some(args[i].clone());
            }
            "--default-boot" => default_boot = true,
            "--shared-esp" => shared_esp = true,
            "--yes" | "-y" => assume_yes = true,
            other => {
                pprintln!("install: unknown option '{other}'");
                usage();
                posix::exit(1);
            }
        }
        i += 1;
    }

    if shared_esp && default_boot {
        pprintln!("install: --shared-esp and --default-boot cannot be used together");
        posix::exit(1);
    }
    if posix::getuid() != 0 {
        pprintln!("install: root privileges required");
        posix::exit(1);
    }

    let Some(arch) = check_uefi_boot() else {
        pprintln!("install: UEFI firmware not detected; CorgOS installer supports UEFI systems only");
        posix::exit(1);
    };

    if do_list {
        list_disks();
        posix::exit(0);
    }

    let target = match arch.as_str() {
        "aarch64" => BootTarget {
            efi_name: "BOOTAA64.EFI",
            ini_name: "corgos-boot-aarch64.ini",
            pe_machine: 0xaa64,
            elf_machine: EM_AARCH64,
            shared_esp,
        },
        "x86_64" => BootTarget {
            efi_name: "BOOTX64.EFI",
            ini_name: "corgos-boot-x86_64.ini",
            pe_machine: 0x8664,
            elf_machine: EM_X86_64,
            shared_esp,
        },
        _ => {
            pprintln!("install: unsupported UEFI architecture {arch}");
            posix::exit(1);
        }
    };

    let target_disk = match disk {
        Some(d) => d,
        None => {
            list_disks();
            let chosen = read_line_prompt("\nTarget UEFI/GPT disk (e.g. /dev/vda, empty to abort): ");
            if chosen.is_empty() {
                pprintln!("install: cancelled");
                posix::exit(1);
            }
            let rp = read_line_prompt(
                "Pre-created Linux/CorgOS root partition number (empty to use unallocated GPT free space): ",
            );
            if !rp.is_empty() {
                root_part = Some(partition_number(&rp));
            }
            let hn = read_line_prompt("Hostname [corgos]: ");
            if !hn.is_empty() {
                hostname = hn;
            }
            chosen
        }
    };

    if !CANDIDATE_DISKS.contains(&target_disk.as_str()) {
        pprintln!("install: '{target_disk}' is not a supported whole disk. Use /dev/vda or /dev/usb0 through /dev/usb7.");
        posix::exit(1);
    }
    if !validate_hostname(&hostname) {
        pprintln!("install: invalid hostname");
        posix::exit(1);
    }
    let mounts = mounted_sources();
    if mounts.is_empty() {
        pprintln!("install: unable to verify mounted disks");
        posix::exit(1);
    }
    if mounts.iter().any(|m| m == &target_disk) {
        pprintln!("install: refusing to install onto currently mounted disk '{target_disk}'");
        posix::exit(1);
    }

    // Keep the original USB attachment pinned through the prompt, writes and final flush.
    let (fd, total_sectors, gpt) = match open_disk_gpt(&target_disk, O_RDWR) {
        Ok(v) => v,
        Err(msg) => {
            pprintln!("install: {msg}");
            posix::exit(1);
        }
    };

    let plan = match plan_uefi_install(&gpt, esp_part, root_part, MIN_INSTALL_ROOT_BYTES) {
        Ok(p) => p,
        Err(err) => {
            posix::close(fd);
            pprintln!("install: {}", format_plan_error(&target_disk, err));
            posix::exit(1);
        }
    };

    pprintln!("CorgOS UEFI Installation Plan ({arch}):");
    pprintln!("  Target disk : {target_disk} ({} MiB)", (total_sectors * 512) >> 20);
    pprintln!(
        "  UEFI ESP    : partition {} ({} MiB, LBA {}..={})",
        plan.esp_part_num,
        (plan.esp_bounds.sector_count * 512) >> 20,
        plan.esp_bounds.first_lba,
        plan.esp_bounds.last_lba
    );
    let root_bounds = match &plan.root {
        RootInstallTarget::UseExistingPartition { part_num, bounds } => {
            pprintln!(
                "  Root target : format existing partition {} ({} MiB, LBA {}..={})",
                part_num,
                (bounds.sector_count * 512) >> 20,
                bounds.first_lba,
                bounds.last_lba
            );
            *bounds
        }
        RootInstallTarget::CreateInUnallocatedSpace { part_num, bounds } => {
            pprintln!(
                "  Root target : create new GPT partition {} in unallocated space ({} MiB, LBA {}..={})",
                part_num,
                (bounds.sector_count * 512) >> 20,
                bounds.first_lba,
                bounds.last_lba
            );
            *bounds
        }
    };
    pprintln!("  Hostname    : {hostname}");
    report_boot_managers(fd, plan.esp_bounds);
    if let Some(path) = target.fallback_path() {
        pprintln!("  UEFI fallback loader: write {path} and replace any existing loader there");
    } else {
        pprintln!("  Shared ESP  : write only under /EFI/CORGOS and leave the fallback loader unchanged");
    }

    let account = prepare_account(user, group, assume_yes).unwrap_or_else(|msg| {
        posix::close(fd);
        pprintln!("install: {msg}. Disk unchanged.");
        posix::exit(1);
    });
    if account.is_none() {
        pprintln!("  Account     : root only, change the default password at first login");
    }
    if !assume_yes {
        let confirm = read_line_prompt("Proceed with installation? Type YES to continue: ");
        if confirm != "YES" {
            posix::close(fd);
            pprintln!("install: aborted without modifying disk");
            posix::exit(1);
        }
    }

    let now_unix = (sys::clock_realtime_snapshot().unix_sec as u32).max(1_798_000_000);

    let part_guid = if let RootInstallTarget::UseExistingPartition { part_num, .. } = plan.root {
        gpt.partitions.iter().find(|p| p.part_num == part_num).unwrap().part_guid
    } else {
        let mut part_guid = [0u8; 16];
        let seed = sys::clock_ns() ^ ((now_unix as u64) << 32) ^ 0xC060_2026_1225;
        part_guid[0..8].copy_from_slice(&seed.to_le_bytes());
        part_guid[8..16].copy_from_slice(&seed.rotate_left(29).to_le_bytes());
        part_guid[7] = (part_guid[7] & 0x0F) | 0x40;
        part_guid[8] = (part_guid[8] & 0x3F) | 0x80;

        part_guid
    };
    let esp = match prepare_esp(fd, plan.esp_bounds, target, now_unix, part_guid) {
        Ok(v) => v,
        Err(msg) => {
            posix::close(fd);
            pprintln!("install: {msg}. Disk unchanged.");
            posix::exit(1);
        }
    };

    // Another writer could have changed the partition layout while the prompt was open.
    if !read_open_gpt(fd, total_sectors).is_ok_and(|current| {
        current.header == gpt.header && current.disk_guid == gpt.disk_guid && current.raw_entries == gpt.raw_entries
    }) {
        posix::close(fd);
        pprintln!("install: target GPT changed since selection. Disk unchanged.");
        posix::exit(1);
    }

    // Step 1: If using unallocated space, write the new GPT partition entry without touching existing entries.
    if let RootInstallTarget::CreateInUnallocatedSpace { part_num, bounds } = plan.root {
        pprintln!("[1/4] Updating GPT table (adding partition {part_num} in unallocated space)...");
        let upd = match encode_add_gpt_partition(
            &gpt,
            part_num,
            LINUX_FS_TYPE_GUID,
            part_guid,
            bounds,
            CORGOS_ROOT_LABEL,
            total_sectors,
        ) {
            Ok(u) => u,
            Err(e) => {
                posix::close(fd);
                pprintln!("install: GPT update failed: {e}");
                posix::exit(1);
            }
        };
        if let Err(e) = write_exact_at(fd, upd.primary_entries_lba * 512, &upd.entries)
            .and_then(|()| write_exact_at(fd, 512, &upd.primary_hdr))
            .and_then(|()| write_exact_at(fd, upd.backup_entries_lba * 512, &upd.entries))
            .and_then(|()| write_exact_at(fd, upd.backup_hdr_lba * 512, &upd.backup_hdr))
        {
            posix::close(fd);
            pprintln!("install: failed writing GPT tables to {target_disk} (err={e})");
            posix::exit(1);
        }
    } else {
        pprintln!("[1/4] Using pre-created GPT root partition (partition table unchanged)...");
    }

    // Step 2: Format the target root partition as rev-1 4 KiB ext2.
    pprintln!(
        "[2/4] Formatting root partition ({} MiB) as ext2...",
        (root_bounds.sector_count * 512) >> 20
    );
    let mut root_dev = PartitionFdBlockDev::new(fd, root_bounds);
    let stats = match format_ext2(&mut root_dev, CORGOS_ROOT_LABEL, now_unix) {
        Ok(s) => s,
        Err(e) => {
            posix::close(fd);
            pprintln!("install: ext2 format failed (err={e})");
            posix::exit(1);
        }
    };
    pprintln!(
        "  ext2 ready ({} blocks, {} inodes, {} MiB free)",
        stats.total_blocks,
        stats.total_inodes,
        ((stats.free_blocks as u64) * 4096) >> 20
    );

    // Step 3: Copy system rootfs preserving UNIX ownership, modes, and symlinks.
    pprintln!("[3/4] Copying CorgOS root filesystem...");
    let cached_root = CachedBlockDev::new(root_dev, 2048);
    let mut ext = match ExtFs::mount(cached_root) {
        Ok(fs) => fs,
        Err(e) => {
            posix::close(fd);
            pprintln!("install: failed mounting fresh ext2 rootfs (err={e})");
            posix::exit(1);
        }
    };
    ext.set_now(now_unix);

    for (dir, mode) in [
        ("/home", 0o755),
        ("/root", 0o700),
        ("/tmp", 0o1777),
        ("/proc", 0o555),
        ("/dev", 0o755),
        ("/mnt", 0o755),
    ] {
        if let Err(e) = ext.mkdir_owned(dir, mode, 0, 0) {
            posix::close(fd);
            pprintln!("install: cannot create {dir} (err={e})");
            posix::exit(1);
        }
    }

    let mut files_copied = 0usize;
    let mut bytes_copied = 0u64;
    for top in ["/bin", "/etc", "/usr", "/lib", "/linux", "/var"] {
        if let Err(msg) = copy_tree_to_ext(&mut ext, top, &mut files_copied, &mut bytes_copied, 0) {
            posix::close(fd);
            pprintln!("install: copy failed: {msg}");
            posix::exit(1);
        }
    }

    if let Some(accounts) = &account {
        if let Err(e) = write_account(&mut ext, accounts) {
            posix::close(fd);
            pprintln!("install: could not create account (err={e})");
            posix::exit(1);
        }
    }

    // Write configured hostname.
    let hn_data = format!("{hostname}\n");
    let path = "/etc/hostname";
    let create = match ext.stat_path(path) {
        Ok(_) => ext.truncate_file(path),
        Err(e) if e == -ENOENT => ext.create_file_owned(path, 0o644, 0, 0).map(|_| ()),
        Err(e) => Err(e),
    };
    if create.and_then(|_| ext.write_file(path, 0, hn_data.as_bytes())) != Ok(hn_data.len())
        || ext.chmod(path, 0o644).is_err()
    {
        posix::close(fd);
        pprintln!("install: cannot write {path}");
        posix::exit(1);
    }

    if let Err(e) = ext.into_device().flush_all() {
        posix::close(fd);
        pprintln!("install: rootfs flush failed (err={e})");
        posix::exit(1);
    }
    pprintln!(
        "  Copied {} files ({} KiB) with preserved permissions",
        files_copied,
        bytes_copied >> 10
    );

    // Step 4: Install UEFI bootloader, kernel, and config onto the existing FAT32 ESP.
    pprintln!(
        "[4/4] Installing UEFI bootloader and kernel onto ESP partition {}...",
        plan.esp_part_num
    );
    if let Err(msg) = install_to_esp(esp) {
        posix::close(fd);
        pprintln!("install: {msg}");
        posix::exit(1);
    }

    let sync = posix::fsync(fd);
    posix::close(fd);
    if sync != 0 {
        pprintln!("install: final sync failed");
        posix::exit(1);
    }
    pprintln!("CorgOS UEFI installation complete. Remove the Live media and reboot.");
    if shared_esp {
        pprintln!("Add a UEFI firmware entry for /EFI/CORGOS/{} or chainload it from GRUB.", target.efi_name);
        pprintln!("The firmware boot order is unchanged.");
    }
    posix::exit(0);
}
