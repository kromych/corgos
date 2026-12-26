//! UEFI-only Live Media installer (`/bin/install`).
//!
//! Installs CorgOS onto a UEFI/GPT target disk without shrinking or modifying any
//! existing partition. Requires a pre-existing FAT32 EFI System Partition with enough
//! free space for the loader and kernel, plus either a pre-created Linux/CorgOS GPT
//! partition (`--root-part N`) or at least 64 MiB of unallocated GPT free space.
//!
//! Usage:
//!   `install --list`
//!   `install --disk /dev/vda [--esp-part N] [--root-part N] [--hostname NAME] [--default-boot] [--yes]`
//!   `install` (interactive mode)

#![no_std]
#![no_main]

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use corgos_abi::posix::{
    EEXIST, EIO, O_RDONLY, O_RDWR, SEEK_SET, S_IFDIR, S_IFLNK, S_IFMT, S_IFREG,
};
use corgos_fs::gpt::{
    encode_add_gpt_partition, parse_gpt_table, plan_uefi_install, GptPartitionBounds, GptTable,
    InstallPlanError, RootInstallTarget, CORGOS_ROOT_LABEL, LINUX_FS_TYPE_GUID,
    MIN_INSTALL_ROOT_BYTES,
};
use corgos_fs::mkfs::format_ext2;
use corgos_fs::{BlockDevice, CachedBlockDev, ExtFs, Fat32Fs, BLOCK_SIZE};
use libcorgo::sys;
use libposix::{self as posix, pprint, pprintln};

const SECTOR_SIZE: usize = 512;
const CANDIDATE_DISKS: [&str; 11] = [
    "/dev/vda",
    "/dev/sda",
    "/dev/nvme0n1",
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
    scratch: Vec<u8>,
}

impl PartitionFdBlockDev {
    fn new(fd: i32, bounds: GptPartitionBounds) -> Self {
        Self {
            fd,
            start_lba: bounds.first_lba,
            total_blocks: bounds.sector_count / 8,
            scratch: vec![0u8; 65536],
        }
    }

    fn byte_offset(&self, blk_num: u32, count: usize) -> Result<i64, i32> {
        let start = blk_num as u64;
        let end = start.checked_add(count as u64).ok_or(-EIO)?;
        if end > self.total_blocks {
            return Err(-EIO);
        }
        let byte_off = self
            .start_lba
            .checked_mul(SECTOR_SIZE as u64)
            .and_then(|b| b.checked_add(start.checked_mul(BLOCK_SIZE as u64)?))
            .ok_or(-EIO)?;
        i64::try_from(byte_off).map_err(|_| -EIO)
    }
}

impl BlockDevice for PartitionFdBlockDev {
    fn block_count(&self) -> u64 {
        self.total_blocks
    }

    fn read_block(&self, blk_num: u32, dst: &mut [u8; BLOCK_SIZE]) -> Result<(), i32> {
        let off = self.byte_offset(blk_num, 1)?;
        if posix::lseek(self.fd, off, SEEK_SET) != off {
            return Err(-EIO);
        }
        let mut got = 0usize;
        while got < BLOCK_SIZE {
            let n = posix::read(self.fd, &mut dst[got..]);
            if n <= 0 {
                return Err(-EIO);
            }
            got += n as usize;
        }
        Ok(())
    }

    fn write_block(&mut self, blk_num: u32, src: &[u8; BLOCK_SIZE]) -> Result<(), i32> {
        self.write_blocks(blk_num, core::slice::from_ref(src))
    }

    fn write_blocks(&mut self, start_blk: u32, blocks: &[[u8; BLOCK_SIZE]]) -> Result<(), i32> {
        if blocks.is_empty() {
            return Ok(());
        }
        let off = self.byte_offset(start_blk, blocks.len())?;
        if posix::lseek(self.fd, off, SEEK_SET) != off {
            return Err(-EIO);
        }
        let total = blocks.len() * BLOCK_SIZE;
        if self.scratch.len() < total {
            self.scratch.resize(total, 0);
        }
        for (i, b) in blocks.iter().enumerate() {
            self.scratch[i * BLOCK_SIZE..(i + 1) * BLOCK_SIZE].copy_from_slice(b);
        }
        let mut written = 0usize;
        while written < total {
            let n = posix::write(self.fd, &self.scratch[written..total]);
            if n <= 0 {
                return Err(-EIO);
            }
            written += n as usize;
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<(), i32> {
        let _ = posix::sync();
        Ok(())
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
    Some(String::from("x86_64"))
}

fn read_disk_gpt(dev: &str) -> Result<(u64, GptTable), String> {
    let st = posix::stat(dev).map_err(|e| format!("cannot stat {dev} (err={e})"))?;
    let total_bytes = st.st_size.max(0) as u64;
    let total_sectors = total_bytes / (SECTOR_SIZE as u64);
    if total_sectors < 2048 {
        return Err(format!("{dev} is too small ({total_bytes} bytes)"));
    }
    let fd = posix::open(dev, O_RDONLY, 0);
    if fd < 0 {
        return Err(format!("cannot open {dev} read-only (err={fd})"));
    }
    let mut hdr_sec = [0u8; SECTOR_SIZE];
    if let Err(e) = read_exact_at(fd, SECTOR_SIZE as u64, &mut hdr_sec) {
        posix::close(fd);
        return Err(format!("failed reading GPT header on {dev} (err={e})"));
    }
    let Some(hdr) = corgos_fs::gpt::parse_gpt_header(&hdr_sec) else {
        posix::close(fd);
        return Err(format!(
            "{dev} does not have a valid GPT partition table (UEFI/GPT required)"
        ));
    };
    let array_bytes = (hdr.num_part_entries as usize).saturating_mul(hdr.part_entry_size as usize);
    if array_bytes == 0 || array_bytes > 256 * 1024 {
        posix::close(fd);
        return Err(format!("{dev}: GPT entry array size invalid ({array_bytes})"));
    }
    let mut entries = vec![0u8; array_bytes];
    if let Err(e) = read_exact_at(fd, hdr.part_entry_lba * (SECTOR_SIZE as u64), &mut entries) {
        posix::close(fd);
        return Err(format!("failed reading GPT entries on {dev} (err={e})"));
    }
    posix::close(fd);
    let table = parse_gpt_table(&hdr_sec, &entries).map_err(String::from)?;
    Ok((total_sectors, table))
}

fn list_disks() {
    let mounts = mounted_sources();
    pprintln!("Available block devices (UEFI/GPT scan, no partition shrinking):");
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
        match read_disk_gpt(dev) {
            Ok((_, tbl)) => {
                for p in &tbl.partitions {
                    let pmib = p.size_bytes() >> 20;
                    pprintln!(
                        "    part {}: {:<15} {:>6} MiB  LBA {}..={}  \"{}\"",
                        p.part_num,
                        p.type_label(),
                        pmib,
                        p.first_lba,
                        p.last_lba,
                        p.name
                    );
                }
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
        pprintln!("  (no block devices found)");
    }
}

fn read_line_prompt(prompt: &str) -> String {
    pprint!("{prompt}");
    let mut line = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        let n = posix::read(0, &mut byte);
        if n <= 0 {
            break;
        }
        if byte[0] == b'\n' || byte[0] == b'\r' {
            break;
        }
        line.push(byte[0]);
    }
    String::from_utf8_lossy(&line).trim().into()
}

fn should_skip_path(path: &str) -> bool {
    matches!(
        path,
        "/etc/rc.sh"
            | "/etc/ssh/ssh_host_ecdsa_key"
            | "/etc/ssh/ssh_host_ecdsa_key.pub"
            | "/var/log/corgos-crash.log"
    )
}

fn copy_tree_to_ext(
    ext: &mut ExtFs<CachedBlockDev<PartitionFdBlockDev>>,
    src_dir: &str,
    files_copied: &mut usize,
    bytes_copied: &mut u64,
    depth: usize,
) -> Result<(), String> {
    if depth > 24 {
        return Ok(());
    }
    let st = match posix::lstat(src_dir) {
        Ok(s) => s,
        Err(_) => return Ok(()),
    };
    if (st.st_mode & S_IFMT) != S_IFDIR {
        return Ok(());
    }
    let dir_mode = st.st_mode & 0o7777;
    if src_dir != "/" {
        match ext.mkdir_owned(src_dir, dir_mode, st.st_uid, st.st_gid) {
            Ok(_) => {
                let _ = ext.chmod(src_dir, dir_mode);
                let _ = ext.chown(src_dir, Some(st.st_uid), Some(st.st_gid), true);
            }
            Err(e) if e == -EEXIST => {
                let _ = ext.chmod(src_dir, dir_mode);
                let _ = ext.chown(src_dir, Some(st.st_uid), Some(st.st_gid), true);
            }
            Err(e) => return Err(format!("mkdir {src_dir} failed (err={e})")),
        }
    }

    let ents = posix::getdents(src_dir).map_err(|e| format!("getdents {src_dir} failed ({e})"))?;
    let mut buf = vec![0u8; 65536];
    for e in ents {
        let name = core::str::from_utf8(&e.d_name[..e.d_namlen as usize]).unwrap_or("");
        if name.is_empty() || name == "." || name == ".." {
            continue;
        }
        let child = if src_dir == "/" {
            format!("/{name}")
        } else {
            format!("{src_dir}/{name}")
        };
        if should_skip_path(&child) {
            continue;
        }
        let Ok(cst) = posix::lstat(&child) else {
            continue;
        };
        let ftype = cst.st_mode & S_IFMT;
        let perm = cst.st_mode & 0o7777;
        if ftype == S_IFDIR {
            copy_tree_to_ext(ext, &child, files_copied, bytes_copied, depth + 1)?;
        } else if ftype == S_IFLNK {
            if let Ok(target) = posix::readlink(&child) {
                let _ = ext.create_symlink_owned(&child, &target, cst.st_uid, cst.st_gid);
                *files_copied += 1;
            }
        } else if ftype == S_IFREG {
            let sfd = posix::open(&child, O_RDONLY, 0);
            if sfd < 0 {
                return Err(format!("cannot read source file {child} (err={sfd})"));
            }
            ext.create_file_owned(&child, perm, cst.st_uid, cst.st_gid)
                .map_err(|err| format!("create_file {child} failed (err={err})"))?;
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
                ext.write_file(&child, off, chunk)
                    .map_err(|err| format!("write_file {child} failed (err={err})"))?;
                off += chunk.len();
                *bytes_copied += chunk.len() as u64;
            }
            posix::close(sfd);
            let _ = ext.chmod(&child, perm);
            let _ = ext.chown(&child, Some(cst.st_uid), Some(cst.st_gid), true);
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

fn install_to_esp(
    fd: i32,
    esp_bounds: GptPartitionBounds,
    arch: &str,
    default_boot: bool,
    now_unix: u32,
) -> Result<(), String> {
    let (efi_name, ini_name) = if arch == "aarch64" {
        ("BOOTAA64.EFI", "corgos-boot-aarch64.ini")
    } else {
        ("BOOTX64.EFI", "corgos-boot-x86_64.ini")
    };
    let efi_src = format!("/usr/share/corgos-boot/{efi_name}");
    let kern_src = "/usr/share/corgos-boot/corgos";
    let ini_src = format!("/usr/share/corgos-boot/{ini_name}");

    let efi_bytes = posix::read_file_bytes(&efi_src)
        .map_err(|e| format!("missing live boot payload {efi_src} (err={e})"))?;
    let kern_bytes = posix::read_file_bytes(kern_src)
        .map_err(|e| format!("missing live boot payload {kern_src} (err={e})"))?;
    let ini_bytes = posix::read_file_bytes(&ini_src)
        .map_err(|e| format!("missing live boot payload {ini_src} (err={e})"))?;

    let esp_dev = PartitionFdBlockDev::new(fd, esp_bounds);
    let cached = CachedBlockDev::new(esp_dev, 512);
    let mut fat = Fat32Fs::mount(cached)
        .map_err(|e| format!("target ESP is not a valid FAT32 filesystem (err={e})"))?;
    fat.set_now(now_unix);

    let need_bytes = (efi_bytes.len() * 2 + kern_bytes.len() + ini_bytes.len()) as u64 + 2 * 1024 * 1024;
    let free_bytes = fat
        .free_bytes()
        .map_err(|e| format!("failed querying target ESP free space (err={e})"))?;
    if free_bytes < need_bytes {
        return Err(format!(
            "target ESP has {} MiB free, need at least {} MiB",
            free_bytes >> 20,
            need_bytes.div_ceil(1024 * 1024)
        ));
    }

    for dir in ["/EFI", "/EFI/CORGOS", "/EFI/BOOT"] {
        match fat.mkdir(dir) {
            Ok(()) => {}
            Err(e) if e == -EEXIST => {}
            Err(e) => return Err(format!("ESP mkdir {dir} failed (err={e})")),
        }
    }

    let corgos_efi = format!("/EFI/CORGOS/{efi_name}");
    let corgos_ini = format!("/EFI/CORGOS/{ini_name}");
    fat_write_whole(&mut fat, &corgos_efi, &efi_bytes)?;
    fat_write_whole(&mut fat, "/EFI/CORGOS/corgos", &kern_bytes)?;
    fat_write_whole(&mut fat, &corgos_ini, &ini_bytes)?;

    let fallback_efi = format!("/EFI/BOOT/{efi_name}");
    if default_boot || fat.stat_path(&fallback_efi).is_err() {
        fat_write_whole(&mut fat, &fallback_efi, &efi_bytes)?;
        pprintln!("  Installed default UEFI loader: {fallback_efi}");
    } else {
        pprintln!(
            "  Preserved existing {fallback_efi} (pass --default-boot to replace); CorgOS loader placed at {corgos_efi}"
        );
    }

    fat.device_mut()
        .flush_all()
        .map_err(|e| format!("ESP flush failed (err={e})"))?;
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

fn usage() {
    pprintln!("Usage: install [options]");
    pprintln!("  --list                 List block devices, GPT partitions, and unallocated space");
    pprintln!("  --disk <dev>           Target GPT disk (e.g. /dev/vda, /dev/usb1)");
    pprintln!("  --esp-part <N>         1-based GPT partition number of existing FAT32 ESP");
    pprintln!("  --root-part <N>        1-based GPT partition number of pre-created Linux/CorgOS partition");
    pprintln!("                         (omit to allocate a new partition in existing unallocated GPT space)");
    pprintln!("  --hostname <name>      Hostname for the installed system (default: corgos)");
    pprintln!("  --default-boot         Also overwrite /EFI/BOOT/BOOTX64.EFI if already present");
    pprintln!("  --yes                  Skip interactive confirmation prompt");
    pprintln!("");
    pprintln!("Requirements: UEFI/GPT systems only. Existing partitions are never shrunk or moved.");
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
    let mut default_boot = false;
    let mut assume_yes = false;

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
                esp_part = args[i + 1].parse::<usize>().ok();
                i += 1;
            }
            "--root-part" if i + 1 < args.len() => {
                root_part = args[i + 1].parse::<usize>().ok();
                i += 1;
            }
            "--hostname" if i + 1 < args.len() => {
                hostname = args[i + 1].clone();
                i += 1;
            }
            "--default-boot" => default_boot = true,
            "--yes" | "-y" => assume_yes = true,
            other => {
                pprintln!("install: unknown option '{other}'");
                usage();
                posix::exit(1);
            }
        }
        i += 1;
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
                root_part = rp.parse::<usize>().ok();
            }
            let hn = read_line_prompt("Hostname [corgos]: ");
            if !hn.is_empty() {
                hostname = hn;
            }
            chosen
        }
    };

    let mounts = mounted_sources();
    if mounts.iter().any(|m| m == &target_disk) {
        pprintln!("install: refusing to install onto currently mounted disk '{target_disk}'");
        posix::exit(1);
    }

    let (total_sectors, gpt) = match read_disk_gpt(&target_disk) {
        Ok(v) => v,
        Err(msg) => {
            pprintln!("install: {msg}");
            posix::exit(1);
        }
    };

    let plan = match plan_uefi_install(&gpt, esp_part, root_part, MIN_INSTALL_ROOT_BYTES) {
        Ok(p) => p,
        Err(err) => {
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

    if !assume_yes {
        let confirm = read_line_prompt("Proceed with installation? Type YES to continue: ");
        if confirm != "YES" {
            pprintln!("install: aborted without modifying disk");
            posix::exit(1);
        }
    }

    let fd = posix::open(&target_disk, O_RDWR, 0);
    if fd < 0 {
        pprintln!("install: cannot open '{target_disk}' read/write (err={fd})");
        posix::exit(1);
    }

    let now_unix = (sys::clock_realtime_snapshot().unix_sec as u32).max(1_798_000_000);

    // Step 1: If using unallocated space, write the new GPT partition entry without touching existing entries.
    if let RootInstallTarget::CreateInUnallocatedSpace { part_num, bounds } = plan.root {
        pprintln!("[1/4] Updating GPT table (adding partition {part_num} in unallocated space)...");
        let mut part_guid = [0u8; 16];
        let seed = sys::clock_ns() ^ ((now_unix as u64) << 32) ^ 0xC060_2026_1225;
        part_guid[0..8].copy_from_slice(&seed.to_le_bytes());
        part_guid[8..16].copy_from_slice(&seed.rotate_left(29).to_le_bytes());
        part_guid[6] = (part_guid[6] & 0x0F) | 0x40;
        part_guid[8] = (part_guid[8] & 0x3F) | 0x80;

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
        ("/tmp", 0o1777),
        ("/proc", 0o555),
        ("/dev", 0o755),
        ("/mnt", 0o755),
    ] {
        let _ = ext.mkdir_owned(dir, mode, 0, 0);
    }

    let mut files_copied = 0usize;
    let mut bytes_copied = 0u64;
    for top in ["/bin", "/etc", "/usr", "/linux", "/root", "/home", "/var"] {
        if let Err(msg) = copy_tree_to_ext(&mut ext, top, &mut files_copied, &mut bytes_copied, 0) {
            posix::close(fd);
            pprintln!("install: copy failed: {msg}");
            posix::exit(1);
        }
    }

    // Write configured hostname.
    let hn_data = format!("{hostname}\n");
    if ext.stat_path("/etc/hostname").is_ok() {
        let _ = ext.truncate_file("/etc/hostname");
    } else {
        let _ = ext.create_file_owned("/etc/hostname", 0o644, 0, 0);
    }
    let _ = ext.write_file("/etc/hostname", 0, hn_data.as_bytes());
    let _ = ext.chmod("/etc/hostname", 0o644);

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
    if let Err(msg) = install_to_esp(fd, plan.esp_bounds, &arch, default_boot, now_unix) {
        posix::close(fd);
        pprintln!("install: {msg}");
        posix::exit(1);
    }

    posix::close(fd);
    let _ = posix::sync();
    pprintln!("CorgOS UEFI installation complete. Remove the Live media and reboot.");
    posix::exit(0);
}
