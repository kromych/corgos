//! ISO 9660 + Rock Ridge + El Torito archive utility (`/bin/iso`).
//!
//! Subcommands:
//! - `iso ls <image.iso> [path]` — list directory contents of an ISO 9660 image
//! - `iso unpack <image.iso> <dest_dir>` — stream-extract all directories and files
//! - `iso pack [--label VOLID] [--efi efi.img] <src_dir> <out.iso>` — pack a directory tree
//!
//! Limitations: `iso pack` buffers files in RAM before emitting the ISO image, so
//! packing is bounded by available RAM; `iso ls` and `iso unpack` stream directly
//! from disk and support multi-GiB images.

#![no_std]
#![no_main]

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use corgos_abi::posix::{O_CREAT, O_RDONLY, O_TRUNC, O_WRONLY, SEEK_SET, S_IFDIR, S_IFMT};
use corgos_fs::iso9660::{self, Iso9660Builder, IsoSource};
use libposix::{self as posix, pprintln};

struct PosixFileSource {
    fd: i32,
    len: u64,
}

impl IsoSource for PosixFileSource {
    fn byte_len(&self) -> u64 {
        self.len
    }

    fn read_at(&self, offset: u64, dst: &mut [u8]) -> Result<usize, i32> {
        if posix::lseek(self.fd, offset as i64, SEEK_SET) < 0 {
            return Err(-5);
        }
        let mut done = 0usize;
        while done < dst.len() {
            let n = posix::read(self.fd, &mut dst[done..]);
            if n < 0 {
                return Err(n as i32);
            }
            if n == 0 {
                break;
            }
            done += n as usize;
        }
        Ok(done)
    }
}

fn open_iso(path: &str) -> Result<PosixFileSource, i32> {
    let st = posix::stat(path)?;
    let fd = posix::open(path, O_RDONLY, 0);
    if fd < 0 {
        return Err(fd);
    }
    Ok(PosixFileSource {
        fd,
        len: st.st_size.max(0) as u64,
    })
}

fn cmd_ls(iso_path: &str, inner_path: &str) -> i32 {
    let src = match open_iso(iso_path) {
        Ok(s) => s,
        Err(e) => {
            pprintln!("iso: cannot open '{iso_path}' (err={e})");
            return 1;
        }
    };
    let vol = match iso9660::parse_volume(&src) {
        Ok(v) => v,
        Err(e) => {
            posix::close(src.fd);
            pprintln!("iso: invalid ISO 9660 image '{iso_path}' (err={e})");
            return 1;
        }
    };
    pprintln!(
        "Volume: '{}' ({} sectors, El Torito UEFI: {})",
        vol.volume_id,
        vol.volume_sectors,
        if vol.has_el_torito { "yes" } else { "no" }
    );
    let target = match iso9660::resolve_path(&src, &vol, inner_path) {
        Ok(e) => e,
        Err(e) => {
            posix::close(src.fd);
            pprintln!("iso: cannot resolve '{inner_path}' (err={e})");
            return 1;
        }
    };
    if target.is_dir {
        match iso9660::read_dir_entries(&src, target.extent_lba, target.size) {
            Ok(ents) => {
                for e in ents {
                    let kind = if e.is_dir { "d" } else { "-" };
                    let slash = if e.is_dir { "/" } else { "" };
                    pprintln!("{kind} {:>10}  {}{slash}", e.size, e.name);
                }
            }
            Err(e) => {
                posix::close(src.fd);
                pprintln!("iso: read_dir failed (err={e})");
                return 1;
            }
        }
    } else {
        pprintln!("- {:>10}  {}", target.size, target.name);
    }
    posix::close(src.fd);
    0
}

fn unpack_dir(
    src: &PosixFileSource,
    lba: u32,
    size: u32,
    dest_dir: &str,
    buf: &mut [u8],
    files_out: &mut usize,
) -> Result<(), i32> {
    let _ = posix::mkdir(dest_dir, 0o755);
    let ents = iso9660::read_dir_entries(src, lba, size)?;
    for e in ents {
        let out_path = format!("{dest_dir}/{}", e.name);
        if e.is_dir {
            unpack_dir(src, e.extent_lba, e.size, &out_path, buf, files_out)?;
        } else {
            let fd = posix::open(&out_path, O_WRONLY | O_CREAT | O_TRUNC, e.mode & 0o777);
            if fd < 0 {
                return Err(fd);
            }
            let mut off = 0u64;
            while off < e.size as u64 {
                let n = iso9660::read_file_slice(src, &e, off, buf)?;
                if n == 0 {
                    break;
                }
                let w = posix::write(fd, &buf[..n]);
                if w < 0 {
                    posix::close(fd);
                    return Err(w as i32);
                }
                off += n as u64;
            }
            posix::close(fd);
            *files_out += 1;
        }
    }
    Ok(())
}

fn cmd_unpack(iso_path: &str, dest_dir: &str) -> i32 {
    let src = match open_iso(iso_path) {
        Ok(s) => s,
        Err(e) => {
            pprintln!("iso: cannot open '{iso_path}' (err={e})");
            return 1;
        }
    };
    let vol = match iso9660::parse_volume(&src) {
        Ok(v) => v,
        Err(e) => {
            posix::close(src.fd);
            pprintln!("iso: invalid ISO 9660 image '{iso_path}' (err={e})");
            return 1;
        }
    };
    let mut buf = vec![0u8; 65536];
    let mut count = 0usize;
    let res = unpack_dir(&src, vol.root_lba, vol.root_size, dest_dir, &mut buf, &mut count);
    posix::close(src.fd);
    match res {
        Ok(()) => {
            pprintln!("iso: unpacked {count} files from '{}' into '{dest_dir}'", vol.volume_id);
            0
        }
        Err(e) => {
            pprintln!("iso: unpack failed (err={e})");
            1
        }
    }
}

fn read_all_file(path: &str) -> Result<Vec<u8>, i32> {
    let fd = posix::open(path, O_RDONLY, 0);
    if fd < 0 {
        return Err(fd);
    }
    let mut data = Vec::new();
    let mut chunk = vec![0u8; 65536];
    loop {
        let n = posix::read(fd, &mut chunk);
        if n < 0 {
            posix::close(fd);
            return Err(n as i32);
        }
        if n == 0 {
            break;
        }
        data.extend_from_slice(&chunk[..n as usize]);
    }
    posix::close(fd);
    Ok(data)
}

fn walk_pack(builder: &mut Iso9660Builder, host_dir: &str, iso_rel: &str, count: &mut usize) -> Result<(), i32> {
    let ents = posix::getdents(host_dir)?;
    for e in ents {
        let name = core::str::from_utf8(&e.d_name[..e.d_namlen as usize]).unwrap_or("");
        if name.is_empty() || name == "." || name == ".." {
            continue;
        }
        let child_host = format!("{host_dir}/{name}");
        let child_iso = if iso_rel.is_empty() {
            String::from(name)
        } else {
            format!("{iso_rel}/{name}")
        };
        let st = posix::lstat(&child_host)?;
        if (st.st_mode & S_IFMT) == S_IFDIR {
            builder.add_dir(&child_iso, st.st_mode);
            walk_pack(builder, &child_host, &child_iso, count)?;
        } else {
            let data = read_all_file(&child_host)?;
            builder.add_file(&child_iso, st.st_mode, data);
            *count += 1;
        }
    }
    Ok(())
}

fn cmd_pack(args: &[String]) -> i32 {
    let mut label = "CORGOS_ISO";
    let mut efi_path: Option<&str> = None;
    let mut pos: Vec<&str> = Vec::new();
    let mut i = 2;
    while i < args.len() {
        match args[i].as_str() {
            "--label" if i + 1 < args.len() => {
                label = args[i + 1].as_str();
                i += 2;
            }
            "--efi" if i + 1 < args.len() => {
                efi_path = Some(args[i + 1].as_str());
                i += 2;
            }
            s => {
                pos.push(s);
                i += 1;
            }
        }
    }
    if pos.len() < 2 {
        pprintln!("Usage: iso pack [--label VOLID] [--efi efi.img] <src_dir> <out.iso>");
        return 1;
    }
    let src_dir = pos[0];
    let out_iso = pos[1];
    let mut builder = Iso9660Builder::new(label);
    if let Some(ep) = efi_path {
        match read_all_file(ep) {
            Ok(img) => builder.set_efi_boot_image(img),
            Err(e) => {
                pprintln!("iso: cannot read EFI image '{ep}' (err={e})");
                return 1;
            }
        }
    }
    let mut count = 0usize;
    if let Err(e) = walk_pack(&mut builder, src_dir, "", &mut count) {
        pprintln!("iso: failed scanning '{src_dir}' (err={e})");
        return 1;
    }
    let image = builder.build();
    let fd = posix::open(out_iso, O_WRONLY | O_CREAT | O_TRUNC, 0o644);
    if fd < 0 {
        pprintln!("iso: cannot create '{out_iso}' (err={fd})");
        return 1;
    }
    let w = posix::write(fd, &image);
    posix::close(fd);
    if w < 0 || w as usize != image.len() {
        pprintln!("iso: write failed (wrote {w} / {} bytes)", image.len());
        return 1;
    }
    pprintln!("iso: packed {count} files into '{out_iso}' ({} bytes)", image.len());
    0
}

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(arg0: u64) -> ! {
    let args = posix::read_args(arg0);
    let rc = match args.get(1).map(|s| s.as_str()) {
        Some("ls") if args.len() >= 3 => {
            let inner = args.get(3).map_or("/", |s| s.as_str());
            cmd_ls(&args[2], inner)
        }
        Some("unpack") if args.len() >= 4 => cmd_unpack(&args[2], &args[3]),
        Some("pack") => cmd_pack(&args),
        _ => {
            pprintln!("Usage:");
            pprintln!("  iso ls <image.iso> [path]");
            pprintln!("  iso unpack <image.iso> <dest_dir>");
            pprintln!("  iso pack [--label VOLID] [--efi efi.img] <src_dir> <out.iso>");
            1
        }
    };
    posix::exit(rc);
}
