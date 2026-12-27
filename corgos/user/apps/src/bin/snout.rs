//! Inspect USB video modes, preview, save a private still or share video.
#![no_std]
#![no_main]

extern crate alloc;

#[path = "snout/lan.rs"]
mod lan;
#[path = "snout/photo.rs"]
mod photo;
#[path = "snout/preview.rs"]
mod preview;
#[path = "snout/report.rs"]
mod report;

use alloc::vec;
use corgos_abi::posix::{
    BLK_PROC_MAX_BYTES, EACCES, EBUSY, EEXIST, EINVAL, ENODEV, ENOENT, ENOSPC, EOPNOTSUPP, EPERM,
    ETIMEDOUT, O_CREAT, O_EXCL, O_RDONLY, O_WRONLY, S_IFDIR, S_IFMT, S_IFREG,
};
use corgos_apps::terminal::write_frame;
use libcorgo::sys;
use libposix::{self as posix, pprintln};
use photo::{Format, Photo};

fn list() -> i32 {
    // One full IPC window keeps a hotplug event from mixing two snapshots.
    let mut buf = vec![0u8; BLK_PROC_MAX_BYTES];
    let fd = posix::open("/proc/cameras", O_RDONLY, 0);
    if fd < 0 {
        if fd == -ENOENT {
            pprintln!("snout: USB camera inventory unavailable");
        } else {
            pprintln!("snout: cannot open /proc/cameras (err={fd})");
        }
        return 1;
    }
    let n = posix::read(fd, &mut buf);
    posix::close(fd);
    if n < 0 {
        pprintln!("snout: cannot read /proc/cameras (err={n})");
        return 1;
    }
    let Some((text, complete)) = report::render(&buf[..n as usize]) else {
        pprintln!("snout: invalid or truncated /proc/cameras report");
        return 1;
    };
    if write_frame(text.as_bytes()) && complete {
        0
    } else {
        1
    }
}

const EXISTS: &str = "output already exists, choose a new file";

fn check_destination(path: &str) -> Result<(), &'static str> {
    let prefix = if path.starts_with('/') {
        0
    } else {
        posix::getcwd().len() + 1
    };
    if path.is_empty()
        || path.ends_with('/')
        || path.chars().any(char::is_control)
        || prefix + path.len() > 4095
    {
        return Err("invalid file name or path too long");
    }
    match posix::lstat(path) {
        Ok(_) => return Err(EXISTS),
        Err(e) if e == -ENOENT => {}
        Err(_) => return Err("cannot check output path"),
    }
    let dir = path.rfind('/').map_or(".", |end| &path[..=end]);
    let parent = posix::stat(dir).map_err(|_| "cannot check output directory")?;
    if parent.st_mode & S_IFMT != S_IFDIR
        || parent.st_uid != 0 && parent.st_uid != posix::geteuid()
        || parent.st_mode & 0o022 != 0 && parent.st_mode & 0o1000 == 0
    {
        return Err("choose a directory protected from other writers");
    }
    Ok(())
}

fn save(path: &str, mut data: &[u8]) -> Result<(), &'static str> {
    // Check with O_EXCL even though we rejected existing paths before capture.
    let fd = posix::open(path, O_WRONLY | O_CREAT | O_EXCL, 0o600);
    if fd < 0 {
        return Err(if fd == -EEXIST {
            EXISTS
        } else {
            "cannot create output file"
        });
    }
    let initial = posix::lstat(path).ok().filter(|st| {
        st.st_mode == S_IFREG | 0o600
            && st.st_uid == posix::geteuid()
            && st.st_nlink == 1
            && st.st_size == 0
    });
    let result = (|| {
        initial
            .as_ref()
            .ok_or("cannot verify private output file")?;
        while !data.is_empty() {
            let n = posix::write(fd, data);
            if n <= 0 || n as usize > data.len() {
                return Err("write failed");
            }
            data = &data[n as usize..];
        }
        if posix::fsync(fd) < 0 {
            return Err("cannot flush output");
        }
        Ok(())
    })();
    let closed = posix::close(fd);
    let result = result.and(if closed < 0 {
        Err("cannot close output")
    } else {
        Ok(())
    });
    if result.is_err() {
        if let (Some(created), Ok(now)) = (initial, posix::lstat(path)) {
            if created.st_dev == now.st_dev && created.st_ino == now.st_ino {
                let _ = posix::unlink(path);
            }
        }
    }
    result
}

fn capture_error(err: i32) -> &'static str {
    match -err {
        EPERM | EACCES => "capture requires the active local console in the foreground",
        ENODEV => "camera not found",
        EINVAL => "select one camera with --camera BUS:SLOT",
        EBUSY => "camera is busy",
        EOPNOTSUPP => "no supported mode for this output format",
        ETIMEDOUT => "timed out waiting for a complete frame",
        ENOSPC => "frame exceeds the capture buffer",
        _ => "camera capture failed",
    }
}

fn capture(camera: (u8, u8), path: Option<&str>, preview: bool) -> Result<(), &'static str> {
    let format = path.map(Format::for_path).transpose()?;
    if let Some(path) = path {
        check_destination(path)?;
    }
    let indicator: &[u8] = if preview {
        b"snout: starting camera preview...\n"
    } else {
        b"snout: requesting one frame...\n"
    };
    if !write_frame(indicator) {
        return Err("cannot show capture indicator");
    }
    let mut photo = Photo::take(camera, format)?;
    if preview {
        match preview::run(camera, &mut photo)? {
            preview::Exit::Save => {}
            preview::Exit::Quit => return Ok(()),
            preview::Exit::Timeout => {
                pprintln!("snout: preview ended after 60 seconds");
                return Ok(());
            }
        }
    }
    let generated;
    let path = match path {
        Some(path) => path,
        None => {
            let ext = photo.format().extension();
            generated = alloc::format!("snout-{}.{ext}", sys::clock_ns() / 1_000_000);
            check_destination(&generated)?;
            &generated
        }
    };
    let written = photo.write(path)?;
    let (width, height) = (photo.picture.width, photo.picture.height);
    pprintln!("snout: saved {path} ({width}x{height}, {written} bytes)");
    Ok(())
}

fn usage() {
    pprintln!("Usage: snout [-l | --list]");
    pprintln!("       snout [--camera BUS:SLOT] --capture FILE.jpg|FILE.png");
    pprintln!("       snout [--camera BUS:SLOT] --preview [FILE.jpg|FILE.png]");
    pprintln!("       snout --identity KEYFILE");
    pprintln!("       snout [--camera BUS:SLOT] --answer PORT KEYFILE PEER_PIN");
    pprintln!("       snout [--camera BUS:SLOT] --call IPv4:PORT KEYFILE PEER_PIN");
    pprintln!("       snout --receive PORT KEYFILE PEER_PIN");
    pprintln!("       snout [--camera BUS:SLOT] --send IPv4:PORT KEYFILE PEER_PIN");
    pprintln!("Preview for up to 60 seconds. S saves and exits. Q quits without saving.");
    pprintln!("For two-way video use --answer and --call. Q hangs up.");
    pprintln!("Always verify the other device's SHA-256 fingerprint first.");
}

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(arg0: u64) -> ! {
    let args = posix::read_args(arg0);
    let args = args.get(1..).unwrap_or_default();
    let (camera, operation) = match args {
        [select, id, rest @ ..] if select == "--camera" => {
            let Some(camera) = report::camera_id(id) else {
                pprintln!("snout: expected a numeric BUS:SLOT from snout --list");
                posix::exit(2);
            };
            (camera, rest)
        }
        _ => ((0, 0), args),
    };
    let result = match operation {
        [] if camera == (0, 0) => posix::exit(list()),
        [opt] if camera == (0, 0) && matches!(opt.as_str(), "-l" | "--list") => posix::exit(list()),
        [opt] if matches!(opt.as_str(), "-h" | "--help") => {
            usage();
            posix::exit(0)
        }
        [opt, path] if opt == "--capture" => capture(camera, Some(path), false),
        [opt] if opt == "--preview" => capture(camera, None, true),
        [opt, path] if opt == "--preview" => capture(camera, Some(path), true),
        [opt, path] if opt == "--identity" && camera == (0, 0) => lan::identity(path),
        [opt, port, path, pin] if opt == "--receive" && camera == (0, 0) => {
            lan::run(camera, lan::Mode::Receive, port, path, pin)
        }
        [opt, addr, path, pin] if opt == "--send" => lan::run(camera, lan::Mode::Send, addr, path, pin),
        [opt, addr, path, pin] if opt == "--call" => lan::run(camera, lan::Mode::Call, addr, path, pin),
        [opt, port, path, pin] if opt == "--answer" => lan::run(camera, lan::Mode::Answer, port, path, pin),
        _ => {
            usage();
            posix::exit(2)
        }
    };
    if let Err(message) = result {
        pprintln!("snout: {message}");
        posix::exit(1);
    }
    posix::exit(0)
}
