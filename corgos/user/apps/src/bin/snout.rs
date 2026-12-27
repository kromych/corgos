//! Inspect USB video modes or take a single local, private still.
#![no_std]
#![no_main]

extern crate alloc;

#[path = "snout/report.rs"]
mod report;

use alloc::vec;
use corgos_abi::posix::{
    BLK_PROC_MAX_BYTES, EACCES, EBUSY, EEXIST, EINVAL, ENODEV, ENOENT, ENOSPC, EOPNOTSUPP, EPERM,
    ETIMEDOUT, O_CREAT, O_EXCL, O_RDONLY, O_WRONLY, S_IFDIR, S_IFMT, S_IFREG,
};
use corgos_apps::terminal::write_frame;
use corgos_gfx::picture::Picture;
use libposix::{self as posix, pprintln};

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
            return Err("cannot flush photo");
        }
        Ok(())
    })();
    let closed = posix::close(fd);
    let result = result.and(if closed < 0 {
        Err("cannot close photo")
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

fn capture((bus, slot): (u8, u8), path: &str) -> Result<(), &'static str> {
    let yuy2 = match path.rsplit_once('.') {
        Some((_, ext)) if ext.eq_ignore_ascii_case("png") => true,
        Some((_, ext)) if ext.eq_ignore_ascii_case("jpg") || ext.eq_ignore_ascii_case("jpeg") => {
            false
        }
        _ => return Err("choose .jpg for MJPEG or .png for YUY2"),
    };
    check_destination(path)?;
    let mut frame = vec![0u8; BLK_PROC_MAX_BYTES + Picture::CAMERA_JPEG_EXTRA];
    if !write_frame(b"snout: requesting one frame...\n") {
        return Err("cannot show capture indicator");
    }
    let result = (|| {
        let request = if yuy2 {
            posix::camera_capture_yuy2
        } else {
            posix::camera_capture
        };
        let raw = &mut frame[..BLK_PROC_MAX_BYTES];
        let (len, width, height) = request(bus, slot, raw).map_err(capture_error)?;
        let written = if yuy2 {
            let data = raw.get(..len).ok_or("invalid frame length")?;
            let mut picture = Picture::decode_camera_yuy2(data, width, height)?;
            let mut png = corgos_gfx::png::encode_argb_png(&picture.pixels, width, height);
            picture.pixels.fill(0);
            core::hint::black_box(&picture.pixels);
            if png.is_empty() {
                return Err("cannot encode PNG");
            }
            let result = save(path, &png);
            png.fill(0);
            core::hint::black_box(&png);
            result?;
            png.len()
        } else {
            let jpeg = Picture::prepare_camera_jpeg(&mut frame, len, width, height)
                .map_err(|_| "invalid JPEG frame")?;
            save(path, jpeg)?;
            jpeg.len()
        };
        pprintln!("snout: saved {path} ({width}x{height}, {written} bytes)");
        Ok(())
    })();
    frame.fill(0);
    core::hint::black_box(&frame);
    result
}

fn usage() {
    pprintln!("Usage: snout [-l | --list]");
    pprintln!("       snout [--camera BUS:SLOT] --capture FILE.jpg|FILE.png");
}

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(arg0: u64) -> ! {
    let args = posix::read_args(arg0);
    let result = match args.get(1..).unwrap_or_default() {
        [] => posix::exit(list()),
        [opt] if matches!(opt.as_str(), "-l" | "--list") => posix::exit(list()),
        [opt] if matches!(opt.as_str(), "-h" | "--help") => {
            usage();
            posix::exit(0)
        }
        [opt, path] if opt == "--capture" => capture((0, 0), path),
        [select, id, opt, path] if select == "--camera" && opt == "--capture" => {
            let Some(camera) = report::camera_id(id) else {
                pprintln!("snout: expected a numeric BUS:SLOT from snout --list");
                posix::exit(2);
            };
            capture(camera, path)
        }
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
