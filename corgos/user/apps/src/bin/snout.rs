//! Inspect USB video modes, preview, save a private still or share video.
#![no_std]
#![no_main]

extern crate alloc;

#[path = "snout/lan.rs"]
mod lan;
#[path = "snout/peer.rs"]
mod peer;
#[path = "snout/photo.rs"]
mod photo;
#[path = "snout/preview.rs"]
mod preview;
#[path = "snout/private.rs"]
mod private;
#[path = "snout/report.rs"]
mod report;
#[path = "snout/rtc.rs"]
mod rtc;
#[path = "snout/screen.rs"]
mod screen;
#[path = "snout/session.rs"]
mod session;
#[path = "snout/speaker.rs"]
mod speaker;
#[path = "snout/voice.rs"]
mod voice;

use alloc::vec;
use corgos_abi::posix::{
    BLK_PROC_MAX_BYTES, EACCES, EBUSY, EINVAL, ENODEV, ENOENT, ENOSPC, EOPNOTSUPP, EPERM,
    ETIMEDOUT, O_RDONLY,
};
use corgos_apps::terminal::write_frame;
use libcorgo::sys;
use libposix::{self as posix, pprintln};
use photo::{Format, Photo, PrivateBytes};
use private::{check_destination, save};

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
    pprintln!("       snout --record [--seconds N] FILE.wav|FILE.mp3  (opens Howl)");
    pprintln!("       snout --identity KEYFILE");
    pprintln!("       snout --voice-answer PORT KEYFILE PEER_PIN");
    pprintln!("       snout --voice-call IPv4:PORT KEYFILE PEER_PIN");
    pprintln!("Direct full-duplex voice starts muted. M requests or releases input. Q hangs up.");
    pprintln!("       snout [--camera BUS:SLOT] --answer PORT KEYFILE PEER_PIN");
    pprintln!("       snout [--camera BUS:SLOT] --call IPv4:PORT KEYFILE PEER_PIN");
    pprintln!("       snout [--camera BUS:SLOT] --lan-call|--lan-answer PEER_IP:PORT");
    pprintln!("LAN flags are UNENCRYPTED and unauthenticated. Same subnet only.");
    pprintln!("       snout --receive PORT KEYFILE PEER_PIN");
    pprintln!("       snout [--camera BUS:SLOT] --send IPv4:PORT KEYFILE PEER_PIN");
    pprintln!("       snout --matrix-calls HOST[:PORT] --token FILE ROOM_ID");
    #[cfg(feature = "matrix-device")]
    {
        pprintln!("       snout --matrix-join-secure HOST[:PORT] --token FILE DIR ROOM_ID");
        pprintln!("       snout --matrix-start-secure|--matrix-wait-secure HOST[:PORT] --token FILE DIR ROOM_ID");
    }
    pprintln!("       snout --matrix-calls --file SYNC_FILE ROOM_ID");
    pprintln!(
        "       snout --matrix-join|--matrix-start|--matrix-wait HOST[:PORT] --token FILE ROOM_ID"
    );
    pprintln!("Matrix video requires the local console. Camera off and mic muted at entry.");
    pprintln!("T toggles a generated chart in either mode when available. Q hangs up.");
    #[cfg(feature = "matrix-device")]
    {
        pprintln!("Verified protected calls only (see matrix --help)");
        pprintln!("C then Y shares MJPEG camera video for up to 60 s. C stops it.");
        pprintln!("M enables full-duplex voice for up to 60 s. Use headphones to avoid echo.");
        pprintln!("Enter seriald's four-digit code. M again mutes and releases the mic.");
    }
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
        [opt, rest @ ..] if opt == "--record" && camera == (0, 0) => {
            let mut args = vec!["howl"];
            args.extend(rest.iter().map(|arg| arg.as_str()));
            posix::execve("/bin/howl", &args);
            Err("cannot start Howl")
        }
        [opt, path] if opt == "--capture" => capture(camera, Some(path), false),
        [opt] if opt == "--preview" => capture(camera, None, true),
        [opt, path] if opt == "--preview" => capture(camera, Some(path), true),
        [opt, path] if opt == "--identity" && camera == (0, 0) => lan::identity(path),
        [opt] if camera == (0, 0) && opt == "--matrix-receive" => session::receive(),
        #[cfg(feature = "matrix-device")]
        [opt, host, token, file, dir, room]
            if camera == (0, 0)
                && token == "--token"
                && matches!(
                    opt.as_str(),
                    "--matrix-join-secure" | "--matrix-wait-secure" | "--matrix-start-secure"
                ) =>
        {
            let action = opt.trim_start_matches("--matrix-");
            posix::execve(
                "/bin/matrix",
                &["matrix", host, "--token", file, action, dir, room],
            );
            Err("cannot start Matrix client")
        }
        [opt, host, token, file, room]
            if camera == (0, 0)
                && token == "--token"
                && matches!(
                    opt.as_str(),
                    "--matrix-join" | "--matrix-start" | "--matrix-wait" | "--matrix-calls"
                ) =>
        {
            let action = opt.trim_start_matches("--matrix-");
            posix::execve(
                "/bin/matrix",
                &["matrix", host, "--token", file, action, room],
            );
            Err("cannot start the Matrix client")
        }
        [opt, flag, file, room]
            if camera == (0, 0) && opt == "--matrix-calls" && flag == "--file" =>
        {
            posix::execve("/bin/matrix", &["matrix", "--file", file, "calls", room]);
            Err("cannot start the Matrix client")
        }
        [opt, addr, path, pin] if camera == (0, 0) && matches!(opt.as_str(), "--voice-call" | "--voice-answer") => {
            voice::start(opt == "--voice-answer", addr, path, pin)
        }
        [opt, port, path, pin] if opt == "--receive" && camera == (0, 0) => {
            lan::run(camera, lan::Mode::Receive, port, path, pin)
        }
        [opt, addr, path, pin] if opt == "--send" => {
            lan::run(camera, lan::Mode::Send, addr, path, pin)
        }
        [opt, addr] if matches!(opt.as_str(), "--lan-call" | "--lan-answer") => {
            lan::unencrypted(camera, opt == "--lan-answer", addr)
        }
        [opt, addr, path, pin] if opt == "--call" => {
            lan::run(camera, lan::Mode::Call, addr, path, pin)
        }
        [opt, port, path, pin] if opt == "--answer" => {
            lan::run(camera, lan::Mode::Answer, port, path, pin)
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
