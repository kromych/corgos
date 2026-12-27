//! Display output manager utility (`/bin/display`).
//!
//! Queries Intel Gen9/Gen9LP hotplug status, EDID/DPCD sinks, and switches scanout
//! between the integrated screen and external HDMI / USB-C DisplayPort Alt Mode outputs.

#![no_std]
#![no_main]

extern crate alloc;

use alloc::string::String;
use corgos_abi::cap::{CAP_GFX_ENDPOINT, CAP_POSIX_ENDPOINT, CAP_SELF_ASPACE};
use corgos_abi::posix::{PosixOp, EPERM};
use corgos_abi::ipc::IpcMsg;
use corgos_abi::vm::VmPerms;
use corgos_gfx::wayland::{
    WL_DISP_AUTO, WL_DISP_EXTERNAL, WL_DISP_INTERNAL, WL_DISP_SET_SCALE, WL_DISP_STATUS_TEXT,
    WL_DISP_TOGGLE, WL_OP_DISPLAY_CTRL,
};
use libcorgo::{heap, sys};
use libposix::{self as posix, pprintln};

fn call_display_ctrl(op: u64, arg1: u64) -> Result<(u64, String), &'static str> {
    let (shm_cap, _) = sys::frame_alloc(1).map_err(|_| "frame_alloc failed")?;
    let va = heap::reserve_va_range(4096);
    if sys::vm_map(
        CAP_SELF_ASPACE,
        shm_cap,
        va,
        VmPerms::READ | VmPerms::WRITE,
        1,
    )
    .is_err()
    {
        let _ = sys::cap_delete(shm_cap);
        return Err("vm_map failed");
    }
    let mut req = IpcMsg {
        tag: WL_OP_DISPLAY_CTRL,
        ..IpcMsg::default()
    };
    req.words[0] = op;
    req.words[1] = arg1;
    req.caps[0] = shm_cap;
    req.cap_count = 1;
    let res = if op == WL_DISP_STATUS_TEXT {
        req.tag = PosixOp::DisplayStatus as u64;
        sys::ipc_call(CAP_POSIX_ENDPOINT, &req)
    } else {
        sys::ipc_call(CAP_GFX_ENDPOINT, &req)
    };
    let mut text = String::new();
    let mut status_code = 0u64;
    if let Ok(rep) = res {
        status_code = rep.words[0];
        let len = (rep.words[1] as usize).min(4096);
        if len > 0 {
            // SAFETY: `va` maps 4096 bytes RW exclusively owned by this process; `gfxd` wrote `len <= 4096`.
            let bytes = unsafe { core::slice::from_raw_parts(va as *const u8, len) };
            text = String::from_utf8_lossy(bytes).into_owned();
        }
    }
    let _ = sys::vm_unmap(CAP_SELF_ASPACE, va, 1);
    let _ = sys::cap_delete(shm_cap);
    match res {
        Ok(_) => Ok((status_code, text)),
        Err(_) => Err("gfxd IPC unavailable"),
    }
}

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(arg0: u64) -> ! {
    let args = posix::read_args(arg0);
    let cmd = args.get(1).map(|s| s.as_str()).unwrap_or("status");
    let (op, arg1) = match cmd {
        "-h" | "--help" => {
            pprintln!("Usage: display [status | auto | external | internal | toggle | scale <1..4|auto>]");
            pprintln!("  status       : show active output, HPD status, and external HDMI/USB-C DP info");
            pprintln!("  auto         : probe HDMI / USB-C DP Alt Mode and auto-switch if connected");
            pprintln!("  external     : switch to connected external monitor and stop integrated panel");
            pprintln!("  internal     : switch back to integrated panel and stop external output");
            pprintln!("  toggle       : alternate between external and integrated output");
            pprintln!("  scale <N|auto> : set desktop scaling factor (1..4, or auto)");
            posix::exit(0);
        }
        "status" => (WL_DISP_STATUS_TEXT, 0),
        "auto" | "probe" => (WL_DISP_AUTO, 0),
        "external" | "ext" => (WL_DISP_EXTERNAL, 0),
        "internal" | "int" => (WL_DISP_INTERNAL, 0),
        "toggle" => (WL_DISP_TOGGLE, 0),
        "scale" => {
            let val = args.get(2).map(|s| s.as_str()).unwrap_or("auto");
            let s = if val == "auto" || val == "0" {
                0
            } else if let Ok(v) = val.parse::<u64>() {
                if (1..=4).contains(&v) {
                    v
                } else {
                    pprintln!("display scale: expected 1..4 or auto");
                    posix::exit(1);
                }
            } else {
                pprintln!("display scale: invalid scale '{val}'");
                posix::exit(1);
            };
            (WL_DISP_SET_SCALE, s)
        }
        other => {
            pprintln!("display: unknown command '{other}' (try: display --help)");
            posix::exit(1);
        }
    };

    if op != WL_DISP_STATUS_TEXT {
        posix::require_console_display("display");
    }
    match call_display_ctrl(op, arg1) {
        Ok((rc, text)) => {
            if !text.is_empty() {
                for line in text.lines() {
                    pprintln!("{line}");
                }
            }
            if rc as i64 == -(EPERM as i64) {
                pprintln!("display: operation not permitted (root required)");
                posix::exit(1);
            }
            if (rc as i64) < 0 {
                posix::exit(1);
            }
            posix::exit(0);
        }
        Err(e) => {
            pprintln!("display: {e}");
            posix::exit(1);
        }
    }
}
