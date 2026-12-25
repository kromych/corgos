#![no_std]
#![deny(unsafe_op_in_unsafe_fn)]

//! Bootloader logging over UEFI stdout, scaled GOP framebuffer, or polling UARTs.
//!
//! When `LogDevice::Fb` is configured, clears the firmware splash screen via GOP Blt and
//! direct pixel writes, renders an alpha-blended Blue Merle Cardigan Welsh Corgi watermark,
//! and draws crisp 1:2 aspect-ratio monospace text across `ExitBootServices` until handoff.

use core::fmt::Write;
use core::sync::atomic::{AtomicBool, Ordering};

use corgos_abi::fbcon::{
    fb_cell_size, fb_scale_for_resolution, pack_fb_pixel, CorgiWatermark, FB_BG_RGB, FB_FG_RGB,
    FONT_8X8,
};
use log::LevelFilter;
use poll_uart::BaudDivisor;
use poll_uart::ComPort;
use poll_uart::ComPortIo;
use poll_uart::Pl011;
use spin::{Mutex, Once};
use uefi::boot::{self, OpenProtocolAttributes, OpenProtocolParams};
use uefi::proto::console::gop::{BltOp, BltPixel, GraphicsOutput, PixelFormat};
use uefi::system;

static BOOT_SERVICES_ACTIVE: AtomicBool = AtomicBool::new(true);
static GOP_FB: Mutex<Option<GopFbWriter>> = Mutex::new(None);

pub const MAX_REVISION_SIZE: usize = 64;

#[derive(Debug, Clone)]
pub struct BootLoaderConfig {
    /// Git revision and some data about the latest change.
    pub revision: [u8; MAX_REVISION_SIZE],
    /// The target device for boot logging.
    pub log_device: LogDevice,
    /// Verbosity for logging.
    pub log_level: LevelFilter,
    /// Log source line and path.
    pub log_source_path: bool,
    /// Wait at the entry point until `x9` or `r9` are set to `0`.
    pub wait_for_start: bool,
    /// Walk the page tables, and dump the page table entries.
    pub walk_page_tables: bool,
    /// Timeout in seconds for the hardware watchdog (reboots on hang/stall).
    pub watchdog_seconds: Option<usize>,
    /// Deliberately halt after arming watchdog to verify hardware watchdog reboot recovery.
    pub test_hang: bool,
    /// Deliberately trigger a kernel panic to verify immediate panic reboot recovery.
    pub test_panic: bool,
    /// Reboot on kernel panic instead of halting or invoking QEMU semihosting exit.
    pub panic_reboot: bool,
    /// Enable live daemon resilience and crash-event self-test inside `/init`.
    pub test_resilience: bool,
    /// Arm one-shot UEFI `BootNext` log archival to `\EFI\CORGOS\boot.log` on the next reset.
    pub collect_boot_log: bool,
    /// Optional automatic reboot timeout in seconds for unattended bare-metal testing.
    pub auto_reboot_seconds: Option<usize>,
    /// Optional UDP netconsole destination IPv4 (big-endian; `0` = disabled).
    pub netconsole_ip: u32,
    /// Optional UDP netconsole destination port (default `6666`).
    pub netconsole_port: u16,
}

impl Default for BootLoaderConfig {
    fn default() -> Self {
        Self {
            revision: [0; MAX_REVISION_SIZE],
            log_device: LogDevice::StdOut,
            log_level: LevelFilter::Trace,
            log_source_path: false,
            wait_for_start: false,
            walk_page_tables: false,
            watchdog_seconds: None,
            test_hang: false,
            test_panic: false,
            panic_reboot: false,
            test_resilience: false,
            collect_boot_log: false,
            auto_reboot_seconds: None,
            netconsole_ip: 0,
            netconsole_port: 6666,
        }
    }
}

impl BootLoaderConfig {
    pub fn revision_str(&self) -> &str {
        let len = self
            .revision
            .iter()
            .position(|&x| x == 0)
            .unwrap_or(self.revision.len());
        core::str::from_utf8(&self.revision[..len]).unwrap_or("<invalid-utf8>")
    }
}

#[derive(Debug)]
pub struct GopFbWriter {
    base: usize,
    width: usize,
    height: usize,
    stride: usize,
    fg: u32,
    sx: usize,
    sy: usize,
    cell_w: usize,
    cell_h: usize,
    cols: usize,
    rows: usize,
    col: usize,
    row: usize,
    dirty_cols: [u16; 128],
    wm: CorgiWatermark,
}

impl GopFbWriter {
    fn clear_pixel_rows(&self, y0: usize, y1: usize, max_px_x: usize) {
        let px_w = max_px_x.min(self.width);
        let y_end = y1.min(self.height);
        if px_w == 0 || y0 >= y_end {
            return;
        }
        let bg = self.wm.bg_packed;
        let pair = (bg as u64) | ((bg as u64) << 32);
        let hits_wm = self.wm.row_intersects(y0, y_end);
        for y in y0..y_end {
            let row_ptr = (self.base as *mut u32).wrapping_add(y * self.stride);
            if !hits_wm || y < self.wm.y0 || y >= self.wm.y1 {
                let pairs = px_w / 2;
                let row64 = row_ptr as *mut u64;
                for i in 0..pairs {
                    // SAFETY: `y < self.height` and `2*i + 1 < self.width <= self.stride` lie
                    // inside the UEFI GOP linear framebuffer.
                    unsafe { core::ptr::write_volatile(row64.add(i), pair) };
                }
                if (px_w & 1) != 0 {
                    // SAFETY: `px_w - 1 < self.width <= self.stride` lies inside the GOP framebuffer.
                    unsafe { core::ptr::write_volatile(row_ptr.add(px_w - 1), bg) };
                }
            } else {
                for x in 0..px_w {
                    let c = self.wm.bg_pixel(x, y);
                    // SAFETY: `y < self.height` and `x < self.width <= self.stride` lie inside GOP.
                    unsafe { core::ptr::write_volatile(row_ptr.add(x), c) };
                }
            }
        }
    }

    fn clear_all(&mut self) {
        self.clear_pixel_rows(0, self.height, self.width);
        self.dirty_cols.fill(0);
        self.col = 0;
        self.row = 0;
    }

    fn draw_glyph(&self, col: usize, row: usize, ch: u8) {
        let idx = if (0x20..=0x7E).contains(&ch) {
            (ch - 0x20) as usize
        } else {
            0
        };
        let glyph = FONT_8X8[idx];
        let x0 = col * self.cell_w;
        let y0 = row * self.cell_h;
        if x0 + 8 * self.sx > self.width || y0 + 8 * self.sy > self.height {
            return;
        }
        let in_wm = self.wm.row_intersects(y0, y0 + 8 * self.sy)
            && (x0 + 8 * self.sx) > self.wm.x0
            && x0 < self.wm.x1;
        for (gy, &bits) in glyph.iter().enumerate() {
            for dy in 0..self.sy {
                let py = y0 + gy * self.sy + dy;
                let row_ptr = (self.base as *mut u32).wrapping_add(py * self.stride + x0);
                for gx in 0..8 {
                    let lit = (bits & (0x80 >> gx)) != 0;
                    for dx in 0..self.sx {
                        let ox = gx * self.sx + dx;
                        let color = if lit {
                            self.fg
                        } else if in_wm {
                            self.wm.bg_pixel(x0 + ox, py)
                        } else {
                            self.wm.bg_packed
                        };
                        // SAFETY: Bounds `x0 + 8*sx <= width <= stride` and `y0 + 8*sy <= height`
                        // were verified above inside the mapped UEFI GOP framebuffer.
                        unsafe { core::ptr::write_volatile(row_ptr.add(ox), color) };
                    }
                }
            }
        }
    }

    fn newline(&mut self) {
        self.col = 0;
        self.row += 1;
        if self.row >= self.rows {
            self.row = 0;
        }
        let d = self.dirty_cols[self.row.min(127)] as usize;
        if d > 0 {
            let y0 = self.row * self.cell_h;
            self.clear_pixel_rows(y0, y0 + self.cell_h, d * self.cell_w);
            self.dirty_cols[self.row.min(127)] = 0;
        }
    }

    fn write_bytes(&mut self, bytes: &[u8]) {
        for &b in bytes {
            match b {
                b'\n' => self.newline(),
                b'\r' => self.col = 0,
                0x20..=0x7E => {
                    if self.col >= self.cols {
                        self.newline();
                    }
                    self.draw_glyph(self.col, self.row, b);
                    self.col += 1;
                    let slot = &mut self.dirty_cols[self.row.min(127)];
                    if (self.col as u16) > *slot {
                        *slot = self.col as u16;
                    }
                }
                _ => {}
            }
        }
    }
}

impl Write for GopFbWriter {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        self.write_bytes(s.as_bytes());
        Ok(())
    }
}

fn try_open_gop_fb() -> Option<GopFbWriter> {
    let handle = boot::get_handle_for_protocol::<GraphicsOutput>().ok()?;
    let agent = boot::image_handle();
    // SAFETY: Non-exclusive `GetProtocol` inspects the active UEFI GOP protocol before `ExitBootServices`.
    let mut gop = unsafe {
        boot::open_protocol::<GraphicsOutput>(
            OpenProtocolParams {
                handle,
                agent,
                controller: None,
            },
            OpenProtocolAttributes::GetProtocol,
        )
    }
    .ok()?;
    let info = gop.current_mode_info();
    let is_bgr = match info.pixel_format() {
        PixelFormat::Bgr => true,
        PixelFormat::Rgb => false,
        _ => return None,
    };
    let (w, h) = info.resolution();
    let stride = info.stride();
    // Clear any firmware BGRT splash logo via GOP hardware Blt before drawing our watermark.
    let (br, bg, bb) = FB_BG_RGB;
    let _ = gop.blt(BltOp::VideoFill {
        color: BltPixel::new(br, bg, bb),
        dest: (0, 0),
        dims: (w, h),
    });
    let mut fb = gop.frame_buffer();
    let base = fb.as_mut_ptr() as usize;
    if base == 0 || w == 0 || h == 0 || stride < w {
        return None;
    }
    let (sx, sy) = fb_scale_for_resolution(w as u32, h as u32);
    let (cell_w, cell_h) = fb_cell_size(sx, sy);
    let cols = (w / cell_w).max(1);
    let rows = (h / cell_h).max(1);
    let (fr, fg, fb_c) = FB_FG_RGB;
    let mut writer = GopFbWriter {
        base,
        width: w,
        height: h,
        stride,
        fg: pack_fb_pixel(fr, fg, fb_c, is_bgr),
        sx,
        sy,
        cell_w,
        cell_h,
        cols,
        rows,
        col: 0,
        row: 0,
        dirty_cols: [0; 128],
        wm: CorgiWatermark::new(w, h, is_bgr),
    };
    writer.clear_all();
    Some(writer)
}

#[allow(dead_code)]
#[derive(Debug)]
pub enum LogOutput {
    Stdout,
    Fb,
    Com(ComPort),
    Pl(Pl011),
}

/// Single-thread logger
#[derive(Debug)]
pub struct BootLogger {
    output: Option<LogOutput>,
    log_source_path: bool,
}

impl BootLogger {
    fn write(&self, output: &mut dyn Write, record: &log::Record) {
        output
            .write_fmt(format_args!(
                "[{:7}][{}",
                record.level(),
                record.module_path().unwrap_or_default(),
            ))
            .ok();
        if self.log_source_path {
            output
                .write_fmt(format_args!(
                    "{}@{}",
                    record.file().unwrap_or_default(),
                    record.line().unwrap_or_default(),
                ))
                .ok();
        }
        output.write_fmt(format_args!("] {}", record.args())).ok();
        if matches!(
            self.output,
            Some(LogOutput::Stdout)
                | Some(LogOutput::Fb)
                | Some(LogOutput::Com(_))
                | Some(LogOutput::Pl(_))
        ) {
            output.write_str("\r\n").ok();
        }
    }
}

// SAFETY: UEFI bootloader execution is strictly single-threaded on the BSP with no concurrent
// threads; `log::set_logger` requires `Send + Sync` on the static `BootLogger`.
unsafe impl Send for BootLogger {}
// SAFETY: Single-threaded UEFI BSP execution guarantees serialized access to `BootLogger`.
unsafe impl Sync for BootLogger {}

impl log::Log for BootLogger {
    fn enabled(&self, _metadata: &log::Metadata) -> bool {
        true
    }

    fn log(&self, record: &log::Record) {
        match &self.output {
            None => {}
            Some(LogOutput::Stdout) => {
                if BOOT_SERVICES_ACTIVE.load(Ordering::Acquire) {
                    system::with_stdout(|stdout| {
                        self.write(stdout, record);
                    });
                }
            }
            Some(LogOutput::Fb) => {
                if let Some(mut guard) = GOP_FB.try_lock() {
                    if let Some(ref mut fb) = *guard {
                        self.write(fb, record);
                    }
                }
            }
            Some(LogOutput::Com(mut serial_port)) => {
                self.write(&mut serial_port, record);
            }
            Some(LogOutput::Pl(mut pl011_dev)) => {
                self.write(&mut pl011_dev, record);
            }
        }
    }

    fn flush(&self) {}
}

#[derive(Debug, Clone)]
pub enum LogDevice {
    Null,
    StdOut,
    Com1,
    Com2,
    Dbc,
    Fb,
    Pl011(u64),
}

static BOOT_LOGGER: Once<BootLogger> = Once::new();

pub fn setup_logger(config: &BootLoaderConfig) {
    let stdout_logger = || {
        system::with_stdout(|stdout| {
            let _ = stdout.clear();
        });
        Some(LogOutput::Stdout)
    };

    let logger = BOOT_LOGGER.call_once(move || {
        let output = match config.log_device {
            LogDevice::StdOut => stdout_logger(),
            LogDevice::Com1 => {
                if cfg!(target_arch = "x86_64") {
                    Some(LogOutput::Com(ComPort::new(
                        ComPortIo::Com1,
                        BaudDivisor::Baud115200,
                    )))
                } else {
                    stdout_logger()
                }
            }
            LogDevice::Com2 => {
                if cfg!(target_arch = "x86_64") {
                    Some(LogOutput::Com(ComPort::new(
                        ComPortIo::Com2,
                        BaudDivisor::Baud115200,
                    )))
                } else {
                    stdout_logger()
                }
            }
            LogDevice::Pl011(base_addr) => {
                if cfg!(target_arch = "aarch64") {
                    Some(LogOutput::Pl(Pl011::new(base_addr)))
                } else {
                    stdout_logger()
                }
            }
            LogDevice::Null | LogDevice::Dbc => None,
            LogDevice::Fb => match try_open_gop_fb() {
                Some(fb) => {
                    *GOP_FB.lock() = Some(fb);
                    Some(LogOutput::Fb)
                }
                None => stdout_logger(),
            },
        };

        BootLogger {
            output,
            log_source_path: config.log_source_path,
        }
    });

    log::set_logger(logger).unwrap();
    log::set_max_level(config.log_level);
}

/// Disable UEFI stdout logging and re-initialize polling 16550A COM1/COM2 registers after
/// `ExitBootServices` in case firmware serial drivers reset the UART during teardown.
pub fn reinit_serial_after_ebs(config: &BootLoaderConfig) {
    BOOT_SERVICES_ACTIVE.store(false, Ordering::Release);
    #[cfg(target_arch = "x86_64")]
    match config.log_device {
        LogDevice::Com1 => {
            let _ = ComPort::new(ComPortIo::Com1, BaudDivisor::Baud115200);
        }
        LogDevice::Com2 => {
            let _ = ComPort::new(ComPortIo::Com2, BaudDivisor::Baud115200);
        }
        _ => {}
    }
    #[cfg(not(target_arch = "x86_64"))]
    let _ = config;
}
