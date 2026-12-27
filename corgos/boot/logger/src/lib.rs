#![no_std]
#![deny(unsafe_op_in_unsafe_fn)]

//! Bootloader logging over UEFI stdout, scaled GOP framebuffer, or polling UARTs.
//!
//! When `LogDevice::Fb` is configured, clears the firmware splash screen via GOP Blt and
//! direct pixel writes, renders an alpha-blended Blue Merle Cardigan Welsh Corgi watermark,
//! and draws scrolling 1:2 aspect-ratio monospace text across `ExitBootServices` until handoff.

use core::fmt::Write;
use core::sync::atomic::{AtomicBool, Ordering};

use corgos_abi::boot::{LoaderLog, LOADER_LOG_CAP};
use corgos_abi::fbcon::{
    fb_cell_size, fb_scale_for_resolution, pack_fb_pixel, CorgiWatermark, FbTextGrid, FB_BG_RGB,
    FB_FG_RGB, FONT_8X8, MAX_FB_COLS, MAX_FB_ROWS,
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
static GOP_GRID: Mutex<FbTextGrid> = Mutex::new(FbTextGrid::const_empty());

/// Only explicitly public loader records cross into the kernel console.
/// Never tag private diagnostics, addresses, or firmware-provided secrets.
pub const PUBLIC: &str = "corgos::loader_console";

struct Transcript {
    bytes: [u8; LOADER_LOG_CAP],
    len: usize,
}

static TRANSCRIPT: Mutex<Transcript> = Mutex::new(Transcript::new());

impl Transcript {
    const fn new() -> Self {
        Self {
            bytes: [0; LOADER_LOG_CAP],
            len: 0,
        }
    }

    fn push(&mut self, byte: u8) -> core::fmt::Result {
        if self.len == self.bytes.len() {
            // Evict whole lines only. Drop an oversized record, never
            // preserve a fragment as if it were a new loader message.
            let Some(end) = self.bytes.iter().position(|&b| b == b'\n') else {
                self.len = 0;
                return Err(core::fmt::Error);
            };
            self.bytes.copy_within(end + 1.., 0);
            self.len -= end + 1;
        }
        self.bytes[self.len] = byte;
        self.len += 1;
        Ok(())
    }

    fn record(&mut self, record: &log::Record) {
        if record.target() == PUBLIC {
            // log_source_path is local to the original diagnostic output.
            let _ = write_record(self, record, false).and_then(|()| self.push(b'\n'));
        }
    }
}

impl Write for Transcript {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        for b in s.bytes() {
            self.push(if b.is_ascii_graphic() || b == b' ' {
                b
            } else {
                b'?'
            })?;
        }
        Ok(())
    }
}

/// Copy into the preallocated BootInfo extension without a large stack temporary.
pub fn copy_transcript(copy: impl FnOnce(&[u8])) -> LoaderLog {
    let log = TRANSCRIPT.lock();
    copy(&log.bytes[..log.len]);
    LoaderLog::new(log.len)
}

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
    /// Require a single explicit opt-in before touching the experimental 8265 transport.
    pub iwl8265: Option<corgos_abi::boot::Iwl8265Mode>,
    /// Arm one-shot UEFI `BootNext` log archival to `\EFI\CORGOS\boot.log` on the next reset.
    pub collect_boot_log: bool,
    /// Optional automatic reboot timeout in seconds for unattended bare-metal testing.
    pub auto_reboot_seconds: Option<usize>,
    /// Optional UDP netconsole destination IPv4 (big-endian; `0` = disabled).
    pub netconsole_ip: u32,
    /// Optional UDP netconsole destination port (default `6666`).
    pub netconsole_port: u16,
    /// Optional hard cap on online CPUs (`None` = use all firmware-reported CPUs).
    pub max_cpus: Option<usize>,
    /// Optional cap on usable physical RAM handed to the kernel in MiB (`None` = unlimited).
    pub max_mem_mib: Option<usize>,
    pub root_part_guid: [u8; 16],
    /// None shows public boot milestones. True mirrors diagnostics, false keeps the console quiet.
    pub console_log: Option<bool>,
    /// Display rotation (`FB_ROTATE_AUTO`, `0`, `90`, `180`, `270`).
    pub display_rotate: u32,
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
            iwl8265: None,
            collect_boot_log: false,
            auto_reboot_seconds: None,
            netconsole_ip: 0,
            netconsole_port: 6666,
            max_cpus: None,
            max_mem_mib: None,
            root_part_guid: [0; 16],
            console_log: None,
            display_rotate: corgos_abi::boot::FB_ROTATE_AUTO,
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
    wm: CorgiWatermark,
}

impl GopFbWriter {
    fn clear_all(&self) {
        let bg = self.wm.bg_packed;
        let pair = (bg as u64) | ((bg as u64) << 32);
        let pairs = self.width / 2;
        for y in 0..self.height {
            let row_ptr = (self.base as *mut u32).wrapping_add(y * self.stride);
            if y < self.wm.y0 || y >= self.wm.y1 {
                let row64 = row_ptr as *mut u64;
                for i in 0..pairs {
                    // SAFETY: `y < self.height` and `2*i + 1 < self.width <= self.stride` lie
                    // inside the UEFI GOP linear framebuffer.
                    unsafe { core::ptr::write_volatile(row64.add(i), pair) };
                }
                if (self.width & 1) != 0 {
                    // SAFETY: `self.width - 1 < self.stride` lies inside the GOP framebuffer.
                    unsafe { core::ptr::write_volatile(row_ptr.add(self.width - 1), bg) };
                }
            } else {
                for x in 0..self.width {
                    let c = self.wm.bg_pixel(x, y);
                    // SAFETY: `y < self.height` and `x < self.width <= self.stride` lie inside GOP.
                    unsafe { core::ptr::write_volatile(row_ptr.add(x), c) };
                }
            }
        }
    }

    fn draw_glyph(&self, col: usize, row: usize, ch: u8) {
        let idx = if (0x20..=0x7E).contains(&ch) {
            (ch - 0x20) as usize
        } else {
            0
        };
        let x0 = col * self.cell_w;
        let y0 = row * self.cell_h;
        let gw = 8 * self.sx;
        let gh = 8 * self.sy;
        if x0 + gw > self.width || y0 + gh > self.height {
            return;
        }
        let in_wm =
            self.wm.row_intersects(y0, y0 + gh) && (x0 + gw) > self.wm.x0 && x0 < self.wm.x1;
        if idx == 0 && !in_wm {
            let bg = self.wm.bg_packed;
            let pair = (bg as u64) | ((bg as u64) << 32);
            let pairs = gw / 2;
            for py in y0..(y0 + gh) {
                let row_ptr = (self.base as *mut u32).wrapping_add(py * self.stride + x0);
                if (row_ptr as usize & 7) == 0 {
                    let row64 = row_ptr as *mut u64;
                    for i in 0..pairs {
                        // SAFETY: `row_ptr` is 8-byte aligned and `x0 + gw <= width <= stride`, `py < height`.
                        unsafe { core::ptr::write_volatile(row64.add(i), pair) };
                    }
                    if (gw & 1) != 0 {
                        // SAFETY: `x0 + gw - 1 < width <= stride` verified above.
                        unsafe { core::ptr::write_volatile(row_ptr.add(gw - 1), bg) };
                    }
                } else {
                    for ox in 0..gw {
                        // SAFETY: `x0 + ox < width <= stride` and `py < height` verified above.
                        unsafe { core::ptr::write_volatile(row_ptr.add(ox), bg) };
                    }
                }
            }
            return;
        }
        let glyph = FONT_8X8[idx];
        for (gy, &bits) in glyph.iter().enumerate() {
            for dy in 0..self.sy {
                let py = y0 + gy * self.sy + dy;
                let row_ptr = (self.base as *mut u32).wrapping_add(py * self.stride + x0);
                if self.sx == 2 && !in_wm && (row_ptr as usize & 7) == 0 {
                    let row64 = row_ptr as *mut u64;
                    let fg_pair = (self.fg as u64) | ((self.fg as u64) << 32);
                    let bg_pair = (self.wm.bg_packed as u64) | ((self.wm.bg_packed as u64) << 32);
                    for gx in 0..8 {
                        let p = if (bits & (0x80 >> gx)) != 0 {
                            fg_pair
                        } else {
                            bg_pair
                        };
                        // SAFETY: `x0 + 16 <= width <= stride` and `py < height` verified above;
                        // `x0 = col * 18` is even, so `row64.add(gx)` is 8-byte aligned on even strides.
                        unsafe { core::ptr::write_volatile(row64.add(gx), p) };
                    }
                    continue;
                }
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

    fn write_bytes(&self, bytes: &[u8]) {
        if let Some(mut grid) = GOP_GRID.try_lock() {
            grid.write_bytes(bytes, false);
            grid.flush_diff(|c, r, ch, _| self.draw_glyph(c, r, ch));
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
    let cols = (w / cell_w).clamp(1, MAX_FB_COLS);
    let rows = (h / cell_h).clamp(1, MAX_FB_ROWS);
    let (fr, fg, fb_c) = FB_FG_RGB;
    let writer = GopFbWriter {
        base,
        width: w,
        height: h,
        stride,
        fg: pack_fb_pixel(fr, fg, fb_c, is_bgr),
        sx,
        sy,
        cell_w,
        cell_h,
        wm: CorgiWatermark::new(w, h, is_bgr),
    };
    GOP_GRID.lock().reset(cols, rows);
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

fn write_record(output: &mut dyn Write, record: &log::Record, source: bool) -> core::fmt::Result {
    write!(
        output,
        "[{:7}][{}",
        record.level(),
        record.module_path().unwrap_or_default()
    )?;
    if source {
        write!(
            output,
            "{}@{}",
            record.file().unwrap_or_default(),
            record.line().unwrap_or_default()
        )?;
    }
    write!(output, "] {}", record.args())
}

impl BootLogger {
    fn write(&self, output: &mut dyn Write, record: &log::Record) {
        let _ = write_record(output, record, self.log_source_path);
        output.write_str("\r\n").ok();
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
        // A disabled or not-yet-active transport still has an in-memory
        // destination. The configured level has already filtered this record.
        if let Some(mut log) = TRANSCRIPT.try_lock() {
            log.record(record);
        }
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

#[cfg(test)]
mod tests {
    use super::*;
    use log::{Level, Record};

    #[test]
    fn loader_log_without_output_still_respects_level_and_public_target() {
        setup_logger(&BootLoaderConfig {
            log_device: LogDevice::Null,
            log_level: LevelFilter::Warn,
            ..BootLoaderConfig::default()
        });
        log::info!(target: PUBLIC, "below threshold");
        log::error!("private");
        log::warn!(target: PUBLIC, "public warning");
        let expected = b"[WARN   ][boot_logger::tests] public warning\n";
        let log = copy_transcript(|bytes| assert_eq!(bytes, expected));
        assert_eq!(log.byte_len(), expected.len());
    }

    #[test]
    fn loader_log_retains_public_lines_in_order_without_controls_or_source_paths() {
        let mut log = Transcript::new();
        log.record(&Record::builder().args(format_args!("private")).build());
        for (level, text) in [
            (Level::Warn, "warning"),
            (Level::Error, "error"),
            (Level::Info, "next\x1b\r\n"),
        ] {
            log.record(
                &Record::builder()
                    .target(PUBLIC)
                    .module_path(Some("boot_loader"))
                    .file(Some("/private/source.rs"))
                    .level(level)
                    .args(format_args!("{text}"))
                    .build(),
            );
        }
        let bytes = &log.bytes[..log.len];
        assert!(LoaderLog::valid_text(bytes));
        assert_eq!(bytes, b"[WARN   ][boot_loader] warning\n[ERROR  ][boot_loader] error\n[INFO   ][boot_loader] next???\n");
    }

    #[test]
    fn loader_log_evicts_whole_lines_and_recovers_after_an_oversized_record() {
        let mut log = Transcript::new();
        for _ in 0..256 {
            log.record(
                &Record::builder()
                    .target(PUBLIC)
                    .args(format_args!("012345678901234567890123456789"))
                    .build(),
            );
        }
        let line = b"[INFO   ][] 012345678901234567890123456789\n";
        assert_eq!(log.len, LOADER_LOG_CAP / line.len() * line.len());
        assert!(log.bytes[..log.len].chunks(line.len()).all(|b| b == line));

        log.record(
            &Record::builder()
                .target(PUBLIC)
                .args(format_args!("{:9000}", "x"))
                .build(),
        );
        log.record(
            &Record::builder()
                .target(PUBLIC)
                .args(format_args!("handoff"))
                .build(),
        );
        assert_eq!(&log.bytes[..log.len], b"[INFO   ][] handoff\n");
    }
}
