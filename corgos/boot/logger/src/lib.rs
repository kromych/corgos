#![no_std]

//! Bootloader logging over UEFI stdout or polling UARTs (COM1/COM2/PL011).
//!
//! UEFI console output stops working after `ExitBootServices`, so serial logging
//! writes directly to a polling UART.

use core::fmt::Write;

use spin::Once;
use log::LevelFilter;
use poll_uart::BaudDivisor;
use poll_uart::ComPort;
use poll_uart::ComPortIo;
use poll_uart::Pl011;
use uefi::boot;
use uefi::proto::console::text::Output;
use uefi::table;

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
    /// Timeout in seconds for the hardware `WDAT` watchdog (reboots on hang/stall).
    pub watchdog_seconds: Option<usize>,
    /// Deliberately halt after arming `WDAT` to verify hardware watchdog reboot recovery.
    pub test_hang: bool,
    /// Deliberately trigger a kernel panic to verify immediate panic reboot recovery.
    pub test_panic: bool,
    /// Reboot on kernel panic instead of halting or invoking QEMU semihosting exit.
    pub panic_reboot: bool,
    /// Enable live daemon resilience and crash-event self-test inside `/init`.
    pub test_resilience: bool,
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

#[allow(dead_code)]
#[derive(Debug)]
pub enum LogOutput {
    Stdout,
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
            Some(LogOutput::Com(_)) | Some(LogOutput::Pl(_))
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
                if table::system_table_raw().is_some() {
                    // Boot services are still active.
                    let stdout =
                        boot::get_handle_for_protocol::<Output>().expect("can get stdout handle");
                    let mut stdout =
                        boot::open_protocol_exclusive::<Output>(stdout).expect("can open stdout");
                    self.write(&mut *stdout, record);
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
    Pl011(u64),
}

static BOOT_LOGGER: Once<BootLogger> = Once::new();

pub fn setup_logger(config: &BootLoaderConfig) {
    let stdout_logger = || {
        let stdout = boot::get_handle_for_protocol::<Output>().expect("can get stdout handle");
        let mut stdout = boot::open_protocol_exclusive::<Output>(stdout).expect("can open stdout");
        stdout.clear().ok();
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
        };

        BootLogger {
            output,
            log_source_path: config.log_source_path,
        }
    });

    log::set_logger(logger).unwrap();
    log::set_max_level(config.log_level);
}

/// Re-initialize polling 16550A COM1/COM2 hardware registers after `ExitBootServices`
/// in case firmware serial drivers reset the UART divisor or control lines during teardown.
pub fn reinit_serial_after_ebs(config: &BootLoaderConfig) {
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
