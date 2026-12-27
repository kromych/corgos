//! Opt-in RAM USB media. Select one directory for all files, once per boot.
//! Without an explicit one-shot request, a missing console or a timeout selects A.

use super::{parse_config, BootLoaderConfig};
use core::time::Duration;
use uefi::proto::console::text::Key;
use uefi::proto::media::file::{Directory, File, FileAttribute, FileMode};
use uefi::{boot, cstr16, runtime, CStr16, Status};

use super::loader::{read_esp_file, EspFile};
use corgos_abi::crash::{crc32_finalize, crc32_update};

pub struct Payload {
    pub kernel: EspFile,
    pub initrd: EspFile,
}

struct Slot {
    dir: Directory,
    config: BootLoaderConfig,
    checksum: u32,
    ini_crc: u32,
}

impl Slot {
    fn open(root: &mut Directory, path: &CStr16) -> Option<Self> {
        let mut dir = root
            .open(path, FileMode::Read, FileAttribute::empty())
            .ok()?
            .into_directory()?;
        let file = dir
            .open(cstr16!("live.ini"), FileMode::Read, FileAttribute::empty())
            .ok()?;
        let mut buf = [0; 4097];
        let raw = super::read_ini(file.into_regular_file()?, &mut buf)?;
        let (crc, rest) = raw.strip_prefix(b"crc32 = ")?.split_at_checked(8)?;
        let checksum = u32::from_str_radix(core::str::from_utf8(crc).ok()?, 16).ok()?;
        let ini = rest.strip_prefix(b"\n")?;
        let config = parse_config(ini)?;
        if config.root_part_guid != [0; 16]
            || config.collect_boot_log
            || config.revision_str().is_empty()
        {
            return None;
        }
        Some(Self {
            dir,
            config,
            checksum,
            ini_crc: crc32_update(!0, ini),
        })
    }

    // Check the exact bytes that will boot. CRC catches torn copies and mixed
    // files. Authentication of a removable image is outside this check.
    fn load(mut self) -> Option<(BootLoaderConfig, Payload)> {
        let kernel = read_esp_file(&mut self.dir, &[cstr16!("corgos")])?;
        let initrd = read_esp_file(&mut self.dir, &[cstr16!("initrd.tar.gz")])?;
        let crc = crc32_update(self.ini_crc, kernel.bytes());
        if crc32_finalize(crc32_update(crc, initrd.bytes())) != self.checksum
            || !kernel.bytes().starts_with(b"\x7fELF")
            || !initrd.bytes().starts_with(&[0x1f, 0x8b, 8])
        {
            return None;
        }
        Some((self.config, Payload { kernel, initrd }))
    }
}

// Consume the CorgOS-specific request before opening either slot. Even a
// failed trial, a changed image or a missing slot must not arm another boot.
// Automatic selection requires positive confirmation that deletion persisted.
fn take_trial() -> Option<u32> {
    let name = cstr16!("CorgosLiveTrial");
    let mut buf = [0u8; 4];
    let (data, _) = runtime::get_variable(name, &super::CORGOS_VENDOR, &mut buf).ok()?;
    let token = u32::from_be_bytes(data.try_into().ok()?);
    runtime::delete_variable(name, &super::CORGOS_VENDOR).ok()?;
    match runtime::get_variable(name, &super::CORGOS_VENDOR, &mut buf) {
        Err(e) if e.status() == Status::NOT_FOUND => Some(token),
        _ => None,
    }
}

fn select_b(a: &BootLoaderConfig, b: &BootLoaderConfig) -> bool {
    let Some(st) = uefi::table::system_table_raw() else {
        return false;
    };
    // SAFETY: Boot services are active. Only inspect the two console pointers
    // here, before borrowing either console protocol via the uefi crate.
    let st = unsafe { st.as_ref() };
    if st.stdin.is_null() || st.stdout.is_null() {
        return false;
    }
    if uefi::system::with_stdin(|input| input.reset(false)).is_err() {
        return false;
    }
    let printed = uefi::system::with_stdout(|out| {
        use core::fmt::Write;
        writeln!(
            out,
            "CorgOS Live USB    A {}    B {}",
            a.revision_str(),
            b.revision_str()
        )?;
        writeln!(
            out,
            "Press B to try once, or Enter for A. Default A in 5 seconds."
        )
    });
    if printed.is_err() {
        return false;
    }
    for _ in 0..100 {
        match uefi::system::with_stdin(|input| input.read_key()) {
            Ok(Some(Key::Printable(key))) => match char::from(key) {
                'b' | 'B' => return true,
                'a' | 'A' | '\r' => return false,
                _ => {}
            },
            Err(_) => return false,
            _ => {}
        }
        boot::stall(Duration::from_millis(50));
    }
    false
}

pub fn choose(root: &mut Directory) -> Result<(BootLoaderConfig, Payload), Status> {
    // Cover reads on slow or unresponsive removable storage before the
    // platform watchdog is configured by the normal boot path.
    let _ = boot::set_watchdog_timer(60, 0x10000, None);
    let trial = take_trial();
    let a = Slot::open(root, cstr16!("EFI\\CORGOS\\A")).ok_or(Status::LOAD_ERROR)?;
    if let Some(b) = Slot::open(root, cstr16!("EFI\\CORGOS\\B")) {
        let automatic = trial == Some(b.checksum);
        if automatic || select_b(&a.config, &b.config) {
            if let Some(trial) = b.load() {
                return Ok(trial);
            }
            // Only the interactive path has confirmed a working console.
            if !automatic {
                uefi::system::with_stdout(|out| {
                    use core::fmt::Write;
                    let _ = writeln!(out, "Trial read or checksum failed. Booting A.");
                });
            }
        }
    }
    a.load().ok_or(Status::LOAD_ERROR)
}
