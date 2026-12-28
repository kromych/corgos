//! USB Mass Storage Bulk-Only Transport (BOT 1.0) and SCSI block command engine (`no_std`).
//!
//! Encodes 31-byte Command Block Wrappers (`USBC`), parses 13-byte Command Status Wrappers
//! (`USBS`), and drives standard SPC-4 / SBC-3 commands (`INQUIRY`, `TEST UNIT READY`,
//! `REQUEST SENSE`, `READ CAPACITY (10)`, `READ (10)`, `WRITE (10)`, `SYNCHRONIZE CACHE (10)`)
//! over any [`UsbBulkTransport`] implementation.
//!
//! Limitations: addresses LUN 0 only; uses `READ(10)`/`WRITE(10)` below 2 TiB and
//! automatically upgrades to `READ CAPACITY(16)` / `READ(16)` / `WRITE(16)` for drives
//! exceeding 2 TiB (32-bit LBA). UAS (USB Attached SCSI) streams are not implemented.

#![forbid(unsafe_code)]

use crate::descriptors::{
    ParsedConfig, USB_CLASS_MASS_STORAGE, USB_EP_TYPE_BULK, USB_MSC_PROTO_BOT,
    USB_MSC_SUBCLASS_SCSI,
};
use alloc::string::String;
use corgos_abi::posix::{BlkBatchRun, EINVAL, EIO, ENODEV, ETIMEDOUT};

fn probe_aborted(err: i32) -> bool {
    err == -ENODEV || err == -ETIMEDOUT
}

/// One budget for endpoint setup, spin-up and capacity probing of a single
/// attachment. Keep room for bridges needing 2.5 seconds to become ready.
#[derive(Clone, Copy)]
pub struct MscProbeDeadline(u64);

impl MscProbeDeadline {
    pub fn new(now_ns: u64) -> Self {
        Self(now_ns.saturating_add(4_000_000_000))
    }

    /// A zero timeout would mean an unbounded wait to the kernel.
    pub fn timeout_ms(self, now_ns: u64, limit_ms: u64) -> Result<u64, i32> {
        let remaining = self.0.saturating_sub(now_ns).div_ceil(1_000_000).min(limit_ms);
        if remaining == 0 {
            return Err(-ETIMEDOUT);
        }
        Ok(remaining)
    }
}

pub const CBW_SIGNATURE: u32 = 0x4342_5355; // "USBC" little-endian
pub const CSW_SIGNATURE: u32 = 0x5342_5355; // "USBS" little-endian
pub const CBW_LEN: usize = 31;
pub const CSW_LEN: usize = 13;

pub const CBW_FLAG_OUT: u8 = 0x00;
pub const CBW_FLAG_IN: u8 = 0x80;

pub const CSW_STATUS_PASSED: u8 = 0x00;
pub const CSW_STATUS_FAILED: u8 = 0x01;
pub const CSW_STATUS_PHASE_ERROR: u8 = 0x02;

pub const SCSI_TEST_UNIT_READY: u8 = 0x00;
pub const SCSI_REQUEST_SENS: u8 = 0x03;
pub const SCSI_INQUIRY: u8 = 0x12;
pub const SCSI_READ_CAPACITY_10: u8 = 0x25;
pub const SCSI_READ_10: u8 = 0x28;
pub const SCSI_WRITE_10: u8 = 0x2A;
pub const SCSI_SYNC_CACHE_10: u8 = 0x35;
pub const SCSI_READ_16: u8 = 0x88;
pub const SCSI_WRITE_16: u8 = 0x8A;
pub const SCSI_SERVICE_ACTION_IN_16: u8 = 0x9E;
pub const SAI_READ_CAPACITY_16: u8 = 0x10;

/// Discovered USB Mass Storage BOT interface and endpoint pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UsbMscMatch {
    pub config_val: u8,
    pub iface_num: u8,
    pub alt_setting: u8,
    pub ep_in_addr: u8,
    pub ep_in_dci: u8,
    pub ep_in_mps: u16,
    pub ep_in_burst: u8,
    pub ep_out_addr: u8,
    pub ep_out_dci: u8,
    pub ep_out_mps: u16,
    pub ep_out_burst: u8,
}

/// Locate a USB Mass Storage SCSI Bulk-Only Transport interface inside `cfg`.
pub fn classify_usb_msc(cfg: &ParsedConfig) -> Option<UsbMscMatch> {
    for iface in &cfg.interfaces {
        if iface.class != USB_CLASS_MASS_STORAGE
            || iface.subclass != USB_MSC_SUBCLASS_SCSI
            || iface.protocol != USB_MSC_PROTO_BOT
        {
            continue;
        }
        let ep_in = iface
            .endpoints
            .iter()
            .find(|e| e.transfer_type == USB_EP_TYPE_BULK && e.is_in)?;
        let ep_out = iface
            .endpoints
            .iter()
            .find(|e| e.transfer_type == USB_EP_TYPE_BULK && !e.is_in)?;
        return Some(UsbMscMatch {
            config_val: cfg.config_value,
            iface_num: iface.number,
            alt_setting: iface.alt_setting,
            ep_in_addr: ep_in.addr,
            ep_in_dci: ep_in.xhci_dci(),
            ep_in_mps: ep_in.max_packet_size,
            ep_in_burst: ep_in.max_burst,
            ep_out_addr: ep_out.addr,
            ep_out_dci: ep_out.xhci_dci(),
            ep_out_mps: ep_out.max_packet_size,
            ep_out_burst: ep_out.max_burst,
        });
    }
    None
}

/// 31-byte Bulk-Only Transport Command Block Wrapper (CBW).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cbw {
    pub tag: u32,
    pub data_transfer_len: u32,
    pub flags: u8,
    pub lun: u8,
    pub cb_len: u8,
    pub cb: [u8; 16],
}

impl Cbw {
    pub fn to_bytes(&self) -> [u8; CBW_LEN] {
        let mut out = [0u8; CBW_LEN];
        out[0..4].copy_from_slice(&CBW_SIGNATURE.to_le_bytes());
        out[4..8].copy_from_slice(&self.tag.to_le_bytes());
        out[8..12].copy_from_slice(&self.data_transfer_len.to_le_bytes());
        out[12] = self.flags;
        out[13] = self.lun & 0x0F;
        out[14] = self.cb_len.clamp(1, 16);
        out[15..31].copy_from_slice(&self.cb);
        out
    }

    pub fn from_bytes(raw: &[u8]) -> Option<Self> {
        if raw.len() < CBW_LEN {
            return None;
        }
        if u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]) != CBW_SIGNATURE {
            return None;
        }
        let mut cb = [0u8; 16];
        cb.copy_from_slice(&raw[15..31]);
        Some(Self {
            tag: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            data_transfer_len: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            flags: raw[12],
            lun: raw[13] & 0x0F,
            cb_len: raw[14],
            cb,
        })
    }
}

/// 13-byte Bulk-Only Transport Command Status Wrapper (CSW).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Csw {
    pub tag: u32,
    pub data_residue: u32,
    pub status: u8,
}

impl Csw {
    pub fn to_bytes(&self) -> [u8; CSW_LEN] {
        let mut out = [0u8; CSW_LEN];
        out[0..4].copy_from_slice(&CSW_SIGNATURE.to_le_bytes());
        out[4..8].copy_from_slice(&self.tag.to_le_bytes());
        out[8..12].copy_from_slice(&self.data_residue.to_le_bytes());
        out[12] = self.status;
        out
    }

    pub fn from_bytes(raw: &[u8]) -> Option<Self> {
        if raw.len() < CSW_LEN {
            return None;
        }
        if u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]) != CSW_SIGNATURE {
            return None;
        }
        Some(Self {
            tag: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            data_residue: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            status: raw[12],
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InquiryData {
    pub peripheral_type: u8,
    pub removable: bool,
    pub vendor: String,
    pub product: String,
    pub revision: String,
}

impl InquiryData {
    pub fn parse(raw: &[u8]) -> Option<Self> {
        if raw.len() < 36 {
            return None;
        }
        let trim_ascii = |slice: &[u8]| -> String {
            let s = core::str::from_utf8(slice).unwrap_or("");
            String::from(s.trim_matches(|c: char| c.is_ascii_whitespace() || c == '\0'))
        };
        Some(Self {
            peripheral_type: raw[0] & 0x1F,
            removable: (raw[1] & 0x80) != 0,
            vendor: trim_ascii(&raw[8..16]),
            product: trim_ascii(&raw[16..32]),
            revision: trim_ascii(&raw[32..36]),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SenseData {
    pub sense_key: u8,
    pub asc: u8,
    pub ascq: u8,
}

impl SenseData {
    pub fn parse(raw: &[u8]) -> Option<Self> {
        // SPC fixed sense and descriptor sense put the key and ASC in different bytes.
        // A descriptor response without additional descriptors is only eight bytes long.
        let (key, asc, ascq) = match raw.first()? & 0x7f {
            0x70 | 0x71 if raw.len() >= 14 => (raw[2], raw[12], raw[13]),
            0x72 | 0x73 if raw.len() >= 8 => (raw[1], raw[2], raw[3]),
            _ => return None,
        };
        Some(Self { sense_key: key & 0x0f, asc, ascq })
    }

    /// True for SCSI `NOT READY` (`0x02`) + `MEDIUM NOT PRESENT` (`ASC = 0x3A`), e.g. empty SD card slots.
    #[inline]
    pub const fn is_medium_not_present(&self) -> bool {
        self.sense_key == 0x02 && self.asc == 0x3A
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReadCapacity10 {
    pub block_count: u64,
    pub block_size: u32,
}

impl ReadCapacity10 {
    pub fn parse(raw: &[u8]) -> Option<Self> {
        if raw.len() < 8 {
            return None;
        }
        let last_lba = u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]);
        let block_size = u32::from_be_bytes([raw[4], raw[5], raw[6], raw[7]]);
        if block_size == 0 {
            return None;
        }
        Some(Self {
            block_count: (last_lba as u64) + 1,
            block_size,
        })
    }

    /// Return `true` when `READ CAPACITY (10)` saturated at `0xFFFF_FFFF` (> 2 TiB disk).
    pub fn needs_capacity_16(raw: &[u8]) -> bool {
        raw.len() >= 4 && u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]) == u32::MAX
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReadCapacity16 {
    pub block_count: u64,
    pub block_size: u32,
}

impl ReadCapacity16 {
    pub fn parse(raw: &[u8]) -> Option<Self> {
        if raw.len() < 12 {
            return None;
        }
        let last_lba = u64::from_be_bytes([
            raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
        ]);
        let block_size = u32::from_be_bytes([raw[8], raw[9], raw[10], raw[11]]);
        if block_size == 0 {
            return None;
        }
        Some(Self {
            block_count: last_lba.checked_add(1)?,
            block_size,
        })
    }
}

pub fn build_cdb_inquiry(alloc_len: u8) -> ([u8; 16], u8) {
    let mut cb = [0u8; 16];
    cb[0] = SCSI_INQUIRY;
    cb[4] = alloc_len;
    (cb, 6)
}

pub fn build_cdb_test_unit_ready() -> ([u8; 16], u8) {
    let mut cb = [0u8; 16];
    cb[0] = SCSI_TEST_UNIT_READY;
    (cb, 6)
}

pub fn build_cdb_request_sense(alloc_len: u8) -> ([u8; 16], u8) {
    let mut cb = [0u8; 16];
    cb[0] = SCSI_REQUEST_SENS;
    cb[4] = alloc_len;
    (cb, 6)
}

pub fn build_cdb_read_capacity_10() -> ([u8; 16], u8) {
    let mut cb = [0u8; 16];
    cb[0] = SCSI_READ_CAPACITY_10;
    (cb, 10)
}

pub fn build_cdb_read_capacity_16(alloc_len: u32) -> ([u8; 16], u8) {
    let mut cb = [0u8; 16];
    cb[0] = SCSI_SERVICE_ACTION_IN_16;
    cb[1] = SAI_READ_CAPACITY_16;
    cb[10..14].copy_from_slice(&alloc_len.to_be_bytes());
    (cb, 16)
}

pub fn build_cdb_read_10(lba: u32, block_count: u16) -> ([u8; 16], u8) {
    let mut cb = [0u8; 16];
    cb[0] = SCSI_READ_10;
    cb[2..6].copy_from_slice(&lba.to_be_bytes());
    cb[7..9].copy_from_slice(&block_count.to_be_bytes());
    (cb, 10)
}

pub fn build_cdb_read_16(lba: u64, block_count: u32) -> ([u8; 16], u8) {
    let mut cb = [0u8; 16];
    cb[0] = SCSI_READ_16;
    cb[2..10].copy_from_slice(&lba.to_be_bytes());
    cb[10..14].copy_from_slice(&block_count.to_be_bytes());
    (cb, 16)
}

pub fn build_cdb_write_10(lba: u32, block_count: u16) -> ([u8; 16], u8) {
    let mut cb = [0u8; 16];
    cb[0] = SCSI_WRITE_10;
    cb[2..6].copy_from_slice(&lba.to_be_bytes());
    cb[7..9].copy_from_slice(&block_count.to_be_bytes());
    (cb, 10)
}

pub fn build_cdb_write_16(lba: u64, block_count: u32) -> ([u8; 16], u8) {
    let mut cb = [0u8; 16];
    cb[0] = SCSI_WRITE_16;
    cb[2..10].copy_from_slice(&lba.to_be_bytes());
    cb[10..14].copy_from_slice(&block_count.to_be_bytes());
    (cb, 16)
}

pub fn build_cdb_sync_cache_10() -> ([u8; 16], u8) {
    let mut cb = [0u8; 16];
    cb[0] = SCSI_SYNC_CACHE_10;
    (cb, 10)
}

/// Abstract bulk endpoint pair used by [`UsbScsiDisk`].
pub trait UsbBulkTransport {
    fn bulk_out(&mut self, data: &[u8]) -> Result<usize, i32>;
    fn bulk_in(&mut self, dst: &mut [u8]) -> Result<usize, i32>;
    fn clear_halt(&mut self, _is_in: bool) -> Result<(), i32> {
        Ok(())
    }
    /// Perform USB Mass Storage Bulk-Only Reset (`bmRequestType=0x21, bRequest=0xFF`)
    /// followed by clearing `ENDPOINT_HALT` on both Bulk IN and Bulk OUT pipes.
    fn bot_reset(&mut self) -> Result<(), i32> {
        self.clear_halt(true)?;
        self.clear_halt(false)
    }
    /// Sleep `ms` milliseconds while allowing the host controller to drain IRQs (no busy-wait).
    fn delay_ms(&mut self, _ms: u64) {}

    /// A controller may submit both OUT transfers to the same pipe with one doorbell.
    fn write_cbw_and_data(&mut self, cbw: &[u8; CBW_LEN], src: &[u8]) -> Result<usize, i32> {
        if self.bulk_out(cbw)? != CBW_LEN {
            return Err(-5);
        }
        self.bulk_out(src)
    }

    /// Complete the CBW before arming Data IN, and complete the data phase before
    /// arming the CSW. Independent IN and OUT endpoints need not run in enqueue order.
    fn execute_bot_xfer(
        &mut self,
        cbw: &[u8; CBW_LEN],
        dir_in: bool,
        mut data_in: Option<&mut [u8]>,
        data_out: Option<&[u8]>,
        csw_out: &mut [u8; CSW_LEN],
    ) -> Result<usize, i32> {
        let (expected, transferred) = if let Some(src) = data_out.filter(|d| !dir_in && !d.is_empty()) {
            (src.len(), self.write_cbw_and_data(cbw, src))
        } else {
            if self.bulk_out(cbw)? != CBW_LEN {
                return Err(-5);
            }
            match data_in.as_deref_mut().filter(|d| dir_in && !d.is_empty()) {
                Some(dst) => (dst.len(), self.bulk_in(dst)),
                None => (0, Ok(0)),
            }
        };
        if let Err(e) = transferred {
            // After a timeout or disconnect the transfer may still be owned by the xHC.
            // Never submit a second transfer or attempt stall recovery on that pipe.
            if probe_aborted(e) {
                return Err(e);
            }
            self.clear_halt(dir_in)?;
        }
        // Drain the CSW even on short transfers before sending another CBW.
        let status_len = match self.bulk_in(csw_out) {
            Ok(n) => n,
            Err(e) if probe_aborted(e) => return Err(e),
            Err(_) => {
                self.clear_halt(true)?;
                self.bulk_in(csw_out)?
            }
        };
        if transferred != Ok(expected) {
            // A rejected READ CAPACITY may have no data phase. Keep its failed
            // CSW so the caller can ask for sense instead of resetting the device.
            // A successful short read is legal only for a complete sense record.
            let failed = Csw::from_bytes(csw_out).is_some_and(|csw| csw.status == CSW_STATUS_FAILED);
            let short_sense = cbw[15] == SCSI_REQUEST_SENS && transferred.is_ok_and(|n| {
                data_in.and_then(|d| d.get(..n)).and_then(SenseData::parse).is_some()
            });
            if !failed && !short_sense {
                return Err(-EIO);
            }
        }
        Ok(status_len)
    }
}

/// Stateful USB Mass Storage SCSI disk operating over a [`UsbBulkTransport`].
pub struct UsbScsiDisk<T: UsbBulkTransport> {
    transport: T,
    next_tag: u32,
    lun: u8,
    pub sector_count: u64,
    pub sector_size: u32,
    pub vendor: String,
    pub product: String,
}

impl<T: UsbBulkTransport> UsbScsiDisk<T> {
    pub fn new(transport: T) -> Self {
        Self {
            transport,
            next_tag: 1,
            lun: 0,
            sector_count: 0,
            sector_size: 512,
            vendor: String::new(),
            product: String::new(),
        }
    }

    pub fn transport_mut(&mut self) -> &mut T {
        &mut self.transport
    }

    fn alloc_tag(&mut self) -> u32 {
        let t = self.next_tag;
        self.next_tag = self.next_tag.wrapping_add(1).max(1);
        t
    }

    /// Execute one Bulk-Only Transport command (CBW -> optional Data IN/OUT -> CSW).
    pub fn execute_bot(
        &mut self,
        cb: [u8; 16],
        cb_len: u8,
        dir_in: bool,
        mut data: Option<&mut [u8]>,
        out_data: Option<&[u8]>,
    ) -> Result<Csw, i32> {
        let tag = self.alloc_tag();
        let data_len = if dir_in {
            data.as_ref().map_or(0, |d| d.len()) as u32
        } else {
            out_data.map_or(0, |d| d.len()) as u32
        };
        let cbw = Cbw {
            tag,
            data_transfer_len: data_len,
            flags: if dir_in { CBW_FLAG_IN } else { CBW_FLAG_OUT },
            lun: self.lun,
            cb_len,
            cb,
        };
        let cbw_bytes = cbw.to_bytes();
        let mut csw_buf = [0u8; CSW_LEN];
        let got = self
            .transport
            .execute_bot_xfer(&cbw_bytes, dir_in, data.take(), out_data, &mut csw_buf)?;
        if got < CSW_LEN {
            return Err(-5);
        }
        let csw = Csw::from_bytes(&csw_buf).ok_or(-5)?;
        if csw.tag != tag || csw.status > CSW_STATUS_FAILED {
            return Err(-5);
        }
        Ok(csw)
    }

    pub fn request_sense(&mut self) -> Result<SenseData, i32> {
        let (cb, len) = build_cdb_request_sense(18);
        let mut buf = [0u8; 18];
        let csw = self.execute_bot(cb, len, true, Some(&mut buf), None)?;
        if csw.status != CSW_STATUS_PASSED {
            return Err(-5);
        }
        SenseData::parse(&buf).ok_or(-5)
    }

    /// Return false for an empty reader. Only a device reporting spin-up gets
    /// the long retry window; transport failures must not hold up other disks.
    fn probe_command(&mut self, cmd: ([u8; 16], u8), mut dst: Option<&mut [u8]>) -> Result<bool, i32> {
        let mut no_media = false;
        let mut retries = 2;
        for attempt in 0..30 {
            let result = self.execute_bot(cmd.0, cmd.1, true, dst.as_deref_mut(), None);
            let sense = match result {
                Ok(csw) if csw.status == CSW_STATUS_PASSED && csw.data_residue == 0 => return Ok(true),
                Ok(csw) if csw.status == CSW_STATUS_FAILED => self.request_sense(),
                Ok(_) => return Err(-EIO),
                Err(e) => Err(e),
            };
            let mut reset = false;
            match sense {
                Ok(s) if s.is_medium_not_present() => {
                    if no_media {
                        return Ok(false);
                    }
                    no_media = true;
                }
                // A USB-NVMe bridge can legitimately take 2.5 seconds to spin up.
                Ok(s) if s.sense_key == 2 && s.asc == 4 => no_media = false,
                other => {
                    no_media = false;
                    if let Err(e) = other {
                        if probe_aborted(e) {
                            return Err(e);
                        }
                        reset = true;
                    }
                    if retries == 0 {
                        return Err(-EIO);
                    }
                    retries -= 1;
                }
            }
            if attempt == 29 {
                break;
            }
            if reset {
                self.transport.bot_reset()?;
            }
            self.transport.delay_ms(100);
        }
        Err(-ETIMEDOUT)
    }

    /// Probe LUN 0. Only publish geometry after a successful readiness check
    /// and a complete capacity response for this attachment.
    pub fn init(&mut self) -> Result<(), i32> {
        self.sector_count = 0;
        let mut inq = [0u8; 36];
        if !self.probe_command(build_cdb_inquiry(36), Some(&mut inq))? {
            return Ok(());
        }
        if let Some(info) = InquiryData::parse(&inq) {
            self.vendor = info.vendor;
            self.product = info.product;
        }
        let mut raw = [0u8; 8];
        if !self.probe_command(build_cdb_test_unit_ready(), None)?
            || !self.probe_command(build_cdb_read_capacity_10(), Some(&mut raw))?
        {
            return Ok(());
        }
        if ReadCapacity10::needs_capacity_16(&raw) {
            let mut raw = [0u8; 32];
            if !self.probe_command(build_cdb_read_capacity_16(32), Some(&mut raw))? {
                return Ok(());
            }
            let cap = ReadCapacity16::parse(&raw).ok_or(-EIO)?;
            self.sector_count = cap.block_count;
            self.sector_size = cap.block_size;
        } else {
            let cap = ReadCapacity10::parse(&raw).ok_or(-EIO)?;
            self.sector_count = cap.block_count;
            self.sector_size = cap.block_size;
        }
        Ok(())
    }

    fn transfer_len(&self, lba: u64, count: u32) -> Result<usize, i32> {
        if count == 0 || count > u32::from(u16::MAX)
            || u64::from(count) > self.sector_count.saturating_sub(lba)
        {
            return Err(-EINVAL);
        }
        // The BOT transfer length is a 32-bit byte count.
        count.checked_mul(self.sector_size).filter(|&n| n > 0).map(|n| n as usize).ok_or(-EINVAL)
    }

    /// Validate the entire packed batch before submitting the first command.
    pub fn write_runs(&mut self, runs: &[BlkBatchRun], payload: &[u8]) -> Result<(), i32> {
        let mut offset = 0;
        let mut next_lba = 0;
        for run in runs {
            let len = self.transfer_len(run.rel_lba, run.sector_count)?;
            if run.rel_lba < next_lba || run.byte_offset as usize != offset || len > payload.len() - offset {
                return Err(-EINVAL);
            }
            offset += len;
            next_lba = run.rel_lba + u64::from(run.sector_count);
        }
        if offset != payload.len() {
            return Err(-EINVAL);
        }
        for run in runs {
            self.write_sectors(run.rel_lba, run.sector_count as u16, &payload[run.byte_offset as usize..])?;
        }
        Ok(())
    }

    pub fn read_sectors(&mut self, lba: u64, count: u16, dst: &mut [u8]) -> Result<usize, i32> {
        let expected = self.transfer_len(lba, u32::from(count))?;
        let dst = dst.get_mut(..expected).ok_or(-EINVAL)?;
        let (cb, cb_len) = if lba + u64::from(count) <= u64::from(u32::MAX) {
            build_cdb_read_10(lba as u32, count)
        } else {
            build_cdb_read_16(lba, count as u32)
        };
        let csw = self.execute_bot(cb, cb_len, true, Some(dst), None)?;
        if csw.status != CSW_STATUS_PASSED {
            let _ = self.request_sense();
            return Err(-5);
        }
        if csw.data_residue != 0 {
            return Err(-5);
        }
        Ok(expected)
    }

    pub fn write_sectors(&mut self, lba: u64, count: u16, src: &[u8]) -> Result<usize, i32> {
        let expected = self.transfer_len(lba, u32::from(count))?;
        let src = src.get(..expected).ok_or(-EINVAL)?;
        let (cb, cb_len) = if lba + u64::from(count) <= u64::from(u32::MAX) {
            build_cdb_write_10(lba as u32, count)
        } else {
            build_cdb_write_16(lba, count as u32)
        };
        let csw = self.execute_bot(cb, cb_len, false, None, Some(src))?;
        if csw.status != CSW_STATUS_PASSED {
            let _ = self.request_sense();
            return Err(-5);
        }
        if csw.data_residue != 0 {
            return Err(-5);
        }
        Ok(expected)
    }

    pub fn sync_cache(&mut self) -> Result<(), i32> {
        let (cb, cb_len) = build_cdb_sync_cache_10();
        let csw = self.execute_bot(cb, cb_len, false, None, None)?;
        if csw.status != CSW_STATUS_PASSED {
            let _ = self.request_sense();
            return Err(-5);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probe_waits_share_one_deadline_and_never_wait_forever() {
        let start = 17_000_000_000;
        let deadline = MscProbeDeadline::new(start);
        assert_eq!(deadline.timeout_ms(start, 1000), Ok(1000));
        assert_eq!(deadline.timeout_ms(start + 3_995_000_000, 1000), Ok(5));
        assert_eq!(deadline.timeout_ms(start + 3_999_999_999, 1000), Ok(1));
        assert_eq!(deadline.timeout_ms(start + 4_000_000_000, 1000), Err(-ETIMEDOUT));
        assert_eq!(deadline.timeout_ms(start, 0), Err(-ETIMEDOUT));
    }

    struct Reader {
        last: Option<Cbw>,
        reject: u8,
        asc: u8,
        fault: Option<i32>,
        attempts: usize,
        delays: u64,
    }

    impl UsbBulkTransport for Reader {
        fn bulk_out(&mut self, src: &[u8]) -> Result<usize, i32> {
            let cbw = Cbw::from_bytes(src).unwrap();
            if cbw.cb[0] == self.reject {
                self.attempts += 1;
            }
            self.last = Some(cbw);
            Ok(src.len())
        }

        fn bulk_in(&mut self, dst: &mut [u8]) -> Result<usize, i32> {
            let cbw = self.last.unwrap();
            let op = cbw.cb[0];
            if op == self.reject {
                if let Some(e) = self.fault {
                    return Err(e);
                }
            }
            if dst.len() == CSW_LEN {
                let csw = Csw {
                    tag: cbw.tag,
                    data_residue: if op == SCSI_REQUEST_SENS { 10 } else { 0 },
                    status: if op == self.reject { CSW_STATUS_FAILED } else { CSW_STATUS_PASSED },
                };
                dst.copy_from_slice(&csw.to_bytes());
                return Ok(CSW_LEN);
            }
            match op {
                SCSI_INQUIRY => Ok(dst.len()),
                SCSI_REQUEST_SENS => {
                    dst[..8].copy_from_slice(&[0x72, 2, self.asc, 0, 0, 0, 0, 0]);
                    Ok(8)
                }
                SCSI_READ_CAPACITY_10 if op == self.reject => Ok(0),
                _ => panic!("unexpected probe after failed command: {op}"),
            }
        }

        fn clear_halt(&mut self, _: bool) -> Result<(), i32> {
            panic!("unexpected stall recovery")
        }

        fn delay_ms(&mut self, ms: u64) {
            self.delays += ms;
        }
    }

    fn reader(reject: u8, asc: u8, fault: Option<i32>) -> UsbScsiDisk<Reader> {
        UsbScsiDisk::new(Reader { last: None, reject, asc, fault, attempts: 0, delays: 0 })
    }

    #[test]
    fn invalid_batch_tail_never_submits_the_first_scsi_write() {
        let mut disk = reader(0, 0, None);
        disk.sector_count = 32;
        let run = |rel_lba, sector_count, byte_offset| BlkBatchRun { rel_lba, sector_count, byte_offset };
        for bad in [
            run(32, 1, 512), run(8, 2, 512), run(8, 1, 0), run(8, 1, 256),
            run(1, 1, 512), run(8, 0, 512), run(8, u32::MAX, 512),
        ] {
            assert_eq!(disk.write_runs(&[run(1, 1, 0), bad], &[0; 1024]), Err(-EINVAL));
        }
        assert_eq!(disk.write_runs(&[run(1, 1, 0)], &[0; 1024]), Err(-EINVAL));
        disk.sector_count = u64::MAX;
        assert_eq!(disk.write_sectors(u64::MAX, 1, &[0; 512]), Err(-EINVAL));
        assert_eq!(disk.read_sectors(u64::MAX - 1, 2, &mut [0; 1024]), Err(-EINVAL));
        assert!(disk.transport.last.is_none());
    }

    #[test]
    fn descriptor_sense_detects_empty_reader_at_readiness_or_capacity() {
        for op in [SCSI_TEST_UNIT_READY, SCSI_READ_CAPACITY_10] {
            let mut disk = reader(op, 0x3a, None);
            disk.sector_count = 8192;
            disk.init().unwrap();
            assert_eq!(disk.sector_count, 0);
            assert_eq!(disk.transport.attempts, 2);
            assert_eq!(disk.transport.delays, 100);
        }
        assert!(SenseData::parse(&[0x72, 2, 0x3a, 0]).is_none());
    }

    #[test]
    fn failed_readiness_never_falls_through_to_capacity() {
        let mut disk = reader(SCSI_TEST_UNIT_READY, 0x04, None);
        assert_eq!(disk.init(), Err(-ETIMEDOUT));
        assert_eq!(disk.transport.attempts, 30);
        assert_eq!(disk.transport.delays, 2900);
        assert_eq!(disk.sector_count, 0);
    }

    #[test]
    fn timeout_or_disconnect_ends_probe_without_pipe_reuse() {
        for op in [SCSI_INQUIRY, SCSI_TEST_UNIT_READY, SCSI_READ_CAPACITY_10] {
            for e in [-ENODEV, -ETIMEDOUT] {
                let mut disk = reader(op, 0, Some(e));
                assert_eq!(disk.init(), Err(e));
                assert_eq!(disk.transport.attempts, 1);
                assert_eq!(disk.transport.delays, 0);
                assert_eq!(disk.sector_count, 0);
            }
        }
    }

    #[test]
    fn scsi_16_capacity_and_cdb_encoding() {
        // 4 TiB drive (last LBA = 0x1_FFFF_FFFF, 512-byte sectors)
        let mut raw10 = [0u8; 8];
        raw10[0..4].copy_from_slice(&u32::MAX.to_be_bytes());
        raw10[4..8].copy_from_slice(&512u32.to_be_bytes());
        assert!(ReadCapacity10::needs_capacity_16(&raw10));

        let mut raw16 = [0u8; 32];
        let last_lba: u64 = 0x1_FFFF_FFFF;
        raw16[0..8].copy_from_slice(&last_lba.to_be_bytes());
        raw16[8..12].copy_from_slice(&512u32.to_be_bytes());
        let cap16 = ReadCapacity16::parse(&raw16).unwrap();
        assert_eq!(cap16.block_count, 0x2_0000_0000);
        assert_eq!(cap16.block_size, 512);

        let (rcb, rlen) = build_cdb_read_16(0x1_2345_6789, 256);
        assert_eq!(rlen, 16);
        assert_eq!(rcb[0], SCSI_READ_16);
        assert_eq!(u64::from_be_bytes(rcb[2..10].try_into().unwrap()), 0x1_2345_6789);
        assert_eq!(u32::from_be_bytes(rcb[10..14].try_into().unwrap()), 256);

        let (wcb, wlen) = build_cdb_write_16(0x1_2345_6789, 128);
        assert_eq!(wlen, 16);
        assert_eq!(wcb[0], SCSI_WRITE_16);
    }

    #[test]
    fn scsi_init_handles_nvme_bridge_spinup_and_bot_reset() {
        struct DelayedNvmeBridge {
            last_cbw: Option<Cbw>,
            inq_faults: u32,
            tur_not_ready: u32,
            resets: u32,
            delays_ms: u64,
        }

        impl UsbBulkTransport for DelayedNvmeBridge {
            fn bulk_out(&mut self, data: &[u8]) -> Result<usize, i32> {
                self.last_cbw = Cbw::from_bytes(data);
                Ok(data.len())
            }

            fn bulk_in(&mut self, dst: &mut [u8]) -> Result<usize, i32> {
                let cbw = self.last_cbw.ok_or(-5)?;
                let op = cbw.cb[0];
                if dst.len() == CSW_LEN {
                    let mut status = CSW_STATUS_PASSED;
                    if op == SCSI_INQUIRY && self.inq_faults > 0 {
                        self.inq_faults -= 1;
                        return Err(-5);
                    }
                    if op == SCSI_TEST_UNIT_READY && self.tur_not_ready > 0 {
                        self.tur_not_ready -= 1;
                        status = CSW_STATUS_FAILED;
                    }
                    let csw = Csw {
                        tag: cbw.tag,
                        data_residue: 0,
                        status,
                    };
                    dst.copy_from_slice(&csw.to_bytes());
                    return Ok(CSW_LEN);
                }
                match op {
                    SCSI_INQUIRY => {
                        dst.fill(0);
                        dst[8..15].copy_from_slice(b"Sabrent");
                        dst[16..27].copy_from_slice(b"Rocket 1TiB");
                        Ok(dst.len())
                    }
                    SCSI_REQUEST_SENS => {
                        dst.fill(0);
                        dst[0] = 0x70;
                        dst[2] = 0x02; // NOT READY
                        dst[12] = 0x04;
                        Ok(dst.len())
                    }
                    SCSI_READ_CAPACITY_10 => {
                        // 1 TiB = 1_953_525_168 sectors (last LBA = 1_953_525_167)
                        dst[0..4].copy_from_slice(&1_953_525_167u32.to_be_bytes());
                        dst[4..8].copy_from_slice(&512u32.to_be_bytes());
                        Ok(8)
                    }
                    _ => Ok(dst.len()),
                }
            }

            fn bot_reset(&mut self) -> Result<(), i32> {
                self.resets += 1;
                Ok(())
            }

            fn delay_ms(&mut self, ms: u64) {
                self.delays_ms += ms;
            }
        }

        let mut disk = UsbScsiDisk::new(DelayedNvmeBridge {
            last_cbw: None,
            inq_faults: 2,
            tur_not_ready: 12,
            resets: 0,
            delays_ms: 0,
        });
        disk.init().expect("RTL9210 delayed spinup must succeed");
        assert_eq!(disk.vendor, "Sabrent");
        assert_eq!(disk.product, "Rocket 1TiB");
        assert_eq!(disk.sector_count, 1_953_525_168);
        assert_eq!(disk.sector_size, 512);
        assert_eq!(disk.transport_mut().resets, 1);
        assert!(disk.transport_mut().delays_ms >= 1300);
    }
}
