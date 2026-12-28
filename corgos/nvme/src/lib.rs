//! `no_std` NVMe 1.4 protocol definitions, queue descriptors and Identify parsers.
//!
//! Host tests cover descriptor layouts, doorbell strides and PRP lists.
//! The block drivers share GPT validation and LBA translation in `corgos_fs`.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

/// NVMe Controller Register MMIO offsets (BAR0).
pub const REG_CAP: usize = 0x0000;
pub const REG_VS: usize = 0x0008;
pub const REG_INTMS: usize = 0x000C;
pub const REG_INTMC: usize = 0x0010;
pub const REG_CC: usize = 0x0014;
pub const REG_CSTS: usize = 0x001C;
pub const REG_AQA: usize = 0x0024;
pub const REG_ASQ: usize = 0x0028;
pub const REG_ACQ: usize = 0x0030;

/// Controller Configuration (`CC`) bits.
pub const CC_EN: u32 = 1 << 0;
pub const CC_CSS_NVM: u32 = 0 << 4;
pub const CC_MPS_4K: u32 = 0 << 7;
pub const CC_AMS_RR: u32 = 0 << 11;
pub const CC_IOSQES_64B: u32 = 6 << 16; // 2^6 = 64 bytes
pub const CC_IOCQES_16B: u32 = 4 << 20; // 2^4 = 16 bytes
pub const CC_ENABLE_DEFAULT: u32 =
    CC_EN | CC_CSS_NVM | CC_MPS_4K | CC_AMS_RR | CC_IOSQES_64B | CC_IOCQES_16B;

/// Controller Status (`CSTS`) bits.
pub const CSTS_RDY: u32 = 1 << 0;
pub const CSTS_CFS: u32 = 1 << 1;

/// Admin command opcodes.
pub const ADMIN_OP_CREATE_IO_SQ: u8 = 0x01;
pub const ADMIN_OP_GET_LOG_PAGE: u8 = 0x02;
pub const ADMIN_OP_CREATE_IO_CQ: u8 = 0x05;
pub const ADMIN_OP_IDENTIFY: u8 = 0x06;
pub const ADMIN_OP_SET_FEATURES: u8 = 0x09;

/// Half a submission ring per queue. Every command owns a distinct PRP
/// list until the shared completion ring has retired the entire wave.
pub const COMMANDS_PER_SQ: usize = 16;

/// Standard NVMe Log Page identifiers (`Get Log Page`).
pub const LOG_ID_SMART_HEALTH: u8 = 0x02;

/// NVM I/O command opcodes.
pub const NVM_OP_FLUSH: u8 = 0x00;
pub const NVM_OP_WRITE: u8 = 0x01;
pub const NVM_OP_READ: u8 = 0x02;

/// Decode `CAP` register fields (`mqes`, `dstrd`, `to_ms`, `mpsmin`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NvmeCaps {
    /// Maximum Queue Entries Supported (0-based raw + 1).
    pub max_queue_entries: u16,
    /// Doorbell stride exponent (`stride_bytes = 4 << dstrd`).
    pub dstrd: u8,
    /// Timeout in milliseconds (`500ms * to`).
    pub timeout_ms: u32,
    /// Minimum host memory page size exponent (`page_bytes = 4096 << mpsmin`).
    pub mpsmin: u8,
}

impl NvmeCaps {
    pub const fn decode(cap: u64) -> Self {
        let mqes = ((cap & 0xFFFF) as u16).saturating_add(1);
        let to = ((cap >> 24) & 0xFF) as u32;
        let dstrd = ((cap >> 32) & 0xF) as u8;
        let mpsmin = ((cap >> 48) & 0xF) as u8;
        Self {
            max_queue_entries: mqes,
            dstrd,
            timeout_ms: if to == 0 { 5000 } else { to * 500 },
            mpsmin,
        }
    }

    #[inline]
    pub const fn sq_tail_doorbell(&self, qid: u16) -> usize {
        0x1000 + ((2 * (qid as usize)) * (4usize << self.dstrd))
    }

    #[inline]
    pub const fn cq_head_doorbell(&self, qid: u16) -> usize {
        0x1000 + ((2 * (qid as usize) + 1) * (4usize << self.dstrd))
    }

    /// A second submission queue shares CQ1. Its doorbell is the last
    /// register needed, and the CQ must fit all 32 outstanding requests.
    pub const fn supports_second_sq(&self, bar_bytes: usize) -> bool {
        self.max_queue_entries >= 64 && self.sq_tail_doorbell(2) + 4 <= bar_bytes
    }
}

/// 64-byte NVMe Submission Queue Entry (`SQE`).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NvmeSqe {
    pub cdw0: u32,
    pub nsid: u32,
    pub rsvd2: u64,
    pub mptr: u64,
    pub prp1: u64,
    pub prp2: u64,
    pub cdw10: u32,
    pub cdw11: u32,
    pub cdw12: u32,
    pub cdw13: u32,
    pub cdw14: u32,
    pub cdw15: u32,
}

const _CHECK_SQE_SIZE: () = assert!(core::mem::size_of::<NvmeSqe>() == 64);

impl NvmeSqe {
    pub const fn new(opcode: u8, cid: u16, nsid: u32) -> Self {
        Self {
            cdw0: (opcode as u32) | ((cid as u32) << 16),
            nsid,
            rsvd2: 0,
            mptr: 0,
            prp1: 0,
            prp2: 0,
            cdw10: 0,
            cdw11: 0,
            cdw12: 0,
            cdw13: 0,
            cdw14: 0,
            cdw15: 0,
        }
    }

    pub const fn identify_controller(cid: u16, prp1: u64) -> Self {
        let mut s = Self::new(ADMIN_OP_IDENTIFY, cid, 0);
        s.prp1 = prp1;
        s.cdw10 = 1; // CNS = 0x01 (Identify Controller)
        s
    }

    pub const fn identify_namespace(cid: u16, nsid: u32, prp1: u64) -> Self {
        let mut s = Self::new(ADMIN_OP_IDENTIFY, cid, nsid);
        s.prp1 = prp1;
        s.cdw10 = 0; // CNS = 0x00 (Identify Namespace)
        s
    }

    /// Build `Get Log Page` for SMART / Health Information (`LID = 0x02`, 512 bytes = 128 dwords).
    pub const fn get_smart_log(cid: u16, prp1: u64) -> Self {
        let mut s = Self::new(ADMIN_OP_GET_LOG_PAGE, cid, 0xFFFF_FFFF);
        s.prp1 = prp1;
        // CDW10[7:0] = LID (0x02), CDW10[27:16] = NUMDL (127 => 128 dwords = 512 bytes).
        s.cdw10 = (LOG_ID_SMART_HEALTH as u32) | (127u32 << 16);
        s
    }

    pub const fn create_io_cq(cid: u16, qid: u16, entries: u16, prp1: u64, iv: u16) -> Self {
        let mut s = Self::new(ADMIN_OP_CREATE_IO_CQ, cid, 0);
        s.prp1 = prp1;
        let qsize = entries.saturating_sub(1) as u32;
        s.cdw10 = (qsize << 16) | (qid as u32);
        // Bit 0 = Physically Contiguous (PC), Bit 1 = Interrupts Enabled (IEN).
        s.cdw11 = ((iv as u32) << 16) | 0x03;
        s
    }

    /// Feature 07h uses zero-based counts: request two SQs and one CQ.
    pub const fn request_two_sqs(cid: u16) -> Self {
        let mut s = Self::new(ADMIN_OP_SET_FEATURES, cid, 0);
        s.cdw10 = 7;
        s.cdw11 = 1;
        s
    }

    pub const fn create_io_sq(cid: u16, qid: u16, entries: u16, prp1: u64, cqid: u16) -> Self {
        let mut s = Self::new(ADMIN_OP_CREATE_IO_SQ, cid, 0);
        s.prp1 = prp1;
        let qsize = entries.saturating_sub(1) as u32;
        s.cdw10 = (qsize << 16) | (qid as u32);
        // Bit 0 = Physically Contiguous (PC).
        s.cdw11 = ((cqid as u32) << 16) | 0x01;
        s
    }

    pub const fn nvm_read(
        cid: u16,
        nsid: u32,
        prp1: u64,
        prp2: u64,
        slba: u64,
        block_count: u16,
    ) -> Self {
        let mut s = Self::new(NVM_OP_READ, cid, nsid);
        s.prp1 = prp1;
        s.prp2 = prp2;
        s.cdw10 = slba as u32;
        s.cdw11 = (slba >> 32) as u32;
        s.cdw12 = block_count.saturating_sub(1) as u32;
        s
    }

    pub const fn nvm_write(
        cid: u16,
        nsid: u32,
        prp1: u64,
        prp2: u64,
        slba: u64,
        block_count: u16,
    ) -> Self {
        let mut s = Self::new(NVM_OP_WRITE, cid, nsid);
        s.prp1 = prp1;
        s.prp2 = prp2;
        s.cdw10 = slba as u32;
        s.cdw11 = (slba >> 32) as u32;
        s.cdw12 = block_count.saturating_sub(1) as u32;
        s
    }

    pub const fn nvm_flush(cid: u16, nsid: u32) -> Self {
        Self::new(NVM_OP_FLUSH, cid, nsid)
    }
}

/// 16-byte NVMe Completion Queue Entry (`CQE`).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NvmeCqe {
    pub dw0: u32,
    pub dw1: u32,
    pub sq_head: u16,
    pub sq_id: u16,
    pub cid: u16,
    pub status: u16,
}

const _CHECK_CQE_SIZE: () = assert!(core::mem::size_of::<NvmeCqe>() == 16);

impl NvmeCqe {
    /// Set Features returns the allocated SQ count minus one in DW0[15:0].
    pub const fn granted_second_sq(&self) -> bool {
        // Some controllers return their full available count. We use
        // only the requested two, never the size from the device.
        self.is_ok() && self.dw0 as u16 >= 1 && self.dw0 as u16 != u16::MAX
    }

    /// A shared completion queue can report either SQ out of order. Match
    /// IDs only within their submission queue, even after CID wraparound.
    pub fn retire_io(&self, pending: &mut [u16]) -> bool {
        let (first, second) = pending.split_at_mut(pending.len().min(COMMANDS_PER_SQ));
        match self.sq_id {
            1 => self.retire(1, first),
            2 => self.retire(2, second),
            _ => false,
        }
    }

    /// Retire exactly one of this driver's outstanding, nonzero command IDs.
    /// Completion order is arbitrary within a submission queue.
    pub fn retire(&self, queue: u16, pending: &mut [u16]) -> bool {
        if self.sq_id != queue || self.cid == 0 {
            return false;
        }
        let Some(id) = pending.iter_mut().find(|id| **id == self.cid) else {
            return false;
        };
        *id = 0;
        true
    }

    #[inline]
    pub const fn phase(&self) -> bool {
        (self.status & 1) != 0
    }

    /// Status code & status code type (bits 1..=15 shifted right by 1; `0` = success).
    #[inline]
    pub const fn status_code(&self) -> u16 {
        (self.status >> 1) & 0x7FF
    }

    #[inline]
    pub const fn is_ok(&self) -> bool {
        self.status_code() == 0
    }
}

/// Build PRP1/PRP2 (and optional PRP list page entries) for a physically contiguous DMA buffer
/// starting at `data_pa` (4 KiB-aligned) of length `bytes`.
pub fn build_prp_contig(data_pa: u64, bytes: usize, prp_list_pa: u64, prp_list: &mut [u64]) -> (u64, u64) {
    let pages = bytes.div_ceil(4096).max(1);
    let prp1 = data_pa;
    let prp2 = if pages <= 1 {
        0
    } else if pages == 2 {
        data_pa + 4096
    } else {
        let list_entries = (pages - 1).min(prp_list.len());
        for (i, slot) in prp_list.iter_mut().take(list_entries).enumerate() {
            *slot = data_pa + ((i + 1) as u64) * 4096;
        }
        prp_list_pa
    };
    (prp1, prp2)
}

#[derive(Debug, Clone, Copy)]
pub struct IdentifyControllerInfo {
    pub serial: [u8; 20],
    pub serial_len: usize,
    pub model: [u8; 40],
    pub model_len: usize,
    pub firmware: [u8; 8],
    pub firmware_len: usize,
    pub mdts: u8,
    pub nn: u32,
}

fn trim_ascii_field<const N: usize>(src: &[u8]) -> ([u8; N], usize) {
    let mut out = [0u8; N];
    let n = src.len().min(N);
    out[..n].copy_from_slice(&src[..n]);
    let mut end = n;
    while end > 0 && (out[end - 1] == b' ' || out[end - 1] == 0) {
        end -= 1;
    }
    (out, end)
}

impl IdentifyControllerInfo {
    pub fn parse(buf: &[u8; 4096]) -> Self {
        let (serial, serial_len) = trim_ascii_field::<20>(&buf[4..24]);
        let (model, model_len) = trim_ascii_field::<40>(&buf[24..64]);
        let (firmware, firmware_len) = trim_ascii_field::<8>(&buf[64..72]);
        let mdts = buf[77];
        let nn = u32::from_le_bytes([buf[516], buf[517], buf[518], buf[519]]);
        Self {
            serial,
            serial_len,
            model,
            model_len,
            firmware,
            firmware_len,
            mdts,
            nn,
        }
    }

    pub fn model_str(&self) -> &str {
        core::str::from_utf8(&self.model[..self.model_len]).unwrap_or("nvme")
    }

    pub fn serial_str(&self) -> &str {
        core::str::from_utf8(&self.serial[..self.serial_len]).unwrap_or("")
    }

    pub fn firmware_str(&self) -> &str {
        core::str::from_utf8(&self.firmware[..self.firmware_len]).unwrap_or("")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IdentifyNamespaceInfo {
    pub nsze: u64,
    pub ncap: u64,
    pub lba_size: u32,
}

impl IdentifyNamespaceInfo {
    /// Reject inactive namespaces and formats the driver cannot transfer.
    /// Guessing a sector size would invalidate every subsequent LBA check.
    pub fn parse(buf: &[u8; 4096]) -> Option<Self> {
        let nsze = u64::from_le_bytes([
            buf[0], buf[1], buf[2], buf[3], buf[4], buf[5], buf[6], buf[7],
        ]);
        let ncap = u64::from_le_bytes([
            buf[8], buf[9], buf[10], buf[11], buf[12], buf[13], buf[14], buf[15],
        ]);
        let flbas = (buf[26] & 0x0F) as usize;
        let lbaf_off = 128 + flbas * 4;
        let lbads = buf[lbaf_off + 2];
        if ncap == 0 || ncap > nsze || buf[26] & 0xe0 != 0 || flbas > buf[25] as usize
            || buf[lbaf_off..lbaf_off + 2] != [0, 0] || !(9..=16).contains(&lbads)
        {
            return None;
        }
        Some(Self {
            nsze,
            ncap,
            lba_size: 1u32 << lbads,
        })
    }
}

/// Parsed NVMe 1.4 SMART / Health Information Log Page (`LID = 0x02`, 512 bytes).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SmartHealthLog {
    pub critical_warning: u8,
    pub temperature_kelvin: u16,
    pub avail_spare_pct: u8,
    pub avail_spare_thresh: u8,
    pub percent_used: u8,
    pub data_units_read: u128,
    pub data_units_written: u128,
    pub host_reads: u128,
    pub host_writes: u128,
    pub ctrl_busy_mins: u128,
    pub power_cycles: u128,
    pub power_on_hours: u128,
    pub unsafe_shutdowns: u128,
    pub media_errors: u128,
    pub error_log_entries: u128,
}

fn read_u128_le(buf: &[u8], off: usize) -> u128 {
    let mut raw = [0u8; 16];
    raw.copy_from_slice(&buf[off..off + 16]);
    u128::from_le_bytes(raw)
}

impl SmartHealthLog {
    pub fn parse(buf: &[u8; 512]) -> Self {
        Self {
            critical_warning: buf[0],
            temperature_kelvin: u16::from_le_bytes([buf[1], buf[2]]),
            avail_spare_pct: buf[3],
            avail_spare_thresh: buf[4],
            percent_used: buf[5],
            data_units_read: read_u128_le(buf, 32),
            data_units_written: read_u128_le(buf, 48),
            host_reads: read_u128_le(buf, 64),
            host_writes: read_u128_le(buf, 80),
            ctrl_busy_mins: read_u128_le(buf, 96),
            power_cycles: read_u128_le(buf, 112),
            power_on_hours: read_u128_le(buf, 128),
            unsafe_shutdowns: read_u128_le(buf, 144),
            media_errors: read_u128_le(buf, 160),
            error_log_entries: read_u128_le(buf, 176),
        }
    }

    pub const fn temp_celsius(&self) -> i32 {
        (self.temperature_kelvin as i32) - 273
    }

    /// Convert NVMe 1000-sector (512,000 byte) data units into whole GiB.
    pub const fn data_units_gib(units: u128) -> u64 {
        ((units.saturating_mul(512_000)) >> 30) as u64
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn second_sq_requires_room_and_controller_grant() {
        let caps = NvmeCaps::decode(63);
        assert!(!caps.supports_second_sq(0x1013));
        assert!(caps.supports_second_sq(0x1014));
        assert!(!NvmeCaps::decode(31).supports_second_sq(0x4000));
        assert!(!NvmeCaps::decode((15 << 32) | 63).supports_second_sq(0x4000));
        let request = NvmeSqe::request_two_sqs(21);
        assert_eq!(request.cdw0, (21 << 16) | 9);
        assert_eq!((request.cdw10, request.cdw11), (7, 1));
        for (dw0, status, expected) in [
            (0, 1, false), (1, 1, true), (1, 2, false), (0x003f_003f, 1, true), (0xffff, 1, false),
        ] {
            assert_eq!(NvmeCqe { dw0, status, ..NvmeCqe::default() }.granted_second_sq(), expected);
        }
        let second = NvmeSqe::create_io_sq(5, 2, 32, 0x3000, 1);
        assert_eq!(second.cdw10, (31 << 16) | 2);
        assert_eq!(second.cdw11, (1 << 16) | 1);
    }

    #[test]
    fn interleaved_shared_completions_are_scoped_to_their_submission_queue() {
        let mut pending: [u16; 32] = core::array::from_fn(|i| (i + 1) as u16);
        for i in (0..COMMANDS_PER_SQ).rev() {
            for (sq_id, cid) in [(2, i + 17), (1, i + 1)] {
                let mut cqe = NvmeCqe { sq_id: 3 - sq_id, cid: cid as u16, ..NvmeCqe::default() };
                assert!(!cqe.retire_io(&mut pending));
                cqe.sq_id = sq_id;
                assert!(cqe.retire_io(&mut pending));
                assert!(!cqe.retire_io(&mut pending));
            }
        }
        assert_eq!(pending, [0; 32]);
        let mut only = [42];
        for sq_id in [0, 2, 3] {
            assert!(!NvmeCqe { sq_id, cid: 42, ..NvmeCqe::default() }.retire_io(&mut only));
        }
        assert_eq!(only, [42]);
    }

    #[test]
    fn retire_each_command_once_even_across_cid_wrap() {
        let mut pending = [u16::MAX, 1, 2];
        let mut cqe = NvmeCqe { sq_id: 1, cid: 1, ..NvmeCqe::default() };
        assert!(!cqe.retire(0, &mut pending));
        assert!(cqe.retire(1, &mut pending));
        assert!(!cqe.retire(1, &mut pending));
        for cid in [0, 3] {
            cqe.cid = cid;
            assert!(!cqe.retire(1, &mut pending));
        }
        assert_eq!(pending, [u16::MAX, 0, 2]);
        for cid in [2, u16::MAX] {
            cqe.cid = cid;
            assert!(cqe.retire(1, &mut pending));
        }
        assert_eq!(pending, [0; 3]);
    }

    #[test]
    fn test_caps_doorbell_stride_and_sqe_encoding() {
        let caps = NvmeCaps::decode(0x0000_0001_1400_03FF); // dstrd=1 (8B stride), to=20 (10s), mqes=1024
        assert_eq!(caps.max_queue_entries, 1024);
        assert_eq!(caps.dstrd, 1);
        assert_eq!(caps.timeout_ms, 10_000);
        assert_eq!(caps.sq_tail_doorbell(0), 0x1000);
        assert_eq!(caps.cq_head_doorbell(0), 0x1008);
        assert_eq!(caps.sq_tail_doorbell(1), 0x1010);
        assert_eq!(caps.cq_head_doorbell(1), 0x1018);

        let sqe = NvmeSqe::nvm_read(7, 1, 0x2000_0000, 0x2000_1000, 0x1_0000_0005, 16);
        assert_eq!(sqe.cdw0, (NVM_OP_READ as u32) | (7u32 << 16));
        assert_eq!(sqe.nsid, 1);
        assert_eq!(sqe.cdw10, 5);
        assert_eq!(sqe.cdw11, 1);
        assert_eq!(sqe.cdw12, 15);
    }

    #[test]
    fn test_prp_contig_builder() {
        let mut list = [0u64; 16];
        assert_eq!(build_prp_contig(0x10_0000, 4096, 0x20_0000, &mut list), (0x10_0000, 0));
        assert_eq!(
            build_prp_contig(0x10_0000, 8192, 0x20_0000, &mut list),
            (0x10_0000, 0x10_1000)
        );
        let (p1, p2) = build_prp_contig(0x10_0000, 16384, 0x20_0000, &mut list);
        assert_eq!(p1, 0x10_0000);
        assert_eq!(p2, 0x20_0000);
        assert_eq!(list[0], 0x10_1000);
        assert_eq!(list[1], 0x10_2000);
        assert_eq!(list[2], 0x10_3000);
    }

    #[test]
    fn test_identify_controller_and_namespace() {
        let mut ctrl = [b' '; 4096];
        ctrl[4..12].copy_from_slice(b"WD123456");
        ctrl[24..38].copy_from_slice(b"PC SN730 NVMe ");
        ctrl[64..70].copy_from_slice(b"111700");
        ctrl[77] = 5;
        ctrl[516..520].copy_from_slice(&1u32.to_le_bytes());
        let ci = IdentifyControllerInfo::parse(&ctrl);
        assert_eq!(ci.serial_str(), "WD123456");
        assert_eq!(ci.model_str(), "PC SN730 NVMe");
        assert_eq!(ci.firmware_str(), "111700");
        assert_eq!(ci.nn, 1);

        let mut ns = [0u8; 4096];
        ns[0..8].copy_from_slice(&1_000_000u64.to_le_bytes());
        ns[8..16].copy_from_slice(&1_000_000u64.to_le_bytes());
        ns[26] = 0;
        ns[128 + 2] = 9; // 2^9 = 512B LBA
        let ni = IdentifyNamespaceInfo::parse(&ns).unwrap();
        assert_eq!(ni.nsze, 1_000_000);
        assert_eq!(ni.lba_size, 512);
        ns[130] = 12;
        assert_eq!(IdentifyNamespaceInfo::parse(&ns).unwrap().lba_size, 4096);
        ns[130] = 0;
        assert!(IdentifyNamespaceInfo::parse(&ns).is_none());
        ns[130] = 9;
        ns[128] = 8;
        assert!(IdentifyNamespaceInfo::parse(&ns).is_none());
        ns[128] = 0;
        ns[8..16].fill(0);
        assert!(IdentifyNamespaceInfo::parse(&ns).is_none());
    }

    #[test]
    fn test_smart_health_log_and_flush_sqe() {
        let sqe = NvmeSqe::get_smart_log(9, 0x30_0000);
        assert_eq!(sqe.cdw0, (ADMIN_OP_GET_LOG_PAGE as u32) | (9u32 << 16));
        assert_eq!(sqe.nsid, 0xFFFF_FFFF);
        assert_eq!(sqe.cdw10, (LOG_ID_SMART_HEALTH as u32) | (127u32 << 16));

        let fl = NvmeSqe::nvm_flush(12, 1);
        assert_eq!(fl.cdw0, (NVM_OP_FLUSH as u32) | (12u32 << 16));
        assert_eq!(fl.nsid, 1);

        let mut raw = [0u8; 512];
        raw[0] = 0;
        raw[1..3].copy_from_slice(&311u16.to_le_bytes()); // 38 C
        raw[3] = 100;
        raw[4] = 10;
        raw[5] = 4;
        raw[32..48].copy_from_slice(&2_097_152u128.to_le_bytes()); // 1000 GiB read
        raw[48..64].copy_from_slice(&1_048_576u128.to_le_bytes()); // 500 GiB written
        raw[112..128].copy_from_slice(&42u128.to_le_bytes());
        raw[128..144].copy_from_slice(&1234u128.to_le_bytes());
        raw[144..160].copy_from_slice(&3u128.to_le_bytes());
        let smart = SmartHealthLog::parse(&raw);
        assert_eq!(smart.temp_celsius(), 38);
        assert_eq!(smart.avail_spare_pct, 100);
        assert_eq!(smart.percent_used, 4);
        assert_eq!(SmartHealthLog::data_units_gib(smart.data_units_read), 1000);
        assert_eq!(SmartHealthLog::data_units_gib(smart.data_units_written), 500);
        assert_eq!(smart.power_cycles, 42);
        assert_eq!(smart.power_on_hours, 1234);
        assert_eq!(smart.unsafe_shutdowns, 3);
        assert_eq!(smart.media_errors, 0);
    }
}
