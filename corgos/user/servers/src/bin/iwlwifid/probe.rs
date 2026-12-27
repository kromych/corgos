//! Host-testable invariants of the one-shot 8265 probe.

use corgos_wifi::iwl7265_fw as fw;
use corgos_wifi::iwl8265_fw::{parse_alive_v3, Alive, FhOperation, FhTransport, FH_CHUNK_BYTES};
#[path = "command.rs"]
pub(super) mod command;

pub(super) const RX_COUNT: usize = 256;
// The probe never reposts a buffer. Leave one eight-entry group for the
// hardware's aligned write pointer, and reject impossible completions.
pub(super) const RX_PUBLISHED: usize = RX_COUNT - 8;

pub(super) fn dma_range(pa: u64, pages: usize) -> bool {
    const LIMIT: u64 = 1 << 36;
    pa != 0 && pa & 4095 == 0 && pa < LIMIT && pages != 0 && pages as u64 <= (LIMIT - pa) / 4096
}

// CSR_HW_REV type bits [15:4]. The 8000 family uses all four low bits
// for the stepping. Preserve them verbatim when programming CSR_HW_IF_CONFIG.
pub(super) fn is_8265(rev: u32) -> bool {
    rev & 0xfff0 == 0x230
}

pub(super) fn radio_config(old: u32, rev: u32, phy: u32) -> u32 {
    let mask = fw::CSR_HW_IF_CONFIG_REG_MSK_MAC_STEP
        | fw::CSR_HW_IF_CONFIG_REG_MSK_MAC_DASH
        | fw::CSR_HW_IF_CONFIG_REG_BIT_MAC_SI
        | fw::CSR_HW_IF_CONFIG_REG_BIT_RADIO_SI
        | fw::CSR_HW_IF_CONFIG_REG_MSK_PHY_TYPE
        | fw::CSR_HW_IF_CONFIG_REG_MSK_PHY_STEP
        | fw::CSR_HW_IF_CONFIG_REG_MSK_PHY_DASH;
    (old & !mask)
        | (rev & 15)
        | ((phy & 3) << 10)
        | (((phy >> 2) & 3) << 14)
        | (((phy >> 4) & 3) << 12)
}

// Intel's iwl_set_hw_address_family_8000/iwl_flip_hw_address. This fallback
// may differ from an NVM override. Don't publish or log the actual address.
pub(super) fn wfmp_address(first: u32, last: u32) -> Option<[u8; 6]> {
    let [a, b, c, d] = first.to_be_bytes();
    let [e, f] = (last as u16).to_be_bytes();
    (a & 1 == 0 && last != u32::MAX && (first != 0 || last as u16 != 0))
        .then_some([a, b, c, d, e, f])
}

pub(super) fn closed_index(closed: u16, consumed: usize) -> Result<usize, &'static str> {
    let index = usize::from(closed & 0xfff);
    if !(consumed..=RX_PUBLISHED).contains(&index) {
        return Err("invalid RX completion");
    }
    Ok(index)
}

/// A completed RBD can contain multiple aligned responses and notifications.
/// Process the entire page even when the first response completes a command.
fn packets(
    mut bytes: &[u8],
    mut handle: impl FnMut(u8, u8, u16, &[u8]) -> Result8265<()>,
) -> Result8265<()> {
    while bytes.len() >= 8 {
        let header = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        if header == fw::FH_RSCSR_FRAME_INVALID || header == 0 {
            break;
        }
        let size = 4 + (header & 0x3fff) as usize;
        let payload = bytes.get(8..size).ok_or("invalid RX packet length")?;
        let (op, group) = (bytes[4], bytes[5]);
        if group == 0 && op == 2 {
            return Err("firmware command error");
        }
        handle(op, group, u16::from_le_bytes([bytes[6], bytes[7]]), payload)?;
        let stride = size.next_multiple_of(fw::FH_RSCSR_FRAME_ALIGN);
        bytes = bytes.get(stride..).unwrap_or_default();
    }
    Ok(())
}

pub(super) fn alive_packet(bytes: &[u8]) -> Result<Option<Alive>, &'static str> {
    let mut alive = None;
    packets(bytes, |op, group, _, payload| {
        if op == fw::MVM_ALIVE && group == 0 {
            if alive.is_some() {
                return Err("duplicate ALIVE");
            }
            alive = Some(parse_alive_v3(payload).map_err(|_| "invalid ALIVE")?);
        }
        Ok(())
    })?;
    Ok(alive)
}

// Intel iwlwifi pcie/trans.c (iwl_pcie_load_cpu_sections_8000) and
// iwl-prph.h. RELEASE_CPU_RESET aliases the 7000-family APMG_PS_CTRL_REG!
const RELEASE_CPU_RESET: u32 = 0x300c;
const FH_UCODE_LOAD_STATUS: u32 = 0x1af0;
pub(super) const SERVICE_CFG: u32 = fw::FH_TCSR_CHNL_TX_CONFIG_BASE + fw::FH_SRVC_CHNL * 0x20;
pub(super) const MS: u64 = 1_000_000;
pub(super) type Result8265<T> = Result<T, &'static str>;

/// During upload only the FH service channel is active. The probe holds
/// MAC_ACCESS_REQ while touching the peripheral and flow handler windows.
pub(super) trait Bus {
    fn read(&self, reg: u32) -> Result8265<u32>;
    fn write(&self, reg: u32, value: u32);
    fn now(&self) -> u64;
    fn sleep(&self, ns: u64);
    fn stage(&self, data: &[u8]) -> u64;

    fn set(&self, reg: u32, bits: u32) -> Result8265<()> {
        self.write(reg, self.read(reg)? | bits);
        Ok(())
    }

    fn poll(&self, reg: u32, mask: u32, want: u32, stage: &'static str) -> Result8265<()> {
        let end = self.now().saturating_add(50 * MS);
        while self.read(reg)? & mask != want {
            if self.now() >= end {
                return Err(stage);
            }
            self.sleep(MS);
        }
        Ok(())
    }

    fn peripheral(&self, addr: u32) -> Result8265<u32> {
        self.write(fw::HBUS_TARG_PRPH_RADDR, (addr & 0x000f_ffff) | (3 << 24));
        self.read(fw::HBUS_TARG_PRPH_RDAT)
    }

    fn write_peripheral(&self, addr: u32, value: u32) {
        self.write(fw::HBUS_TARG_PRPH_WADDR, (addr & 0x000f_ffff) | (3 << 24));
        self.write(fw::HBUS_TARG_PRPH_WDAT, value);
    }

    fn interrupts(&self) -> Result8265<u32> {
        let irq = self.read(fw::CSR_INT)?;
        if irq & (fw::CSR_INT_BIT_HW_ERR | fw::CSR_INT_BIT_SW_ERR) != 0
            || self.read(fw::CSR_FH_INT_STATUS)? & (1 << 31) != 0
        {
            return Err("firmware or DMA fault");
        }
        let gp = self.read(fw::CSR_GP_CNTRL)?;
        if gp & fw::CSR_GP_CNTRL_REG_FLAG_HW_RF_KILL_SW == 0 {
            return Err("hardware RF kill");
        }
        let clock = fw::CSR_GP_CNTRL_REG_FLAG_MAC_CLOCK_READY;
        if gp & (clock | fw::CSR_GP_CNTRL_REG_FLAG_GOING_TO_SLEEP) != clock {
            return Err("MAC clock lost");
        }
        Ok(irq)
    }
}

// Always clear and verify PCI bus mastering, even if a device-specific
// stop failed early. Both results must permit DMA storage to be recycled.
pub(super) fn quiesce(
    bus: &impl Bus,
    rev: u32,
    dma_armed: bool,
    tx_armed: bool,
    disable: impl FnOnce() -> bool,
) -> (Result8265<()>, bool) {
    let stopped = stop(bus, rev, dma_armed, tx_armed);
    (stopped, disable())
}

// A recoverable link error must never mask a failed stop. The caller
// may retry only after both firmware and PCI have relinquished DMA.
pub(super) fn finish<T>(
    result: Result8265<T>,
    stopped: Result8265<()>,
    disabled: bool,
) -> Result8265<T> {
    stopped?;
    if !disabled {
        return Err("unconfirmed PCI DMA disable");
    }
    result
}

fn stop(bus: &impl Bus, rev: u32, dma_armed: bool, tx_armed: bool) -> Result8265<()> {
    if bus.read(fw::CSR_HW_REV)? != rev {
        return Err("hardware changed before stop");
    }
    bus.write(fw::CSR_INT_MASK, 0);
    let gp = bus.read(fw::CSR_GP_CNTRL)?;
    let access =
        fw::CSR_GP_CNTRL_REG_FLAG_MAC_CLOCK_READY | fw::CSR_GP_CNTRL_REG_FLAG_MAC_ACCESS_REQ;
    let stopped = if !dma_armed {
        Ok(())
    } else if gp & (access | fw::CSR_GP_CNTRL_REG_FLAG_GOING_TO_SLEEP) == access {
        bus.write(SERVICE_CFG, 0);
        let tx = if tx_armed { command::stop(bus) } else { Ok(()) };
        bus.write(fw::FH_MEM_RCSR_CHNL0_CONFIG_REG, 0);
        let idle = fw::FH_RSSR_CHNL0_RX_STATUS_CHNL_IDLE;
        tx.and(bus.poll(fw::FH_MEM_RSSR_RX_STATUS_REG, idle, idle, "RX stop timeout"))
    } else {
        Err("MAC access lost before RX stop")
    };
    bus.set(fw::CSR_RESET, fw::CSR_RESET_REG_FLAG_STOP_MASTER)?;
    let disabled = fw::CSR_RESET_REG_FLAG_MASTER_DISABLED;
    bus.poll(fw::CSR_RESET, disabled, disabled, "stop master timeout")?;
    bus.write(
        fw::CSR_GP_CNTRL,
        bus.read(fw::CSR_GP_CNTRL)?
            & !(fw::CSR_GP_CNTRL_REG_FLAG_MAC_ACCESS_REQ | fw::CSR_GP_CNTRL_REG_FLAG_INIT_DONE),
    );
    bus.write(fw::CSR_RESET, fw::CSR_RESET_REG_FLAG_SW_RESET);
    bus.sleep(5 * MS);
    if bus.read(fw::CSR_HW_REV)? != rev {
        return Err("hardware changed on stop");
    }
    bus.write(fw::CSR_INT_MASK, 0);
    stopped
}

pub(super) struct Upload<'a, B> {
    pub bus: &'a B,
    pub deadline: u64,
    pub chunks: usize,
}

impl<'a, B: Bus> FhTransport<'a> for Upload<'_, B> {
    type Error = &'static str;

    fn execute(&mut self, op: FhOperation<'a>) -> Result8265<()> {
        let b = self.bus;
        if b.now() >= self.deadline {
            return Err("firmware upload timeout");
        }
        let irq = b.interrupts()?;
        match op {
            FhOperation::ReleaseCpuReset => b.write_peripheral(RELEASE_CPU_RESET, 1 << 24),
            FhOperation::SectionDone(mask) => {
                b.write(FH_UCODE_LOAD_STATUS, b.read(FH_UCODE_LOAD_STATUS)? | mask);
            }
            FhOperation::EnableInterrupts => b.write(fw::CSR_INT_MASK, fw::CSR_INI_SET_MASK),
            FhOperation::CpuDone(mask) => b.write(FH_UCODE_LOAD_STATUS, mask),
            FhOperation::Chunk {
                dst_addr,
                data,
                extended,
            } => {
                if data.is_empty() || data.len() > FH_CHUNK_BYTES {
                    return Err("bad FH chunk size");
                }
                if irq & fw::CSR_INT_BIT_FH_TX != 0 {
                    return Err("stale FH completion");
                }
                let pa = b.stage(data);
                if !dma_range(pa, FH_CHUNK_BYTES / 4096) {
                    return Err("bad FH DMA aperture");
                }
                let old = if extended {
                    let val = b.peripheral(fw::LMPM_CHICK)?;
                    b.write_peripheral(fw::LMPM_CHICK, val | fw::LMPM_CHICK_EXTENDED_ADDR_SPACE);
                    Some(val)
                } else {
                    None
                };
                let ch = fw::FH_SRVC_CHNL;
                b.write(SERVICE_CFG, 0);
                b.write(fw::FH_SRVC_CHNL_SRAM_ADDR_REG, dst_addr);
                b.write(fw::FH_TFDIB_CTRL0_BASE + ch * 8, pa as u32);
                b.write(
                    fw::FH_TFDIB_CTRL1_BASE + ch * 8,
                    ((pa >> 32) as u32) << 28 | data.len() as u32,
                );
                b.write(
                    fw::FH_TCSR_CHNL_TX_BUF_STS_BASE + ch * 0x20,
                    fw::FH_TCSR_TX_BUF_STS_VALID,
                );
                b.write(
                    SERVICE_CFG,
                    fw::FH_TCSR_TX_CONFIG_DMA_ENABLE | fw::FH_TCSR_TX_CONFIG_CIRQ_HOST_ENDTFD,
                );

                let end = self.deadline.min(b.now().saturating_add(1000 * MS));
                loop {
                    if b.now() >= end {
                        return Err("FH chunk timeout");
                    }
                    if b.interrupts()? & fw::CSR_INT_BIT_FH_TX != 0 {
                        break;
                    }
                    b.sleep(MS);
                }
                b.write(fw::CSR_INT, fw::CSR_INT_BIT_FH_TX);
                b.write(fw::CSR_FH_INT_STATUS, fw::CSR_FH_INT_TX_MASK);
                if let Some(val) = old {
                    b.write_peripheral(fw::LMPM_CHICK, val);
                }
                self.chunks += 1;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dma_must_fit_the_entire_36_bit_window() {
        assert!(dma_range((1 << 36) - 4096, 1));
        for (pa, pages) in [
            (0, 1),
            (4097, 1),
            ((1 << 36) - 4096, 2),
            (1 << 36, 1),
            (4096, usize::MAX),
        ] {
            assert!(!dma_range(pa, pages));
        }
    }

    #[test]
    fn radio_uses_raw_stepping_and_leaves_adc_clear() {
        assert!(!is_8265(0x210));
        assert!(!is_8265(u32::MAX));
        assert!(is_8265(0x231));
        assert_eq!(radio_config(0x8000_ff0f, 0x231, 0x0033_0018), 0x8000_9001);
        assert_eq!(wfmp_address(0x0203_0405, 0x0607), Some([2, 3, 4, 5, 6, 7]));
        assert_eq!(wfmp_address(0x0100_0000, 1), None);
        assert_eq!(wfmp_address(0, 0), None);
        assert_eq!(wfmp_address(u32::MAX, u32::MAX), None);
    }

    #[test]
    fn reject_unpublished_buffers_and_invalid_or_truncated_alive() {
        assert_eq!(closed_index(248, 247), Ok(248));
        assert!(closed_index(249, 0).is_err());
        assert!(closed_index(0x101, 0).is_err());
        assert!(closed_index(0, 1).is_err());
        assert!(alive_packet(&[0; 8]).unwrap().is_none());
        assert!(alive_packet(&[72, 0, 0, 0, 1, 0, 0, 0]).is_err());
        let mut rx = [0; 144];
        rx[0] = 4;
        rx[4] = 0x15;
        rx[64] = 72;
        rx[68] = 1;
        assert!(alive_packet(&rx).is_err());
        rx[72..74].copy_from_slice(&fw::MVM_ALIVE_STATUS_OK.to_le_bytes());
        rx[74] = 1;
        rx[76] = 36;
        rx[112] = 4;
        let alive = alive_packet(&rx).unwrap().unwrap();
        assert_eq!(alive.scd_base, 4);
        assert_eq!(alive.major, 36);
        assert!(alive.rfkill);
    }
}
