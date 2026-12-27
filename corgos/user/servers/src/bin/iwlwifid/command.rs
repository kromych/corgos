//! API 36 command scheduler and receive path. Intel iwlwifi v6.12:
//! cfg/8000.c, pcie/tx.c, iwl-{fh,prph,scd}.h, fw/api/{cmdhdr,txq}.h.
//! Commands stay synchronous. Only station mode recycles completed descriptors.

use super::{closed_index, dma_range, fw, packets, Bus, Result8265, MS, RX_PUBLISHED};
use alloc::vec::Vec;
#[path = "live.rs"]
pub(crate) mod live;
#[path = "scan.rs"]
mod scan;
#[path = "station.rs"]
pub(crate) mod station;

pub(crate) const COMMANDS: usize = 64;
pub(crate) const TFD_BYTES: usize = 128;
pub(crate) const QUEUES: u32 = 31;
pub(crate) const TX_STATUS: u32 = 0x1eb0; // FH_TSSR_LOWER_BOUND + 0x10
pub(crate) const IDLE: u32 = 0xff << 16; // no pending DMA requests, channels 0..7
const SCD_END: u32 = (0x7e0 + 2 * QUEUES) & !3;
const COMMAND_LIMIT: usize = 4096 - 8;
const WIDE: u8 = 1; // IWL_ALWAYS_LONG_GROUP
const UNSOLICITED: u16 = 1 << 15;

// Confirm the firmware's scheduler location against the chip register and
// limit all writes to the documented 8000 family device memory regions.
fn scheduler_base(reported: u32, actual: u32) -> Result8265<u32> {
    let fit = [(0x400000, 0x68000), (0x800000, 0x18000), (0x880000, 0x8000)]
        .into_iter()
        .any(|(base, len)| (base..=base + len - SCD_END).contains(&actual));
    if reported != actual || actual & 3 != 0 || !fit {
        return Err("invalid scheduler SRAM");
    }
    Ok(actual)
}

pub(crate) fn configure(bus: &impl Bus, tfd: u64) -> Result8265<()> {
    if !dma_range(tfd, 16) {
        return Err("invalid command ring");
    }
    bus.write(fw::fh_mem_cbbc_queue(0), (tfd >> 8) as u32);
    // Queue 1 is required by the firmware's internal AUX station. Give
    // it an empty, zeroed ring. We never publish any frames to it.
    bus.write(
        fw::fh_mem_cbbc_queue(fw::DQA_AUX_QUEUE),
        ((tfd + 8 * 4096) >> 8) as u32,
    );
    let gp = bus.peripheral(fw::SCD_GP_CTRL)?;
    bus.write_peripheral(
        fw::SCD_GP_CTRL,
        gp | fw::SCD_GP_CTRL_AUTO_ACTIVE_MODE | fw::SCD_GP_CTRL_ENABLE_31_QUEUES,
    );
    Ok(())
}

pub(crate) fn start(bus: &impl Bus, reported: u32, byte_counts: u64) -> Result8265<()> {
    if !dma_range(byte_counts, 5) {
        return Err("invalid scheduler DMA");
    }
    bus.interrupts()?;
    let base = scheduler_base(reported, bus.peripheral(fw::SCD_SRAM_BASE_ADDR)?)?;
    let ctx = base + fw::SCD_CONTEXT_MEM_LOWER_BOUND;
    bus.write(fw::HBUS_TARG_MEM_WADDR, ctx);
    for _ in (fw::SCD_CONTEXT_MEM_LOWER_BOUND..SCD_END).step_by(4) {
        bus.write(fw::HBUS_TARG_MEM_WDAT, 0);
    }
    bus.write_peripheral(fw::SCD_DRAM_BASE_ADDR, (byte_counts >> 10) as u32);
    // DQA command queue 0, FIFO 7. All other queues stay inactive.
    bus.write_peripheral(fw::SCD_EN_CTRL, 0);
    let status = fw::scd_queue_status_bits(0);
    bus.write_peripheral(status, 1 << 19);
    let aggr = bus.peripheral(fw::SCD_AGGR_SEL)?;
    bus.write_peripheral(fw::SCD_AGGR_SEL, aggr & !1);
    bus.write(fw::HBUS_TARG_WRPTR, 0);
    bus.write_peripheral(fw::scd_queue_rdptr(0), 0);
    bus.write(fw::HBUS_TARG_MEM_WADDR, ctx + 4);
    bus.write(fw::HBUS_TARG_MEM_WDAT, fw::SCD_FRAME_LIMIT * 0x10001);
    bus.write_peripheral(
        status,
        fw::SCD_QUEUE_STTS_REG_MSK | 1 << 3 | 1 << 4 | u32::from(fw::TX_FIFO_CMD),
    );
    bus.write_peripheral(fw::SCD_EN_CTRL, 1);
    bus.write_peripheral(fw::SCD_TXFACT, 0xff);
    for ch in 0..fw::FH_TCSR_CHNL_NUM {
        bus.write(
            fw::FH_TCSR_CHNL_TX_CONFIG_BASE + ch * 0x20,
            fw::FH_TCSR_TX_CONFIG_DMA_ENABLE | fw::FH_TCSR_TX_CONFIG_DMA_CREDIT_ENABLE,
        );
    }
    let val = bus.read(fw::FH_TX_CHICKEN_BITS_REG)?;
    bus.write(
        fw::FH_TX_CHICKEN_BITS_REG,
        val | fw::FH_TX_CHICKEN_BITS_SCD_AUTO_RETRY_EN,
    );
    bus.interrupts().map(|_| ())
}

pub(crate) fn stop(bus: &impl Bus) -> Result8265<()> {
    bus.write_peripheral(fw::SCD_TXFACT, 0);
    for ch in 0..fw::FH_TCSR_CHNL_NUM {
        bus.write(fw::FH_TCSR_CHNL_TX_CONFIG_BASE + ch * 0x20, 0);
    }
    let end = bus.now().saturating_add(50 * MS);
    while bus.read(TX_STATUS)? & IDLE != IDLE {
        if bus.now() >= end {
            return Err("TX stop timeout");
        }
        bus.sleep(MS);
    }
    Ok(())
}

// One page per command, never reused during a firmware epoch. Like gen1
// iwlwifi the first TB holds at most 20 bytes, followed by the remainder.
pub(crate) fn descriptor(pa: u64, bytes: usize) -> Result8265<[u8; TFD_BYTES]> {
    if !dma_range(pa, 1) || !(8..=4096).contains(&bytes) {
        return Err("invalid command buffer");
    }
    let mut tfd = [0u8; TFD_BYTES];
    let first = bytes.min(20);
    for (addr, len) in [(pa, first), (pa + first as u64, bytes - first)] {
        if len == 0 {
            break;
        }
        let offset = 4 + usize::from(tfd[3]) * 6;
        tfd[offset..offset + 4].copy_from_slice(&(addr as u32).to_le_bytes());
        let upper = ((addr >> 32) as u16) | ((len as u16) << 4);
        tfd[offset + 4..offset + 6].copy_from_slice(&upper.to_le_bytes());
        tfd[3] += 1;
    }
    Ok(tfd)
}

pub(crate) trait Ring: Bus {
    fn closed(&self) -> u16;
    fn clear_rx(&self, index: usize);
    fn tx_buffer(&self, q: u8, index: u8) -> Result8265<u64>;
    // Prepare a station descriptor. The driver publishes a contiguous
    // prefix separately after all the payload and byte-count writes.
    fn stage_tx(&self, packet: live::TxPacket<'_>) -> Result8265<()>;
    fn page(&self, index: usize) -> &[u8];
    fn publish(&self, index: usize, header: [u8; 8], data: &[u8]) -> Result8265<()>;
}

#[derive(Default)]
pub(crate) struct Session {
    pub(crate) consumed: usize,
    pub(crate) issued: usize,
    pub(crate) last_op: u8,
    pub(crate) section: u16,
    pub(crate) nvm_header: Option<NvmHeader>,
    pub(crate) last_rx: Option<(u8, u8, usize)>,
    pub(crate) calibration: Calibration,
    collecting: bool,
    live: Option<live::Live>,
    scan: Option<scan::Progress>,
    until: u64,
}

impl Session {
    pub(crate) fn send(&mut self, bus: &impl Ring, op: u8, data: &[u8]) -> Result8265<Vec<u8>> {
        self.send_group(bus, WIDE, op, data)
    }

    fn send_group(
        &mut self,
        bus: &impl Ring,
        group: u8,
        op: u8,
        data: &[u8],
    ) -> Result8265<Vec<u8>> {
        if (self.live.is_none() && self.issued >= COMMANDS) || data.len() > COMMAND_LIMIT {
            return Err("command limit exceeded");
        }
        if self.issued == 0 {
            self.until = bus.now().saturating_add(6000 * MS);
        }
        if bus.now() >= self.until || (self.live.is_none() && self.consumed >= RX_PUBLISHED) {
            return Err("command budget exhausted");
        }
        bus.interrupts()?;
        self.last_op = op;
        let seq = (self.issued & 255) as u16;
        let length = (data.len() as u16).to_le_bytes();
        let header = [op, group, seq as u8, 0, length[0], length[1], 0, 0];
        bus.publish(seq as usize, header, data)?;
        self.issued += 1;
        self.wait(bus, Some((group, op, seq)), 1000)
    }

    fn wait(
        &mut self,
        bus: &impl Ring,
        expected: Option<(u8, u8, u16)>,
        limit_ms: u64,
    ) -> Result8265<Vec<u8>> {
        let end = bus.now().saturating_add(limit_ms * MS).min(self.until);
        while bus.now() < end {
            bus.interrupts()?;
            if let Some(bytes) = self.receive(bus, expected, live::RX_BUDGET)? {
                return Ok(bytes);
            }
            if expected.is_none()
                && (self.calibration.done || self.scan.as_ref().is_some_and(|s| s.done))
            {
                return Ok(Vec::new());
            }
            if self.live.is_none() && self.consumed == RX_PUBLISHED {
                return Err("command RX exhausted");
            }
            bus.sleep(MS);
        }
        Err(if expected.is_some() {
            "command timeout"
        } else if self.scan.is_some() {
            "passive scan timeout"
        } else {
            "calibration timeout"
        })
    }

    fn receive(
        &mut self,
        bus: &impl Ring,
        expected: Option<(u8, u8, u16)>,
        budget: usize,
    ) -> Result8265<Option<Vec<u8>>> {
        let mut response = None;
        let ready = if self.live.is_some() {
            self.ready(bus)?.min(budget)
        } else {
            closed_index(bus.closed(), self.consumed)? - self.consumed
        };
        core::sync::atomic::fence(core::sync::atomic::Ordering::Acquire);
        for _ in 0..ready {
            let index = self.consumed & 255;
            let page = bus.page(index);
            self.consumed += 1;
            packets(page, |op, group, seq, payload| {
                self.last_rx = Some((group, op, payload.len()));
                if group == 0 && (seq & UNSOLICITED != 0 || op == fw::MVM_TX_CMD) {
                    if let Some(live) = &mut self.live {
                        live.observe(op, seq, payload, bus)?;
                        if op == fw::MVM_TX_CMD {
                            return Ok(());
                        }
                    }
                }
                if group == 0 && self.collecting && seq & UNSOLICITED != 0 {
                    if op == fw::MVM_CALIB_RES_NOTIF_PHY_DB {
                        return self.calibration.collect(payload);
                    }
                    if op == fw::MVM_INIT_COMPLETE_NOTIF {
                        self.calibration.done = true;
                        return Ok(());
                    }
                }
                if seq & UNSOLICITED != 0 {
                    if group == 0 {
                        if let Some(scan) = &mut self.scan {
                            scan.observe(op, payload)?;
                        }
                    }
                    return Ok(());
                }
                // Legacy opcodes use a wide request, and may respond
                // with the legacy group. Data-path replies must match.
                if expected != Some((group.max(WIDE), op, seq)) || response.is_some() {
                    return Err("unexpected command response");
                }
                response = Some(payload.to_vec());
                Ok(())
            })?;
            if self.live.is_some() {
                bus.clear_rx(index);
                if self.consumed & 7 == 0 {
                    self.repost(bus);
                }
            }
        }
        Ok(response)
    }

    pub(crate) fn calibrate(&mut self, bus: &impl Ring, phy_cmd: &[u8]) -> Result8265<()> {
        self.collecting = true;
        self.send(bus, fw::MVM_PHY_CONFIGURATION_CMD, phy_cmd)?;
        if !self.calibration.done {
            self.wait(bus, None, 2000)?;
        }
        self.collecting = false;
        self.calibration.finish()
    }
}

// PHY_DB notifications already have the replay command layout (type,
// byte length, payload). Keep the verified bytes, sorted by type and group.
#[derive(Default)]
pub(crate) struct Calibration {
    blocks: Vec<(u16, u16, Vec<u8>)>,
    done: bool,
}

impl Calibration {
    fn collect(&mut self, payload: &[u8]) -> Result8265<()> {
        let (&[a, b, c, d], data) = payload
            .split_first_chunk::<4>()
            .ok_or("short PHY_DB header")?;
        let kind = u16::from_le_bytes([a, b]);
        let len = u16::from_le_bytes([c, d]) as usize;
        if !matches!(kind, 1 | 2 | 4 | 5)
            || len == 0
            || len > data.len()
            || data.len() - len > 3
            || len + 4 > COMMAND_LIMIT
            || self.done
            || self.blocks.len() >= 32
        {
            return Err("invalid PHY_DB block");
        }
        let group = if kind >= 4 {
            if len < 2 {
                return Err("short PHY_DB group");
            }
            u16::from_le_bytes([data[0], data[1]])
        } else {
            0
        };
        if group > 31
            || self
                .blocks
                .iter()
                .any(|(k, g, _)| (*k, *g) == (kind, group))
        {
            return Err("invalid or duplicate PHY_DB group");
        }
        self.blocks.push((kind, group, payload[..4 + len].to_vec()));
        Ok(())
    }

    fn finish(&mut self) -> Result8265<()> {
        self.blocks.sort_unstable_by_key(|(k, g, _)| (*k, *g));
        if !self.done
            || ![1, 2, 4, 5]
                .into_iter()
                .all(|kind| self.blocks.iter().any(|(k, g, _)| *k == kind && *g == 0))
            || self
                .blocks
                .windows(2)
                .any(|w| w[0].0 == w[1].0 && w[0].1 + 1 != w[1].1)
        {
            return Err("incomplete calibration database");
        }
        Ok(())
    }

    pub(crate) fn commands(&self) -> impl ExactSizeIterator<Item = &[u8]> {
        self.blocks.iter().map(|(_, _, data)| data.as_slice())
    }
}

// Intel 8000 extended NVM layout (iwl-nvm-parse.c, fw/api/nvm-reg.h).
// Read only the required cache sections. No OTP or
// EEPROM writes, no MAC address or other device identity in the log.
pub(crate) struct Radio {
    pub(crate) version: u32,
    pub(crate) phy: u32,
    pub(crate) channels: usize,
    pub(crate) mac_override: bool,
    address: [u8; 6],
    scan_channels: Vec<u8>,
    pub(crate) station_channels: Vec<u8>,
    pub(crate) ht: bool,
    pub(crate) mimo: bool,
}

// Only protocol metadata is printable, never the NVM body.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct NvmHeader {
    offset: u16,
    size: u16,
    status: u16,
    echoed_section: bool,
}

impl Session {
    fn nvm(&mut self, bus: &impl Ring, section: u16) -> Result8265<Vec<u8>> {
        self.chunk(bus, section, 0)
    }

    fn chunk(&mut self, bus: &impl Ring, section: u16, requested: u16) -> Result8265<Vec<u8>> {
        const CHUNK: u16 = 2048;
        self.section = section;
        self.nvm_header = None;
        let response = self.send(
            bus,
            fw::MVM_NVM_ACCESS_CMD,
            &fw::build_nvm_read_cmd(section, requested, CHUNK),
        )?;
        let (&[a, b, c, d, e, f, g, h], data) = response
            .split_first_chunk::<8>()
            .ok_or("short NVM header")?;
        let size = u16::from_le_bytes([c, d]);
        let status = u16::from_le_bytes([g, h]);
        let offset = u16::from_le_bytes([a, b]);
        // Like Intel iwl_nvm_read_chunk (mvm/nvm.c) and OpenBSD
        // iwm_nvm_read_chunk, match the outstanding request by command
        // sequence and offset. The firmware need not echo the section.
        self.nvm_header = Some(NvmHeader {
            offset,
            size,
            status,
            echoed_section: u16::from_le_bytes([e, f]) == section,
        });
        if offset != requested {
            return Err("unexpected NVM offset");
        }
        // API 36 on the X1 returned 0x0100 and echoed the requested
        // length when the optional MAC override was unavailable. Discard
        // the whole failed body. Never accept it as a successful read.
        let absent =
            (section == 11 && matches!(status, 1 | 0x0100)) || (requested != 0 && status == 1); // exact 2K section
        if absent && data.len() <= CHUNK as usize && size <= CHUNK {
            return Ok(Vec::new());
        }
        if status != 0 || size > CHUNK || data.len() < size as usize || data.len() > CHUNK as usize
        {
            return Err("invalid NVM response");
        }
        Ok(data[..size as usize].to_vec())
    }

    pub(crate) fn radio(
        &mut self,
        bus: &impl Ring,
        phy_sku: u32,
        wfmp: Option<[u8; 6]>,
    ) -> Result8265<Radio> {
        let sw = self.nvm(bus, 1)?;
        let version = u32::from_le_bytes(*sw.first_chunk().ok_or("short NVM software section")?);
        if !(0x0a1d..=0xfffe).contains(&version) {
            return Err("unsupported NVM version");
        }
        let sku = self.nvm(bus, 12)?;
        let &[_, _, _, ant, bands, _, _, _] = sku.first_chunk().ok_or("short NVM PHY section")?;
        let phy = phy_sku & (0xff00_ffff | (u32::from(ant) << 16));
        if phy & 0x000f_0000 == 0 || phy & 0x00f0_0000 == 0 || bands & 3 == 0 {
            return Err("no usable NVM antennas or bands");
        }
        let reg = self.nvm(bus, 3)?;
        // Extended table: 14 2.4 GHz + 37 5 GHz channels. This is only
        // inventory. Transmission requires current regulatory policy.
        let channels = reg
            .get(..2 * 51)
            .ok_or("short NVM regulatory section")?
            .as_chunks::<2>()
            .0
            .iter()
            .enumerate()
            .filter(|(i, flag)| {
                let band = if *i < 14 { 1 } else { 2 };
                bands & band != 0 && flag[0] & 1 != 0
            })
            .count();
        let lar = reg.len() == 2048 && scan::lar_enabled(version, &self.chunk(bus, 3, 2048)?);
        let scan_channels = if lar {
            scan::candidates(&reg, bands, false)
        } else {
            Vec::new()
        };
        let station_channels = if lar {
            scan::candidates(&reg, bands, true)
        } else {
            Vec::new()
        };
        let mac = self.nvm(bus, 11)?;
        let override_mac = mac
            .get(2..8)
            .and_then(|bytes| bytes.first_chunk::<6>())
            .copied()
            .filter(|a| a[0] & 1 == 0 && *a != [0; 6] && *a != [2, 0xcc, 0xaa, 0xff, 0xee, 0]);
        let address = match (override_mac, wfmp) {
            (Some(a), _) => a,
            (None, Some(a)) if !self.nvm(bus, 10)?.is_empty() => a,
            _ => return Err("no usable MAC source"),
        };
        self.section = 0;
        self.nvm_header = None;
        Ok(Radio {
            version,
            phy,
            channels,
            mac_override: override_mac.is_some(),
            scan_channels,
            station_channels,
            ht: bands & 4 != 0,
            mimo: bands & (1 << 5) == 0 && phy & 0x0033_0000 == 0x0033_0000,
            address,
        })
    }
}
