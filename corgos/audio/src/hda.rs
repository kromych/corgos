//! Intel High Definition Audio (Azalia / HDA) register layout, verb encoding,
//! codec widget graph route discovery, amplifier gain calculation, and BDL layout.
//!
//! Pure `#![forbid(unsafe_code)]` logic tested on the host and invoked by `audiod`.

use alloc::vec;
use alloc::vec::Vec;

// --- Intel HDA Controller MMIO Register Offsets ---
pub const HDA_REG_GCAP: usize = 0x00; // 16-bit Global Capabilities
pub const HDA_REG_VMIN: usize = 0x02; // 8-bit Minor Version
pub const HDA_REG_VMAJ: usize = 0x03; // 8-bit Major Version
pub const HDA_REG_GCTL: usize = 0x08; // 32-bit Global Control
pub const HDA_REG_WAKEEN: usize = 0x0C; // 16-bit Wake Enable
pub const HDA_REG_STATESTS: usize = 0x0E; // 16-bit State Change Status (codec bitmask)
pub const HDA_REG_GSTS: usize = 0x10; // 16-bit Global Status
pub const HDA_REG_INTCTL: usize = 0x20; // 32-bit Interrupt Control
pub const HDA_REG_INTSTS: usize = 0x24; // 32-bit Interrupt Status
pub const HDA_REG_WALCLK: usize = 0x30; // 32-bit Wall Clock Counter
pub const HDA_REG_SSYNC: usize = 0x38; // 32-bit Stream Synchronization

// CORB / RIRB DMA command/response rings
pub const HDA_REG_CORBLBASE: usize = 0x40;
pub const HDA_REG_CORBUBASE: usize = 0x44;
pub const HDA_REG_CORBWP: usize = 0x48; // 16-bit
pub const HDA_REG_CORBRP: usize = 0x4A; // 16-bit
pub const HDA_REG_CORBCTL: usize = 0x4C; // 8-bit
pub const HDA_REG_CORBSTS: usize = 0x4D; // 8-bit
pub const HDA_REG_CORBSIZE: usize = 0x4E; // 8-bit

pub const HDA_REG_RIRBLBASE: usize = 0x50;
pub const HDA_REG_RIRBUBASE: usize = 0x54;
pub const HDA_REG_RIRBWP: usize = 0x58; // 16-bit
pub const HDA_REG_RINTCNT: usize = 0x5A; // 16-bit
pub const HDA_REG_RIRBCTL: usize = 0x5C; // 8-bit
pub const HDA_REG_RIRBSTS: usize = 0x5D; // 8-bit
pub const HDA_REG_RIRBSIZE: usize = 0x5E; // 8-bit

// Immediate Command Interface (fallback if CORB/RIRB is unavailable)
pub const HDA_REG_ICOI: usize = 0x60; // 32-bit Immediate Command Output
pub const HDA_REG_ICII: usize = 0x64; // 32-bit Immediate Command Input (response)
pub const HDA_REG_ICIS: usize = 0x68; // 16-bit Immediate Command Status

pub const HDA_REG_DPLBASE: usize = 0x70;
pub const HDA_REG_DPUBASE: usize = 0x74;

// Stream Descriptor Register Block (base = 0x80 + stream_index * 0x20)
pub const HDA_SD_CTL: usize = 0x00; // 24-bit (read/write 32-bit with STS in top byte)
pub const HDA_SD_STS: usize = 0x03; // 8-bit
pub const HDA_SD_LPIB: usize = 0x04; // 32-bit Link Position in Current Buffer
pub const HDA_SD_CBL: usize = 0x08; // 32-bit Cyclic Buffer Length
pub const HDA_SD_LVI: usize = 0x0C; // 16-bit Last Valid Index
pub const HDA_SD_FIFOS: usize = 0x10; // 16-bit FIFO Size
pub const HDA_SD_FMT: usize = 0x12; // 16-bit Stream Format
pub const HDA_SD_BDPL: usize = 0x18; // 32-bit BDL Pointer Lower
pub const HDA_SD_BDPU: usize = 0x1C; // 32-bit BDL Pointer Upper

// Control bits
pub const GCTL_CRST: u32 = 1 << 0;
pub const GCTL_UNSOL: u32 = 1 << 8;
pub const INTCTL_GIE: u32 = 1 << 31;
pub const INTCTL_CIE: u32 = 1 << 30;
pub const CORBCTL_RUN: u8 = 1 << 1;
pub const CORBRP_RST: u16 = 1 << 15;
pub const RIRBCTL_INTCTL: u8 = 1 << 0;
pub const RIRBCTL_DMAEN: u8 = 1 << 1;
pub const RIRBWP_RST: u16 = 1 << 15;
pub const RIRBSTS_RINTFL: u8 = 1 << 0;
pub const ICIS_ICB: u16 = 1 << 0;
pub const ICIS_IRV: u16 = 1 << 1;

pub const SD_CTL_SRST: u32 = 1 << 0;
pub const SD_CTL_RUN: u32 = 1 << 1;
pub const SD_CTL_IOCE: u32 = 1 << 2;
pub const SD_CTL_FEIE: u32 = 1 << 3;
pub const SD_CTL_DEIE: u32 = 1 << 4;
pub const SD_STS_BCIS: u8 = 1 << 2;
pub const SD_STS_FIFOE: u8 = 1 << 3;
pub const SD_STS_DESE: u8 = 1 << 4;

/// 48 kHz, 16-bit, 2-channel stereo PCM format word (HDA spec §3.7.1).
/// Base=48kHz(0<<14) | Mult=x1(0<<11) | Div=/1(0<<8) | Bits=16(1<<4) | Chan=2(1)
pub const HDA_FMT_48KHZ_16BIT_STEREO: u16 = 0x0011;

/// Stream descriptor MMIO offset for descriptor index `sd_idx` (`0..=iss+oss+bss-1`).
#[inline]
pub const fn hda_sd_base(sd_idx: usize) -> usize {
    0x80 + sd_idx * 0x20
}

/// Extract `(iss, oss, bss, ok64)` from 16-bit `GCAP` register.
#[inline]
pub const fn decode_gcap(gcap: u16) -> (usize, usize, usize, bool) {
    let ok64 = (gcap & 1) != 0;
    let bss = ((gcap >> 3) & 0x1F) as usize;
    let iss = ((gcap >> 8) & 0x0F) as usize;
    let oss = ((gcap >> 12) & 0x0F) as usize;
    (iss, oss, bss, ok64)
}

/// Validate the descriptor layout before taking over firmware DMA. INTCTL
/// has 30 stream bits. NSDO = 3 is reserved and we need a dedicated output.
pub fn playback_streams(gcap: u16) -> Option<(usize, usize, usize)> {
    let (iss, oss, bss, _) = decode_gcap(gcap);
    let total = iss + oss + bss;
    (oss != 0 && total <= 30 && gcap & 6 != 6).then_some((iss, oss, total))
}

/// Do not touch an inaccessible controller, reserved bits, or a pending flush.
/// In particular an all-ones read must never make reset release look successful.
pub fn controller_active(gctl: u32) -> Option<bool> {
    (gctl & !(GCTL_CRST | GCTL_UNSOL) == 0).then_some(gctl & GCTL_CRST != 0)
}

/// Limit the whole codec walk, including route setup. A per-command timeout
/// alone can be multiplied by every function group, widget and connection.
pub struct HdaProbeBudget {
    deadline_ns: u64,
    verbs_left: usize,
}

impl HdaProbeBudget {
    pub fn new(now_ns: u64) -> Self {
        Self { deadline_ns: now_ns.saturating_add(2_000_000_000), verbs_left: 4096 }
    }

    pub fn exhausted(&self, now_ns: u64) -> bool {
        now_ns >= self.deadline_ns || self.verbs_left == 0
    }

    pub fn admit(&mut self, now_ns: u64) -> bool {
        if self.exhausted(now_ns) {
            return false;
        }
        self.verbs_left -= 1;
        true
    }
}

/// Children of a codec or function group occupy consecutive nonzero node IDs.
/// Reject malformed counts before a scan could wrap through the root node.
pub fn hda_subnodes(response: u32) -> Option<core::ops::RangeInclusive<u8>> {
    let first = (response >> 16) as u8;
    let count = response as u8;
    if first == 0 || count == 0 {
        return None;
    }
    Some(first..=first.checked_add(count - 1)?)
}

/// RIRB response extension bits 3:0 identify the codec. Bit 4 marks an unsolicited event.
pub fn hda_reply_matches(verb: u32, response_ext: u32) -> bool {
    response_ext & 0x1f == verb >> 28
}

// --- HDA Codec Verbs and Parameters ---
pub const VERB_GET_PARAM: u32 = 0xF00;
pub const VERB_GET_CONN_SELECT: u32 = 0xF01;
pub const VERB_SET_CONN_SELECT: u32 = 0x701;
pub const VERB_GET_CONN_LIST: u32 = 0xF02;
pub const VERB_SET_POWER_STATE: u32 = 0x705;
pub const VERB_SET_CONV_STREAM_CHAN: u32 = 0x706;
pub const VERB_SET_PIN_WIDGET_CTRL: u32 = 0x707;
pub const VERB_SET_EAPD_BTLENABLE: u32 = 0x70C;
pub const VERB_GET_CONFIG_DEFAULT: u32 = 0xF1C;
pub const VERB_SET_STREAM_FORMAT: u32 = 0x200; // 4-bit verb (payload 16 bits)
pub const VERB_SET_AMP_GAIN_MUTE: u32 = 0x300; // 4-bit verb (payload 16 bits)

pub const PARAM_VENDOR_ID: u32 = 0x00;
pub const PARAM_SUB_NODE_COUNT: u32 = 0x04;
pub const PARAM_FUNC_GROUP_TYPE: u32 = 0x05;
pub const PARAM_AUDIO_WIDGET_CAP: u32 = 0x09;
pub const PARAM_PIN_CAPS: u32 = 0x0C;
pub const PARAM_IN_AMP_CAP: u32 = 0x0D;
pub const PARAM_CONN_LIST_LEN: u32 = 0x0E;
pub const PARAM_OUT_AMP_CAP: u32 = 0x12;

pub const FGT_AUDIO_FUNCTION_GROUP: u8 = 0x01;

// Audio Widget Types (`AUDIO_WIDGET_CAP[23:20]`)
pub const WTYPE_AUDIO_OUT: u8 = 0x0;
pub const WTYPE_AUDIO_IN: u8 = 0x1;
pub const WTYPE_MIXER: u8 = 0x2;
pub const WTYPE_SELECTOR: u8 = 0x3;
pub const WTYPE_PIN: u8 = 0x4;
pub const WTYPE_POWER: u8 = 0x5;
pub const WTYPE_BEEP: u8 = 0x7;

// Pin Default Configuration default devices (`CONFIG_DEFAULT[23:20]`)
pub const PIN_DEV_LINE_OUT: u8 = 0x0;
pub const PIN_DEV_SPEAKER: u8 = 0x1;
pub const PIN_DEV_HP_OUT: u8 = 0x2;
pub const PIN_DEV_SPDIF_OUT: u8 = 0x4;
pub const PIN_DEV_DIGITAL_OUT: u8 = 0x5;

/// Build a 32-bit HDA verb with a 12-bit verb ID and 8-bit payload (`0x7xx`/`0xFxx`).
#[inline]
pub const fn hda_verb12(codec: u8, nid: u8, verb_id: u32, payload: u8) -> u32 {
    (((codec as u32) & 0x0F) << 28)
        | ((nid as u32) << 20)
        | ((verb_id & 0xFFF) << 8)
        | (payload as u32)
}

/// Build a 32-bit HDA verb with a 4-bit verb ID (`0x2` stream format, `0x3` amp gain) and 16-bit payload.
#[inline]
pub const fn hda_verb4(codec: u8, nid: u8, verb_id_hi: u32, payload: u16) -> u32 {
    (((codec as u32) & 0x0F) << 28)
        | ((nid as u32) << 20)
        | (((verb_id_hi >> 8) & 0x0F) << 16)
        | (payload as u32)
}

/// Build a `SET_AMP_GAIN_MUTE` verb setting left & right output (and optionally input) amp gain/mute.
#[inline]
pub const fn hda_amp_verb(
    codec: u8,
    nid: u8,
    set_out: bool,
    set_in: bool,
    in_index: u8,
    mute: bool,
    gain: u8,
) -> u32 {
    let mut payload: u16 = 0;
    if set_out {
        payload |= 1 << 15;
    }
    if set_in {
        payload |= 1 << 14;
    }
    payload |= (1 << 13) | (1 << 12); // Set Left & Set Right
    payload |= ((in_index as u16) & 0x0F) << 8;
    if mute {
        payload |= 1 << 7;
    }
    payload |= (gain as u16) & 0x7F;
    hda_verb4(codec, nid, VERB_SET_AMP_GAIN_MUTE, payload)
}

/// Compute a safe hardware amplifier gain step from `OUT_AMP_CAP` for a target `volume_pct` (0..=100).
///
/// Caps maximum hardware gain at 75% of codec steps (avoiding speaker clipping on laptop amps)
/// and maps `volume_pct == 0` to `(mute = true, gain = 0)`.
pub const fn compute_hw_amp_gain(amp_cap: u32, volume_pct: u32) -> (bool, u8) {
    if volume_pct == 0 {
        return (true, 0);
    }
    let num_steps = (amp_cap >> 8) & 0x7F;
    if num_steps == 0 {
        return (false, 0);
    }
    let clamped = if volume_pct > 100 { 100 } else { volume_pct };
    // Map 1..=100% into 35%..=78% of hardware gain steps (software mixer supplies fine 0..100% scaling),
    // ensuring 10% night-time boot volume is soft and clean without dropping below codec noise floor.
    let target_pct = 35 + (clamped * 43) / 100;
    let step = (num_steps * target_pct) / 100;
    let step = if step > num_steps { num_steps } else { step };
    (false, step as u8)
}

/// Describe one HDA codec widget queried from hardware for topology resolution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HdaWidgetInfo {
    pub nid: u8,
    pub wtype: u8,
    pub wcap: u32,
    pub pin_caps: u32,
    pub config_default: u32,
    pub out_amp_cap: u32,
    pub in_amp_cap: u32,
    pub conn_list: Vec<u8>,
}

impl HdaWidgetInfo {
    pub const fn has_out_amp(&self) -> bool {
        (self.wcap & (1 << 2)) != 0
    }

    pub const fn has_in_amp(&self) -> bool {
        (self.wcap & (1 << 1)) != 0
    }

    pub const fn is_digital(&self) -> bool {
        (self.wcap & (1 << 9)) != 0
    }

    pub const fn pin_can_output(&self) -> bool {
        (self.pin_caps & (1 << 4)) != 0
    }

    pub const fn pin_has_hp_drive(&self) -> bool {
        (self.pin_caps & (1 << 3)) != 0
    }

    pub const fn pin_has_eapd(&self) -> bool {
        (self.pin_caps & (1 << 16)) != 0
    }

    pub const fn pin_connectivity(&self) -> u8 {
        ((self.config_default >> 30) & 0x03) as u8
    }

    pub const fn pin_default_device(&self) -> u8 {
        ((self.config_default >> 20) & 0x0F) as u8
    }

    /// Lower priority score is better; returns `None` for unconnected or input-only pins.
    pub const fn analog_output_priority(&self) -> Option<u8> {
        if self.wtype != WTYPE_PIN || !self.pin_can_output() || self.is_digital() {
            return None;
        }
        // Port connectivity `0b01` = no physical connection.
        if self.pin_connectivity() == 0b01 {
            return None;
        }
        match self.pin_default_device() {
            PIN_DEV_SPEAKER => Some(0),
            PIN_DEV_HP_OUT => Some(1),
            PIN_DEV_LINE_OUT => Some(2),
            _ => None,
        }
    }
}

/// Per-widget amplifier controls on the selected path to the DAC.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HdaOutputHop {
    pub nid: u8,
    pub connection: u8,
    pub input_amp: bool,
    pub output_amp: bool,
}

/// Discovered analog output route from an Audio Output DAC to a physical Pin Complex.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HdaOutputPath {
    pub dac_nid: u8,
    pub pin_nid: u8,
    pub pin_device: u8,
    pub pin_hp_drive: bool,
    pub pin_has_eapd: bool,
    pub dac_out_amp_cap: Option<u32>,
    pub pin_out_amp_cap: Option<u32>,
    /// Ordered hops from pin back to DAC.
    pub hops: Vec<HdaOutputHop>,
}

/// Resolve all analog Speaker / Headphone / Line-Out paths in an HDA codec widget graph,
/// ordered by priority (internal Speaker first, then Headphone Out, then Line Out).
pub fn find_output_paths(widgets: &[HdaWidgetInfo], afg_out_amp_cap: u32) -> Vec<HdaOutputPath> {
    let mut pins: Vec<(u8, &HdaWidgetInfo)> = widgets
        .iter()
        .filter_map(|w| w.analog_output_priority().map(|prio| (prio, w)))
        .collect();
    pins.sort_by_key(|&(prio, w)| (prio, w.nid));

    let lookup = |nid: u8| -> Option<&HdaWidgetInfo> { widgets.iter().find(|w| w.nid == nid) };

    let mut routes = Vec::new();
    for (_prio, pin) in pins {
        // BFS backwards from `pin.nid` through `conn_list` to find the nearest Audio Output DAC.
        let mut queue: Vec<(u8, Vec<HdaOutputHop>)> = vec![(pin.nid, Vec::new())];
        let mut visited: Vec<u8> = vec![pin.nid];
        let mut head = 0usize;
        let mut found: Option<(u8, Vec<HdaOutputHop>)> = None;

        while head < queue.len() && found.is_none() {
            let (cur_nid, cur_hops) = queue[head].clone();
            head += 1;
            let Some(cur_w) = lookup(cur_nid) else {
                continue;
            };
            for (idx, &src_nid) in cur_w.conn_list.iter().enumerate() {
                if src_nid == 0 || visited.contains(&src_nid) {
                    continue;
                }
                let mut next_hops = cur_hops.clone();
                next_hops.push(HdaOutputHop {
                    nid: cur_nid,
                    connection: idx as u8,
                    input_amp: cur_w.has_in_amp(),
                    output_amp: cur_w.has_out_amp(),
                });
                let Some(src_w) = lookup(src_nid) else {
                    continue;
                };
                if src_w.wtype == WTYPE_AUDIO_OUT && !src_w.is_digital() {
                    found = Some((src_nid, next_hops));
                    break;
                }
                if matches!(src_w.wtype, WTYPE_MIXER | WTYPE_SELECTOR) && next_hops.len() < 8 {
                    visited.push(src_nid);
                    queue.push((src_nid, next_hops));
                }
            }
        }

        if let Some((dac_nid, hops)) = found {
            let amp = |w: &HdaWidgetInfo| {
                w.has_out_amp().then_some(if w.out_amp_cap != 0 {
                    w.out_amp_cap
                } else {
                    afg_out_amp_cap
                })
            };
            routes.push(HdaOutputPath {
                dac_nid,
                pin_nid: pin.nid,
                pin_device: pin.pin_default_device(),
                pin_hp_drive: pin.pin_has_hp_drive(),
                pin_has_eapd: pin.pin_has_eapd(),
                dac_out_amp_cap: lookup(dac_nid).and_then(amp),
                pin_out_amp_cap: amp(pin),
                hops,
            });
        }
    }
    routes
}

/// Intel HDA Buffer Descriptor List entry (16 bytes, little-endian, 128-byte aligned table).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HdaBdlEntry {
    pub addr: u64,
    pub len: u32,
    pub ioc: u32,
}

/// Build `count` contiguous BDL period descriptors spanning `dma_phys`, each triggering IOC.
pub fn build_bdl_ring(dma_phys: u64, period_bytes: u32, count: usize) -> Vec<HdaBdlEntry> {
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        out.push(HdaBdlEntry {
            addr: dma_phys + (i as u64) * (period_bytes as u64),
            len: period_bytes,
            ioc: 1,
        });
    }
    out
}

/// Decode a single short-form connection list response (`4` 8-bit NIDs per 32-bit word).
pub fn decode_conn_list_short(raw: u32, remaining: usize, out: &mut Vec<u8>) {
    let take = remaining.min(4);
    for i in 0..take {
        let byte = ((raw >> (i * 8)) & 0xFF) as u8;
        let is_range = (byte & 0x80) != 0;
        let nid = byte & 0x7F;
        if is_range {
            if let Some(&prev) = out.last() {
                for r in (prev.saturating_add(1))..=nid {
                    out.push(r);
                }
            }
        } else if nid != 0 {
            out.push(nid);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_firmware_handoff_before_reset() {
        assert_eq!(playback_streams(0x4401), Some((4, 4, 8)));
        assert_eq!(playback_streams(0x4471), Some((4, 4, 22)));
        assert_eq!(playback_streams(0xff01), Some((15, 15, 30)));
        for invalid in [0, 0x0401, 0x4407, 0xff09, u16::MAX] {
            assert_eq!(playback_streams(invalid), None);
        }
        assert_eq!(controller_active(0), Some(false));
        assert_eq!(controller_active(GCTL_CRST | GCTL_UNSOL), Some(true));
        for invalid in [3, 1 << 31, u32::MAX] {
            assert_eq!(controller_active(invalid), None);
        }
    }

    #[test]
    fn probe_budget_caps_elapsed_time_and_command_count() {
        let mut slow = HdaProbeBudget::new(17);
        assert!(slow.admit(2_000_000_016));
        assert!(!slow.admit(2_000_000_017));
        let mut stalled_clock = HdaProbeBudget::new(0);
        for _ in 0..4096 {
            assert!(stalled_clock.admit(0));
        }
        assert!(!stalled_clock.admit(0));
    }

    #[test]
    fn probe_rejects_wrapped_nodes_and_unrelated_replies() {
        assert_eq!(hda_subnodes(0x0002_0003), Some(2..=4));
        assert_eq!(hda_subnodes(0x00fe_0002), Some(254..=255));
        for response in [0, 1, 0x0001_0000, 0x00fe_0003, u32::MAX] {
            assert_eq!(hda_subnodes(response), None);
        }
        let verb = hda_verb12(2, 0, VERB_GET_PARAM, PARAM_VENDOR_ID as u8);
        assert!(hda_reply_matches(verb, 2));
        assert!(!hda_reply_matches(verb, 0));
        assert!(!hda_reply_matches(verb, 0x12));
    }

    #[test]
    fn test_hda_verb_encoding_and_gcap() {
        assert_eq!(hda_verb12(0, 1, VERB_GET_PARAM, PARAM_SUB_NODE_COUNT as u8), 0x001F_0004);
        assert_eq!(
            hda_verb4(1, 2, VERB_SET_STREAM_FORMAT, HDA_FMT_48KHZ_16BIT_STEREO),
            0x1022_0011
        );
        // Output left+right unmuted gain=0x28 on codec 0, nid 2
        assert_eq!(hda_amp_verb(0, 2, true, false, 0, false, 0x28), 0x0023_B028);
        assert_eq!(decode_gcap(0x4401), (4, 4, 0, true));
        assert_eq!(hda_sd_base(4), 0x100);
    }

    #[test]
    fn test_compute_hw_amp_gain_night_safe() {
        let alc_cap = (0x57 << 8) | 0x57; // 87 steps
        assert_eq!(compute_hw_amp_gain(alc_cap, 0), (true, 0));
        let (mute10, g10) = compute_hw_amp_gain(alc_cap, 10);
        assert!(!mute10);
        assert!((25..=45).contains(&g10), "expected gentle night-safe HW step, got {g10}");
        let (mute100, g100) = compute_hw_amp_gain(alc_cap, 100);
        assert!(!mute100);
        assert!(g100 > g10 && g100 <= 70);
    }

    #[test]
    fn test_codec_topology_finds_speaker_and_hp_over_hdmi() {
        let widgets = vec![
            HdaWidgetInfo {
                nid: 0x02,
                wtype: WTYPE_AUDIO_OUT,
                wcap: 1 << 2,
                pin_caps: 0,
                config_default: 0,
                out_amp_cap: 0x0000_5757,
                in_amp_cap: 0,
                conn_list: vec![],
            },
            HdaWidgetInfo {
                nid: 0x03,
                wtype: WTYPE_AUDIO_OUT,
                wcap: (1 << 2) | (1 << 9), // Digital HDMI DAC
                pin_caps: 0,
                config_default: 0,
                out_amp_cap: 0,
                in_amp_cap: 0,
                conn_list: vec![],
            },
            HdaWidgetInfo {
                nid: 0x0C,
                wtype: WTYPE_MIXER,
                wcap: 1 << 1,
                pin_caps: 0,
                config_default: 0,
                out_amp_cap: 0,
                in_amp_cap: 0,
                conn_list: vec![0x02],
            },
            HdaWidgetInfo {
                nid: 0x14,
                wtype: WTYPE_PIN,
                wcap: 1 << 2,
                pin_caps: (1 << 4) | (1 << 16), // Output + EAPD
                config_default: (0b10 << 30) | ((PIN_DEV_SPEAKER as u32) << 20),
                out_amp_cap: 0x8000_0000,
                in_amp_cap: 0,
                conn_list: vec![0x0C],
            },
            HdaWidgetInfo {
                nid: 0x21,
                wtype: WTYPE_PIN,
                wcap: 1 << 2,
                pin_caps: (1 << 4) | (1 << 3), // Output + HP drive
                config_default: (PIN_DEV_HP_OUT as u32) << 20,
                out_amp_cap: 0x8000_0000,
                in_amp_cap: 0,
                conn_list: vec![0x0C],
            },
            HdaWidgetInfo {
                nid: 0x18,
                wtype: WTYPE_PIN,
                wcap: 1 << 9, // Digital pin
                pin_caps: 1 << 4,
                config_default: (PIN_DEV_DIGITAL_OUT as u32) << 20,
                out_amp_cap: 0,
                in_amp_cap: 0,
                conn_list: vec![0x03],
            },
        ];

        let paths = find_output_paths(&widgets, 0);
        assert_eq!(paths.len(), 2);
        assert_eq!(paths[0].pin_nid, 0x14); // Speaker prioritized first
        assert_eq!(paths[0].dac_nid, 0x02);
        assert!(paths[0].pin_has_eapd);
        assert_eq!(paths[0].hops, vec![
            HdaOutputHop { nid: 0x14, connection: 0, input_amp: false, output_amp: true },
            HdaOutputHop { nid: 0x0C, connection: 0, input_amp: true, output_amp: false },
        ]);
        assert_eq!(paths[1].pin_nid, 0x21); // Headphone Out second
        assert!(paths[1].pin_hp_drive);

        // A direct output pin with no amp must never overwrite DAC gain.
        let mut direct = [widgets[0].clone(), widgets[3].clone()];
        direct[1].conn_list = vec![0x02];
        direct[1].wcap = 0;
        direct[1].out_amp_cap = 0;
        let route = &find_output_paths(&direct, 0x7f00)[0];
        assert_eq!(route.dac_out_amp_cap, Some(0x5757));
        assert_eq!(route.pin_out_amp_cap, None);
        assert!(!route.hops[0].input_amp && !route.hops[0].output_amp);
    }

    #[test]
    fn test_decode_conn_list_range() {
        let mut out = Vec::new();
        // Entries: 0x02, range-to-0x05 (0x85) -> [2, 3, 4, 5]
        decode_conn_list_short(0x0000_8502, 2, &mut out);
        assert_eq!(out, vec![2, 3, 4, 5]);
    }
}
