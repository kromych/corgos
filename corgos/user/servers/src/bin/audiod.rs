//! Userspace Intel High Definition Audio (HDA / Azalia) driver and mixer daemon (`audiod`).
//!
//! Drives Intel HDA controllers (Sunrise Point-LP `8086:9d71` on XPS 13 9370, Gemini Lake
//! `8086:3198` on GPD MicroPC, and QEMU `intel-hda`/`hda-duplex` `8086:2668`/`8086:293e`)
//! using CORB/RIRB verb rings (with Immediate Command fallback), dynamic codec widget graph
//! routing (analog Speaker + Headphone + LineOut), and a 4-period 48 kHz 16-bit stereo DMA
//! BDL output stream serviced via `SYS_EVENT_WAIT` on hardware IOC interrupts.
//!
//! Defaults strictly to 10% master output volume (`DEFAULT_VOLUME_PCT = 10`) on boot.
//! Falls back to a virtual software sink if HDA is absent or codec startup fails.

#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::ptr::{read_volatile, write_volatile};
use corgos_abi::cap::{CapId, CapKind, CAP_SELF_ASPACE};
use corgos_abi::ipc::{EventWaitItem, IpcMsg};
use corgos_abi::vm::{VmPerms, PAGE_SIZE};
use corgos_audio::hda::*;
use corgos_audio::mixer::{PcmPlaybackRing, VirtualClock};
use corgos_audio::protocol::*;
use corgos_servers::{
    read_boot_config, signal_daemon_ready, SLOT_HW_IRQ, SLOT_HW_REG, SLOT_SVC_EP,
};
use libcorgo::{heap, sys, uprintln};

#[path = "audiod/playback.rs"]
mod playback;
#[path = "audiod/microphone.rs"]
mod microphone;

const BDL_PERIODS: usize = 4;
const PERIOD_BYTES: usize = 4096; // 1024 stereo 16-bit frames @ 48 kHz (~21.3 ms)
const RING_DMA_BYTES: usize = BDL_PERIODS * PERIOD_BYTES;
const STREAM_TAG: u8 = 1;

/// Successful playback keeps these mappings for the daemon lifetime. During
/// fallback, release a buffer only if the controller can no longer DMA into it.
struct DmaBuffer {
    cap: CapId,
    va: u64,
    phys: u64,
    pages: u64,
}

impl DmaBuffer {
    fn allocate(pages: usize) -> Option<Self> {
        let (cap, phys) = sys::dma_alloc(pages).ok()?;
        let pages = pages as u64;
        let va = heap::reserve_va_range(pages * PAGE_SIZE as u64);
        let perms = VmPerms::READ | VmPerms::WRITE;
        if sys::vm_map(CAP_SELF_ASPACE, cap, va, perms, pages).is_err() {
            heap::release_va_range(va, pages * PAGE_SIZE as u64);
            let _ = sys::cap_delete(cap);
            return None;
        }
        Some(Self { cap, va, phys, pages })
    }

    fn release(self) {
        if sys::vm_unmap(CAP_SELF_ASPACE, self.va, self.pages).is_ok() {
            heap::release_va_range(self.va, self.pages * PAGE_SIZE as u64);
            let _ = sys::cap_delete(self.cap);
        }
    }
}

struct HdaHw {
    mmio_va: u64,
    vendor_id: u16,
    device_id: u16,
    iss: usize,
    oss: usize,
    out_sd_idx: usize,
    // CORB / RIRB DMA
    corb_va: u64,
    rirb_va: u64,
    corb_entries: usize,
    rirb_entries: usize,
    corb_wp: u16,
    rirb_rp: u16,
    use_immediate: bool,
    probe: Option<HdaProbeBudget>,
    // Output stream BDL + 4 x 4 KiB DMA period buffers
    pcm_dma_va: u64,
    last_filled_period: usize,
    period_frames: [usize; BDL_PERIODS],
    codec_addr: u8,
    codec_vendor: u32,
    paths: Vec<HdaOutputPath>,
    microphone: Option<corgos_audio::capture::MicrophonePath>,
    stream_running: bool,
    irq_count: u64,
}

impl HdaHw {
    #[inline]
    fn r8(&self, off: usize) -> u8 {
        // SAFETY: `self.mmio_va` maps 16 KiB of Intel HDA Device MMIO; all offsets are < 4096.
        unsafe { read_volatile((self.mmio_va as usize + off) as *const u8) }
    }

    #[inline]
    fn w8(&self, off: usize, v: u8) {
        // SAFETY: `self.mmio_va` maps 16 KiB of Intel HDA Device MMIO; all offsets are < 4096.
        unsafe { write_volatile((self.mmio_va as usize + off) as *mut u8, v) }
    }

    #[inline]
    fn r16(&self, off: usize) -> u16 {
        // SAFETY: `self.mmio_va` maps 16 KiB of Intel HDA Device MMIO; `off` is 2-byte aligned.
        unsafe { read_volatile((self.mmio_va as usize + off) as *const u16) }
    }

    #[inline]
    fn w16(&self, off: usize, v: u16) {
        // SAFETY: `self.mmio_va` maps 16 KiB of Intel HDA Device MMIO; `off` is 2-byte aligned.
        unsafe { write_volatile((self.mmio_va as usize + off) as *mut u16, v) }
    }

    #[inline]
    fn r32(&self, off: usize) -> u32 {
        // SAFETY: `self.mmio_va` maps 16 KiB of Intel HDA Device MMIO; `off` is 4-byte aligned.
        unsafe { read_volatile((self.mmio_va as usize + off) as *const u32) }
    }

    #[inline]
    fn w32(&self, off: usize, v: u32) {
        // SAFETY: `self.mmio_va` maps 16 KiB of Intel HDA Device MMIO; `off` is 4-byte aligned.
        unsafe { write_volatile((self.mmio_va as usize + off) as *mut u32, v) }
    }

    fn init(mmio_va: u64, vendor_id: u16, device_id: u16) -> Option<Self> {
        let mut hw = Self {
            mmio_va,
            vendor_id,
            device_id,
            iss: 0,
            oss: 0,
            out_sd_idx: 0,
            corb_va: 0,
            rirb_va: 0,
            corb_entries: 256,
            rirb_entries: 256,
            corb_wp: 0,
            rirb_rp: 0,
            use_immediate: false,
            probe: Some(HdaProbeBudget::new(sys::clock_ns())),
            pcm_dma_va: 0,
            last_filled_period: BDL_PERIODS - 1,
            period_frames: [0; BDL_PERIODS],
            codec_addr: 0,
            codec_vendor: 0,
            paths: Vec::new(),
            microphone: None,
            stream_running: false,
            irq_count: 0,
        };

        let gcap = hw.r16(HDA_REG_GCAP);
        let Some((iss, oss, streams)) = playback_streams(gcap) else {
            uprintln!("[audiod] HDA GCAP={gcap:#06x} has no usable output layout");
            return None;
        };
        let Some(active) = controller_active(hw.r32(HDA_REG_GCTL)) else {
            uprintln!("[audiod] HDA controller unavailable or flushing");
            return None;
        };
        hw.iss = iss;
        hw.oss = oss;
        hw.out_sd_idx = iss;

        // Intel HDA §3.3.7 requires every DMA engine stopped before asserting reset.
        if active {
            if !hw.stop_firmware_dma(streams) {
                uprintln!("[audiod] HDA DMA still active, skipping reset");
                return None;
            }
            // STATESTS survives link reset. Clear old reports before assertion
            // because some controllers (including QEMU) report codecs during reset.
            hw.w16(HDA_REG_STATESTS, 0x7fff);
            hw.w32(HDA_REG_GCTL, 0);
            if !hw.wait_for_controller(false, 50) {
                uprintln!("[audiod] HDA controller failed to enter reset");
                return None;
            }
        }
        // Allow a full millisecond for RESET# before releasing it (§5.5.1).
        sys::thread_sleep_ns(1_000_000);
        hw.w32(HDA_REG_GCTL, GCTL_CRST);
        if !hw.wait_for_controller(true, 100) {
            uprintln!("[audiod] HDA controller failed to exit reset");
            return None;
        }
        // Wait for codecs on the HDA link to finish frame sync and report in STATESTS.
        sys::thread_sleep_ns(5_000_000);
        let statests = hw.r16(HDA_REG_STATESTS);
        if statests == u16::MAX || statests & 0x7fff == 0 {
            uprintln!("[audiod] HDA GCAP={gcap:#06x} STATESTS={statests:#06x} (no codecs)");
            return None;
        }
        hw.w16(HDA_REG_STATESTS, statests & 0x7fff);

        // 2. Allocate 1 DMA page for CORB (offset 0) + RIRB (offset 2048).
        let cr = DmaBuffer::allocate(1)?;
        hw.corb_va = cr.va;
        hw.rirb_va = cr.va + 2048;
        if !hw.init_corb_rirb(cr.phys, cr.phys + 2048) || hw.init_playback(statests).is_none() {
            if hw.probe.as_ref().is_some_and(|budget| budget.exhausted(sys::clock_ns())) {
                uprintln!("[audiod] HDA codec probe limit reached");
            }
            if hw.stop_rings() {
                cr.release();
            } else {
                uprintln!("[audiod] HDA command DMA did not stop, retaining its page");
            }
            return None;
        }
        hw.probe = None;
        Some(hw)
    }

    fn init_playback(&mut self, statests: u16) -> Option<()> {
        // 3. Probe codecs in STATESTS to locate an analog Speaker/HP/LineOut route.
        let mut best_codec: Option<(u8, u32, Vec<HdaOutputPath>)> = None;
        for codec in 0..15u8 {
            if (statests & (1u16 << codec)) == 0 {
                continue;
            }
            let Some(vid) = self.verb(codec, 0, VERB_GET_PARAM, PARAM_VENDOR_ID as u8) else {
                continue;
            };
            if vid == 0 || vid == 0xFFFF_FFFF {
                continue;
            }
            let Some(routes) = self.probe_codec_routes(codec) else {
                continue;
            };
            uprintln!(
                "[audiod] HDA codec #{codec} vendor={vid:#010x}: discovered {} analog output path(s)",
                routes.len()
            );
            if !routes.is_empty() {
                best_codec = Some((codec, vid, routes));
                break;
            }
        }

        let (codec_addr, codec_vendor, paths) = best_codec?;
        self.codec_addr = codec_addr;
        self.codec_vendor = codec_vendor;
        self.paths = paths;

        // 4. Configure codec routes with safe 10% default night-time volume.
        self.configure_routes(DEFAULT_VOLUME_PCT)?;

        // 5. Allocate BDL (1 page) + 4 x 4 KiB output DMA buffers (4 contiguous pages).
        let bdl = DmaBuffer::allocate(1)?;
        let Some(pcm) = DmaBuffer::allocate(BDL_PERIODS) else {
            bdl.release();
            return None;
        };
        self.pcm_dma_va = pcm.va;
        let entries = build_bdl_ring(pcm.phys, PERIOD_BYTES as u32, BDL_PERIODS);
        for (i, entry) in entries.iter().enumerate() {
            // SAFETY: `bdl.va` maps a freshly allocated 4 KiB DMA page; `i < 4` fits well within 4096 bytes.
            unsafe {
                write_volatile((bdl.va as *mut HdaBdlEntry).add(i), *entry);
            }
        }

        self.start_output_stream(bdl.phys);
        Some(())
    }

    fn wait_for_controller(&self, active: bool, attempts: usize) -> bool {
        for _ in 0..attempts {
            match controller_active(self.r32(HDA_REG_GCTL)) {
                Some(state) if state == active => return true,
                Some(_) => sys::thread_sleep_ns(1_000_000),
                None => return false,
            }
        }
        false
    }

    fn stop_firmware_dma(&self, streams: usize) -> bool {
        self.w32(HDA_REG_INTCTL, 0);
        // Touch only the low control byte. The adjacent status byte is W1C.
        for i in 0..streams {
            let ctl = hda_sd_base(i) + HDA_SD_CTL;
            let value = self.r8(ctl);
            if value == u8::MAX {
                return false;
            }
            if value & SD_CTL_RUN as u8 != 0 {
                self.w8(ctl, value & !(SD_CTL_RUN as u8));
            }
        }
        if !self.stop_rings() {
            return false;
        }
        // One shared wait bound even for controllers with 30 streams.
        for _ in 0..20 {
            if (0..streams).all(|i| self.r8(hda_sd_base(i) + HDA_SD_CTL) & SD_CTL_RUN as u8 == 0) {
                return true;
            }
            sys::thread_sleep_ns(200_000);
        }
        false
    }

    fn stop_rings(&self) -> bool {
        self.w8(HDA_REG_CORBCTL, 0);
        self.w8(HDA_REG_RIRBCTL, 0);
        for _ in 0..20 {
            if (self.r8(HDA_REG_CORBCTL) & CORBCTL_RUN) == 0
                && (self.r8(HDA_REG_RIRBCTL) & RIRBCTL_DMAEN) == 0
            {
                return true;
            }
            sys::thread_sleep_ns(200_000);
        }
        false
    }

    fn init_corb_rirb(&mut self, corb_phys: u64, rirb_phys: u64) -> bool {
        if !self.stop_rings() {
            return false;
        }

        // Choose largest supported CORB size (256 -> 16 -> 2).
        let csz = self.r8(HDA_REG_CORBSIZE);
        let (c_sel, c_len) = if (csz & 0x40) != 0 {
            (0x02, 256)
        } else if (csz & 0x20) != 0 {
            (0x01, 16)
        } else {
            (0x00, 2)
        };
        self.w8(HDA_REG_CORBSIZE, (csz & 0xFC) | c_sel);
        self.corb_entries = c_len;
        self.w32(HDA_REG_CORBLBASE, corb_phys as u32);
        self.w32(HDA_REG_CORBUBASE, (corb_phys >> 32) as u32);
        self.w16(HDA_REG_CORBRP, CORBRP_RST);
        for _ in 0..50 {
            if (self.r16(HDA_REG_CORBRP) & CORBRP_RST) != 0 {
                break;
            }
            sys::thread_sleep_ns(100_000);
        }
        self.w16(HDA_REG_CORBRP, 0);
        for _ in 0..50 {
            if (self.r16(HDA_REG_CORBRP) & CORBRP_RST) == 0 {
                break;
            }
            sys::thread_sleep_ns(100_000);
        }
        self.w16(HDA_REG_CORBWP, 0);
        self.corb_wp = 0;

        // Choose largest supported RIRB size (256 -> 16 -> 2).
        let rsz = self.r8(HDA_REG_RIRBSIZE);
        let (r_sel, r_len) = if (rsz & 0x40) != 0 {
            (0x02, 256)
        } else if (rsz & 0x20) != 0 {
            (0x01, 16)
        } else {
            (0x00, 2)
        };
        self.w8(HDA_REG_RIRBSIZE, (rsz & 0xFC) | r_sel);
        self.rirb_entries = r_len;
        self.w32(HDA_REG_RIRBLBASE, rirb_phys as u32);
        self.w32(HDA_REG_RIRBUBASE, (rirb_phys >> 32) as u32);
        self.w16(HDA_REG_RIRBWP, RIRBWP_RST);
        self.w16(HDA_REG_RINTCNT, 1);
        self.rirb_rp = 0;

        self.w8(HDA_REG_CORBCTL, CORBCTL_RUN);
        self.w8(HDA_REG_RIRBCTL, RIRBCTL_DMAEN);
        true
    }

    fn send_raw_verb_immediate(&self, verb: u32) -> Option<u32> {
        for _ in 0..200 {
            if (self.r16(HDA_REG_ICIS) & ICIS_ICB) == 0 {
                break;
            }
            sys::thread_sleep_ns(50_000);
        }
        if self.r16(HDA_REG_ICIS) & ICIS_ICB != 0 {
            return None;
        }
        self.w16(HDA_REG_ICIS, ICIS_IRV);
        self.w32(HDA_REG_ICOI, verb);
        self.w16(HDA_REG_ICIS, ICIS_ICB);
        for _ in 0..200 {
            let st = self.r16(HDA_REG_ICIS);
            if (st & ICIS_ICB) == 0 && (st & ICIS_IRV) != 0 {
                let resp = self.r32(HDA_REG_ICII);
                self.w16(HDA_REG_ICIS, ICIS_IRV);
                return Some(resp);
            }
            sys::thread_sleep_ns(50_000);
        }
        None
    }

    fn send_raw_verb(&mut self, verb: u32) -> Option<u32> {
        if self.probe.as_mut().is_some_and(|budget| !budget.admit(sys::clock_ns())) {
            return None;
        }
        if self.use_immediate {
            return self.send_raw_verb_immediate(verb);
        }
        let next_wp = ((self.corb_wp as usize + 1) % self.corb_entries) as u16;
        // SAFETY: `self.corb_va` maps a DMA buffer of `self.corb_entries` 32-bit slots.
        unsafe {
            write_volatile((self.corb_va as *mut u32).add(next_wp as usize), verb);
        }
        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
        self.corb_wp = next_wp;
        self.w16(HDA_REG_CORBWP, next_wp);

        for _ in 0..200 {
            let wp = (self.r16(HDA_REG_RIRBWP) as usize) % self.rirb_entries;
            while (self.rirb_rp as usize) != wp {
                let next_rp = ((self.rirb_rp as usize + 1) % self.rirb_entries) as u16;
                self.rirb_rp = next_rp;
                // SAFETY: `self.rirb_va` maps `self.rirb_entries` 8-byte `(resp, resp_ex)` entries.
                let (resp, resp_ex) = unsafe {
                    let base = (self.rirb_va as *const u32).add((next_rp as usize) * 2);
                    (read_volatile(base), read_volatile(base.add(1)))
                };
                if hda_reply_matches(verb, resp_ex) {
                    return Some(resp);
                }
            }
            sys::thread_sleep_ns(50_000);
        }
        // A late DMA response must not satisfy the next command. Stop both
        // rings before switching to the immediate command interface.
        if !self.stop_rings() {
            return None;
        }
        self.use_immediate = true;
        self.send_raw_verb_immediate(verb)
    }

    fn verb(&mut self, codec: u8, nid: u8, verb_id: u32, payload: u8) -> Option<u32> {
        self.send_raw_verb(hda_verb12(codec, nid, verb_id, payload))
    }

    fn verb4(&mut self, codec: u8, nid: u8, verb_id_hi: u32, payload: u16) -> Option<u32> {
        self.send_raw_verb(hda_verb4(codec, nid, verb_id_hi, payload))
    }

    fn probe_codec_routes(&mut self, codec: u8) -> Option<Vec<HdaOutputPath>> {
        let root_sub = self.verb(codec, 0, VERB_GET_PARAM, PARAM_SUB_NODE_COUNT as u8)?;
        for fg_nid in hda_subnodes(root_sub)? {
            let fgt = self.verb(codec, fg_nid, VERB_GET_PARAM, PARAM_FUNC_GROUP_TYPE as u8)?;
            if (fgt & 0xFF) as u8 != FGT_AUDIO_FUNCTION_GROUP {
                continue;
            }
            // Power on AFG (D0).
            self.verb(codec, fg_nid, VERB_SET_POWER_STATE, 0x00)?;
            sys::thread_sleep_ns(2_000_000);

            let afg_out_amp = self.verb(codec, fg_nid, VERB_GET_PARAM, PARAM_OUT_AMP_CAP as u8)?;
            let sub = self.verb(codec, fg_nid, VERB_GET_PARAM, PARAM_SUB_NODE_COUNT as u8)?;
            let Some(nodes) = hda_subnodes(sub) else { continue };
            let mut widgets = Vec::with_capacity(nodes.len());
            for nid in nodes {
                let wcap = self.verb(codec, nid, VERB_GET_PARAM, PARAM_AUDIO_WIDGET_CAP as u8)?;
                let wtype = ((wcap >> 20) & 0x0F) as u8;
                let pin_caps = if wtype == WTYPE_PIN {
                    self.verb(codec, nid, VERB_GET_PARAM, PARAM_PIN_CAPS as u8)?
                } else {
                    0
                };
                let config_default = if wtype == WTYPE_PIN {
                    self.verb(codec, nid, VERB_GET_CONFIG_DEFAULT, 0)?
                } else {
                    0
                };
                let out_amp_cap = if (wcap & (1 << 2)) != 0 {
                    self.verb(codec, nid, VERB_GET_PARAM, PARAM_OUT_AMP_CAP as u8)?
                } else {
                    0
                };
                let in_amp_cap = if (wcap & (1 << 1)) != 0 {
                    self.verb(codec, nid, VERB_GET_PARAM, PARAM_IN_AMP_CAP as u8)?
                } else {
                    0
                };
                let mut conn_list = Vec::new();
                if (wcap & (1 << 8)) != 0 {
                    let cl_len_raw = self.verb(codec, nid, VERB_GET_PARAM, PARAM_CONN_LIST_LEN as u8)?;
                    let long_form = (cl_len_raw & 0x80) != 0;
                    let cl_len = (cl_len_raw & 0x7F) as usize;
                    if !long_form {
                        let mut off = 0usize;
                        while off < cl_len {
                            let raw = self.verb(codec, nid, VERB_GET_CONN_LIST, off as u8)?;
                            decode_conn_list_short(raw, cl_len - off, &mut conn_list);
                            if conn_list.len() > 256 {
                                return None;
                            }
                            off += 4;
                        }
                    } else {
                        let mut off = 0usize;
                        while off < cl_len {
                            let raw = self.verb(codec, nid, VERB_GET_CONN_LIST, off as u8)?;
                            for k in 0..2 {
                                if off + k < cl_len {
                                    let nid16 = ((raw >> (k * 16)) & 0xFFFF) as u16;
                                    if nid16 != 0 && nid16 < 256 {
                                        conn_list.push(nid16 as u8);
                                    }
                                }
                            }
                            off += 2;
                        }
                    }
                }
                widgets.push(HdaWidgetInfo {
                    nid,
                    wtype,
                    wcap,
                    pin_caps,
                    config_default,
                    out_amp_cap,
                    in_amp_cap,
                    conn_list,
                });
            }
            let paths = find_output_paths(&widgets, afg_out_amp);
            if !paths.is_empty() {
                self.microphone = corgos_audio::capture::find_microphone(&widgets);
                return Some(paths);
            }
        }
        Some(Vec::new())
    }

    fn configure_routes(&mut self, volume_pct: u32) -> Option<()> {
        let codec = self.codec_addr;
        let paths = self.paths.clone();
        for p in &paths {
            self.verb(codec, p.dac_nid, VERB_SET_POWER_STATE, 0x00)?;
            self.verb(codec, p.pin_nid, VERB_SET_POWER_STATE, 0x00)?;
            self.verb4(
                codec,
                p.dac_nid,
                VERB_SET_STREAM_FORMAT,
                HDA_FMT_48KHZ_16BIT_STEREO,
            )?;
            self.verb(
                codec,
                p.dac_nid,
                VERB_SET_CONV_STREAM_CHAN,
                STREAM_TAG << 4,
            )?;

            for hop in &p.hops {
                self.verb(codec, hop.nid, VERB_SET_POWER_STATE, 0x00)?;
                self.verb(codec, hop.nid, VERB_SET_CONN_SELECT, hop.connection)?;
                if hop.input_amp {
                    self.send_raw_verb(hda_amp_verb(
                        codec, hop.nid, false, true, hop.connection, false, 0,
                    ))?;
                }
                if hop.output_amp && hop.nid != p.pin_nid {
                    self.send_raw_verb(hda_amp_verb(
                        codec, hop.nid, true, false, 0, false, 0,
                    ))?;
                }
            }
            self.set_path_gain(p, volume_pct)?;

            let pin_ctrl = 0x40u8 | if p.pin_hp_drive { 0x80 } else { 0 };
            self.verb(codec, p.pin_nid, VERB_SET_PIN_WIDGET_CTRL, pin_ctrl)?;
            if p.pin_has_eapd {
                self.verb(codec, p.pin_nid, VERB_SET_EAPD_BTLENABLE, 0x02)?;
            }
        }
        Some(())
    }

    // A pin without an output amplifier needs no gain verb. Some codecs
    // route a spurious pin gain write to the DAC, silencing the whole mix.
    fn set_path_gain(&mut self, path: &HdaOutputPath, volume_pct: u32) -> Option<()> {
        for (nid, cap) in [
            (path.dac_nid, path.dac_out_amp_cap),
            (path.pin_nid, path.pin_out_amp_cap),
        ] {
            if let Some(cap) = cap {
                let (mute, gain) = compute_hw_amp_gain(cap, volume_pct);
                self.send_raw_verb(hda_amp_verb(
                    self.codec_addr, nid, true, false, 0, mute, gain,
                ))?;
            }
        }
        Some(())
    }

    fn apply_volume(&mut self, volume_pct: u32) {
        for path in &self.paths.clone() {
            let _ = self.set_path_gain(path, volume_pct);
        }
    }

    fn start_output_stream(&mut self, bdl_phys: u64) {
        let base = hda_sd_base(self.out_sd_idx);
        // Reset stream descriptor.
        self.w32(base + HDA_SD_CTL, 0);
        for _ in 0..50 {
            if (self.r32(base + HDA_SD_CTL) & SD_CTL_RUN) == 0 {
                break;
            }
            sys::thread_sleep_ns(100_000);
        }
        self.w32(base + HDA_SD_CTL, SD_CTL_SRST);
        for _ in 0..50 {
            if (self.r32(base + HDA_SD_CTL) & SD_CTL_SRST) != 0 {
                break;
            }
            sys::thread_sleep_ns(100_000);
        }
        self.w32(base + HDA_SD_CTL, 0);
        for _ in 0..50 {
            if (self.r32(base + HDA_SD_CTL) & SD_CTL_SRST) == 0 {
                break;
            }
            sys::thread_sleep_ns(100_000);
        }

        // Clear stream status flags and program cyclic BDL parameters.
        self.w8(base + HDA_SD_STS, SD_STS_BCIS | SD_STS_FIFOE | SD_STS_DESE);
        self.w32(base + HDA_SD_CBL, RING_DMA_BYTES as u32);
        self.w16(base + HDA_SD_LVI, (BDL_PERIODS - 1) as u16);
        self.w16(base + HDA_SD_FMT, HDA_FMT_48KHZ_16BIT_STEREO);
        self.w32(base + HDA_SD_BDPL, bdl_phys as u32);
        self.w32(base + HDA_SD_BDPU, (bdl_phys >> 32) as u32);

        // Enable controller global + output stream interrupts.
        let int_mask = INTCTL_GIE | INTCTL_CIE | (1u32 << self.out_sd_idx);
        self.w32(HDA_REG_INTCTL, int_mask);

        // Start DMA output stream (tag = 1 in bits 23:20).
        let ctl = SD_CTL_RUN
            | SD_CTL_IOCE
            | SD_CTL_FEIE
            | SD_CTL_DEIE
            | ((STREAM_TAG as u32) << 20);
        self.w32(base + HDA_SD_CTL, ctl);
        self.stream_running = true;
    }

    fn refill_completed_periods(&mut self, ring: &mut PcmPlaybackRing) {
        if !self.stream_running {
            return;
        }
        let base = hda_sd_base(self.out_sd_idx);
        let sts = self.r8(base + HDA_SD_STS);
        if (sts & (SD_STS_BCIS | SD_STS_FIFOE | SD_STS_DESE)) != 0 {
            self.w8(base + HDA_SD_STS, sts & (SD_STS_BCIS | SD_STS_FIFOE | SD_STS_DESE));
        }
        let rirb_sts = self.r8(HDA_REG_RIRBSTS);
        if (rirb_sts & RIRBSTS_RINTFL) != 0 {
            self.w8(HDA_REG_RIRBSTS, rirb_sts);
        }

        let lpib = (self.r32(base + HDA_SD_LPIB) as usize) % RING_DMA_BYTES;
        let cur_period = lpib / PERIOD_BYTES;
        let mut guard = 0usize;
        while ((self.last_filled_period + 1) % BDL_PERIODS) != cur_period && guard < BDL_PERIODS {
            let p = (self.last_filled_period + 1) % BDL_PERIODS;
            // SAFETY: `self.pcm_dma_va` maps `BDL_PERIODS * PERIOD_BYTES` RW DMA bytes exclusively in `audiod`.
            let dst = unsafe {
                core::slice::from_raw_parts_mut(
                    (self.pcm_dma_va as usize + p * PERIOD_BYTES) as *mut u8,
                    PERIOD_BYTES,
                )
            };
            self.period_frames[p] = ring.queued_frames().min(PERIOD_BYTES / 4);
            ring.drain_to_dma_period(dst);
            self.last_filled_period = p;
            guard += 1;
        }
    }
}

fn format_proc_audio(hw: Option<&HdaHw>, ring: &PcmPlaybackRing) -> String {
    match hw {
        Some(h) => {
            let mut routes_str = String::new();
            for p in &h.paths {
                let kind = match p.pin_device {
                    PIN_DEV_SPEAKER => "speaker",
                    PIN_DEV_HP_OUT => "headphone",
                    PIN_DEV_LINE_OUT => "lineout",
                    _ => "analog",
                };
                if !routes_str.is_empty() {
                    routes_str.push_str(", ");
                }
                routes_str.push_str(&format!("{kind}(dac={:#x}->pin={:#x})", p.dac_nid, p.pin_nid));
            }
            format!(
                "driver: intel_hda\npci: {:04x}:{:04x}\ncodec: #{} vendor={:#010x}\nroutes: {}\nstreams: iss={} oss={} active_out_sd={}\nformat: {}Hz 16bit {}ch\nvolume: {}%{}\nrunning: {}\nqueued_frames: {}\nframes_played: {}\nunderruns: {}\nirqs: {}\n",
                h.vendor_id,
                h.device_id,
                h.codec_addr,
                h.codec_vendor,
                routes_str,
                h.iss,
                h.oss,
                h.out_sd_idx,
                AUDIO_OUTPUT_RATE,
                AUDIO_OUTPUT_CHANNELS,
                ring.volume_pct(),
                if ring.is_muted() { " (muted)" } else { "" },
                if h.stream_running { "yes" } else { "no" },
                ring.queued_frames(),
                ring.frames_played,
                ring.underruns,
                h.irq_count,
            )
        }
        None => format!(
            "driver: virtual\nformat: {}Hz 16bit {}ch\nvolume: {}%{}\nrunning: yes\nqueued_frames: {}\nframes_played: {}\nunderruns: {}\n",
            AUDIO_OUTPUT_RATE,
            AUDIO_OUTPUT_CHANNELS,
            ring.volume_pct(),
            if ring.is_muted() { " (muted)" } else { "" },
            ring.queued_frames(),
            ring.frames_played,
            ring.underruns,
        ),
    }
}

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(arg0: u64) -> ! {
    let cfg = read_boot_config(arg0);
    let _ = sys::thread_set_affinity(cfg.target_cpu);

    let mut ring = PcmPlaybackRing::new();
    let scratch_va = heap::reserve_va_range(AUDIO_MAX_IPC_BYTES as u64);

    let mut hw: Option<HdaHw> = None;
    let mut irq_notif: CapId = 0;

    if (cfg.hw_present & 1) != 0 && cfg.bar_phys != 0 {
        let mmio_pages = (cfg.bar_size.max(16384) as usize).div_ceil(PAGE_SIZE) as u64;
        let mmio_va = heap::reserve_va_range(mmio_pages * PAGE_SIZE as u64);
        if sys::mmio_map(CAP_SELF_ASPACE, SLOT_HW_REG, mmio_va, mmio_pages).is_ok() {
            let vid = (cfg.device_cfg_off & 0xFFFF) as u16;
            let did = (cfg.device_cfg_off >> 16) as u16;
            if let Ok(n) = sys::cap_create(CapKind::Notification, 0, 0, 0) {
                if sys::irq_bind(SLOT_HW_IRQ, n, 1, cfg.target_cpu).is_ok() {
                    irq_notif = n;
                }
            }
            uprintln!("[audiod] Probing HDA {vid:04x}:{did:04x} on CPU {}", cfg.target_cpu);
            hw = HdaHw::init(mmio_va, vid, did);
            if let Some(ref h) = hw {
                uprintln!(
                    "[audiod] Intel HDA ({:04x}:{:04x}) codec={} online on CPU {} (irq={}, 48kHz 16-bit stereo, volume={}%)",
                    h.vendor_id,
                    h.device_id,
                    h.codec_addr,
                    cfg.target_cpu,
                    cfg.irq_num,
                    ring.volume_pct()
                );
            }
        }
    }

    if hw.is_none() {
        uprintln!(
            "[audiod] virtual audio sink online on CPU {} (48kHz 16-bit stereo, volume={}%)",
            cfg.target_cpu,
            ring.volume_pct()
        );
    }

    signal_daemon_ready();

    let mut virtual_clock = VirtualClock::new(sys::clock_ns());
    let mut virtual_sink_buf = [0u8; PERIOD_BYTES];
    let mut playback = playback::Playback::default();
    let mut microphone = microphone::Microphone::default();

    loop {
        let mut wait_items = [
            EventWaitItem {
                cap: SLOT_SVC_EP,
                kind: 1,
                user_data: 1,
                triggered_badge: 0,
            },
            EventWaitItem {
                cap: irq_notif,
                kind: 0,
                user_data: 2,
                triggered_badge: 0,
            },
        ];
        let wait_count = if irq_notif != 0 { 2 } else { 1 };
        // When audio is queued, keep a 20 ms fallback wake for virtual sink or coalesced IRQs;
        // when idle with no queued audio, block indefinitely with zero CPU usage.
        let timeout_ns = if playback.active() || microphone.active() {
            10_000_000
        } else if ring.queued_frames() > 0 {
            20_000_000
        } else {
            0
        };
        let _ = sys::event_wait(&mut wait_items[..wait_count], timeout_ns);
        playback.expire(&mut ring, &mut hw);
        microphone.expire(&mut hw);

        if wait_count == 2 && wait_items[1].triggered_badge != 0 {
            if let Some(ref mut h) = hw {
                h.irq_count = h.irq_count.saturating_add(1);
                h.refill_completed_periods(&mut ring);
            }
            let _ = sys::irq_ack(SLOT_HW_IRQ);
        } else if let Some(ref mut h) = hw {
            if playback.active() || ring.queued_frames() > 0 {
                h.refill_completed_periods(&mut ring);
            }
        } else {
            let mut rem = virtual_clock.due(sys::clock_ns());
            while rem > 0 && (playback.active() || ring.queued_frames() > 0) {
                let take = rem.min(PERIOD_BYTES / 4);
                ring.drain_to_dma_period(&mut virtual_sink_buf[..take * 4]);
                rem -= take;
            }
        }

        if wait_items[0].triggered_badge != 0 {
            let batch = (wait_items[0].triggered_badge as usize).clamp(1, 16);
            for _ in 0..batch {
                let Ok((msg, reply_cap)) = sys::ipc_try_recv(SLOT_SVC_EP) else {
                    break;
                };
                if msg.tag == corgos_abi::posix::PosixOp::Microphone as u64 {
                    microphone.handle(&mut hw, &msg, reply_cap, scratch_va);
                    continue;
                }
                if msg.tag == corgos_abi::posix::PosixOp::AudioStream as u64 {
                    playback.handle(&msg, reply_cap, scratch_va, &mut ring, &mut hw);
                    continue;
                }
                let shm0 = if msg.cap_count > 0 { msg.caps[0] } else { 0 };
                let mut rep = IpcMsg::default();
                match msg.tag {
                    AUDIO_OP_GET_INFO => {
                        let info = AudioInfo {
                            hw_present: hw.is_some(),
                            stream_running: hw.as_ref().is_none_or(|h| h.stream_running),
                            muted: ring.is_muted(),
                            sample_rate: AUDIO_OUTPUT_RATE,
                            channels: AUDIO_OUTPUT_CHANNELS,
                            volume_pct: ring.volume_pct(),
                            queued_frames: ring.queued_frames() as u32,
                            frames_played: ring.frames_played,
                            underruns: ring.underruns,
                            irq_count: hw.as_ref().map_or(0, |h| h.irq_count),
                        };
                        rep.words = info.pack_words();
                    }
                    AUDIO_OP_SET_VOLUME => {
                        let vol = (msg.words[0] as u32).min(100);
                        ring.set_volume_pct(vol);
                        if let Some(ref mut h) = hw {
                            h.apply_volume(ring.effective_volume_pct());
                        }
                        rep.words[0] = vol as u64;
                        rep.words[1] = u64::from(ring.is_muted());
                    }
                    AUDIO_OP_ADJUST_VOLUME => {
                        let delta = (msg.words[0] as i64).clamp(-100, 100) as i32;
                        let (vol, muted) = ring.adjust_volume(delta);
                        if let Some(ref mut h) = hw {
                            h.apply_volume(ring.effective_volume_pct());
                        }
                        uprintln!(
                            "[audiod] volume: {}%{}",
                            vol,
                            if muted { " (muted)" } else { "" }
                        );
                        rep.words[0] = vol as u64;
                        rep.words[1] = u64::from(muted);
                    }
                    AUDIO_OP_TOGGLE_MUTE => {
                        let muted = match msg.words[0] {
                            1 => {
                                ring.set_muted(true);
                                true
                            }
                            2 => {
                                ring.set_muted(false);
                                false
                            }
                            _ => ring.toggle_mute(),
                        };
                        if let Some(ref mut h) = hw {
                            h.apply_volume(ring.effective_volume_pct());
                        }
                        uprintln!(
                            "[audiod] volume: {}%{}",
                            ring.volume_pct(),
                            if muted { " (muted)" } else { "" }
                        );
                        rep.words[0] = ring.volume_pct() as u64;
                        rep.words[1] = u64::from(muted);
                    }
                    AUDIO_OP_CLEAR_QUEUE => {
                        if msg.words[5] == 0 {
                            playback.cancel(&mut ring, &mut hw);
                        }
                        ring.clear_input(msg.words[5]);
                        rep.words[0] = 0;
                    }
                    AUDIO_OP_GET_QUEUED => {
                        let (queued, free) = ring.input_frames(msg.words[5]);
                        rep.words[0] = queued as u64;
                        rep.words[1] = free as u64;
                    }
                    AUDIO_OP_WRITE_PCM => {
                        let byte_len = (msg.words[0] as usize).min(AUDIO_MAX_IPC_BYTES);
                        let src_rate = if msg.words[1] == 0 {
                            AUDIO_OUTPUT_RATE
                        } else {
                            msg.words[1] as u32
                        };
                        let channels = if msg.words[2] == 0 {
                            AUDIO_OUTPUT_CHANNELS
                        } else {
                            msg.words[2] as u32
                        };
                        let mut accepted = 0usize;
                        if shm0 != 0 && matches!(channels, 1 | 2) && byte_len >= channels as usize * 2 {
                            let pages = byte_len.div_ceil(PAGE_SIZE) as u64;
                            if sys::vm_map(CAP_SELF_ASPACE, shm0, scratch_va, VmPerms::READ, pages)
                                .is_ok()
                            {
                                // Failed mappings or incomplete frames leave a live call alone.
                                playback.cancel(&mut ring, &mut hw);
                                // SAFETY: `scratch_va` maps `shm0` readable for `pages * 4096 >= byte_len` bytes.
                                let src = unsafe {
                                    core::slice::from_raw_parts(scratch_va as *const u8, byte_len)
                                };
                                accepted = ring.push_input(msg.words[5], src, src_rate, channels);
                                let _ = sys::vm_unmap(CAP_SELF_ASPACE, scratch_va, pages);
                            }
                        }
                        if let Some(ref mut h) = hw {
                            h.refill_completed_periods(&mut ring);
                        }
                        rep.words[0] = accepted as u64;
                        rep.words[1] = ring.input_frames(msg.words[5]).0 as u64;
                    }
                    AUDIO_OP_PROC_INFO => {
                        let mut text = format_proc_audio(hw.as_ref(), &ring);
                        text.push_str(&alloc::format!(
                            "active_inputs: {}\nmixed_frames: {}\n",
                            ring.active_inputs(),
                            ring.mixed_frames
                        ));
                        text.push_str(if microphone.active() {
                            "microphone: active\n"
                        } else if hw.as_ref().is_some_and(|h| h.microphone.is_some()) {
                            "microphone: closed\n"
                        } else {
                            "microphone: unavailable\n"
                        });
                        let bytes = text.as_bytes();
                        let n = bytes.len().min(4096);
                        if shm0 != 0
                            && n > 0
                            && sys::vm_map(
                                CAP_SELF_ASPACE,
                                shm0,
                                scratch_va,
                                VmPerms::READ | VmPerms::WRITE,
                                1,
                            )
                            .is_ok()
                        {
                            // SAFETY: `scratch_va` maps `shm0` RW for 4096 >= n bytes.
                            let dst = unsafe {
                                core::slice::from_raw_parts_mut(scratch_va as *mut u8, n)
                            };
                            dst.copy_from_slice(&bytes[..n]);
                            let _ = sys::vm_unmap(CAP_SELF_ASPACE, scratch_va, 1);
                            rep.words[0] = n as u64;
                        }
                    }
                    _ => {}
                }
                if shm0 != 0 {
                    let _ = sys::cap_delete(shm0);
                }
                let _ = sys::ipc_reply(reply_cap, &rep);
            }
        }
    }
}
