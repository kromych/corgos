//! Intel Gen9 / Gen9LP / Gen9.5 2D display driver (`#![forbid(unsafe_code)]`).
//!
//! Targets:
//! - Intel Kaby Lake-R GT2 UHD Graphics 620 (`8086:5917`, Dell XPS 13 9370, 4K eDP)
//! - Intel Gemini Lake GT1 UHD Graphics 600 (`8086:3185`, GPD MicroPC, 720x1280 MIPI-DSI)
//! - Additional Skylake, Apollo Lake, Kaby Lake, Coffee Lake, and Whiskey Lake iGPUs.
//!
//! Design:
//! - Preserves the UEFI-trained eDP/MIPI-DSI link, DPLL, CDCLK, and backlight (never issues
//!   `GDRST` or touches panel power sequencing).
//! - Probes active display pipe (`A`/`B`/`C`) and primary plane geometry via BAR0 MMIO.
//! - Enables and acknowledges Display Engine VBlank MSI interrupts (`MASTER_IRQ` +
//!   `DE_PIPE_IMR/IIR/IER`).
//! - Maps a 4-page (16 KiB) 64x64 ARGB8888 cursor surface into the BAR0 GGTT and drives
//!   the hardware cursor plane (`CUR_CTL`/`CUR_BASE`/`CUR_POS`), including 90-degree
//!   clockwise bitmap and signed-coordinate transformation for portrait panels.
//! - Provides a verified Gen9 `BCS0` 2D blitter command encoder (`XY_COLOR_BLT`,
//!   `XY_SRC_COPY_BLT`, `MI_FLUSH_DW`); live scanout uses BAR0 DE + HW cursor + VBlank MSI
//!   and linear BAR2 (`GMADR`) blits so GT Forcewake / Execlist LRC setup is not required.

#![forbid(unsafe_code)]

use crate::blit::Rotation;

pub const INTEL_VENDOR_ID: u16 = 0x8086;

/// BAR0 (GTTMMADR) is 16 MiB on Gen9/Gen9LP/Gen9.5: lower 8 MiB MMIO, upper 8 MiB GGTT.
pub const GEN9_MMIO_SIZE: usize = 8 * 1024 * 1024;
pub const GEN9_GGTT_OFFSET: usize = 8 * 1024 * 1024;
pub const GEN9_BAR0_SIZE: usize = 16 * 1024 * 1024;

/// Intel Display Engine master and pipe interrupt registers (Gen8/Gen9/Gen9LP/Gen9.5).
pub const GEN8_MASTER_IRQ: usize = 0x44200;
pub const GEN8_MASTER_IRQ_CONTROL: u32 = 1 << 31;
pub const GEN8_DE_PIPE_A_IRQ: u32 = 1 << 16;
pub const GEN8_DE_PIPE_B_IRQ: u32 = 1 << 17;
pub const GEN8_DE_PIPE_C_IRQ: u32 = 1 << 18;
pub const GEN8_GT_BCS_IRQ: u32 = 1 << 1;

pub const GEN8_DE_PIPE_ISR_BASE: usize = 0x44400;
pub const GEN8_DE_PIPE_IMR_BASE: usize = 0x44404;
pub const GEN8_DE_PIPE_IIR_BASE: usize = 0x44408;
pub const GEN8_DE_PIPE_IER_BASE: usize = 0x4440C;
pub const GEN8_DE_PIPE_STRIDE: usize = 0x10;
pub const GEN8_PIPE_VBLANK: u32 = 1 << 0;
pub const GEN8_PIPE_FLIP_DONE: u32 = 1 << 3;

/// Per-pipe and dedicated transcoder display registers (`pipe` in `0..=2`, stride `0x1000`).
pub const PIPE_SRC_BASE: usize = 0x6001C;
pub const PIPE_CONF_BASE: usize = 0x70008;
/// Dedicated eDP transcoder configuration (Intel Gen9/9.5 laptops such as Dell XPS 13 9370).
pub const TRANS_EDP_CONF: usize = 0x7F008;
/// Dedicated MIPI-DSI transcoder configuration (Intel Gen9LP such as GPD MicroPC).
pub const TRANS_DSI0_CONF: usize = 0x7B008;
pub const TRANS_DSI1_CONF: usize = 0x7B808;
pub const PIPE_FRMCOUNT_BASE: usize = 0x70040;
pub const PIPE_CONF_ENABLE: u32 = 1 << 31;
pub const PIPE_CONF_STATE_ENABLE: u32 = 1 << 30;

/// Primary plane 1A/1B/1C registers (`pipe` stride `0x1000`).
pub const PLANE_CTL_1_BASE: usize = 0x70180;
pub const PLANE_STRIDE_1_BASE: usize = 0x70188;
pub const PLANE_POS_1_BASE: usize = 0x7018C;
pub const PLANE_SIZE_1_BASE: usize = 0x70190;
pub const PLANE_SURF_1_BASE: usize = 0x7019C;
pub const PLANE_OFFSET_1_BASE: usize = 0x701A4;
pub const PLANE_WM_1_0_BASE: usize = 0x70240;
pub const PLANE_BUF_CFG_1_BASE: usize = 0x7027C;
pub const PLANE_CTL_ENABLE: u32 = 1 << 31;
pub const PLANE_CTL_TILED_MASK: u32 = 0x7 << 10;

/// Hardware cursor plane, DDB allocation, and watermark registers (`pipe` stride `0x1000`).
pub const CUR_CTL_BASE: usize = 0x70080;
pub const CUR_BASE_BASE: usize = 0x70084;
pub const CUR_POS_BASE: usize = 0x70088;
pub const CUR_WM_0_BASE: usize = 0x70140;
pub const CUR_WM_TRANS_BASE: usize = 0x70168;
pub const CUR_BUF_CFG_BASE: usize = 0x7017C;
pub const CUR_MODE_DISABLE: u32 = 0x00;
/// 64x64 ARGB 8:8:8:8 cursor plane format (`MCURSOR_MODE_64_ARGB_AX`).
pub const CUR_MODE_64_ARGB_AX: u32 = 0x27;
pub const CUR_POS_SIGN_X: u32 = 1 << 15;
pub const CUR_POS_SIGN_Y: u32 = 1 << 31;
/// Level-0 cursor watermark: `PLANE_WM_EN | (2 lines << 14) | 8 blocks`.
pub const CUR_WM_L0_64X64: u32 = (1 << 31) | (2 << 14) | 8;
/// Number of DDB blocks reserved for a 64x64 ARGB cursor plane (matches i915 `skl_ddb`).
pub const CUR_DDB_BLOCKS: u32 = 32;

/// Pipe FIFO underrun status bit in `GEN8_DE_PIPE_IIR` / `IER` / `IMR`.
pub const GEN8_PIPE_FIFO_UNDERRUN: u32 = 1 << 31;
/// eDP Panel Self Refresh control register (diagnostic readout).
pub const EDP_PSR_CTL: usize = 0x6F800;

/// Gen9 Blitter Command Streamer (`BCS0`) MMIO register offsets.
pub const BCS_RING_TAIL: usize = 0x22030;
pub const BCS_RING_HEAD: usize = 0x22034;
pub const BCS_RING_START: usize = 0x22038;
pub const BCS_RING_CTL: usize = 0x2203C;
pub const BCS_ACTHD: usize = 0x22074;
pub const BCS_HWS_PGA: usize = 0x22080;

/// Gen8/Gen9 48-bit addressing 2D blitter command opcodes.
pub const MI_NOOP: u32 = 0x0000_0000;
pub const MI_USER_INTERRUPT: u32 = 0x02 << 23;
pub const MI_FLUSH_DW_CMD: u32 = (0x26 << 23) | 2;
/// `XY_COLOR_BLT`: client 2D (`2 << 29`), opcode `0x50`, RGB+Alpha write (`3 << 20`), len `5` (7 dwords).
pub const XY_COLOR_BLT_CMD: u32 = (2 << 29) | (0x50 << 22) | (3 << 20) | 5;
/// `XY_SRC_COPY_BLT`: client 2D (`2 << 29`), opcode `0x53`, RGB+Alpha write (`3 << 20`), len `8` (10 dwords).
pub const XY_SRC_COPY_BLT_CMD: u32 = (2 << 29) | (0x53 << 22) | (3 << 20) | 8;
/// BR13 32-bit color depth (`3 << 24`) + ROP `0xF0` (PATCOPY) or `0xCC` (SRCCOPY).
pub const BLT_BR13_32BPP: u32 = 3 << 24;
pub const BLT_ROP_PATCOPY: u32 = 0xF0 << 16;
pub const BLT_ROP_SRCCOPY: u32 = 0xCC << 16;

/// 4 pages = 16 KiB for a 64x64x4-byte ARGB8888 cursor surface.
pub const CURSOR_DIM: usize = 64;
pub const CURSOR_BYTES: usize = CURSOR_DIM * CURSOR_DIM * 4;
pub const CURSOR_PAGES: usize = CURSOR_BYTES / 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IntelGen {
    Gen9,
    Gen9Lp,
    Gen95,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IntelGpuId {
    pub device_id: u16,
    pub gen: IntelGen,
    pub name: &'static str,
}

/// Supported Intel Gen9 / Gen9LP / Gen9.5 integrated GPUs.
pub const SUPPORTED_INTEL_GPUS: &[IntelGpuId] = &[
    IntelGpuId {
        device_id: 0x5917,
        gen: IntelGen::Gen95,
        name: "Intel UHD 620 (KBL-R)",
    },
    IntelGpuId {
        device_id: 0x3185,
        gen: IntelGen::Gen9Lp,
        name: "Intel UHD 600 (GLK)",
    },
    IntelGpuId {
        device_id: 0x3184,
        gen: IntelGen::Gen9Lp,
        name: "Intel UHD 605 (GLK)",
    },
    IntelGpuId {
        device_id: 0x5916,
        gen: IntelGen::Gen95,
        name: "Intel HD 620 (KBL)",
    },
    IntelGpuId {
        device_id: 0x591B,
        gen: IntelGen::Gen95,
        name: "Intel HD 630 (KBL)",
    },
    IntelGpuId {
        device_id: 0x5912,
        gen: IntelGen::Gen95,
        name: "Intel HD 630 (KBL-S)",
    },
    IntelGpuId {
        device_id: 0x591E,
        gen: IntelGen::Gen95,
        name: "Intel HD 615 (KBL-Y)",
    },
    IntelGpuId {
        device_id: 0x5926,
        gen: IntelGen::Gen95,
        name: "Intel Iris Plus 640 (KBL)",
    },
    IntelGpuId {
        device_id: 0x5927,
        gen: IntelGen::Gen95,
        name: "Intel Iris Plus 650 (KBL)",
    },
    IntelGpuId {
        device_id: 0x5A84,
        gen: IntelGen::Gen9Lp,
        name: "Intel HD 505 (APL)",
    },
    IntelGpuId {
        device_id: 0x5A85,
        gen: IntelGen::Gen9Lp,
        name: "Intel HD 500 (APL)",
    },
    IntelGpuId {
        device_id: 0x1916,
        gen: IntelGen::Gen9,
        name: "Intel HD 520 (SKL)",
    },
    IntelGpuId {
        device_id: 0x191B,
        gen: IntelGen::Gen9,
        name: "Intel HD 530 (SKL)",
    },
    IntelGpuId {
        device_id: 0x1912,
        gen: IntelGen::Gen9,
        name: "Intel HD 530 (SKL-S)",
    },
    IntelGpuId {
        device_id: 0x3E92,
        gen: IntelGen::Gen95,
        name: "Intel UHD 630 (CFL)",
    },
    IntelGpuId {
        device_id: 0x3E9B,
        gen: IntelGen::Gen95,
        name: "Intel UHD 630 (CFL-H)",
    },
    IntelGpuId {
        device_id: 0x3EA0,
        gen: IntelGen::Gen95,
        name: "Intel UHD 620 (WHL)",
    },
    IntelGpuId {
        device_id: 0x9B41,
        gen: IntelGen::Gen95,
        name: "Intel UHD (CML)",
    },
];

pub fn lookup_intel_gpu(vendor_id: u16, device_id: u16) -> Option<IntelGpuId> {
    if vendor_id != INTEL_VENDOR_ID {
        return None;
    }
    SUPPORTED_INTEL_GPUS
        .iter()
        .copied()
        .find(|g| g.device_id == device_id)
}

/// Abstract MMIO + GGTT register access for Intel Gen9/Gen9.5 BAR0 (`GTTMMADR`).
pub trait Gen9Mmio {
    fn read32(&self, offset: usize) -> u32;
    fn write32(&mut self, offset: usize, val: u32);
    fn read64(&self, offset: usize) -> u64;
    fn write64(&mut self, offset: usize, val: u64);
    fn clock_ns(&self) -> u64;
}

/// Read after the surface write so the next frame transition proves the
/// double-buffered update latched. A 30 Hz sink can take over 33 ms. Bound
/// both elapsed time and polls, including when the clock or scanout stops.
pub(crate) fn wait_for_frame<M: Gen9Mmio>(
    mmio: &M,
    pipe: u8,
    delay_us: &mut impl FnMut(u64),
) -> bool {
    let reg = PIPE_FRMCOUNT_BASE + pipe_offset(pipe);
    let mut start = mmio.read32(reg);
    let deadline = mmio.clock_ns().saturating_add(75_000_000);
    for _ in 0..75 {
        delay_us(1_000);
        let frame = mmio.read32(reg);
        // A powered-down MMIO read can return all ones. Require two
        // distinct usable samples even when the first read is invalid.
        if start == u32::MAX {
            start = frame;
        } else if frame != u32::MAX && frame != start {
            return true;
        }
        if mmio.clock_ns() >= deadline {
            break;
        }
    }
    false
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ActivePipeInfo {
    pub pipe: u8,
    pub plane_ctl: u32,
    pub plane_width: u32,
    pub plane_height: u32,
    pub plane_stride_bytes: u32,
    pub plane_surf_ggtt: u32,
    pub plane_linear: bool,
    pub plane_buf_cfg: u32,
    pub cur_buf_cfg: u32,
    pub pipe_src_width: u32,
    pub pipe_src_height: u32,
    pub frame_count: u32,
}

#[inline]
pub const fn pipe_offset(pipe: u8) -> usize {
    (pipe as usize) * 0x1000
}

#[inline]
pub const fn de_pipe_irq_bit(pipe: u8) -> u32 {
    match pipe {
        0 => GEN8_DE_PIPE_A_IRQ,
        1 => GEN8_DE_PIPE_B_IRQ,
        _ => GEN8_DE_PIPE_C_IRQ,
    }
}

/// Encode a Gen8/Gen9 64-bit GGTT page table entry (4 KiB page, present).
#[inline]
pub const fn encode_ggtt_pte(phys_addr: u64) -> u64 {
    (phys_addr & 0x0000_007F_FFFF_F000) | 0x01
}

/// Encode signed cursor `(x, y)` coordinates into Intel Gen9 `CUR_POS`.
#[inline]
pub const fn encode_cur_pos(x: i32, y: i32) -> u32 {
    let (sx, ax) = if x < 0 {
        (CUR_POS_SIGN_X, (-x) as u32 & 0x1FFF)
    } else {
        (0, (x as u32) & 0x1FFF)
    };
    let (sy, ay) = if y < 0 {
        (CUR_POS_SIGN_Y, (-y) as u32 & 0x1FFF)
    } else {
        (0, (y as u32) & 0x1FFF)
    };
    sx | ax | sy | (ay << 16)
}

/// Transform a logical cursor top-left `(lx, ly)` and 64x64 bitmap into physical
/// `CUR_POS` coordinates accounting for panel rotation and HiDPI scale.
///
/// For `Cw90` (portrait `phys_w x phys_h`, e.g. GPD MicroPC `720x1280`):
/// logical `(lx + cx, ly + cy)` maps to physical `(phys_w - 1 - (ly + cy), lx + cx)`,
/// so placing the CW90-rotated 64x64 cursor bitmap at `(phys_w - 64 - ly, lx)` aligns
/// pixel `(63 - cy, cx)` onto the exact physical scanout coordinate.
#[inline]
pub const fn transform_cursor_pos(
    lx: i32,
    ly: i32,
    phys_w: u32,
    phys_h: u32,
    rotation: Rotation,
    scale: u32,
) -> (i32, i32) {
    let sx = lx * (scale as i32);
    let sy = ly * (scale as i32);
    match rotation {
        Rotation::Deg0 => (sx, sy),
        Rotation::Cw90 => ((phys_w as i32) - (CURSOR_DIM as i32) - sy, sx),
        Rotation::Deg180 => (
            (phys_w as i32) - (CURSOR_DIM as i32) - sx,
            (phys_h as i32) - (CURSOR_DIM as i32) - sy,
        ),
        Rotation::Cw270 => (sy, (phys_h as i32) - (CURSOR_DIM as i32) - sx),
    }
}

/// Rotate and optionally 2x-upscale a 64x64 ARGB8888 cursor bitmap for the hardware plane.
pub fn transform_cursor_bitmap(
    src_logical: &[u32; CURSOR_DIM * CURSOR_DIM],
    dst_phys: &mut [u32; CURSOR_DIM * CURSOR_DIM],
    rotation: Rotation,
    scale: u32,
) {
    dst_phys.fill(0);
    let s = scale.clamp(1, 2) as usize;
    for ly in 0..(CURSOR_DIM / s) {
        for lx in 0..(CURSOR_DIM / s) {
            let px_val = src_logical[ly * CURSOR_DIM + lx];
            if px_val == 0 {
                continue;
            }
            for dy in 0..s {
                for dx in 0..s {
                    let sx = lx * s + dx;
                    let sy = ly * s + dy;
                    let (rx, ry) = match rotation {
                        Rotation::Deg0 => (sx, sy),
                        Rotation::Cw90 => (CURSOR_DIM - 1 - sy, sx),
                        Rotation::Deg180 => (CURSOR_DIM - 1 - sx, CURSOR_DIM - 1 - sy),
                        Rotation::Cw270 => (sy, CURSOR_DIM - 1 - sx),
                    };
                    dst_phys[ry * CURSOR_DIM + rx] = px_val;
                }
            }
        }
    }
}

/// Probe active Intel Gen9/Gen9LP/Gen9.5 display pipe and primary plane without resetting hardware.
///
/// Checks `PLANE_CTL_1(pipe).ENABLE` and primary plane dimensions (`>= 64x64`), which are
/// uniform across DP/HDMI (`PIPE_CONF` `0x70008..0x72008`), eDP (`TRANS_EDP_CONF` `0x7F008`
/// on Dell XPS 13 9370), and Gen9LP MIPI-DSI (`BXT_MIPI_PORT_CTRL` on GPD MicroPC).
pub fn probe_active_pipe<M: Gen9Mmio>(mmio: &M) -> Option<ActivePipeInfo> {
    for pipe in 0..3u8 {
        let off = pipe_offset(pipe);
        let plane_ctl = mmio.read32(PLANE_CTL_1_BASE + off);
        if (plane_ctl & PLANE_CTL_ENABLE) == 0 {
            continue;
        }
        let size_reg = mmio.read32(PLANE_SIZE_1_BASE + off);
        let plane_width = (size_reg & 0x1FFF) + 1;
        let plane_height = ((size_reg >> 16) & 0x1FFF) + 1;
        if plane_width < 64 || plane_height < 64 {
            continue;
        }
        let stride_units = mmio.read32(PLANE_STRIDE_1_BASE + off) & 0x3FF;
        let plane_linear = (plane_ctl & PLANE_CTL_TILED_MASK) == 0;
        let plane_stride_bytes = if plane_linear {
            stride_units * 64
        } else {
            stride_units * 512
        };
        let plane_surf_ggtt = mmio.read32(PLANE_SURF_1_BASE + off) & 0xFFFF_F000;
        let plane_buf_cfg = mmio.read32(PLANE_BUF_CFG_1_BASE + off);
        let cur_buf_cfg = mmio.read32(CUR_BUF_CFG_BASE + off);
        let src_reg = mmio.read32(PIPE_SRC_BASE + off);
        let pipe_src_width = ((src_reg >> 16) & 0x1FFF) + 1;
        let pipe_src_height = (src_reg & 0x1FFF) + 1;
        let frame_count = mmio.read32(PIPE_FRMCOUNT_BASE + off);
        return Some(ActivePipeInfo {
            pipe,
            plane_ctl,
            plane_width,
            plane_height,
            plane_stride_bytes,
            plane_surf_ggtt,
            plane_linear,
            plane_buf_cfg,
            cur_buf_cfg,
            pipe_src_width,
            pipe_src_height,
            frame_count,
        });
    }
    None
}

/// Choose a safe 1 MiB-aligned GGTT address above the active primary framebuffer and below
/// the 256 MiB BAR2 aperture for the 16 KiB hardware cursor surface.
pub fn choose_cursor_ggtt_addr(
    plane_surf_ggtt: u32,
    fb_bytes: u32,
    aperture_bytes: u32,
) -> Option<u32> {
    let fb_end = plane_surf_ggtt.checked_add(fb_bytes)?;
    let padded = fb_end.checked_add(0x0010_0000)?;
    let aligned = (padded + 0x000F_FFFF) & !0x000F_FFFF;
    let limit = aperture_bytes.min(256 * 1024 * 1024);
    if aligned.checked_add(CURSOR_BYTES as u32)? <= limit {
        Some(aligned)
    } else if limit >= 0x0100_0000 && plane_surf_ggtt >= 0x0020_0000 {
        Some(0x0010_0000)
    } else {
        None
    }
}

/// Stateful Intel Gen9/Gen9LP/Gen9.5 display controller handle.
#[derive(Debug, Clone, Copy)]
pub struct IntelGen9Display {
    pub gpu: IntelGpuId,
    pub pipe_info: ActivePipeInfo,
    pub vblank_enabled: bool,
    pub vblank_count: u64,
    pub fifo_underruns: u64,
    pub hw_cursor_ggtt: Option<u32>,
    pub hw_cursor_visible: bool,
    orig_plane_buf_cfg: u32,
    orig_cur_buf_cfg: u32,
    ddb_carved: bool,
}

/// Decode a Gen9 `*_BUF_CFG` register into `(start_block, end_block)` inclusive.
#[inline]
pub const fn decode_ddb(reg: u32) -> (u32, u32) {
    (reg & 0x3FF, (reg >> 16) & 0x3FF)
}

#[inline]
pub const fn encode_ddb(start: u32, end: u32) -> u32 {
    ((end & 0x3FF) << 16) | (start & 0x3FF)
}

impl IntelGen9Display {
    pub fn probe<M: Gen9Mmio>(gpu: IntelGpuId, mmio: &M) -> Option<Self> {
        let pipe_info = probe_active_pipe(mmio)?;
        Some(Self {
            gpu,
            pipe_info,
            vblank_enabled: false,
            vblank_count: 0,
            fifo_underruns: 0,
            hw_cursor_ggtt: None,
            hw_cursor_visible: false,
            orig_plane_buf_cfg: pipe_info.plane_buf_cfg,
            orig_cur_buf_cfg: pipe_info.cur_buf_cfg,
            ddb_carved: false,
        })
    }

    /// Enable Display Engine VBlank and FIFO-underrun reporting on the active pipe.
    pub fn enable_vblank_irq<M: Gen9Mmio>(&mut self, mmio: &mut M) {
        let p = self.pipe_info.pipe as usize;
        let imr_reg = GEN8_DE_PIPE_IMR_BASE + p * GEN8_DE_PIPE_STRIDE;
        let iir_reg = GEN8_DE_PIPE_IIR_BASE + p * GEN8_DE_PIPE_STRIDE;
        let ier_reg = GEN8_DE_PIPE_IER_BASE + p * GEN8_DE_PIPE_STRIDE;

        let bits = GEN8_PIPE_VBLANK | GEN8_PIPE_FIFO_UNDERRUN;
        mmio.write32(iir_reg, bits);
        let imr = mmio.read32(imr_reg);
        mmio.write32(imr_reg, imr & !bits);
        let ier = mmio.read32(ier_reg);
        mmio.write32(ier_reg, ier | bits);

        let master = mmio.read32(GEN8_MASTER_IRQ);
        mmio.write32(GEN8_MASTER_IRQ, master | GEN8_MASTER_IRQ_CONTROL);
        let _ = mmio.read32(GEN8_MASTER_IRQ);
        self.vblank_enabled = true;
    }

    /// Disable VBlank interrupt delivery for this pipe.
    pub fn disable_vblank_irq<M: Gen9Mmio>(&mut self, mmio: &mut M) {
        let p = self.pipe_info.pipe as usize;
        let imr_reg = GEN8_DE_PIPE_IMR_BASE + p * GEN8_DE_PIPE_STRIDE;
        let ier_reg = GEN8_DE_PIPE_IER_BASE + p * GEN8_DE_PIPE_STRIDE;
        let bits = GEN8_PIPE_VBLANK | GEN8_PIPE_FIFO_UNDERRUN;
        let imr = mmio.read32(imr_reg);
        mmio.write32(imr_reg, imr | bits);
        let ier = mmio.read32(ier_reg);
        mmio.write32(ier_reg, ier & !bits);
        self.vblank_enabled = false;
    }

    /// Handle a Display Engine MSI interrupt following Intel's Gen8/Gen9 master-gate sequence.
    /// Returns `(saw_vblank, saw_fifo_underrun, hpd_port_mask)`.
    pub fn handle_irq<M: Gen9Mmio>(&mut self, mmio: &mut M) -> (bool, bool, u32) {
        // Gate master interrupt control while draining IIR so MSI re-triggers on new edges.
        let master = mmio.read32(GEN8_MASTER_IRQ);
        mmio.write32(GEN8_MASTER_IRQ, master & !GEN8_MASTER_IRQ_CONTROL);

        let mut saw_vblank = false;
        let mut saw_underrun = false;
        let pipe_bit = de_pipe_irq_bit(self.pipe_info.pipe);
        if (master & pipe_bit) != 0 {
            let p = self.pipe_info.pipe as usize;
            let iir_reg = GEN8_DE_PIPE_IIR_BASE + p * GEN8_DE_PIPE_STRIDE;
            let iir = mmio.read32(iir_reg);
            if iir != 0 {
                mmio.write32(iir_reg, iir);
                if (iir & GEN8_PIPE_VBLANK) != 0 {
                    self.vblank_count = self.vblank_count.wrapping_add(1);
                    saw_vblank = true;
                }
                if (iir & GEN8_PIPE_FIFO_UNDERRUN) != 0 {
                    self.fifo_underruns = self.fifo_underruns.wrapping_add(1);
                    saw_underrun = true;
                }
            }
        }
        let hpd_mask = crate::intel_ext::handle_hpd_irq(mmio, master, self.gpu.gen);

        if self.vblank_enabled {
            mmio.write32(GEN8_MASTER_IRQ, GEN8_MASTER_IRQ_CONTROL);
            let _ = mmio.read32(GEN8_MASTER_IRQ);
        }
        (saw_vblank, saw_underrun, hpd_mask)
    }

    /// Re-target VBlank/cursor tracking to `new_pipe` (e.g., Pipe B on external display switch).
    #[allow(clippy::too_many_arguments)]
    pub fn switch_active_pipe<M: Gen9Mmio>(
        &mut self,
        mmio: &mut M,
        new_pipe: u8,
        plane_width: u32,
        plane_height: u32,
        plane_stride_bytes: u32,
        plane_surf_ggtt: u32,
        plane_buf_cfg: u32,
    ) {
        let was_vbl = self.vblank_enabled;
        if self.hw_cursor_visible {
            self.disable_hw_cursor(mmio);
        }
        if was_vbl {
            self.disable_vblank_irq(mmio);
        }
        self.pipe_info.pipe = new_pipe;
        self.pipe_info.plane_width = plane_width;
        self.pipe_info.plane_height = plane_height;
        self.pipe_info.plane_stride_bytes = plane_stride_bytes;
        self.pipe_info.plane_surf_ggtt = plane_surf_ggtt;
        self.pipe_info.plane_buf_cfg = plane_buf_cfg;
        self.pipe_info.pipe_src_width = plane_width;
        self.pipe_info.pipe_src_height = plane_height;
        self.orig_plane_buf_cfg = plane_buf_cfg;
        self.orig_cur_buf_cfg = 0;
        self.ddb_carved = false;
        if was_vbl {
            self.enable_vblank_irq(mmio);
        }
    }

    pub fn read_frame_count<M: Gen9Mmio>(&self, mmio: &M) -> u32 {
        mmio.read32(PIPE_FRMCOUNT_BASE + pipe_offset(self.pipe_info.pipe))
    }

    /// Program 4 GGTT PTEs for the 16 KiB physically contiguous cursor buffer, carve out a
    /// non-overlapping 32-block Display Data Buffer (`CUR_BUF_CFG`) + Level-0 watermark
    /// (`CUR_WM_0`), and enable the 64x64 ARGB8888 hardware cursor plane on the active pipe.
    ///
    /// Wait for a frame between shrinking `PLANE_BUF_CFG_1` and enabling `CUR_BUF_CFG`
    /// so primary and cursor planes never overlap in the Display Data Buffer (avoiding Gen9
    /// Pipe FIFO underruns). Returns `false` if safe non-overlapping DDB allocation is not
    /// possible, allowing callers to stay on the software cursor with zero flicker.
    pub fn enable_hw_cursor<M: Gen9Mmio, F: FnMut(u64)>(
        &mut self,
        mmio: &mut M,
        cursor_phys_base: u64,
        cursor_ggtt_addr: u32,
        init_phys_x: i32,
        init_phys_y: i32,
        mut delay_us: F,
    ) -> bool {
        if (cursor_phys_base & 0xFFF) != 0 || (cursor_ggtt_addr & 0xFFF) != 0 {
            return false;
        }
        let off = pipe_offset(self.pipe_info.pipe);
        let p_ddb = mmio.read32(PLANE_BUF_CFG_1_BASE + off);
        let c_ddb = mmio.read32(CUR_BUF_CFG_BASE + off);
        let (p_start, p_end) = decode_ddb(p_ddb);
        let (c_start, c_end) = decode_ddb(c_ddb);

        // Determine non-overlapping cursor DDB range.
        let cur_ddb_reg = if c_end > c_start
            && (c_end - c_start + 1) >= 8
            && (p_end == 0 || c_start > p_end || c_end < p_start)
        {
            c_ddb
        } else if p_end >= p_start + CUR_DDB_BLOCKS + 32 {
            // Check primary plane L0 watermark blocks so shrinking primary DDB cannot starve it.
            let p_wm0 = mmio.read32(PLANE_WM_1_0_BASE + off);
            let p_wm_blocks = p_wm0 & 0x3FF;
            let new_p_end = p_end - CUR_DDB_BLOCKS;
            if (new_p_end - p_start + 1) <= p_wm_blocks + 16 {
                return false;
            }
            if !self.ddb_carved {
                self.orig_plane_buf_cfg = p_ddb;
                self.orig_cur_buf_cfg = c_ddb;
            }
            // Phase 1: shrink Primary Plane DDB and latch on VBlank before cursor uses the freed blocks.
            let surf = mmio.read32(PLANE_SURF_1_BASE + off);
            mmio.write32(PLANE_BUF_CFG_1_BASE + off, encode_ddb(p_start, new_p_end));
            mmio.write32(PLANE_SURF_1_BASE + off, surf);
            if !wait_for_frame(mmio, self.pipe_info.pipe, &mut delay_us) {
                mmio.write32(PLANE_BUF_CFG_1_BASE + off, p_ddb);
                mmio.write32(PLANE_SURF_1_BASE + off, surf);
                return false;
            }
            self.ddb_carved = true;
            encode_ddb(new_p_end + 1, p_end)
        } else {
            return false;
        };

        let first_page = (cursor_ggtt_addr as usize) / 4096;
        for i in 0..CURSOR_PAGES {
            let pte_off = GEN9_GGTT_OFFSET + (first_page + i) * 8;
            if pte_off + 8 > GEN9_BAR0_SIZE {
                return false;
            }
            let pte = encode_ggtt_pte(cursor_phys_base + (i as u64) * 4096);
            mmio.write64(pte_off, pte);
        }
        let last_off = GEN9_GGTT_OFFSET + (first_page + CURSOR_PAGES - 1) * 8;
        let _ = mmio.read64(last_off);

        // Phase 2: program non-overlapping cursor DDB + L0 watermark (disable L1..L7 + trans WM).
        mmio.write32(CUR_BUF_CFG_BASE + off, cur_ddb_reg);
        mmio.write32(CUR_WM_0_BASE + off, CUR_WM_L0_64X64);
        for lvl in 1..8usize {
            mmio.write32(CUR_WM_0_BASE + off + lvl * 4, 0);
        }
        mmio.write32(CUR_WM_TRANS_BASE + off, 0);

        // Phase 3: arm cursor plane registers; writing CUR_BASE latches all cursor state on Gen9.
        mmio.write32(CUR_POS_BASE + off, encode_cur_pos(init_phys_x, init_phys_y));
        mmio.write32(CUR_CTL_BASE + off, CUR_MODE_64_ARGB_AX);
        mmio.write32(CUR_BASE_BASE + off, cursor_ggtt_addr);
        self.hw_cursor_ggtt = Some(cursor_ggtt_addr);
        self.hw_cursor_visible = true;
        true
    }

    /// Move the active hardware cursor plane (single double-buffered update).
    pub fn move_hw_cursor<M: Gen9Mmio>(&self, mmio: &mut M, phys_x: i32, phys_y: i32) {
        if let Some(ggtt) = self.hw_cursor_ggtt {
            if self.hw_cursor_visible {
                let off = pipe_offset(self.pipe_info.pipe);
                mmio.write32(CUR_POS_BASE + off, encode_cur_pos(phys_x, phys_y));
                mmio.write32(CUR_BASE_BASE + off, ggtt);
            }
        }
    }

    /// Hide/disable the hardware cursor plane and restore original primary-plane DDB allocation.
    pub fn disable_hw_cursor<M: Gen9Mmio>(&mut self, mmio: &mut M) {
        let off = pipe_offset(self.pipe_info.pipe);
        mmio.write32(CUR_CTL_BASE + off, CUR_MODE_DISABLE);
        mmio.write32(CUR_WM_0_BASE + off, 0);
        mmio.write32(CUR_BUF_CFG_BASE + off, self.orig_cur_buf_cfg);
        mmio.write32(CUR_BASE_BASE + off, 0);
        if self.ddb_carved && self.orig_plane_buf_cfg != 0 {
            let surf = mmio.read32(PLANE_SURF_1_BASE + off);
            mmio.write32(PLANE_BUF_CFG_1_BASE + off, self.orig_plane_buf_cfg);
            mmio.write32(PLANE_SURF_1_BASE + off, surf);
            self.ddb_carved = false;
        }
        self.hw_cursor_visible = false;
    }
}

/// Verified Gen9 `BCS0` 2D Blitter command buffer builder (fixed capacity, zero allocations).
#[derive(Debug, Clone)]
pub struct Bcs0CmdBuilder<const N: usize> {
    dwords: [u32; N],
    len: usize,
}

impl<const N: usize> Default for Bcs0CmdBuilder<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> Bcs0CmdBuilder<N> {
    pub const fn new() -> Self {
        Self {
            dwords: [0; N],
            len: 0,
        }
    }

    pub fn clear(&mut self) {
        self.len = 0;
    }

    pub fn as_slice(&self) -> &[u32] {
        &self.dwords[..self.len]
    }

    fn push(&mut self, dw: u32) -> bool {
        if self.len >= N {
            return false;
        }
        self.dwords[self.len] = dw;
        self.len += 1;
        true
    }

    /// Emit `XY_COLOR_BLT` (32-bit solid fill into a linear surface at `dst_ggtt`).
    #[allow(clippy::too_many_arguments)]
    pub fn push_color_fill(
        &mut self,
        dst_ggtt: u64,
        dst_pitch_bytes: u16,
        x1: u16,
        y1: u16,
        x2: u16,
        y2: u16,
        color_xrgb: u32,
    ) -> bool {
        if self.len + 7 > N || x2 <= x1 || y2 <= y1 || dst_pitch_bytes == 0 {
            return false;
        }
        let br13 = BLT_BR13_32BPP | BLT_ROP_PATCOPY | (dst_pitch_bytes as u32);
        let dst_xy1 = ((y1 as u32) << 16) | (x1 as u32);
        let dst_xy2 = ((y2 as u32) << 16) | (x2 as u32);
        self.push(XY_COLOR_BLT_CMD)
            && self.push(br13)
            && self.push(dst_xy1)
            && self.push(dst_xy2)
            && self.push(dst_ggtt as u32)
            && self.push((dst_ggtt >> 32) as u32)
            && self.push(color_xrgb)
    }

    /// Emit `XY_SRC_COPY_BLT` (32-bit rectangle blit from linear `src_ggtt` to `dst_ggtt`).
    #[allow(clippy::too_many_arguments)]
    pub fn push_src_copy(
        &mut self,
        src_ggtt: u64,
        src_pitch_bytes: u16,
        src_x: u16,
        src_y: u16,
        dst_ggtt: u64,
        dst_pitch_bytes: u16,
        dst_x1: u16,
        dst_y1: u16,
        width: u16,
        height: u16,
    ) -> bool {
        if self.len + 10 > N
            || width == 0
            || height == 0
            || src_pitch_bytes == 0
            || dst_pitch_bytes == 0
        {
            return false;
        }
        let dst_x2 = match dst_x1.checked_add(width) {
            Some(v) => v,
            None => return false,
        };
        let dst_y2 = match dst_y1.checked_add(height) {
            Some(v) => v,
            None => return false,
        };
        let br13 = BLT_BR13_32BPP | BLT_ROP_SRCCOPY | (dst_pitch_bytes as u32);
        self.push(XY_SRC_COPY_BLT_CMD)
            && self.push(br13)
            && self.push(((dst_y1 as u32) << 16) | (dst_x1 as u32))
            && self.push(((dst_y2 as u32) << 16) | (dst_x2 as u32))
            && self.push(dst_ggtt as u32)
            && self.push((dst_ggtt >> 32) as u32)
            && self.push(((src_y as u32) << 16) | (src_x as u32))
            && self.push(src_pitch_bytes as u32)
            && self.push(src_ggtt as u32)
            && self.push((src_ggtt >> 32) as u32)
    }

    /// Emit `MI_FLUSH_DW` + optional `MI_USER_INTERRUPT` and pad to an 8-byte boundary.
    pub fn push_flush_and_pad(&mut self, seqno_ggtt: u64, seqno: u32, notify_irq: bool) -> bool {
        let needed = 4 + usize::from(notify_irq) + 1;
        if self.len + needed > N {
            return false;
        }
        let ok = self.push(MI_FLUSH_DW_CMD | (1 << 14))
            && self.push((seqno_ggtt as u32) | (1 << 2))
            && self.push((seqno_ggtt >> 32) as u32)
            && self.push(seqno);
        if !ok {
            return false;
        }
        if notify_irq && !self.push(MI_USER_INTERRUPT) {
            return false;
        }
        if (self.len & 1) != 0 {
            return self.push(MI_NOOP);
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::collections::BTreeMap;

    #[derive(Default)]
    struct MockGen9Mmio<'a> {
        regs32: BTreeMap<usize, u32>,
        regs64: BTreeMap<usize, u64>,
        elapsed_us: Option<&'a core::cell::Cell<u64>>,
    }

    impl Gen9Mmio for MockGen9Mmio<'_> {
        fn clock_ns(&self) -> u64 {
            self.elapsed_us.map_or(0, |us| us.get() * 1_000)
        }
        fn read32(&self, offset: usize) -> u32 {
            let value = *self.regs32.get(&offset).unwrap_or(&0);
            if offset == PIPE_FRMCOUNT_BASE {
                return value.wrapping_add((self.clock_ns() * 30 / 1_000_000_000) as u32);
            }
            value
        }
        fn write32(&mut self, offset: usize, val: u32) {
            // Emulate W1C for DE_PIPE_IIR registers.
            if offset == GEN8_DE_PIPE_IIR_BASE
                || offset == GEN8_DE_PIPE_IIR_BASE + GEN8_DE_PIPE_STRIDE
                || offset == GEN8_DE_PIPE_IIR_BASE + 2 * GEN8_DE_PIPE_STRIDE
            {
                let cur = *self.regs32.get(&offset).unwrap_or(&0);
                self.regs32.insert(offset, cur & !val);
            } else {
                self.regs32.insert(offset, val);
            }
        }
        fn read64(&self, offset: usize) -> u64 {
            *self.regs64.get(&offset).unwrap_or(&0)
        }
        fn write64(&mut self, offset: usize, val: u64) {
            self.regs64.insert(offset, val);
        }
    }

    #[test]
    fn frame_wait_handles_30hz_wrap_and_late_wakeups() {
        let us = core::cell::Cell::new(0);
        let mut mmio = MockGen9Mmio {
            elapsed_us: Some(&us),
            ..MockGen9Mmio::default()
        };
        // Treat initial all-ones as unreadable. A single subsequent
        // register value, even zero, cannot prove that a frame advanced.
        mmio.regs32.insert(PIPE_FRMCOUNT_BASE, u32::MAX);
        assert!(wait_for_frame(&mmio, 0, &mut |n| us.set(us.get() + n)));
        assert_eq!(us.get(), 67_000);
        // Frozen Pipe B with a delayed first wake hits the wall-clock cap.
        us.set(0);
        assert!(!wait_for_frame(&mmio, 1, &mut |_| us.set(us.get() + 80_000)));
        assert_eq!(us.get(), 80_000);
    }

    #[test]
    fn test_lookup_xps_9370_and_gpd_micropc_ids() {
        let xps = lookup_intel_gpu(0x8086, 0x5917).expect("XPS 9370 UHD 620");
        assert_eq!(xps.gen, IntelGen::Gen95);
        let gpd = lookup_intel_gpu(0x8086, 0x3185).expect("GPD MicroPC UHD 600");
        assert_eq!(gpd.gen, IntelGen::Gen9Lp);
        assert!(lookup_intel_gpu(0x10DE, 0x5917).is_none());
        assert!(lookup_intel_gpu(0x8086, 0x9999).is_none());
    }

    #[test]
    fn test_probe_vblank_irq_and_hw_cursor_gpd_cw90() {
        let mut mmio = MockGen9Mmio::default();
        // Simulate GPD MicroPC Pipe A active at 720x1280 portrait linear GOP surface.
        mmio.regs32.insert(PIPE_CONF_BASE, PIPE_CONF_ENABLE | PIPE_CONF_STATE_ENABLE);
        mmio.regs32.insert(PLANE_CTL_1_BASE, PLANE_CTL_ENABLE | (4 << 24));
        mmio.regs32.insert(PLANE_SIZE_1_BASE, (1279 << 16) | 719);
        mmio.regs32.insert(PLANE_STRIDE_1_BASE, (720 * 4) / 64);
        mmio.regs32.insert(PLANE_SURF_1_BASE, 0x0000_0000);
        mmio.regs32.insert(PLANE_BUF_CFG_1_BASE, encode_ddb(0, 1019));
        mmio.regs32.insert(PLANE_WM_1_0_BASE, (1 << 31) | (1 << 14) | 7);
        mmio.regs32.insert(PIPE_SRC_BASE, (719 << 16) | 1279);
        mmio.regs32.insert(PIPE_FRMCOUNT_BASE, 42);
        mmio.regs32.insert(GEN8_DE_PIPE_IMR_BASE, 0xFFFF_FFFF);

        let gpd = lookup_intel_gpu(0x8086, 0x3185).unwrap();
        let mut disp = IntelGen9Display::probe(gpd, &mmio).expect("active pipe A");
        assert_eq!(disp.pipe_info.pipe, 0);
        assert_eq!(disp.pipe_info.plane_width, 720);
        assert_eq!(disp.pipe_info.plane_height, 1280);
        assert_eq!(disp.pipe_info.plane_stride_bytes, 720 * 4);
        assert!(disp.pipe_info.plane_linear);
        assert_eq!(disp.read_frame_count(&mmio), 42);

        disp.enable_vblank_irq(&mut mmio);
        assert_eq!(mmio.read32(GEN8_DE_PIPE_IMR_BASE) & GEN8_PIPE_VBLANK, 0);
        assert_ne!(mmio.read32(GEN8_DE_PIPE_IER_BASE) & GEN8_PIPE_VBLANK, 0);
        assert_ne!(mmio.read32(GEN8_MASTER_IRQ) & GEN8_MASTER_IRQ_CONTROL, 0);

        // Simulate hardware VBlank assertion.
        mmio.regs32
            .insert(GEN8_MASTER_IRQ, GEN8_MASTER_IRQ_CONTROL | GEN8_DE_PIPE_A_IRQ);
        mmio.regs32.insert(GEN8_DE_PIPE_IIR_BASE, GEN8_PIPE_VBLANK);
        assert_eq!(disp.handle_irq(&mut mmio), (true, false, 0));
        assert_eq!(disp.vblank_count, 1);
        assert_eq!(mmio.read32(GEN8_DE_PIPE_IIR_BASE), 0);

        // Cursor GGTT + CW90 transform + non-overlapping DDB carving for logical (100, 700).
        let ggtt = choose_cursor_ggtt_addr(0, 720 * 1280 * 4, 256 * 1024 * 1024).unwrap();
        assert_eq!(ggtt, 0x0050_0000);
        let (px, py) = transform_cursor_pos(100, 700, 720, 1280, Rotation::Cw90, 1);
        assert_eq!((px, py), (-44, 100));
        // A stopped counter leaves the primary DDB intact and the cursor disabled.
        let mut polls = 0;
        assert!(!disp.enable_hw_cursor(&mut mmio, 0x1234_0000, ggtt, px, py, |_| polls += 1));
        assert_eq!(polls, 75);
        assert_eq!(mmio.read32(PLANE_BUF_CFG_1_BASE), encode_ddb(0, 1019));
        assert_eq!(mmio.read32(CUR_CTL_BASE), CUR_MODE_DISABLE);
        assert!(mmio.regs64.is_empty());

        // At 30 Hz the cursor cannot claim these blocks at the old 20 ms delay.
        let us = core::cell::Cell::new(0);
        mmio.elapsed_us = Some(&us);
        assert!(disp.enable_hw_cursor(&mut mmio, 0x1234_0000, ggtt, px, py, |n| us.set(us.get() + n)));
        assert_eq!(us.get(), 34_000);
        assert_eq!(mmio.read32(PLANE_BUF_CFG_1_BASE), encode_ddb(0, 987));
        assert_eq!(mmio.read32(CUR_BUF_CFG_BASE), encode_ddb(988, 1019));
        assert_eq!(mmio.read32(CUR_WM_0_BASE), CUR_WM_L0_64X64);
        assert_eq!(mmio.read32(CUR_CTL_BASE), CUR_MODE_64_ARGB_AX);
        assert_eq!(mmio.read32(CUR_BASE_BASE), ggtt);
        assert_eq!(
            mmio.read32(CUR_POS_BASE),
            CUR_POS_SIGN_X | 44 | (100 << 16)
        );
        // Disable restores original primary plane DDB allocation.
        disp.disable_hw_cursor(&mut mmio);
        assert_eq!(mmio.read32(PLANE_BUF_CFG_1_BASE), encode_ddb(0, 1019));
        assert_eq!(mmio.read32(CUR_CTL_BASE), CUR_MODE_DISABLE);
        let pte0 = mmio.read64(GEN9_GGTT_OFFSET + ((ggtt as usize) / 4096) * 8);
        assert_eq!(pte0, 0x1234_0001);
        let pte3 = mmio.read64(GEN9_GGTT_OFFSET + ((ggtt as usize) / 4096 + 3) * 8);
        assert_eq!(pte3, 0x1234_3001);

        // Verify cursor bitmap CW90 rotation places arrow tip (0,0) at (63,0).
        let mut src = [0u32; CURSOR_DIM * CURSOR_DIM];
        src[0] = 0xFFFF_FFFF;
        let mut dst = [0u32; CURSOR_DIM * CURSOR_DIM];
        transform_cursor_bitmap(&src, &mut dst, Rotation::Cw90, 1);
        assert_eq!(dst[63], 0xFFFF_FFFF);
        assert_eq!(dst[0], 0);
    }

    #[test]
    fn test_probe_edp_and_mipi_dsi_transcoders() {
        // Dell XPS 13 9370 eDP: TRANS_A_CONF (0x70008) is 0 while TRANS_EDP_CONF (0x7F008) is enabled.
        let mut xps_mmio = MockGen9Mmio::default();
        xps_mmio
            .regs32
            .insert(TRANS_EDP_CONF, PIPE_CONF_ENABLE | PIPE_CONF_STATE_ENABLE);
        xps_mmio.regs32.insert(PLANE_CTL_1_BASE, 0xC204_2400);
        xps_mmio.regs32.insert(PLANE_SIZE_1_BASE, 0x086F_0EFF); // 3840x2160
        let xps = probe_active_pipe(&xps_mmio).expect("XPS 9370 eDP pipe A");
        assert_eq!((xps.pipe, xps.plane_width, xps.plane_height), (0, 3840, 2160));

        // GPD MicroPC MIPI-DSI: TRANS_DSI0_CONF (0x7B008) enabled, TRANS_A_CONF is 0.
        let mut gpd_mmio = MockGen9Mmio::default();
        gpd_mmio
            .regs32
            .insert(TRANS_DSI0_CONF, PIPE_CONF_ENABLE | PIPE_CONF_STATE_ENABLE);
        gpd_mmio.regs32.insert(PLANE_CTL_1_BASE, PLANE_CTL_ENABLE | (4 << 24));
        gpd_mmio.regs32.insert(PLANE_SIZE_1_BASE, (1279 << 16) | 719);
        let gpd = probe_active_pipe(&gpd_mmio).expect("GPD MicroPC DSI pipe A");
        assert_eq!((gpd.pipe, gpd.plane_width, gpd.plane_height), (0, 720, 1280));
    }

    #[test]
    fn test_bcs0_command_encoder_packets() {
        let mut b = Bcs0CmdBuilder::<32>::new();
        assert!(b.push_color_fill(0x0010_0000, 1920 * 4, 10, 20, 110, 120, 0x0011_2233));
        assert!(b.push_src_copy(0x0020_0000, 1920 * 4, 0, 0, 0x0010_0000, 1920 * 4, 10, 20, 100, 100));
        assert!(b.push_flush_and_pad(0x0001_0000, 7, true));
        assert_eq!(b.as_slice().len() % 2, 0);
        assert_eq!(b.as_slice()[0], XY_COLOR_BLT_CMD);
        assert_eq!(b.as_slice()[7], XY_SRC_COPY_BLT_CMD);
    }
}
