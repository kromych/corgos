// SPDX-License-Identifier: GPL-2.0-or-later
//! Indexed world rendering. Both filters wrap tiled surfaces and treat the
//! outside of each sprite as transparent, distinct from every palette index.
use core::ptr::null_mut;

#[derive(Clone, Copy)]
pub(crate) struct Image {
    pub(crate) p: *mut u16,
    pub w: usize,
    pub h: usize,
}
const EMPTY: Image = Image {
    p: null_mut(),
    w: 0,
    h: 0,
};

#[derive(Clone, Copy)]
struct Slot {
    id: i32,
    shift: usize,
    image: Image,
}
const SLOTS: usize = 4096;
static mut IMAGES: [[Slot; SLOTS]; 3] = [[Slot {
    id: -1,
    shift: 0,
    image: EMPTY,
}; SLOTS]; 3];
pub static mut SHIFT: usize = 0;
pub static mut PITCH: i32 = 320;
pub static mut FLAT: Image = EMPTY;
unsafe extern "C" {
    fn malloc(n: usize) -> *mut u16;
    fn free(p: *mut u16);
    fn I_Error(msg: *const core::ffi::c_char, ...) -> !;
}

impl Image {
    pub unsafe fn new(w: usize, h: usize) -> Self {
        unsafe {
            if w == 0 || h == 0 || w > 32768 || h > 32768 || w * h > 67108864 {
                I_Error(c"Invalid artwork size".as_ptr());
            }
            let p = malloc(2 * w * h);
            if p.is_null() {
                I_Error(c"Out of memory for artwork".as_ptr());
            }
            p.write_bytes(255, w * h);
            Self { p, w, h }
        }
    }
    #[inline]
    pub unsafe fn read(&self, x: usize, y: usize) -> u16 {
        unsafe { *self.p.add(y * self.w + x) }
    }
    #[inline]
    pub unsafe fn write(&self, x: usize, y: usize, v: u16) {
        unsafe { *self.p.add(y * self.w + x) = v }
    }
    pub unsafe fn posts(&self, x: usize, offset: i32, mut col: *const u8) {
        unsafe {
            while *col != 255 {
                let y = offset + *col as i32;
                let len = *col.add(1) as usize;
                for j in 0..len {
                    let row = (y + j as i32) as usize;
                    if row < self.h {
                        self.write(x, row, *col.add(3 + j) as u16);
                    }
                }
                col = col.add(len + 4);
            }
        }
    }
    unsafe fn twice(self, tile: bool) -> Self {
        unsafe {
            let t = Self::new(self.w * 2, self.h * 2);
            for y in 0..self.h {
                for x in 0..self.w {
                    let c = self.read(x, y);
                    let u = if y == 0 {
                        if tile {
                            self.read(x, self.h - 1)
                        } else {
                            65535
                        }
                    } else {
                        self.read(x, y - 1)
                    };
                    let d = if y + 1 == self.h {
                        if tile { self.read(x, 0) } else { 65535 }
                    } else {
                        self.read(x, y + 1)
                    };
                    let l = if x == 0 {
                        if tile {
                            self.read(self.w - 1, y)
                        } else {
                            65535
                        }
                    } else {
                        self.read(x - 1, y)
                    };
                    let r = if x + 1 == self.w {
                        if tile { self.read(0, y) } else { 65535 }
                    } else {
                        self.read(x + 1, y)
                    };
                    let edge = u != d && l != r;
                    t.write(2 * x, 2 * y, if edge && u == l { u } else { c });
                    t.write(2 * x + 1, 2 * y, if edge && u == r { u } else { c });
                    t.write(2 * x, 2 * y + 1, if edge && d == l { d } else { c });
                    t.write(2 * x + 1, 2 * y + 1, if edge && d == r { d } else { c });
                }
            }
            t
        }
    }
}

// Keep just one scale per slot. Separate wall, flat and sprite identifiers
// and check the full key on every hit, including for large WADs.
pub unsafe fn clear() {
    unsafe {
        for table in &mut IMAGES[..] {
            for slot in table {
                if !slot.image.p.is_null() {
                    free(slot.image.p);
                    slot.image = EMPTY;
                }
            }
        }
        FLAT = EMPTY;
    }
}
unsafe fn fetch(kind: usize, id: i32, build: impl FnOnce() -> Image) -> Image {
    unsafe {
        let slot = &mut IMAGES[kind][id as usize % SLOTS];
        if !slot.image.p.is_null() {
            if slot.id == id && slot.shift == SHIFT {
                return slot.image;
            }
            free(slot.image.p);
        }
        let mut image = build();
        for _ in 0..SHIFT {
            let scaled = if MMPX {
                image.refine(kind != 2)
            } else {
                image.twice(kind != 2)
            };
            free(image.p);
            image = scaled;
        }
        // Transpose wall textures (`kind == 0`) to column-major storage once on cache fill so
        // `r_draw::textured` and `r_draw::grate` stream contiguous columns in L1 cache.
        if kind == 0 {
            let t = Image::new(image.w, image.h);
            for y in 0..image.h {
                let srow = image.p.add(y * image.w);
                for x in 0..image.w {
                    *t.p.add(x * image.h + y) = *srow.add(x);
                }
            }
            free(image.p);
            image = t;
        }
        *slot = Slot {
            id,
            shift: SHIFT,
            image,
        };
        image
    }
}
pub unsafe fn wall(id: i32) -> Image {
    unsafe { fetch(0, id, || crate::r_data::wall_image(id as usize)) }
}
pub unsafe fn set_flat(lump: i32, p: *const u8) {
    unsafe {
        FLAT = fetch(1, lump, || {
            let img = Image::new(64, 64);
            for i in 0..4096 {
                *img.p.add(i) = *p.add(i) as u16;
            }
            img
        })
    }
}
pub unsafe fn sprite(lump: i32, data: *const u8) -> Image {
    unsafe {
        fetch(2, lump, || {
            let w = data.cast::<u16>().read_unaligned() as usize;
            let h = data.add(2).cast::<u16>().read_unaligned() as usize;
            let img = Image::new(w, h);
            for x in 0..w {
                let off = data.add(8 + 4 * x).cast::<u32>().read_unaligned() as usize;
                img.posts(x, 0, data.add(off));
            }
            img
        })
    }
}

// Menus, the status bar and wipes use the original screen. Swap in the
// larger world buffer for the perspective pass, then track which logical
// pixels the interface paints, even if the palette index stays the same.
pub static mut ENABLED: bool = false;
// Input can arrive between drawing walls and sprites. Latch it once per view.
static mut REQUESTED: i32 = 1;
static mut RENDER: i32 = 1;
static mut ART: usize = 0;
static mut CACHED_SHIFT: usize = 0;
pub static mut READY: usize = 0;
static mut VIEW: [u8; 1280 * 800] = [0; 1280 * 800];
pub(crate) static mut COVERAGE: [bool; 320 * 200] = [false; 320 * 200];

#[cfg(feature = "desktop")]
#[unsafe(export_name = "R_GetRenderPreference")]
unsafe extern "C" fn render_preference() -> i32 {
    unsafe { if ENABLED { REQUESTED } else { 0 } }
}

#[cfg(feature = "desktop")]
#[unsafe(export_name = "R_GetArtPreference")]
unsafe extern "C" fn art_preference() -> i32 {
    unsafe { 1 << ART }
}

#[cfg(feature = "desktop")]
#[unsafe(export_name = "R_GetFilterPreference")]
unsafe extern "C" fn filter_preference() -> i32 {
    unsafe { i32::from(MMPX) }
}

#[cfg(feature = "desktop")]
pub unsafe fn configure() {
    unsafe {
        unsafe extern "C" {
            fn DesktopPreference(index: i32, fallback: i32) -> i32;
            static myargv: *const *const core::ffi::c_char;
            fn M_CheckParmWithArgs(name: *const core::ffi::c_char, n: i32) -> i32;
        }
        let factor = |name: &core::ffi::CStr, index: i32, maximum: i32| {
            if M_CheckParmWithArgs(name.as_ptr(), 0) == 0 {
                let n = DesktopPreference(index, maximum);
                return if n > 0 && n <= maximum && n & (n - 1) == 0 {
                    n
                } else {
                    maximum
                };
            }
            let p = M_CheckParmWithArgs(name.as_ptr(), 1);
            if p != 0 {
                match core::ffi::CStr::from_ptr(*myargv.add(p as usize + 1)).to_bytes() {
                    b"1" => return 1,
                    b"2" => return 2,
                    b"4" => return 4,
                    b"8" if maximum == 8 => return 8,
                    _ => {}
                }
            }
            I_Error(c"Use 1, 2 or 4 for -render-scale and 1, 2, 4 or 8 for -art-scale.".as_ptr())
        };
        ENABLED = M_CheckParmWithArgs(c"-classic".as_ptr(), 0) == 0;
        if ENABLED {
            REQUESTED = factor(c"-render-scale", 0, 4);
            ART = factor(c"-art-scale", 1, 8).trailing_zeros() as usize;
            MMPX = M_CheckParmWithArgs(c"-mmpx".as_ptr(), 0) != 0
                || (M_CheckParmWithArgs(c"-scale2x".as_ptr(), 0) == 0
                    && DesktopPreference(2, 0) == 1);
        }
    }
}
#[cfg(feature = "desktop")]
pub unsafe fn cycle(key: usize) {
    unsafe {
        if key == 300 {
            REQUESTED = if REQUESTED == 4 { 1 } else { REQUESTED * 2 };
        } else {
            ART = (ART + 1) % 4;
        }
    }
}
pub unsafe fn begin() -> *mut u8 {
    unsafe {
        if CACHED_SHIFT != ART {
            clear();
            CACHED_SHIFT = ART;
        }
        let old = crate::i_video::VIDEO;
        RENDER = REQUESTED;
        PITCH = 320 * RENDER;
        SHIFT = ART;
        crate::i_video::VIDEO = (&raw mut VIEW).cast();
        old
    }
}
pub unsafe fn finish(old: *mut u8, height: i32) {
    unsafe {
        let view = (&raw const VIEW).cast::<u8>();
        let scale = RENDER as usize;
        let pitch = PITCH as usize;
        READY = height as usize / scale;
        for y in 0..READY {
            for x in 0..320 {
                let c = *view.add(y * scale * pitch + x * scale);
                COVERAGE[y * 320 + x] = false;
                *old.add(y * 320 + x) = c;
            }
        }
        crate::i_video::VIDEO = old;
        PITCH = 320;
        SHIFT = 0;
    }
}
#[cfg(feature = "desktop")]
pub unsafe fn present(dst: *mut u32) {
    unsafe {
        let video = crate::i_video::VIDEO;
        let scale = RENDER as usize;
        let pitch = 320 * scale;
        let ratio = 4 / scale;
        let table = (&raw const crate::i_video::WIDE).cast::<u32>();
        let mut colors = [0u32; 256];
        for (i, p) in colors.iter_mut().enumerate() {
            let [b, g, r, _] = (*table.add(i)).to_le_bytes();
            *p = u32::from_le_bytes([r, g, b, 255]);
        }
        for y in 0usize..800 {
            let base = (y / 4) * 320;
            let world = y / 4 < READY;
            let row = dst.add(y * 1280);
            if !y.is_multiple_of(ratio) {
                row.copy_from_nonoverlapping(row.sub(1280), 1280);
                continue;
            }
            for x in 0..320 {
                let idx = base + x;
                let c = *video.add(idx);
                let out = row.add(4 * x);
                if world && !COVERAGE[idx] {
                    let src = (&raw const VIEW)
                        .cast::<u8>()
                        .add((y / ratio) * pitch + x * scale);
                    for i in 0..4 {
                        *out.add(i) = colors[*src.add(i / ratio) as usize];
                    }
                } else {
                    let v = colors[c as usize];
                    for i in 0..4 {
                        *out.add(i) = v;
                    }
                }
            }
        }
    }
}

pub fn is_enabled() -> bool {
    unsafe { ENABLED }
}

pub fn render_scale() -> usize {
    unsafe { RENDER.max(1) as usize }
}

pub fn art_scale() -> usize {
    unsafe { 1usize << ART }
}

/// Convert the current engine frame directly into an XRGB8888 (`0xFFRRGGBB`) destination
/// buffer of dimensions `dst_w x dst_h` (stride `dst_stride` pixels) without intermediate copies.
#[cfg(feature = "desktop")]
pub unsafe fn present_xrgb8888(dst: *mut u32, dst_w: usize, dst_h: usize, dst_stride: usize) {
    if dst.is_null() || dst_w == 0 || dst_h == 0 || dst_w > dst_stride {
        return;
    }
    unsafe {
        let video = crate::i_video::VIDEO;
        if video.is_null() {
            return;
        }
        let table = (&raw const crate::i_video::WIDE).cast::<u32>();
        let mut colors = [0u32; 256];
        for (i, p) in colors.iter_mut().enumerate() {
            *p = 0xFF00_0000 | *table.add(i);
        }

        if !ENABLED {
            // Classic 320x200 indexed framebuffer path.
            if dst_w == 640 && dst_h == 400 {
                for sy in 0..200usize {
                    let srow = video.add(sy * 320);
                    let d0 = dst.add((sy * 2) * dst_stride);
                    for x in 0..320usize {
                        let c = *colors.get_unchecked(*srow.add(x) as usize);
                        *d0.add(x * 2) = c;
                        *d0.add(x * 2 + 1) = c;
                    }
                    core::ptr::copy_nonoverlapping(d0, dst.add((sy * 2 + 1) * dst_stride), 640);
                }
                return;
            }
            let max_w = dst_w.min(2560);
            let mut x_map = [0u16; 2560];
            for (dx, slot) in x_map[..max_w].iter_mut().enumerate() {
                *slot = ((dx * 320) / dst_w) as u16;
            }
            let mut prev_sy = usize::MAX;
            for dy in 0..dst_h {
                let sy = (dy * 200) / dst_h;
                let drow = dst.add(dy * dst_stride);
                if sy == prev_sy && dy > 0 {
                    core::ptr::copy_nonoverlapping(dst.add((dy - 1) * dst_stride), drow, max_w);
                    continue;
                }
                prev_sy = sy;
                let srow = video.add(sy * 320);
                for dx in 0..max_w {
                    let sx = *x_map.get_unchecked(dx) as usize;
                    *drow.add(dx) = *colors.get_unchecked(*srow.add(sx) as usize);
                }
            }
            return;
        }

        let scale = RENDER.max(1) as usize;
        let pitch = 320 * scale;
        let view = (&raw const VIEW).cast::<u8>();
        let cov = (&raw const COVERAGE).cast::<bool>();

        // Native 1280x800 fast path (1:1 write with horizontal/vertical duplication).
        if dst_w == 1280 && dst_h == 800 {
            let ratio = 4 / scale;
            for y in 0usize..800 {
                let row = dst.add(y * dst_stride);
                if ratio > 1 && !y.is_multiple_of(ratio) {
                    core::ptr::copy_nonoverlapping(dst.add((y - 1) * dst_stride), row, 1280);
                    continue;
                }
                let y_lo = y / 4;
                let base = y_lo * 320;
                let world = y_lo < READY;
                let vrow = view.add((y / ratio) * pitch);
                match scale {
                    4 => {
                        let cov_row = cov.add(base);
                        let mut any_cov = false;
                        if world {
                            let cov_u64 = cov_row.cast::<u64>();
                            for w in 0..40usize {
                                if core::ptr::read_unaligned(cov_u64.add(w)) != 0 {
                                    any_cov = true;
                                    break;
                                }
                            }
                        }
                        if world && !any_cov {
                            let mut x = 0usize;
                            while x < 1280 {
                                *row.add(x) = *colors.get_unchecked(*vrow.add(x) as usize);
                                *row.add(x + 1) = *colors.get_unchecked(*vrow.add(x + 1) as usize);
                                *row.add(x + 2) = *colors.get_unchecked(*vrow.add(x + 2) as usize);
                                *row.add(x + 3) = *colors.get_unchecked(*vrow.add(x + 3) as usize);
                                x += 4;
                            }
                        } else {
                            for x in 0..320usize {
                                let idx = base + x;
                                let out = row.add(x * 4);
                                if world && !*cov.add(idx) {
                                    let src = vrow.add(x * 4);
                                    *out = *colors.get_unchecked(*src as usize);
                                    *out.add(1) = *colors.get_unchecked(*src.add(1) as usize);
                                    *out.add(2) = *colors.get_unchecked(*src.add(2) as usize);
                                    *out.add(3) = *colors.get_unchecked(*src.add(3) as usize);
                                } else {
                                    let v = *colors.get_unchecked(*video.add(idx) as usize);
                                    *out = v;
                                    *out.add(1) = v;
                                    *out.add(2) = v;
                                    *out.add(3) = v;
                                }
                            }
                        }
                    }
                    2 => {
                        for x in 0..320usize {
                            let idx = base + x;
                            let out = row.add(x * 4);
                            if world && !*cov.add(idx) {
                                let src = vrow.add(x * 2);
                                let c0 = *colors.get_unchecked(*src as usize);
                                let c1 = *colors.get_unchecked(*src.add(1) as usize);
                                *out = c0;
                                *out.add(1) = c0;
                                *out.add(2) = c1;
                                *out.add(3) = c1;
                            } else {
                                let v = *colors.get_unchecked(*video.add(idx) as usize);
                                *out = v;
                                *out.add(1) = v;
                                *out.add(2) = v;
                                *out.add(3) = v;
                            }
                        }
                    }
                    _ => {
                        for x in 0..320usize {
                            let idx = base + x;
                            let out = row.add(x * 4);
                            let px = if world && !*cov.add(idx) {
                                *vrow.add(x)
                            } else {
                                *video.add(idx)
                            };
                            let v = *colors.get_unchecked(px as usize);
                            *out = v;
                            *out.add(1) = v;
                            *out.add(2) = v;
                            *out.add(3) = v;
                        }
                    }
                }
            }
            return;
        }

        // General nearest-neighbor scaled path with precomputed X tables and row reuse.
        let src_w = pitch;
        let src_h = 200 * scale;
        let max_w = dst_w.min(2560);
        let mut x_hi = [0u16; 2560];
        let mut x_lo = [0u16; 2560];
        for dx in 0..max_w {
            x_hi[dx] = ((dx * src_w) / dst_w) as u16;
            x_lo[dx] = ((dx * 320) / dst_w) as u16;
        }
        let mut prev_sy = usize::MAX;
        for dy in 0..dst_h {
            let sy = (dy * src_h) / dst_h;
            let row = dst.add(dy * dst_stride);
            if sy == prev_sy && dy > 0 {
                core::ptr::copy_nonoverlapping(dst.add((dy - 1) * dst_stride), row, max_w);
                continue;
            }
            prev_sy = sy;
            let y_lo = sy / scale;
            let base = y_lo * 320;
            let world = y_lo < READY;
            let vrow = view.add(sy * src_w);
            if world {
                for dx in 0..max_w {
                    let xl = *x_lo.get_unchecked(dx) as usize;
                    let idx = base + xl;
                    let px = if !*cov.add(idx) {
                        *vrow.add(*x_hi.get_unchecked(dx) as usize)
                    } else {
                        *video.add(idx)
                    };
                    *row.add(dx) = *colors.get_unchecked(px as usize);
                }
            } else {
                for dx in 0..max_w {
                    let idx = base + *x_lo.get_unchecked(dx) as usize;
                    *row.add(dx) = *colors.get_unchecked(*video.add(idx) as usize);
                }
            }
        }
    }
}

// Indexed MMPX, adapted from McGuire and Gagiu (2021).
// https://jcgt.org/published/0010/02/04/
pub(crate) static mut MMPX: bool = false;
static mut BRIGHTNESS: [u16; 256] = [0; 256];

// Use PLAYPAL before gamma, lighting and damage flashes.
pub(crate) unsafe fn init_filter(colors: &[u8]) {
    unsafe {
        if colors.len() < 768 {
            I_Error(c"Incomplete PLAYPAL".as_ptr());
        }
        for (i, rgb) in colors[..768].as_chunks::<3>().0.iter().enumerate() {
            BRIGHTNESS[i] = rgb.iter().map(|&c| u16::from(c)).sum();
        }
    }
}

impl Image {
    unsafe fn refine(self, wrap: bool) -> Self {
        unsafe {
            let dst = Self::new(self.w * 2, self.h * 2);
            let light = |index: u16| {
                if index == 65535 {
                    65535
                } else {
                    BRIGHTNESS[index as usize]
                }
            };
            let quad = |x: i32, y: i32| usize::from(x > 0) + 2 * usize::from(y > 0);
            for y in 0..self.h {
                for x in 0..self.w {
                    let at = |dx: i32, dy: i32| {
                        let a = x as i32 + dx;
                        let b = y as i32 + dy;
                        if (a as usize) < self.w && (b as usize) < self.h {
                            self.read(a as usize, b as usize)
                        } else if wrap {
                            self.read(
                                a.rem_euclid(self.w as i32) as usize,
                                b.rem_euclid(self.h as i32) as usize,
                            )
                        } else {
                            65535
                        }
                    };
                    let c = at(0, 0);
                    let mut out = [c; 4];
                    // Examine the same neighborhood from all four corners.
                    for dx in [-1, 1] {
                        for dy in [-1, 1] {
                            let ink = at(dx, 0);
                            if ink == c
                                || ink != at(0, dy)
                                || ink == at(-dx, 0)
                                || ink == at(0, -dy)
                            {
                                continue;
                            }
                            let diag = at(dx, dy);
                            if c != diag
                                && (light(c) < light(ink) || (c != at(-dx, dy) && c != at(dx, -dy)))
                            {
                                continue;
                            }
                            if diag == ink
                                && light(c) >= light(ink)
                                && c == at(2 * dx, 0)
                                && c == at(0, 2 * dy)
                            {
                                continue;
                            }
                            out[quad(dx, dy)] = ink;
                        }
                    }
                    // Rotate the local coordinate frame so the same tests
                    // for junctions, pointed tips and slopes cover each side.
                    let axes: [(i32, i32); 4] = [(0, -1), (0, 1), (-1, 0), (1, 0)];
                    for phase in 0..3 {
                        for (nx, ny) in axes {
                            let (tx, ty) = (ny.abs(), nx.abs());
                            let q = |a: i32, b: i32| at(tx * a + nx * b, ty * a + ny * b);
                            let corner = |s: i32| quad(nx + tx * s, ny + ty * s);
                            let ink = q(0, 1);
                            if ink == c {
                                continue;
                            }
                            if phase == 0 {
                                if q(0, -1) == c
                                    && q(0, -2) == c
                                    && q(-1, 1) == c
                                    && q(1, 1) == c
                                    && q(-1, 0) == ink
                                    && q(1, 0) == ink
                                    && q(0, 3) != ink
                                {
                                    out[corner(-1)] = ink;
                                    out[corner(1)] = ink;
                                }
                            } else if phase == 1 {
                                if light(ink) < light(c)
                                    && q(0, -2) == c
                                    && [-1, 0, 1].iter().all(|&a| q(a, -1) == c)
                                    && [-1, 1].iter().all(|&a| q(a, 0) != c && q(a, 1) != c)
                                {
                                    out[corner(-1)] = ink;
                                    out[corner(1)] = ink;
                                }
                            } else if [-1, 0, 1].iter().all(|&a| q(a, -1) != ink) {
                                for s in [-1, 1] {
                                    if q(-s, 1) == ink
                                        && q(s, 0) == ink
                                        && q(2 * s, 0) == ink
                                        && q(-s, 0) != ink
                                        && q(2 * s, -1) != ink
                                    {
                                        out[corner(-s)] = out[corner(s)];
                                    }
                                }
                            }
                        }
                    }
                    for (i, color) in out.into_iter().enumerate() {
                        dst.write(2 * x + i % 2, 2 * y + i / 2, color);
                    }
                }
            }
            dst
        }
    }
}
