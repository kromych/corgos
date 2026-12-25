// Copyright (C) 1993-1996 Id Software, Inc., 2005-2014 Simon Howard
// SPDX-License-Identifier: GPL-2.0-or-later
use core::ffi::CStr;
use core::mem::MaybeUninit;

const WIDTH: i32 = 320;
const CURSOR: u8 = b'_';

#[repr(C)]
pub struct Glyph {
    width: i16,
    pub(crate) height: i16,
}
type Font = *const *const Glyph;

unsafe extern "C" {
    static automapactive: i32;
    static viewwindowx: i32;
    static viewwindowy: i32;
    static viewwidth: i32;
    static viewheight: i32;
    fn V_DrawPatchDirect(x: i32, y: i32, image: *const Glyph);
    fn R_VideoErase(start: u32, bytes: i32);
}

#[repr(C)]
pub struct Line {
    x: i32,
    y: i32,
    font: Font,
    first: i32,
    text: [u8; 81],
    len: i32,
    dirty: i32,
}

impl Line {
    fn new(x: i32, y: i32, font: Font, first: i32) -> Self {
        Self {
            x,
            y,
            font,
            first,
            text: [0; 81],
            len: 0,
            dirty: 1,
        }
    }

    fn truncate(&mut self, len: i32) {
        self.len = len;
        self.text[len as usize] = 0;
        self.dirty = 4;
    }

    fn push(&mut self, ch: u8) -> bool {
        if self.len as usize == self.text.len() - 1 {
            return false;
        }
        self.text[self.len as usize] = ch;
        self.truncate(self.len + 1);
        true
    }

    unsafe fn append(&mut self, text: *const u8) {
        if !text.is_null() {
            for &ch in unsafe { CStr::from_ptr(text.cast()) }.to_bytes() {
                if !self.push(ch) {
                    break;
                }
            }
        }
    }

    unsafe fn glyph(&self, ch: u8) -> &Glyph {
        unsafe { &**self.font.add((i32::from(ch) - self.first) as usize) }
    }

    fn hide(&mut self, just_hidden: bool) {
        if just_hidden {
            self.dirty = 4;
        }
        erase(self);
    }
}

#[unsafe(export_name = "HUlib_init")]
pub extern "C" fn init() {}

#[unsafe(export_name = "HUlib_clearTextLine")]
pub extern "C" fn clear(l: &mut Line) {
    l.truncate(0);
    l.dirty = 1;
}

#[unsafe(export_name = "HUlib_initTextLine")]
pub extern "C" fn init_line(l: &mut MaybeUninit<Line>, x: i32, y: i32, font: Font, first: i32) {
    l.write(Line::new(x, y, font, first));
}

#[unsafe(export_name = "HUlib_addCharToTextLine")]
pub extern "C" fn push(l: &mut Line, ch: u8) -> i32 {
    l.push(ch).into()
}

#[unsafe(export_name = "HUlib_delCharFromTextLine")]
pub extern "C" fn pop(l: &mut Line) -> i32 {
    if l.len == 0 {
        return 0;
    }
    l.truncate(l.len - 1);
    1
}

#[unsafe(export_name = "HUlib_drawTextLine")]
pub extern "C" fn draw(l: &Line, cursor: i32) {
    let mut x = l.x;
    for raw in &l.text[..l.len as usize] {
        let ch = raw.to_ascii_uppercase();
        if ch == b' ' || i32::from(ch) < l.first || ch > CURSOR {
            x += 4;
            if x >= WIDTH {
                break;
            }
            continue;
        }
        let image = unsafe { l.glyph(ch) };
        let end = x + i32::from(image.width);
        if end > WIDTH {
            break;
        }
        unsafe { V_DrawPatchDirect(x, l.y, image) };
        x = end;
    }
    if cursor != 0 {
        let image = unsafe { l.glyph(CURSOR) };
        if x + i32::from(image.width) <= WIDTH {
            unsafe { V_DrawPatchDirect(x, l.y, image) };
        }
    }
}

#[unsafe(export_name = "HUlib_eraseTextLine")]
pub extern "C" fn erase(l: &mut Line) {
    if l.dirty == 0 {
        return;
    }
    l.dirty -= 1;
    unsafe {
        let left = viewwindowx;
        if automapactive != 0 || left == 0 {
            return;
        }
        let view = viewwindowy..viewwindowy + viewheight;
        let bottom = l.y + i32::from((**l.font).height);
        for y in l.y..=bottom {
            let start = y * WIDTH;
            if view.contains(&y) {
                R_VideoErase(start as u32, left);
                R_VideoErase((start + left + viewwidth) as u32, left);
            } else {
                R_VideoErase(start as u32, WIDTH);
            }
        }
    }
}

#[repr(C)]
pub struct History {
    rows: [Line; 4],
    height: i32,
    current: i32,
    on: *const i32,
    visible: i32,
}

#[unsafe(export_name = "HUlib_initSText")]
pub unsafe extern "C" fn init_history(
    dest: &mut MaybeUninit<History>,
    x: i32,
    y: i32,
    height: i32,
    font: Font,
    first: i32,
    on: *const i32,
) {
    let spacing = i32::from(unsafe { (**font).height }) + 1;
    dest.write(History {
        rows: core::array::from_fn(|i| Line::new(x, y - i as i32 * spacing, font, first)),
        height,
        current: 0,
        on,
        visible: 1,
    });
}

#[unsafe(export_name = "HUlib_addLineToSText")]
pub extern "C" fn advance(s: &mut History) {
    s.current = (s.current + 1) % s.height;
    clear(&mut s.rows[s.current as usize]);
    for line in &mut s.rows[..s.height as usize] {
        line.dirty = 4;
    }
}

#[unsafe(export_name = "HUlib_addMessageToSText")]
pub unsafe extern "C" fn message(s: &mut History, prefix: *const u8, body: *const u8) {
    advance(s);
    let row = &mut s.rows[s.current as usize];
    unsafe {
        row.append(prefix);
        row.append(body);
    }
}

#[unsafe(export_name = "HUlib_drawSText")]
pub extern "C" fn draw_history(s: &History) {
    if unsafe { *s.on } == 0 {
        return;
    }
    for age in 0..s.height {
        let index = (s.current + s.height - age) % s.height;
        draw(&s.rows[index as usize], 0);
    }
}

#[unsafe(export_name = "HUlib_eraseSText")]
pub extern "C" fn erase_history(s: &mut History) {
    let on = unsafe { *s.on };
    for row in &mut s.rows[..s.height as usize] {
        row.hide(s.visible != 0 && on == 0);
    }
    s.visible = on;
}

#[repr(C)]
pub struct Prompt {
    row: Line,
    margin: i32,
    on: *const i32,
    visible: i32,
}

#[unsafe(export_name = "HUlib_initIText")]
pub extern "C" fn init_prompt(
    dest: &mut MaybeUninit<Prompt>,
    x: i32,
    y: i32,
    font: Font,
    first: i32,
    on: *const i32,
) {
    dest.write(Prompt {
        row: Line::new(x, y, font, first),
        margin: 0,
        on,
        visible: 1,
    });
}

#[unsafe(export_name = "HUlib_delCharFromIText")]
pub extern "C" fn backspace(p: &mut Prompt) {
    if p.row.len > p.margin {
        pop(&mut p.row);
    }
}

#[unsafe(export_name = "HUlib_eraseLineFromIText")]
pub extern "C" fn clear_input(p: &mut Prompt) {
    while p.row.len > p.margin {
        pop(&mut p.row);
    }
}

#[unsafe(export_name = "HUlib_resetIText")]
pub extern "C" fn reset(p: &mut Prompt) {
    p.margin = 0;
    clear(&mut p.row);
}

#[unsafe(export_name = "HUlib_addPrefixToIText")]
pub unsafe extern "C" fn set_prefix(p: &mut Prompt, prefix: *const u8) {
    unsafe { p.row.append(prefix) };
    p.margin = p.row.len;
}

#[unsafe(export_name = "HUlib_keyInIText")]
pub extern "C" fn key(p: &mut Prompt, raw: u8) -> i32 {
    match raw.to_ascii_uppercase() {
        ch @ b' '..=CURSOR => {
            p.row.push(ch);
        }
        127 => backspace(p),
        b'\r' => (),
        _ => return 0,
    }
    1
}

#[unsafe(export_name = "HUlib_drawIText")]
pub extern "C" fn draw_prompt(p: &Prompt) {
    if unsafe { *p.on } != 0 {
        draw(&p.row, 1);
    }
}

#[unsafe(export_name = "HUlib_eraseIText")]
pub extern "C" fn erase_prompt(p: &mut Prompt) {
    let on = unsafe { *p.on };
    p.row.hide(p.visible != 0 && on == 0);
    p.visible = on;
}

impl Prompt {
    pub(crate) fn contents(&self) -> Option<*const u8> {
        (self.row.len != 0).then_some(self.row.text.as_ptr())
    }
}
