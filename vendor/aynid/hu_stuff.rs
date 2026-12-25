// Copyright (C) 1993-1996 Id Software, Inc., 2005-2014 Simon Howard
// SPDX-License-Identifier: GPL-2.0-or-later
use crate::hu_lib::{self as hud, Glyph, History, Line, Prompt};
use core::ffi::{CStr, c_char, c_void};
use core::mem::MaybeUninit;
use core::ptr::null;

const ENTER: u8 = b'\r';
const ESCAPE: u8 = 27;
const BROADCAST: u8 = 5;
const TIMEOUT: u32 = 4 * 35;
type Text = *const c_char;

use crate::game::Player;

#[repr(C)]
struct Event {
    kind: i32,
    code: i32,
    key: i32,
    x: i32,
    y: i32,
}

unsafe extern "C" {
    static chat_macros: [Text; 10];
    static player_names: [Text; 4];
    static mapnames: [Text; 45];
    static mapnames_commercial: [Text; 96];
    static mut players: [Player; 4];
    static playeringame: [i32; 4];
    static consoleplayer: i32;
    static gamemode: i32;
    static gamemission: i32;
    static gameversion: i32;
    static gameepisode: i32;
    static gamemap: i32;
    static automapactive: i32;
    static netgame: i32;
    static showMessages: i32;
    static key_message_refresh: i32;
    static key_multi_msg: i32;
    static key_multi_msgplayer: [i32; 8];
    fn W_CacheLumpName(name: Text, tag: i32) -> *const Glyph;
    fn S_StartSound(source: *const c_void, id: i32);
    fn M_StringCopy(dest: *mut c_char, src: Text, n: usize) -> i32;
}

#[unsafe(export_name = "hu_font")]
static mut FONT: [*const Glyph; 63] = [null(); 63];
#[unsafe(export_name = "chat_char")]
static mut CHAT_CHAR: u8 = 0;
#[unsafe(export_name = "chat_on")]
static mut CHATTING: i32 = 0;
#[unsafe(export_name = "message_dontfuckwithme")]
static mut URGENT: i32 = 0;

// HU_Start initializes the widgets before the first draw or input event.
struct Widgets {
    title: MaybeUninit<Line>,
    messages: MaybeUninit<History>,
    chat: MaybeUninit<Prompt>,
}
static mut WIDGETS: Widgets = Widgets {
    title: MaybeUninit::zeroed(),
    messages: MaybeUninit::zeroed(),
    chat: MaybeUninit::zeroed(),
};
static mut INCOMING: [MaybeUninit<Prompt>; 4] = [const { MaybeUninit::zeroed() }; 4];
static mut RECIPIENT: [u8; 4] = [0; 4];
static mut LOCAL: usize = 0;
static mut ACTIVE: bool = false;
static HIDDEN: i32 = 0;
static mut VISIBLE: i32 = 0;
static mut LOCKED: bool = false;
static mut REMAINING: u32 = 0;

#[unsafe(no_mangle)]
unsafe extern "C" fn HU_Init() {
    let mut name = *b"STCFN000\0";
    unsafe {
        for (i, ch) in (b'!'..=b'_').enumerate() {
            name[6] = b'0' + ch / 10;
            name[7] = b'0' + ch % 10;
            FONT[i] = W_CacheLumpName(name.as_ptr().cast(), 1);
        }
    }
}

unsafe fn level_name() -> Text {
    unsafe {
        let m = (gamemap - 1) as usize;
        if gameversion == 9 && m < 45 {
            return mapnames[m];
        }
        if m < 32 {
            match gamemission {
                0 | 4 => {
                    let i = ((gameepisode - 1) * 9 + gamemap - 1) as usize;
                    if i < 45 {
                        return mapnames[i];
                    }
                }
                1 | 5 => return mapnames_commercial[m],
                2 => return mapnames_commercial[m + 64],
                3 => return mapnames_commercial[m + 32],
                _ => {}
            }
        }
        c"Unknown level".as_ptr()
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn HU_Stop() {
    unsafe {
        ACTIVE = false;
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn HU_Start() {
    unsafe {
        if ACTIVE {
            HU_Stop();
        }
        LOCAL = consoleplayer as usize;
        VISIBLE = 0;
        URGENT = 0;
        LOCKED = false;
        CHATTING = 0;
        let height = i32::from((*FONT[0]).height);
        let font = (&raw const FONT).cast::<*const Glyph>();
        let widgets = &raw mut WIDGETS;
        hud::init_history(
            &mut (*widgets).messages,
            0,
            0,
            1,
            font,
            33,
            &raw const VISIBLE,
        );
        let title = &mut (*widgets).title;
        hud::init_line(title, 0, 167 - height, font, 33);
        for &ch in CStr::from_ptr(level_name()).to_bytes() {
            hud::push(title.assume_init_mut(), ch);
        }
        hud::init_prompt(
            &mut (*widgets).chat,
            0,
            height + 1,
            font,
            33,
            &raw const CHATTING,
        );
        for input in &mut INCOMING[..] {
            hud::init_prompt(input, 0, 0, font, 0, &HIDDEN);
        }
        ACTIVE = true;
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn HU_Drawer() {
    unsafe {
        let widgets = &raw const WIDGETS;
        hud::draw_history((*widgets).messages.assume_init_ref());
        hud::draw_prompt((*widgets).chat.assume_init_ref());
        if automapactive != 0 {
            hud::draw((*widgets).title.assume_init_ref(), 0);
        }
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn HU_Erase() {
    unsafe {
        let widgets = &raw mut WIDGETS;
        hud::erase_history((*widgets).messages.assume_init_mut());
        hud::erase_prompt((*widgets).chat.assume_init_mut());
        hud::erase((*widgets).title.assume_init_mut());
    }
}

unsafe fn refresh() {
    unsafe {
        VISIBLE = 1;
        REMAINING = TIMEOUT;
    }
}

unsafe fn receive(i: usize, ch: u8) {
    unsafe {
        if ch <= BROADCAST {
            RECIPIENT[i] = ch;
            return;
        }
        let input = INCOMING[i].assume_init_mut();
        if hud::key(input, ch) == 0 || ch != ENTER {
            return;
        }
        let to = RECIPIENT[i];
        if (to == BROADCAST || i32::from(to) == consoleplayer + 1)
            && let Some(text) = input.contents()
        {
            let widgets = &raw mut WIDGETS;
            hud::message(
                (*widgets).messages.assume_init_mut(),
                player_names[i].cast(),
                text,
            );
            refresh();
            LOCKED = true;
            S_StartSound(null(), if gamemode == 2 { 108 } else { 87 });
        }
        hud::reset(input);
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn HU_Ticker() {
    unsafe {
        if REMAINING > 0 {
            REMAINING -= 1;
            if REMAINING == 0 {
                VISIBLE = 0;
                LOCKED = false;
            }
        }
        let msg = players[LOCAL].message;
        if !msg.is_null() && (URGENT != 0 || (showMessages != 0 && !LOCKED)) {
            let widgets = &raw mut WIDGETS;
            hud::message((*widgets).messages.assume_init_mut(), null(), msg.cast());
            players[LOCAL].message = null();
            refresh();
            LOCKED = URGENT != 0;
            URGENT = 0;
        }
        if netgame == 0 {
            return;
        }
        for i in 0..4 {
            if i == consoleplayer as usize || playeringame[i] == 0 || players[i].cmd.chat == 0 {
                continue;
            }
            receive(i, players[i].cmd.chat);
            players[i].cmd.chat = 0;
        }
    }
}

struct Queue {
    bytes: [u8; 128],
    head: usize,
    tail: usize,
}
static mut QUEUE: Queue = Queue {
    bytes: [0; 128],
    head: 0,
    tail: 0,
};
static mut ALT: bool = false;
static mut ATTEMPTS: u32 = 0;
static mut LAST: [c_char; 81] = [0; 81];

#[unsafe(no_mangle)]
unsafe extern "C" fn HU_queueChatChar(ch: u8) {
    unsafe {
        let q = (&raw mut QUEUE).as_mut().unwrap();
        let next = (q.head + 1) % q.bytes.len();
        if next == q.tail {
            players[LOCAL].message = c"[Message unsent]".as_ptr();
        } else {
            q.bytes[q.head] = ch;
            q.head = next;
        }
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn HU_dequeueChatChar() -> u8 {
    unsafe {
        let q = (&raw mut QUEUE).as_mut().unwrap();
        if q.tail == q.head {
            return 0;
        }
        let ch = q.bytes[q.tail];
        q.tail = (q.tail + 1) % q.bytes.len();
        ch
    }
}

unsafe fn talk_to_self() -> Text {
    unsafe {
        ATTEMPTS += 1;
        match ATTEMPTS {
            0..=2 => c"You mumble to yourself",
            3..=5 => c"Who's there?",
            6..=8 => c"You scare yourself",
            9..=31 => c"You start to rave",
            _ => c"You've lost it...",
        }
        .as_ptr()
    }
}

unsafe fn begin_chat(dest: u8) -> i32 {
    unsafe {
        CHATTING = 1;
        let widgets = &raw mut WIDGETS;
        hud::reset((*widgets).chat.assume_init_mut());
        HU_queueChatChar(dest);
        1
    }
}

unsafe fn finish(message: Text) {
    unsafe {
        CHATTING = 0;
        let buffer = (&raw mut LAST).cast::<c_char>();
        M_StringCopy(buffer, message, 81);
        players[LOCAL].message = buffer;
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn HU_Responder(ev: &Event) -> i32 {
    unsafe {
        if ev.code == 0xb6 {
            return 0;
        }
        if ev.code == 0xb8 {
            ALT = ev.kind == 0;
            return 0;
        }
        if ev.kind != 0 {
            return 0;
        }
        if CHATTING == 0 {
            if ev.code == key_message_refresh {
                refresh();
                return 1;
            }
            if netgame == 0 {
                return 0;
            }
            if ev.key == key_multi_msg {
                return begin_chat(BROADCAST);
            }
            if playeringame.iter().sum::<i32>() <= 2 {
                return 0;
            }
            for (i, &present) in playeringame.iter().enumerate() {
                if ev.key != key_multi_msgplayer[i] {
                    continue;
                }
                if i == consoleplayer as usize {
                    players[LOCAL].message = talk_to_self();
                } else if present != 0 {
                    return begin_chat(i as u8 + 1);
                }
            }
            return 0;
        }
        if ALT {
            let digit = (ev.code as u8).wrapping_sub(b'0');
            let Some(&message) = chat_macros.get(digit as usize) else {
                return 0;
            };
            HU_queueChatChar(ENTER);
            for &ch in CStr::from_ptr(message).to_bytes() {
                HU_queueChatChar(ch);
            }
            HU_queueChatChar(ENTER);
            finish(message);
            return 1;
        }
        let ch = ev.key as u8;
        let widgets = &raw mut WIDGETS;
        let chat = (*widgets).chat.assume_init_mut();
        let used = hud::key(chat, ch);
        if used != 0 {
            HU_queueChatChar(ch);
        }
        match ch {
            ENTER => {
                CHATTING = 0;
                if let Some(message) = chat.contents() {
                    finish(message.cast());
                }
            }
            ESCAPE => CHATTING = 0,
            _ => {}
        }
        used
    }
}
