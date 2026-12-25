// Copyright (C) 1993-1996 Id Software, Inc., 2005-2014 Simon Howard
// SPDX-License-Identifier: GPL-2.0-or-later

use core::ffi::c_char;

type Messages = [*const c_char; 8];
const QUESTION: *const c_char = c"are you sure you want to\nquit this great game?".as_ptr();

#[unsafe(export_name = "doom1_endmsg")]
static mut FIRST: Messages = [
    QUESTION,
    c"please don't leave, there's more\ndemons to toast!".as_ptr(),
    c"let's beat it -- this is turning\ninto a bloodbath!".as_ptr(),
    c"i wouldn't leave if i were you.\ndos is much worse.".as_ptr(),
    c"you're trying to say you like dos\nbetter than me, right?".as_ptr(),
    c"don't leave yet -- there's a\ndemon around that corner!".as_ptr(),
    c"ya know, next time you come in here\ni'm gonna toast ya.".as_ptr(),
    c"go ahead and leave. see if i care.".as_ptr(),
];

#[unsafe(export_name = "doom2_endmsg")]
static mut SECOND: Messages = [
    QUESTION,
    c"you want to quit?\nthen, thou hast lost an eighth!".as_ptr(),
    c"don't go now, there's a \ndimensional shambler waiting\nat the dos prompt!".as_ptr(),
    c"get outta here and go back\nto your boring programs.".as_ptr(),
    c"if i were your boss, i'd \n deathmatch ya in a minute!".as_ptr(),
    c"look, bud. you leave now\nand you forfeit your body count!".as_ptr(),
    c"just leave. when you come\nback, i'll be waiting with a bat.".as_ptr(),
    c"you're lucky i don't smack\nyou for thinking about leaving.".as_ptr(),
];
