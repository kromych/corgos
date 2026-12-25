// Copyright (C) 1993-1996 Id Software, Inc., 2005-2014 Simon Howard
// SPDX-License-Identifier: GPL-2.0-or-later

#[repr(C)]
pub struct Bounds {
    top: i32,
    bottom: i32,
    left: i32,
    right: i32,
}

#[unsafe(export_name = "M_ClearBox")]
pub extern "C" fn clear(bounds: &mut Bounds) {
    *bounds = Bounds {
        top: i32::MIN,
        bottom: i32::MAX,
        left: i32::MAX,
        right: i32::MIN,
    };
}

#[unsafe(export_name = "M_AddToBox")]
pub extern "C" fn add(bounds: &mut Bounds, x: i32, y: i32) {
    if x < bounds.left {
        bounds.left = x;
    } else if x > bounds.right {
        bounds.right = x;
    }
    if y < bounds.bottom {
        bounds.bottom = y;
    } else if y > bounds.top {
        bounds.top = y;
    }
}
