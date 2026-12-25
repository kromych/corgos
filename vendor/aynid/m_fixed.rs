// Copyright (C) 1993-1996 Id Software, Inc., 2005-2014 Simon Howard
// SPDX-License-Identifier: GPL-2.0-or-later

const FRAC_BITS: u32 = 16;

#[unsafe(export_name = "FixedMul")]
pub extern "C" fn fixed_mul(a: i32, b: i32) -> i32 {
    ((i64::from(a) * i64::from(b)) >> FRAC_BITS) as i32
}

#[unsafe(export_name = "FixedDiv")]
pub extern "C" fn fixed_div(a: i32, b: i32) -> i32 {
    let limit = if a ^ b < 0 { i32::MIN } else { i32::MAX };
    if a.unsigned_abs() >> 14 >= b.unsigned_abs() {
        return limit;
    }
    (i64::from(a) << FRAC_BITS)
        .checked_div(i64::from(b))
        .map_or(limit, |value| value as i32)
}
