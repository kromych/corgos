//! Table checks of design 05 §5 ① (D-06).
#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    clippy::cast_precision_loss,
    clippy::float_cmp,
    clippy::needless_range_loop
)]

extern crate std;

use std::string::String;
use std::vec::Vec;

use super::*;

/// `R[m]` bits from design 05 §3.1.
const R_BITS: [u32; 33] = [
    0x3F80_0000,
    0x3F7F_B10F,
    0x3F7E_C46D,
    0x3F7D_3AAC,
    0x3F7B_14BE,
    0x3F78_53F8,
    0x3F74_FA0B,
    0x3F71_0908,
    0x3F6C_835E,
    0x3F67_6BD8,
    0x3F61_C598,
    0x3F5B_941A,
    0x3F54_DB31,
    0x3F4D_9F02,
    0x3F45_E403,
    0x3F3D_AEF9,
    0x3F35_04F3,
    0x3F2B_EB4A,
    0x3F22_6799,
    0x3F18_7FC0,
    0x3F0E_39DA,
    0x3F03_9C3D,
    0x3EF1_5AEA,
    0x3EDA_E880,
    0x3EC3_EF15,
    0x3EAC_7CD4,
    0x3E94_A031,
    0x3E78_CFCC,
    0x3E47_C5C2,
    0x3E16_4083,
    0x3DC8_BD36,
    0x3D48_FB30,
    0x0000_0000,
];

#[test]
fn r_matches_design_bits() {
    for m in 0..R_LEN {
        assert_eq!(R[m].to_bits(), R_BITS[m], "R[{m}]");
    }
    assert_eq!(R[32].to_bits(), 0, "R[32] is exactly +0 (D-0045 05 ②)");
}

#[test]
fn r_matches_libm_rounding() {
    // Design 05 §3.1: R[0..32] equals libm cos rounded to f32 (R[32] = 0 by choice).
    for m in 0..32 {
        let c = (core::f64::consts::PI * m as f64 / 64.0).cos() as f32;
        assert_eq!(R[m], c, "m = {m}");
    }
}

#[test]
fn ncoef_matches_cos_for_every_n() {
    for i in 0..64 {
        for k in 0..32 {
            let m = n_m(i, k);
            let exact = (core::f64::consts::PI * f64::from(m) / 64.0).cos();
            let v = ncoef(m);
            assert!((f64::from(v) - exact).abs() < 4e-8, "N[{i}][{k}]");
            // Symmetry reduction is exact: same magnitude as some R entry.
            assert!(R.iter().any(|&r| r == v.abs()), "N[{i}][{k}] on grid");
        }
    }
    // N[16][k] = cos(π (2k+1)/2) = 0 exactly.
    for k in 0..32 {
        assert_eq!(ncoef(n_m(16, k)), 0.0);
    }
}

/// `(i, printed value)` rows of the design table file.
fn table_rows() -> Vec<(usize, String)> {
    include_str!("../../../../docs/design/tables/synth-window-d.txt")
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| {
            let mut it = l.split_whitespace();
            let i = it.next().unwrap().parse().unwrap();
            (i, String::from(it.next().unwrap()))
        })
        .collect()
}

/// Printed decimal (9 places) in units of 1e-9, parsed exactly.
fn nano(text: &str) -> i128 {
    let (neg, t) = text.strip_prefix('-').map_or((false, text), |t| (true, t));
    let (int, frac) = t.split_once('.').unwrap();
    assert_eq!(frac.len(), 9, "{text}");
    let v = int.parse::<i128>().unwrap() * 1_000_000_000 + frac.parse::<i128>().unwrap();
    if neg {
        -v
    } else {
        v
    }
}

#[test]
fn d_k_matches_table_file() {
    let rows = table_rows();
    assert_eq!(rows.len(), D_LEN);
    for (n, (i, text)) in rows.iter().enumerate() {
        assert_eq!(*i, n);
        // Grid rule (design 05 §3.2 ③): the printed decimal is k/65536 rounded to 9
        // places, i.e. |printed − k/65536| ≤ 0.5e-9 (exact integer arithmetic; ties such
        // as D[196] = 3776/65536 = 0.0576171875 are printed either way).
        let err = nano(text) * 65536 - i128::from(D_K[n]) * 1_000_000_000;
        assert!(err.abs() <= 32768, "D[{n}] = {text}, k = {}", D_K[n]);
        let v: f64 = text.parse().unwrap();
        assert!((f64::from(D[n]) - v).abs() <= 5e-10, "D[{n}]");
    }
    assert_eq!(D_K[0], 0);
    assert_eq!(D_K[256], 75038);
}

#[test]
fn d_is_exact_k_over_65536() {
    for i in 0..D_LEN {
        assert_eq!(f64::from(D[i]) * 65536.0, f64::from(D_K[i]), "D[{i}]");
    }
}

#[test]
fn d_k_observed_symmetry() {
    // Design 05 §3.2 ④ (observed, D-0045 05 ③ — checked here, not used to build D).
    for i in 1..D_LEN {
        if i == 256 {
            continue;
        }
        let sign = if matches!(i, 64 | 128 | 192 | 320 | 384 | 448) {
            1
        } else {
            -1
        };
        assert_eq!(D_K[512 - i], sign * D_K[i], "i = {i}");
    }
}
