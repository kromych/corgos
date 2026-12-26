//! Table checks of design 04 §9.2 ①.
#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    clippy::cast_precision_loss,
    clippy::float_cmp,
    clippy::needless_range_loop
)]

extern crate std;

use super::*;

/// `Q[m]` bits from the design-stage script (design 04 §7.2 table).
const Q_BITS: [u32; 37] = [
    0x3F80_0000,
    0x3F7F_C1A0,
    0x3F7F_069E,
    0x3F7D_CF55,
    0x3F7C_1C5C,
    0x3F79_EE89,
    0x3F77_46EA,
    0x3F74_26CB,
    0x3F70_8FB2,
    0x3F6C_835E,
    0x3F68_03CA,
    0x3F63_1324,
    0x3F5D_B3D7,
    0x3F57_E880,
    0x3F51_B3F3,
    0x3F4B_1934,
    0x3F44_1B7D,
    0x3F3C_BE35,
    0x3F35_04F3,
    0x3F2C_F37B,
    0x3F24_8DBB,
    0x3F1B_D7CA,
    0x3F12_D5E8,
    0x3F09_8C78,
    0x3F00_0000,
    0x3EEC_6A50,
    0x3ED8_616C,
    0x3EC3_EF15,
    0x3EAF_1D44,
    0x3E99_F61C,
    0x3E84_83EE,
    0x3E5D_A259,
    0x3E31_D0D4,
    0x3E05_A8A8,
    0x3DB2_7EB6,
    0x3D32_AA3E,
    0x0000_0000,
];

/// Table B.9 `cs_i` bits (design 04 §2.2).
const CS_BITS: [u32; 8] = [
    0x3F5B_84A8,
    0x3F61_B9D8,
    0x3F73_1ADD,
    0x3F7B_BA81,
    0x3F7E_DA41,
    0x3F7F_C8FD,
    0x3F7F_F965,
    0x3F7F_FF8D,
];

/// Table B.9 `ca_i` bits (design 04 §2.2).
const CA_BITS: [u32; 8] = [
    0xBF03_B5FE,
    0xBEF1_86DA,
    0xBEA0_7302,
    0xBE3A_4774,
    0xBDC1_B01D,
    0xBD27_CB87,
    0xBC68_A11D,
    0xBB72_7B46,
];

#[test]
fn q_matches_design_bits_and_libm() {
    for m in 0..Q_LEN {
        assert_eq!(Q[m].to_bits(), Q_BITS[m], "Q[{m}]");
        // The const table is the const fn evaluated at compile time; at run time too.
        assert_eq!(q_f32(m as u32).to_bits(), Q_BITS[m], "q_f32({m})");
    }
    assert_eq!(Q[36], 0.0);
    assert_eq!(Q[36].to_bits(), 0, "Q[36] is +0.0 exactly (D-0045 ②)");
    // Q[0..36] equal libm cos rounded once (design 04 §7.2).
    for m in 0..36 {
        let libm = (core::f64::consts::PI * m as f64 / 72.0).cos() as f32;
        assert_eq!(Q[m].to_bits(), libm.to_bits(), "Q[{m}] vs libm");
    }
    // Q[18] is the M/S constant.
    assert_eq!(Q[18].to_bits(), crate::tables::INV_SQRT2.to_bits());
}

#[test]
fn cos72_symmetries() {
    for m in -400i32..400 {
        let want = (core::f64::consts::PI * f64::from(m) / 72.0).cos();
        let got = f64::from(cos72(m));
        assert!((got - want).abs() <= 6e-8, "cos72({m}) = {got} vs {want}");
        assert_eq!(cos72(m).abs().to_bits(), cos72(-m).abs().to_bits());
        assert_eq!(cos72(m), cos72(m + 144));
        assert_eq!(cos72(m), -cos72(72 - m), "m = {m}");
    }
}

#[test]
fn alias_coefficients_b9() {
    for i in 0..8 {
        assert_eq!(CS[i].to_bits(), CS_BITS[i], "cs[{i}]");
        assert_eq!(CA[i].to_bits(), CA_BITS[i], "ca[{i}]");
        // Same as the libm path (design 04 §2.2).
        let c = ALIAS_C[i];
        let s = (1.0 + c * c).sqrt();
        assert_eq!(CS[i], (1.0 / s) as f32);
        assert_eq!(CA[i], (c / s) as f32);
        // cs² + ca² within 2 ulp of 1 (ulp(1) = 2^-23).
        let n = f64::from(CS[i]) * f64::from(CS[i]) + f64::from(CA[i]) * f64::from(CA[i]);
        assert!(
            (n - 1.0).abs() <= 2.0 * f64::from(f32::EPSILON),
            "cs²+ca² = {n}"
        );
        let n32 = CS[i] * CS[i] + CA[i] * CA[i];
        assert!(
            (n32 - 1.0).abs() <= 2.0 * f32::EPSILON,
            "f32 cs²+ca² = {n32}"
        );
    }
}

#[test]
fn sqrt_kernel() {
    for k in 1..2000 {
        let x = f64::from(k) * 0.01;
        let a = crate::pow::sqrt_f64(x);
        assert!(
            (a - x.sqrt()).abs() <= 2.0 * f64::EPSILON * x.sqrt(),
            "sqrt({x})"
        );
    }
    assert_eq!(crate::pow::sqrt_f64(0.0), 0.0);
    assert_eq!(crate::pow::sqrt_f64(-1.0), 0.0);
    assert_eq!(crate::pow::sqrt_f64(f64::NAN), 0.0);
    assert_eq!(crate::pow::sqrt_f64(4.0), 2.0);
}

#[test]
fn windows_match_formulas() {
    use core::f64::consts::PI;
    for i in 0..12 {
        assert_eq!(WIN_SHORT[i], cos72(33 - 6 * i as i32));
        let s = (PI / 12.0 * (i as f64 + 0.5)).sin();
        assert!((f64::from(WIN_SHORT[i]) - s).abs() <= 6e-8, "short {i}");
    }
    for i in 0..36 {
        let long = (PI / 36.0 * (i as f64 + 0.5)).sin();
        let short = |j: usize| (PI / 12.0 * (j as f64 + 0.5)).sin();
        assert_eq!(WIN_LONG[0][i], cos72(35 - 2 * i as i32));
        let want1 = match i {
            0..=17 => long,
            18..=23 => 1.0,
            24..=29 => short(i - 18),
            _ => 0.0,
        };
        let want3 = match i {
            0..=5 => 0.0,
            6..=11 => short(i - 6),
            12..=17 => 1.0,
            _ => long,
        };
        for (bt, row, want) in [(0u8, 0, long), (1, 1, want1), (3, 2, want3)] {
            let w = f64::from(WIN_LONG[row][i]);
            assert!((w - want).abs() <= 6e-8, "bt {bt} i {i}: {w} vs {want}");
            assert_eq!(long_window(bt)[i], WIN_LONG[row][i]);
        }
        // Exact values where the window is 0 or 1.
        if (18..24).contains(&i) {
            assert_eq!(WIN_LONG[1][i], 1.0);
        }
        if i >= 30 {
            assert_eq!(WIN_LONG[1][i], 0.0);
        }
        if i < 6 {
            assert_eq!(WIN_LONG[2][i], 0.0);
        }
        if (12..18).contains(&i) {
            assert_eq!(WIN_LONG[2][i], 1.0);
        }
    }
    assert_eq!(long_window(2), &WIN_LONG[0]);
    // Princen–Bradley (design 04 A.3) in f64 of the f32 windows: w[k]² + w[k+N]² ≈ 1.
    for k in 0..18 {
        let a = f64::from(WIN_LONG[0][k]);
        let b = f64::from(WIN_LONG[0][k + 18]);
        assert!((a * a + b * b - 1.0).abs() < 2e-7);
        assert_eq!(WIN_LONG[0][k], WIN_LONG[0][35 - k], "long window symmetric");
    }
    for k in 0..6 {
        let a = f64::from(WIN_SHORT[k]);
        let b = f64::from(WIN_SHORT[k + 6]);
        assert!((a * a + b * b - 1.0).abs() < 2e-7);
        assert_eq!(WIN_SHORT[k], WIN_SHORT[11 - k], "short window symmetric");
    }
}

#[test]
fn imdct_argument_grid() {
    use core::f64::consts::PI;
    for i in 0..36 {
        for k in 0..18 {
            let want = (PI / 72.0 * ((2 * i + 19) * (2 * k + 1)) as f64).cos();
            assert!((f64::from(cos72(imdct36_m(i, k))) - want).abs() <= 6e-8);
        }
    }
    for i in 0..12 {
        for k in 0..6 {
            let want = (PI / 24.0 * ((2 * i + 7) * (2 * k + 1)) as f64).cos();
            assert!((f64::from(cos72(imdct12_m(i, k))) - want).abs() <= 6e-8);
        }
    }
}

#[test]
fn alias_butterflies_both_directions() {
    // Unit impulse just below the boundary of subbands 0 | 1: (a, b) = (1, 0) at i = 0.
    let mut x = [0.0f32; 576];
    x[17] = 1.0;
    alias_butterflies(&mut x, 1, AliasDirection::Decoder);
    assert_eq!((x[17], x[18]), (CS[0], CA[0]));
    let mut y = [0.0f32; 576];
    y[17] = 1.0;
    alias_butterflies(&mut y, 1, AliasDirection::Encoder);
    assert_eq!((y[17], y[18]), (CS[0], -CA[0]));
    // Encoder then decoder is the identity up to cs² + ca² ≈ 1 (2 ulp).
    let mut z = [0.0f32; 576];
    for (i, v) in z.iter_mut().enumerate() {
        *v = ((i * 7919) % 1000) as f32 / 500.0 - 1.0;
    }
    let orig = z;
    for sb in 1..32 {
        alias_butterflies(&mut z, sb, AliasDirection::Encoder);
    }
    for sb in 1..32 {
        alias_butterflies(&mut z, sb, AliasDirection::Decoder);
    }
    for (a, b) in z.iter().zip(orig.iter()) {
        assert!((a - b).abs() <= 1e-6, "{a} vs {b}");
    }
    // Boundary 0 and short slices are ignored without panicking.
    let before = z;
    alias_butterflies(&mut z, 0, AliasDirection::Decoder);
    assert_eq!(z, before);
    alias_butterflies(&mut z[..20], 1, AliasDirection::Decoder);
    alias_butterflies(&mut z, 40, AliasDirection::Encoder);
}
