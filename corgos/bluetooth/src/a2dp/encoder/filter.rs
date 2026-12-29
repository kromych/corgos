//! Eight-band analysis filter, A2DP 1.4.1 B.7.1 and Figure 8.5.

// Table 8.24, row order. Round Proto_8_80 * 2^26 to nearest.
#[rustfmt::skip]
const PROTO: [i32; 80] = [
    0, 10508, 23036, 37220, 55292, 76499, 99080, 119703,
    135011, 141178, 133852, 108486, 60543, -11999, -110712, -234691,
    379802, 538845, 701854, 855452, 983314, 1067337, 1088563, 1028001,
    868199, 594422, 196232, -329892, -982501, -1752204, -2622288, -3569339,
    4563332, 5569013, 6548174, 7462283, 8272144, 8943224, 9445808, 9756947,
    9861988, 9756947, 9445808, 8943224, 8272144, 7462283, 6548174, 5569013,
    -4563332, -3569339, -2622288, -1752204, -982501, -329892, 196232, 594422,
    868199, 1028001, 1088563, 1067337, 983314, 855452, 701854, 538845,
    -379802, -234691, -110712, -11999, 60543, 108486, 133852, 141178,
    135011, 119703, 99080, 76499, 55292, 37220, 23036, 10508,
];

// cos(k*pi/16) in Q20. The prototype already includes the sign changes
// for successive 16-tap sections, so apply modulation after folding.
#[rustfmt::skip]
const COS: [i32; 32] = [
    1048576, 1028428, 968758, 871859, 741455, 582558, 401273, 204567,
    0, -204567, -401273, -582558, -741455, -871859, -968758, -1028428,
    -1048576, -1028428, -968758, -871859, -741455, -582558, -401273, -204567,
    0, 204567, 401273, 582558, 741455, 871859, 968758, 1028428,
];

pub(super) const FRACTION: u32 = 12;

pub(super) fn analyze(history: &mut [i16; 80], input: [i16; 8]) -> [i32; 8] {
    history.copy_within(..72, 8);
    for (dst, sample) in history.iter_mut().zip(input.into_iter().rev()) {
        *dst = sample;
    }
    let mut phases = [0i64; 16];
    for (i, (&tap, &sample)) in PROTO.iter().zip(history.iter()).enumerate() {
        phases[i % 16] += i64::from(tap) * i64::from(sample);
    }
    // Sum of absolute prototype coefficients < 2.52. Even with full-scale
    // PCM the Q46 accumulator fits i64. Q12 leaves headroom for L +/- R.
    const SHIFT: u32 = 26 + 20 - FRACTION;
    core::array::from_fn(|band| {
        let mut acc = 0i64;
        for (k, phase) in phases.iter().enumerate() {
            let angle = (2 * band + 1) * k.abs_diff(4);
            acc += phase * i64::from(COS[angle % 32]);
        }
        ((acc + (1 << (SHIFT - 1))) >> SHIFT) as i32
    })
}
