use super::*;

const HQ: Sbc = Sbc {
    sample_rate: 48_000,
    mode: Mode::JointStereo,
    bitpool: 51,
};
const SILENCE: [[i16; 2]; 128] = [[0; 2]; 128];

#[test]
fn impulse_phase_and_dc_gain() {
    let mut history = [0; 80];
    // Oldest sample of the first block lies on tap 7. Evaluate the
    // modulated prototype directly in Q12 for each of the eight bands.
    let impulse = [i16::MAX, 0, 0, 0, 0, 0, 0, 0];
    assert_eq!(
        analyze(&mut history, impulse),
        [199053, -46704, -234799, -133003, 133003, 234799, 46704, -199053]
    );
    let mut settled = [0; 8];
    for _ in 0..10 {
        settled = analyze(&mut history, [8192; 8]);
    }
    assert!((settled[0] - (8192 << FRACTION)).abs() < (3 << FRACTION));
    assert!(settled[1..].iter().all(|v| v.abs() < (2 << FRACTION)));
}

#[test]
fn allocation_interleaves_channels_and_spends_exact_pool() {
    let factors = [[15, 9, 7, 12, 15, 0, 13, 5], [11, 5, 11, 15, 13, 0, 0, 12]];
    assert_eq!(
        allocate(&factors, 2, 51),
        [8, 6, 3, 0, 2, 4, 5, 6, 6, 4, 0, 0, 4, 0, 0, 3]
    );
    assert_eq!(&allocate(&factors, 1, 29)[..8], &[8, 3, 2, 5, 6, 0, 5, 0]);
    for channels in [1, 2] {
        for pool in 2..=53 {
            for f in [factors, [[0; 8]; 2], [[15; 8]; 2], [[15; 8], [0; 8]]] {
                let widths = allocate(&f, channels, pool);
                assert_eq!(widths.iter().sum::<u8>(), pool);
                assert!(widths.iter().all(|&n| n <= 16));
                assert!(widths[channels * 8..].iter().all(|&n| n == 0));
            }
        }
    }
}

#[test]
fn silence_exact_header_and_quantized_bits() {
    let mut frame = [0xff; 119];
    let mut encoder = Encoder::new(HQ).unwrap();
    assert_eq!(encoder.encode(&SILENCE, &mut frame), Ok(115));
    assert_eq!(&frame[..4], &[0x9c, 0xfd, 51, 0x38]);
    assert_eq!(&frame[4..13], &[0; 9]);
    assert_eq!(
        &frame[13..21],
        &[0x77, 0x6d, 0xb6, 0xdd, 0xb6, 0xdb, 0x6e, 0xed]
    );
    assert_eq!(&frame[115..], &[0xff; 4]);
    assert!(HQ.valid(&frame[..115]));
}

#[test]
fn delayed_impulse_crosses_frame_boundary_and_short_buffer_preserves_it() {
    let mut encoder = Encoder::new(HQ).unwrap();
    let mut pcm = SILENCE;
    pcm[127] = [i16::MIN; 2];
    let mut frame = [0; 115];
    encoder.encode(&pcm, &mut frame).unwrap();
    // The newest tap is zero. The impulse has yet to enter the bitstream.
    let quiet = frame;
    assert_eq!(
        encoder.encode(&SILENCE, &mut frame[..114]),
        Err(Error::Overflow)
    );
    assert_eq!(frame, quiet);
    encoder.encode(&SILENCE, &mut frame).unwrap();
    assert_eq!(frame[4], 0xfe); // identical channels, band 7 never joined
    assert!(HQ.valid(&frame));
    encoder.encode(&SILENCE, &mut frame).unwrap();
    assert_eq!(frame, quiet);
}

#[test]
fn negotiated_formats_and_mono_cancellation() {
    let pcm = core::array::from_fn(|i| {
        let sample = if i % 2 == 0 { i16::MAX } else { -i16::MAX };
        [sample, -sample]
    });
    for sample_rate in [44_100, 48_000] {
        for mode in [Mode::Mono, Mode::Stereo, Mode::JointStereo] {
            let base = if mode == Mode::Mono { 29 } else { 51 };
            let ceiling = base + if sample_rate == 44_100 { 2 } else { 0 };
            for bitpool in [1, 2, ceiling, ceiling + 1] {
                let cfg = Sbc {
                    sample_rate,
                    mode,
                    bitpool,
                };
                let result = Encoder::new(cfg);
                if bitpool == 1 || bitpool > ceiling {
                    assert!(matches!(result, Err(Error::Unsupported)));
                    continue;
                }
                let mut encoder = result.unwrap();
                let mut frame = [0; 119];
                let len = encoder.encode(&pcm, &mut frame).unwrap();
                assert!(cfg.valid(&frame[..len]));
                assert_eq!(frame[4..8].iter().all(|&v| v == 0), mode == Mode::Mono);
            }
        }
    }
    assert!(Encoder::new(Sbc {
        sample_rate: 32_000,
        ..HQ
    })
    .is_err());
}
