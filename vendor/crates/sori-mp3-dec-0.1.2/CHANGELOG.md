# Changelog

## 0.1.2 (unreleased)

- `FrameDecoder::decode_frame_planar`: one frame into a slice per channel, for callers
  that keep channels apart (the Symphonia adapter `symphonia-sori-mp3`). Same samples as
  the interleaved functions.
- `FrameDecoder` now decodes the way `Decoder` does since 0.1.1 (work areas kept in the
  value, PCM written in place): faster, same output.

## 0.1.1 (2026-12-04)

About twice as fast; every output sample has the same `f32` bits as in 0.1.0. Needs
`sori-mp3-core` 0.1.1.

- Synthesis filterbank: the 32-point DCT is straight-line code and the window sum runs
  over 32 neighbouring values at a time (the compiler vectorises it). The arithmetic and
  its order are those of 0.1.0.
- Long blocks: IMDCT, window and overlap-add in one pass.
- Huffman decoding in runs, and a requantiser without a branch per line (`sori-mp3-core`).
- PCM is written straight into the frame buffer, and the work areas of one frame
  (main data, spectrum, subband samples) live in the decoder instead of on the stack.
- Memory: `size_of::<Decoder>()` grows by 18.3 KB (31.0 KB with `alloc`, 82.0 KB
  without); the stack needed while decoding drops from about 36 KB to under 16 KB.
- New building blocks next to the existing ones, which stay: `decode_main_data_into`,
  `decode_granule_channel_into`, `decode_granule_into`, `HybridState::granule_into`,
  `HybridState::granule_spectrum_into`, `SynthChannel::step_into`,
  `SynthState::granule_into`, and `const` constructors for `GranuleData`,
  `FrameMainData` and `GranuleSpectrum`. With `reference`: the previous forms
  (`SynthChannelRef`, `imdct_overlap_by_parts`) that the fast ones are tested against.

## 0.1.0 (2026-11-23)

First public release.

- MPEG-1, MPEG-2 and MPEG-2.5 Layer III decoding to interleaved `f32`. The 16 standard
  Layer III streams of the ISO/IEC 11172-4 and 13818-4 conformance suites pass at full
  accuracy.
- Push decoder `Decoder` and pull decoder `PullDecoder` (`ByteSource`), events `Format`,
  `Tag`, `Pcm`, `End`; `decode_all` for a whole buffer.
- Gapless trimming from the LAME tag (`Trim::Gapless`, default) or raw output (`Trim::Raw`);
  mono/stereo output selection.
- Seeking (`Decoder::seek`, `preroll_frames`) and frame-accurate cut planning re-exported
  in `info`.
- Concealment that keeps the sample count, reported per block in `FrameFlags`; no panic on
  any input.
- Features: `alloc` (default; off = heap-free build with fixed buffers and
  `Decoder::push_some`), `huffman-lut` (default; two-level Huffman lookup tables), `std`,
  `inspect`, `reference`.
- No dependencies, no `unsafe`. MSRV 1.85.
