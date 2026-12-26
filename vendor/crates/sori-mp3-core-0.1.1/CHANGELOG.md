# Changelog

## 0.1.1 (unreleased)

Released together with `sori-mp3-dec` 0.1.1 (a faster decoder with the same output).

- `huffman::decode_pairs_run` and `huffman::decode_quads_run` (feature `huffman-lut`):
  decode a run of big-value pairs or count1 quadruples from one 64-bit window per code.
  They stop, without consuming anything, wherever the one-at-a-time functions would do
  something other than plainly succeed, so values, bit positions and errors are unchanged.
- `requantize` skips the zero part above the last non-zero line, runs band by band
  without a branch per line, and no longer needs a zeroed output array. Same values.
- `Scalefactors::new` (`const`).

## 0.1.0 (2026-11-23)

First public release, together with `sori-mp3-dec` 0.1.0.

- Frame header, frame synchronisation (`FrameIter`, `FrameSync`) with ID3v2 / ID3v1 / APEv2
  skipping and free format.
- Xing / Info / VBRI and LAME tag parsing; Info/LAME tag frame writer.
- Side information, scalefactors, Huffman decoding (two-level lookup tables or trees built
  at compile time from ISO Table B.7), requantisation.
- Frame-accurate cut planning (`plan_cut`, `plan_cut_with`, carrier frames), stream length.
- ISO tables, frame CRC-16, `f32` → `i16` conversion, bit reader and writer, deterministic
  math helpers.
- Features: `alloc` (default), `huffman-lut` (default), `std`, `resample`, `reference`.
- No dependencies, no `unsafe`. MSRV 1.85.
