# sori-mp3-core

The building blocks under [`sori-mp3-dec`](https://crates.io/crates/sori-mp3-dec), a
pure-Rust MP3 (MPEG-1/2/2.5 Audio Layer III) decoder. Use this crate directly when you want
to look inside an MP3 stream without decoding it.

No dependencies, no `unsafe`, `no_std`; the `alloc` feature is optional.

```toml
[dependencies]
sori-mp3-core = "0.1"
```

## What is in it

- `header`, `sync` — the 32-bit frame header; frame synchronisation over a whole buffer
  (`FrameIter`) or over pieces as they arrive (`FrameSync`), stepping over ID3v2, ID3v1 and
  APE tags, with free-format support.
- `info` — Xing / Info / VBRI header frames and the LAME extension (encoder delay and
  padding for gapless playback); a writer for the Info/LAME frame.
- `sideinfo`, `scalefac`, `huffman`, `requant` — side information, scalefactors, Huffman
  decoding (lookup tables or trees, both generated at compile time from ISO Table B.7) and
  requantisation.
- `cut`, `analyze` — frame-accurate cut planning without re-encoding (bit-reservoir
  preroll, delay and padding for the new tag), stream length.
- `tables`, `pow`, `mdct`, `synth` — the constant tables of ISO/IEC 11172-3 and 13818-3.
- `crc`, `pcm`, `bitio`, `fmath` — frame CRC-16, a fixed-rule `f32` → `i16` conversion,
  MSB-first bit reader and writer, and deterministic `sqrt` / `ln` / `10^x`.
- `resample` (feature `resample`) — a polyphase Kaiser-windowed sinc sample-rate converter.

## List the frames of a stream

```rust
use sori_mp3_core::FrameIter;

# let bytes: &[u8] = &[];
for frame in FrameIter::new(bytes) {
    let h = &frame.header;
    println!(
        "{} bytes, {} Hz, {:?}",
        frame.bytes.len(),
        h.sample_rate_hz(),
        h.mode
    );
}
```

## Features

| feature | default | what it adds |
|---|:---:|---|
| `alloc` | yes | `BitWriter`, `analyze_stream`, owned frames, a growing `FrameSync` buffer. Off: the crate does not link `alloc`. |
| `huffman-lut` | yes | Two-level Huffman lookup tables (about 14 KB of constants). Off: bit-by-bit trees (about 6 KB). Same results. |
| `std` | no | `std::error::Error` for the error types. |
| `resample` | no | The `resample` module. |
| `reference` | no | A slow linear-search Huffman decoder used as a test reference. |

This crate follows the needs of `sori-mp3-dec`; its API may change between 0.x releases.
Minimum supported Rust version: 1.85.

Comments in the sources carry labels such as `D-0017` or `design 02 §7`. They point into
the development record of the project this crate is exported from and can be ignored.

## License

MIT OR Apache-2.0, at your option.
