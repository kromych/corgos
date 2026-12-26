# sori-mp3-dec

A pure-Rust MP3 decoder: MPEG-1, MPEG-2 and MPEG-2.5 Audio Layer III.
No C, no FFI, no `unsafe`, no dependencies. `no_std`, with an optional build that needs no
heap at all.

*sori* (소리) is Korean for "sound".

```toml
[dependencies]
sori-mp3-dec = "0.1"
```

## What it does

- **Conformance.** The 16 standard Layer III streams of the ISO/IEC 11172-4 and 13818-4
  conformance suites decode at *full accuracy*: against the reference output, RMS error
  below 2⁻¹⁵/√12 and no sample off by more than 2⁻¹⁴ (measured: at most 1 LSB of 16 bits).
- **Every Layer III variant.** MPEG-1/2/2.5, all sample rates from 8 to 48 kHz, CBR, VBR,
  free format, mono, stereo, joint stereo (MS and intensity), mixed blocks, CRC.
- **Gapless.** Encoder delay and padding from the LAME tag are trimmed by default, like
  ffmpeg and browsers do; `Trim::Raw` gives every decoded sample instead.
- **Streaming.** Push bytes in pieces of any size (`Decoder`), or pull from a byte source
  (`PullDecoder`). The output does not depend on how the input was split.
- **Seeking and cutting.** Sample-accurate seek with the bit-reservoir preroll worked out
  for you, and frame-accurate cut planning without re-encoding (`info::plan_cut`).
- **Damaged input.** Never panics, whatever the bytes. Broken frames are concealed without
  changing the sample count, and each PCM block says what happened to its frame
  (`FrameFlags`).
- **Predictable memory.** About 90 KB in total; no allocation after the first frame.
  Without the `alloc` feature there is no heap use at all: one 82 KB value holds everything
  (see [Without a heap](#without-a-heap)).
- **Small.** About 81 KB of WebAssembly (`opt-level = "z"`, LTO, no `wasm-opt`).
- **Deterministic.** The same input gives the same `f32` bits on every target: no libm, no
  FMA, a fixed order of operations.

## Decode a whole file

```rust
use sori_mp3_dec::{decode_all, DecoderOptions};

# let bytes: &[u8] = &[];
// let bytes = std::fs::read("song.mp3")?;
let out = decode_all(bytes, DecoderOptions::default());
if let Some(format) = out.format {
    println!("{} Hz, {} channel(s)", format.sample_rate, format.channels);
}
// Interleaved f32 samples in [-1, 1].
println!("{} samples", out.pcm.len());
```

## Decode as the bytes arrive

```rust
use sori_mp3_dec::{Decoder, DecoderOptions, Event};

# let chunks: [&[u8]; 0] = [];
let mut dec = Decoder::new(DecoderOptions::default());
for chunk in chunks {
    // Network packets, file reads…
    dec.push(chunk).unwrap();
    while let Some(event) = dec.next_event() {
        match event {
            Event::Format(f) => println!("{} Hz, {} ch", f.sample_rate, f.channels),
            Event::Pcm(audio) => {
                // `audio.pcm` is borrowed from the decoder: play it or copy it out.
                let _ = (audio.pcm, audio.first_sample, audio.flags);
            }
            Event::Tag(_) | Event::End { .. } => {}
        }
    }
}
dec.finish();
while let Some(_event) = dec.next_event() {}
```

`PullDecoder::new(source, options)` runs the same loop over anything that implements
`ByteSource` (a `&[u8]` does; with the `std` feature, `StdRead` wraps any `std::io::Read`).

For 16-bit output, `sori_mp3_core::pcm::f32_to_i16_slice` converts with a fixed rounding
rule.

## Without a heap

With `default-features = false` the crate does not link `alloc`. The decoder then keeps
every buffer inside itself, input goes in with `push_some` (which takes as much as fits and
tells you how much), and the PCM is identical, bit for bit.

```toml
sori-mp3-dec = { version = "0.1", default-features = false, features = ["huffman-lut"] }
```

```rust
use sori_mp3_dec::{Decoder, DecoderOptions, Event};

# let mut input: &[u8] = &[];
// `Decoder::new` is `const` in this build, so the decoder can live in a `static`.
let mut dec = Decoder::new(DecoderOptions::default());
while !input.is_empty() {
    let taken = dec.push_some(input).unwrap();
    input = &input[taken..];
    while let Some(event) = dec.next_event() {
        if let Event::Pcm(audio) = event {
            let _ = audio.pcm; // to the DAC
        }
    }
}
dec.finish();
while let Some(_event) = dec.next_event() {}
```

| | default | no `alloc` |
|---|---:|---:|
| `size_of::<Decoder>()` | 31.0 KB | 82.0 KB |
| heap | 56.8 KB at most, none after the first frame | none |
| stack while decoding | under 16 KB | under 16 KB |

Measured on thumbv7em-none-eabihf (Cortex-M4F), `opt-level = "s"` with LTO: 54 KB of
flash for the whole decoder (43 KB with the `huffman-lut` feature off). The tables are
`const` data, so they sit in flash, not in RAM.

## Features

| feature | default | what it adds |
|---|:---:|---|
| `alloc` | yes | `Decoder::push`, `decode_all`, owned frames, the whole-file analysis API. Off: fixed buffers, `push_some` only. |
| `huffman-lut` | yes | Huffman decoding through two-level lookup tables (about 14 KB of constants, roughly 20 % faster overall). Off: bit-by-bit trees, for targets with very little flash. Same output. |
| `std` | no | `std::error::Error` for the error types and `StdRead` for `std::io::Read` sources. |
| `inspect` | no | `Decoder::on_spectrum`: a hook that sees each granule's spectrum, for analysis tools. |
| `reference` | no | Slow textbook implementations (O(N²) IMDCT, matrixing synthesis) that the fast ones are tested against. |

## Speed

Three songs (30 s, 89 s and 211 s) at CBR 128 and 320 kbps, 44.1 kHz stereo, single
thread, medians on a shared x86-64 cloud machine:

| | time for 662 s of audio | × real time |
|---|---:|---:|
| native | 0.61 s | 1080 |
| wasm32 in Node 22 | 1.33 s | 496 |
| Symphonia 0.5 (`mp3`), interleaved `f32` output, same harness | 0.57 s | 1150 |

There is no hand-written SIMD and no `unsafe`; the compiler vectorises the inner loops of
the synthesis filterbank on its own.

## Limits

- Layer III only. Layer I and Layer II frames are skipped.
- Output is `f32`, interleaved; no resampling and no channel layouts beyond mono/stereo.
- ID3 and APE tags are stepped over, not parsed.
- MPEG-2.5 has no official conformance streams; it is tested against other decoders.
- Minimum supported Rust version: 1.85.

## How it is tested

Besides the conformance streams: comparisons with ffmpeg on generated streams of every
version, rate and mode; all 2¹⁹ bit windows of every Huffman table against a
straightforward reference decoder; identical-output checks across the four feature builds
on intact and deliberately damaged streams; fuzzing for panics.

Comments in the sources carry labels such as `D-0017`, `design 07 §3` or `task D-13`.
They point into the development record of the project this crate is exported from and can
be ignored.

## License

MIT OR Apache-2.0, at your option.
