//! `sori-mp3-core` — the building blocks of the sori-mp3 MP3 (MPEG-1/2/2.5 Layer III)
//! decoder, shared with the sori-mp3 encoder: the decoder reads these structures from a
//! bitstream and the encoder writes them, so they live in one place (D-0003).
//!
//! Use it directly to look inside a stream without decoding it: list frames
//! ([`FrameIter`], [`FrameSync`]), read the Xing/LAME tag ([`InfoTag`]), plan a
//! frame-accurate cut ([`plan_cut`]). To decode audio, use `sori-mp3-dec`.
//!
//! Everything here is `no_std`; the `std` feature only adds `std::error::Error`
//! impls. The `alloc` feature (on by default) adds what needs a heap: `BitWriter`,
//! `analyze_stream`, `OwnedFrame` and a growable [`FrameSync`] buffer. Without it the
//! crate does not link `alloc` at all (task D-13): the decode path — frame sync
//! ([`FrameSync::push_some`], fixed [`sync::SYNC_CAPACITY`]-byte buffer), side info,
//! Huffman, requantisation — and the cut planner work on caller-provided slices.
//!
//! Layout
//! - [`header`]: the 32-bit frame header that prefixes every frame
//! - [`sync`]: frame synchronisation and tag skipping over a byte stream (whole-buffer
//!   [`FrameIter`] and push-style [`FrameSync`])
//! - [`info`]: Xing / Info / VBRI header frames and the LAME extension (gapless values)
//! - [`cut`]: frame-accurate cut planning (reservoir preroll, LAME delay/padding, start
//!   policy) and the matching Info/LAME tag writer in [`info`]
//! - [`analyze`]: whole-file analysis for cutting ([`analyze_stream`]) and stream length
//!   (exact from the tag, or a CBR estimate)
//! - [`sideinfo`]: side information parser ([`SideInfo`]) and the `main_data_begin` fast path
//! - [`pcm`]: fixed-rule `f32` → `i16` conversion (D-0015)
//! - [`crc`]: MPEG frame CRC-16 (`0x8005`, init `0xFFFF`; D-0016, D-0053 ⑦)
//! - [`bitio`]: MSB-first bit reader ([`BitReader`]) and writer ([`BitWriter`], encoder)
//! - [`tables`]: constant tables from ISO/IEC 11172-3 and 13818-3 (sfb bands, scalefactor
//!   lengths, Table B.7 Huffman codes and the ISO big-values table set)
//! - [`huffman`]: Huffman decoding engine (trees built at compile time, table checks,
//!   big-values pairs, count1 quadruples, region boundaries)
//! - [`scalefac`]: scalefactor reading (MPEG-1 with `scfsi`, LSF)
//! - [`pow`]: `n^(4/3)` and `2^(q/4)` const tables shared by decoder and encoder (D-0029)
//! - [`mdct`]: `cos(π m/72)` grid, IMDCT windows and alias-reduction coefficients (D-05)
//! - [`fmath`]: deterministic `sqrt`/`ln`/`10^x` and the `cos(π m/1024)` grid of the
//!   encoder's psychoacoustic model (design 06 §5)
//! - [`synth`]: synthesis filterbank coefficients `cos(π m/64)` grid and window `D` (D-06)
//! - `resample` (feature `resample`, off by default — design 18, D-0182): polyphase
//!   Kaiser-sinc sample-rate converter
//! - [`requant`]: scalefactor band layout in Huffman order, gain exponents and
//!   requantisation of one granule/channel (task D-04)

#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(any(feature = "alloc", test))]
extern crate alloc;

/// The examples of `README.md`, compiled and run as doctests.
#[cfg(all(doctest, feature = "alloc"))]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;

pub mod analyze;
pub mod bitio;
pub mod crc;
pub mod cut;
pub mod fmath;
pub mod header;
pub mod huffman;
pub mod info;
pub mod mdct;
pub mod pcm;
pub mod pow;
pub mod requant;
#[cfg(feature = "resample")]
pub mod resample;
pub mod scalefac;
pub mod sideinfo;
pub mod sync;
pub mod synth;
pub mod tables;

#[cfg(any(feature = "alloc", test))]
pub use analyze::{analyze_stream, StreamInfo};
pub use analyze::{estimate_total_samples, total_samples, TotalSamples};
pub use bitio::BitReader;
#[cfg(any(feature = "alloc", test))]
pub use bitio::BitWriter;
pub use cut::{
    carrier_frame_header, plan_cut, plan_cut_with, preroll_first, write_carrier_frame, Carrier,
    CutError, CutPlan, CutPolicy, FrameSummary,
};
pub use header::{ChannelMode, Emphasis, FrameHeader, HeaderError, Layer, Version};
pub use info::{
    write_info_frame, write_info_frame_fields, InfoFields, InfoKind, InfoTag, InfoTagError,
    LameCrcMethod, LameTag, VbriInfo, WriteInfoError,
};
pub use sideinfo::{BlockType, GranuleChannel, SideInfo, SideInfoError};
#[cfg(any(feature = "alloc", test))]
pub use sync::OwnedFrame;
pub use sync::{
    probe_frame_at, Frame, FrameIter, FrameRef, FrameSync, Probe, ProbeOptions, SyncError,
};
