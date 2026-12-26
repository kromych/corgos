//! `sori-mp3-dec` — pure-Rust MPEG-1/2/2.5 Audio Layer III (MP3) decoder: no dependencies,
//! no `unsafe`, `no_std`.
//!
//! Start with [`decode_all`] for a whole file in memory, or [`Decoder`] to push bytes as
//! they arrive and take PCM out as [`Event`]s; `README.md` has both as short examples.
//! Output is interleaved `f32` in `[-1, 1]`.
//!
//! Pipeline (each stage is its own module): frame sync → side info → bit reservoir
//! ([`reservoir`]) → scalefactors and Huffman ([`granule`]) → requantisation, stereo and
//! short-block reordering ([`spectrum`]) → alias reduction, IMDCT, windows and overlap
//! ([`hybrid`]) → polyphase synthesis filterbank ([`synth`]) → PCM. Frame sync, side info
//! and the tables come from `sori-mp3-core`. The IMDCT and the synthesis matrixing use
//! fast DCTs; the slow O(N²) references they are tested against stay behind the
//! `reference` feature (D-0006, D-0013).
//!
//! **Public API** (D-09, design 07): the push decoder [`Decoder`] (and [`PullDecoder`] over
//! a [`ByteSource`]) emits [`Event`]s — segment [`StreamFormat`], tag, borrowed PCM with
//! [`FrameFlags`], end — with gapless trimming, sample-count-preserving concealment and
//! seeking ([`Decoder::seek`], [`preroll_frames`], [`info::preroll_first`]); see
//! [`stream`]. [`info`] re-exports the lightweight frame information API of the core.
//!
//! **Without a heap** (task D-13): turn the default `alloc` feature off
//! (`default-features = false`) and the crate no longer links `alloc`. [`Decoder`] then
//! keeps every buffer inside itself (fixed arrays, ≈ 64 KB — `Decoder::new` is `const`, so
//! it can live in a `static`), input goes in with [`Decoder::push_some`], and the PCM is
//! the same bit for bit. What is missing in that build: `Decoder::push`, `decode_all` and
//! `DecodedAll`, `FrameSync::push`/`next_frame`/`OwnedFrame`, `analyze_stream`, the
//! `inspect` and `std` features. `README.md` has the memory figures.
//!
//! The stages can also be driven by hand:
//!
//! ```
//! use sori_mp3_core::{FrameIter, SideInfo};
//! use sori_mp3_dec::reservoir::{Assembled, BitReservoir};
//!
//! # let stream: &[u8] = &[];
//! let mut res = BitReservoir::new();
//! for frame in FrameIter::new(stream) {
//!     let Ok(si) = SideInfo::parse_frame(&frame.header, frame.bytes) else {
//!         // Undecodable frame; keep its main-data slots for later frames (D-0035).
//!         let _ = res.push_slots_only(&frame.header, frame.bytes);
//!         continue;
//!     };
//!     match res.push(&frame.header, frame.bytes, &si) {
//!         Ok(Assembled::Ready(main)) => {
//!             // D-03: scalefactors + Huffman per segment (ISO tables arrive with D-03b)
//!             # let tables = [None; 32];
//!             let data = sori_mp3_dec::granule::decode_main_data(&frame.header, &si, &main, &tables);
//!             let _ = data.corrupt;
//!         }
//!         Ok(Assembled::Skipped { .. }) | Err(_) => { /* no audio for this frame */ }
//!     }
//! }
//! ```

#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(any(feature = "alloc", test))]
extern crate alloc;

/// The examples of `README.md`, compiled and run as doctests.
#[cfg(all(doctest, feature = "alloc"))]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;

mod buf;
mod dct;
#[cfg(feature = "alloc")]
#[doc(hidden)]
pub mod decode;
pub mod granule;
pub mod hybrid;
pub mod reservoir;
pub mod spectrum;
pub mod stream;
pub mod synth;

pub use sori_mp3_core::{ChannelMode, FrameHeader, HeaderError, SideInfo, SideInfoError, Version};
#[cfg(feature = "alloc")]
pub use stream::{decode_all, DecodedAll};
pub use stream::{
    preroll_frames, AudioFrame, ByteSource, DecodeError, Decoder, DecoderOptions, Event,
    FrameFlags, PullDecoder, SeekTarget, StreamFormat, Trim,
};

/// Lightweight frame information without decoding (design 07 §3.3): frame sync, info tags,
/// `main_data_begin`, cut planning and seek preroll from `sori-mp3-core`.
pub mod info {
    pub use sori_mp3_core::cut::{plan_cut, preroll_first, CutError, CutPlan, FrameSummary};
    // D-12 (D-0118 ①): the D-10·D-10b cut API, so a `sori-mp3-dec`-only user can plan a
    // `CutPolicy::Carrier` cut and write its carrier frame.
    pub use sori_mp3_core::cut::{
        carrier_frame_header, plan_cut_with, write_carrier_frame, CutPolicy,
    };
    pub use sori_mp3_core::info::{InfoTag, LameTag, VbriInfo};
    pub use sori_mp3_core::sideinfo::main_data_begin;
    #[cfg(feature = "alloc")]
    pub use sori_mp3_core::sync::OwnedFrame;
    pub use sori_mp3_core::sync::{Frame, FrameIter, FrameRef, FrameSync};

    pub use crate::stream::preroll_frames;
}

/// Crate version string, for the CLI and conformance tool.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
