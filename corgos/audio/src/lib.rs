//! `no_std + alloc` Intel High Definition Audio (HDA / Azalia) protocol, codec widget
//! topology planner, and stereo PCM resampler/mixer library for CorgOS.
//!
//! Defaults to `DEFAULT_VOLUME_PCT = 10` (10% safe night-time volume) across both
//! hardware codec amplifier verbs and software master attenuation.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod capture;
pub mod hda;
pub mod mixer;
pub mod mp3;
pub mod protocol;
pub mod record;
