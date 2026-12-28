// CorgOS no_std source subset. Changes are recorded in tools/matrix-no-std.patch.
//! Implementations of `io::Write` to transparently handle base64.
mod encoder;
mod encoder_string_writer;

pub use self::{
    encoder::EncoderWriter,
    encoder_string_writer::{EncoderStringWriter, StrConsumer},
};

#[cfg(test)]
mod encoder_tests;
