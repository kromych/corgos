// CorgOS no_std source subset. Changes are recorded in tools/matrix-no-std.patch.
//! Implementations of `io::Read` to transparently decode base64.
mod decoder;
pub use self::decoder::DecoderReader;

#[cfg(test)]
mod decoder_tests;
