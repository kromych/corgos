//! One mono or stereo Opus track, decoded to interleaved stereo at 48 kHz.
//! All lengths returned by this module count frames, not individual samples.
use super::Result;
use core::{ffi::c_void, ptr::NonNull};

pub const RATE: usize = 48_000;
pub const CHANNELS: usize = 2;
pub const MAX_FRAMES: usize = RATE * 120 / 1000;
const MAX_PACKET: usize = 1472;

extern "C" {
    fn rtc_opus_new() -> *mut c_void;
    fn rtc_opus_free(decoder: *mut c_void);
    fn rtc_opus_frames(packet: *const u8, len: i32) -> i32;
    fn rtc_opus_decode(
        decoder: *mut c_void,
        packet: *const u8,
        len: i32,
        pcm: *mut i16,
        frames: i32,
    ) -> i32;
}

/// Duration from the Opus framing header. Decode still validates the payload.
pub fn packet_frames(packet: &[u8]) -> Result<usize> {
    if packet.is_empty() || packet.len() > MAX_PACKET {
        return Err("invalid Opus packet size");
    }
    // SAFETY: A nonempty, immutable packet fits in i32 and remains live
    // until the parser returns. It retains no packet pointers.
    let n = unsafe { rtc_opus_frames(packet.as_ptr(), packet.len() as i32) };
    if !(1..=MAX_FRAMES as i32).contains(&n) {
        return Err("invalid Opus duration");
    }
    Ok(n as usize)
}

pub struct Decoder(NonNull<c_void>);

impl Decoder {
    pub fn new() -> Result<Self> {
        // SAFETY: No input pointers. A non-null handle is exclusively owned
        // and destroyed by this object.
        NonNull::new(unsafe { rtc_opus_new() })
            .map(Self)
            .ok_or("Opus allocation failed")
    }

    pub fn decode(&mut self, packet: &[u8], pcm: &mut [i16]) -> Result<usize> {
        let n = packet_frames(packet)?;
        self.render(packet, pcm, n)
    }

    /// Generate bounded packet loss concealment in multiples of 2.5 ms.
    pub fn conceal(&mut self, frames: usize, pcm: &mut [i16]) -> Result<usize> {
        if !(120..=MAX_FRAMES).contains(&frames) || !frames.is_multiple_of(120) {
            return Err("invalid Opus gap");
        }
        self.render(&[], pcm, frames)
    }

    fn render(&mut self, packet: &[u8], pcm: &mut [i16], frames: usize) -> Result<usize> {
        if pcm.len() < frames * CHANNELS {
            return Err("short Opus output buffer");
        }
        let input = if packet.is_empty() {
            core::ptr::null()
        } else {
            packet.as_ptr()
        };
        // SAFETY: This handle is uniquely borrowed and live. Packet lengths
        // fit in i32. A null input with length zero requests concealment.
        // The caller checked the writable stereo capacity against frames.
        let got = unsafe {
            rtc_opus_decode(
                self.0.as_ptr(),
                input,
                packet.len() as i32,
                pcm.as_mut_ptr(),
                frames as i32,
            )
        };
        if got != frames as i32 {
            return Err("Opus decode failed");
        }
        Ok(frames)
    }
}

impl Drop for Decoder {
    fn drop(&mut self) {
        // SAFETY: The only owner releases this live decoder once.
        unsafe { rtc_opus_free(self.0.as_ptr()) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Encoded from 960 mono samples, zero except +23000 and -23000 at
    // offsets 160 and 480. libopus 1.6.1, VOIP, 12 kbit/s.
    const PULSES: &[u8] = &[
        72, 131, 157, 125, 199, 162, 150, 126, 136, 189, 117, 178, 166, 15, 150, 231, 32,
    ];

    #[test]
    fn mono_packet_decodes_to_stereo_and_conceals_loss() {
        let mut decoder = Decoder::new().unwrap();
        let mut pcm = [42; 1922];
        assert_eq!(packet_frames(PULSES), Ok(960));
        assert!(decoder.decode(PULSES, &mut pcm[..1919]).is_err());
        assert_eq!(pcm, [42; 1922]);
        assert_eq!(decoder.decode(PULSES, &mut pcm), Ok(960));
        assert!(pcm[..1920].as_chunks::<2>().0.iter().all(|f| f[0] == f[1]));
        assert!(pcm[..1920].iter().any(|&v| v.unsigned_abs() > 64));
        assert_eq!(decoder.conceal(960, &mut pcm), Ok(960));
        assert_eq!(decoder.decode(&[0xf8, 0xff, 0xfe], &mut pcm), Ok(960));
        assert_eq!(pcm[1920..], [42, 42]);
    }

    #[test]
    fn rejects_bad_durations_and_keeps_decoder_usable() {
        let mut decoder = Decoder::new().unwrap();
        let mut pcm = [0; 1920];
        for packet in [&[][..], &[3], &[3, 63], &[0; MAX_PACKET + 1]] {
            assert!(decoder.decode(packet, &mut pcm).is_err());
        }
        for frames in [0, 1, 121, 1080, MAX_FRAMES + 120, usize::MAX] {
            assert!(decoder.conceal(frames, &mut pcm).is_err());
        }
        assert_eq!(decoder.decode(PULSES, &mut pcm), Ok(960));
    }
}
