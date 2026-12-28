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

extern "C" {
    fn rtc_voice_new() -> *mut c_void;
    fn rtc_voice_free(encoder: *mut c_void);
    fn rtc_voice_encode(
        encoder: *mut c_void,
        pcm: *const i16,
        packet: *mut u8,
        capacity: i32,
    ) -> i32;
}

/// One outgoing voice stream. Only explicit callers provide microphone samples.
pub struct Encoder(NonNull<c_void>);

impl Encoder {
    pub fn new() -> Result<Self> {
        // SAFETY: A non-null return is a uniquely owned mono encoder.
        NonNull::new(unsafe { rtc_voice_new() })
            .map(Self)
            .ok_or("Opus encoder allocation failed")
    }

    /// Encode 20 ms of mono PCM at 48 kHz. No RTP header is written.
    pub fn encode(&mut self, pcm: &[i16], packet: &mut [u8]) -> Result<usize> {
        if pcm.len() != 960 || packet.len() < 256 {
            return Err("invalid Opus voice block");
        }
        let capacity = packet.len().min(1200);
        // SAFETY: Exactly 960 mono samples and capacity writable packet bytes
        // are available. This encoder is exclusively borrowed for the call.
        let n = unsafe {
            rtc_voice_encode(
                self.0.as_ptr(),
                pcm.as_ptr(),
                packet.as_mut_ptr(),
                capacity as i32,
            )
        };
        if !(1..=capacity as i32).contains(&n) {
            return Err("Opus encode failed");
        }
        Ok(n as usize)
    }
}

impl Drop for Encoder {
    fn drop(&mut self) {
        // SAFETY: The only owner is releasing the live encoder once.
        unsafe { rtc_voice_free(self.0.as_ptr()) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mono_voice_round_trip_has_bounded_packets() {
        let mut encode = Encoder::new().unwrap();
        let mut decode = Decoder::new().unwrap();
        let mut pulse = [0i16; 960];
        pulse[200] = 24000;
        pulse[500] = -24000;
        let mut packet = [0; 1201];
        let mut pcm = [0; 1920];
        assert!(encode.encode(&pulse[..959], &mut packet).is_err());
        assert!(encode.encode(&pulse, &mut packet[..8]).is_err());
        for _ in 0..4 {
            let n = encode.encode(&pulse, &mut packet).unwrap();
            assert!((1..=1200).contains(&n));
            assert_eq!(decode.decode(&packet[..n], &mut pcm), Ok(960));
            assert!(pcm.iter().any(|v| v.unsigned_abs() > 64));
        }
    }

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
