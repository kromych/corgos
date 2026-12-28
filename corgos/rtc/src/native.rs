use super::Result;
use alloc::{rc::Rc, vec::Vec};
use core::{
    ffi::c_void,
    ptr::NonNull,
    sync::atomic::{AtomicBool, Ordering},
};

extern "C" {
    fn srtp_init() -> i32;
    fn srtp_shutdown() -> i32;
    fn rtc_new(seed: *const u8, pin: *const u8, local: *mut u8) -> *mut c_void;
    fn rtc_pin(t: *mut c_void, pin: *const u8);
    fn rtc_step(t: *mut c_void, ms: u64, data: *const u8, len: usize) -> i32;
    fn rtc_output(t: *mut c_void, i: usize, dst: *mut u8) -> usize;
    fn rtc_destroy(t: *mut c_void);
    fn rtc_packet(t: *mut c_void, tx: i32, rtcp: i32, data: *mut u8, size: i32) -> i32;
    fn rtc_vp8_new() -> *mut c_void;
    fn rtc_vp8_free(ctx: *mut c_void);
    fn rtc_decode(
        ctx: *mut c_void,
        bytes: *const u8,
        len: u32,
        pixels: *mut u32,
        w: u32,
        h: u32,
    ) -> i32;
}

static OWNED: AtomicBool = AtomicBool::new(false);

struct Registry;
impl Drop for Registry {
    fn drop(&mut self) {
        // SAFETY: The final context has been destroyed. All references to the
        // registry belong to the same thread and shutdown matches srtp_init.
        unsafe {
            srtp_shutdown();
        }
        OWNED.store(false, Ordering::Release);
    }
}

/// libSRTP has a process-wide registry. A single task owns all its contexts.
pub struct Transport {
    inner: NonNull<c_void>,
    pub local: [u8; 32],
    ready: bool,
    registry: Rc<Registry>,
    pinned: bool,
}

impl Transport {
    /// Provide 64 fresh bytes of OS randomness, and the SHA-256 certificate
    /// fingerprint from the authenticated remote offer.
    pub fn new(seed: &mut [u8; 64], remote: &[u8; 32]) -> Result<Self> {
        if OWNED.swap(true, Ordering::Acquire) {
            return Err("media already active");
        }
        // SAFETY: This task acquired exclusive ownership of the global registry.
        if unsafe { srtp_init() } != 0 {
            OWNED.store(false, Ordering::Release);
            return Err("SRTP startup failed");
        }
        Self::create(seed, Some(remote), Rc::new(Registry))
    }
    fn create(
        seed: &mut [u8; 64],
        remote: Option<&[u8; 32]>,
        registry: Rc<Registry>,
    ) -> Result<Self> {
        let mut local = [0; 32];
        // SAFETY: Exact-size arrays and a live registry. rtc_new retains none
        // of their pointers. An offerer cannot start a handshake until pin().
        let inner = unsafe {
            NonNull::new(rtc_new(
                seed.as_ptr(),
                remote.unwrap_or(&[0; 32]).as_ptr(),
                local.as_mut_ptr(),
            ))
        };
        seed.fill(0);
        core::hint::black_box(seed);
        Ok(Self {
            inner: inner.ok_or("DTLS initialization failed")?,
            local,
            ready: false,
            registry,
            pinned: remote.is_some(),
        })
    }

    pub(crate) fn publisher(&self, seed: &mut [u8; 64]) -> Result<Self> {
        Self::create(seed, None, Rc::clone(&self.registry))
    }
    pub(crate) fn pin(&mut self, remote: &[u8; 32]) -> Result<()> {
        if self.pinned {
            return Err("publisher fingerprint changed");
        }
        // SAFETY: Exclusive context, 32 bytes copied before returning. No
        // handshake can have started while pinned was false.
        unsafe {
            rtc_pin(self.inner.as_ptr(), remote.as_ptr());
        }
        self.pinned = true;
        Ok(())
    }

    pub fn ready(&self) -> bool {
        self.ready
    }

    pub fn handshake(
        &mut self,
        ms: u64,
        packet: &[u8],
        mut send: impl FnMut(&[u8]) -> Result<()>,
    ) -> Result<()> {
        if !self.pinned || self.ready || packet.len() > 4096 {
            return Err("invalid DTLS datagram");
        }
        // SAFETY: Exclusive context, immutable input consumed before returning.
        let rc = unsafe { rtc_step(self.inner.as_ptr(), ms, packet.as_ptr(), packet.len()) };
        if rc < 0 {
            return Err("DTLS handshake or fingerprint verification failed");
        }
        let mut data = [0u8; 1200];
        for i in 0..8 {
            // SAFETY: rtc_output copies at most one MTU (1200) to data.
            let n = unsafe { rtc_output(self.inner.as_ptr(), i, data.as_mut_ptr()) };
            if n == 0 {
                break;
            }
            send(&data[..n])?;
        }
        self.ready = rc == 1;
        Ok(())
    }

    pub fn open(&mut self, rtcp: bool, buf: &mut [u8]) -> Option<usize> {
        if !self.ready || !(12..=4096).contains(&buf.len()) || buf.as_ptr().align_offset(4) != 0 {
            return None;
        }
        // SAFETY: SRTP unprotect consumes an exclusively borrowed aligned packet
        // in place and never expands it. A failed authentication discards it.
        let n = unsafe {
            rtc_packet(
                self.inner.as_ptr(),
                0,
                rtcp as i32,
                buf.as_mut_ptr(),
                buf.len() as i32,
            )
        };
        (n > 0 && n as usize <= buf.len()).then_some(n as usize)
    }

    pub fn protect_control(&mut self, data: &[u8], dst: &mut [u8]) -> Result<usize> {
        self.protect(true, data, dst)
    }

    pub(crate) fn protect(&mut self, control: bool, data: &[u8], dst: &mut [u8]) -> Result<usize> {
        let min = if control { 8 } else { 12 };
        if !self.ready
            || !(min..=1400).contains(&data.len())
            || dst.len() < data.len() + 148
            || dst.as_ptr().align_offset(4) != 0
        {
            return Err("invalid outgoing RTP/RTCP");
        }
        dst[..data.len()].copy_from_slice(data);
        // SAFETY: Aligned, exclusive destination with space for the maximum
        // SRTCP trailer including the index, authentication tag and MKI.
        let n = unsafe {
            rtc_packet(
                self.inner.as_ptr(),
                1,
                control as i32,
                dst.as_mut_ptr(),
                data.len() as i32,
            )
        };
        if n <= 0 || n as usize > dst.len() {
            return Err("SRTP protection failed");
        }
        Ok(n as usize)
    }
}

impl Drop for Transport {
    fn drop(&mut self) {
        // SAFETY: Sole owner, no native callbacks run between Rust invocations.
        unsafe {
            rtc_destroy(self.inner.as_ptr());
        }
    }
}

pub struct Decoder {
    inner: NonNull<c_void>,
    size: Option<(usize, usize)>,
}

impl Decoder {
    pub fn new() -> Result<Self> {
        // SAFETY: No inputs. The returned decoder is uniquely owned until drop.
        let inner = NonNull::new(unsafe { rtc_vp8_new() }).ok_or("VP8 initialization failed")?;
        Ok(Self { inner, size: None })
    }

    pub fn decode(
        &mut self,
        encoded: &[u8],
        pixels: &mut Vec<u32>,
    ) -> Result<Option<(usize, usize)>> {
        let invalid = "invalid VP8 frame";
        if !(3..=524288).contains(&encoded.len()) {
            return Err(invalid);
        }
        if encoded[0] & 1 == 0 {
            self.size = None;
            if encoded.len() < 10 || encoded[3..6] != [0x9d, 0x01, 0x2a] {
                return Err(invalid);
            }
            let w = (u16::from_le_bytes([encoded[6], encoded[7]]) & 0x3fff) as usize;
            let h = (u16::from_le_bytes([encoded[8], encoded[9]]) & 0x3fff) as usize;
            if !(1..=1280).contains(&w) || !(1..=720).contains(&h) {
                return Err("VP8 dimensions exceed 1280x720");
            }
            self.size = Some((w, h));
        }
        let (w, h) = self.size.ok_or("waiting for VP8 keyframe")?;
        pixels
            .try_reserve((w * h).saturating_sub(pixels.len()))
            .map_err(|_| "not enough memory for video")?;
        pixels.resize(w * h, 0);
        // SAFETY: The input is valid through decode. The shim checks the decoded
        // format and dimensions before writing at most w*h aligned pixels.
        match unsafe {
            rtc_decode(
                self.inner.as_ptr(),
                encoded.as_ptr(),
                encoded.len() as u32,
                pixels.as_mut_ptr(),
                w as u32,
                h as u32,
            )
        } {
            0 => Ok(None),
            1 => Ok(self.size),
            _ => {
                self.size = None;
                Err(invalid)
            }
        }
    }
}
impl Drop for Decoder {
    fn drop(&mut self) {
        // SAFETY: Unique context from rtc_vp8_new with no outstanding buffers.
        unsafe {
            rtc_vp8_free(self.inner.as_ptr());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn starts_a_real_dtls_flight_and_releases_context() {
        for i in 1..=2 {
            let mut seed = [i; 64];
            let mut t = Transport::new(&mut seed, &[9; 32]).unwrap();
            assert_eq!(seed, [0; 64]);
            assert_ne!(t.local, [0; 32]);
            assert!(Transport::new(&mut seed, &[0; 32]).is_err());
            let mut count = 0;
            t.handshake(1, &[], |packet| {
                assert_eq!(packet[0], 22);
                count += 1;
                Ok(())
            })
            .unwrap();
            assert_eq!(count, 1);
            assert!(!t.ready());
            assert_eq!(t.open(false, &mut [0; 48]), None);
        }
    }

    #[test]
    fn dimension_checks_precede_decode() {
        let mut d = Decoder::new().unwrap();
        let mut v = Vec::new();
        assert!(d.decode(&[1, 1, 1], &mut v).is_err());
        assert!(d
            .decode(&[0, 0, 0, 0x9d, 1, 42, 255, 255, 255, 255], &mut v)
            .is_err());
        assert!(v.is_empty());
    }
}
