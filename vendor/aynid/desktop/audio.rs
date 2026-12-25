// SPDX-License-Identifier: GPL-2.0-or-later
use super::{M_CheckParm, SaveFileData, TESTING, Text, free};
use crate::sounds::Sound;
use core::{ffi::c_void, ptr};

const RATE: u32 = 22050;
#[repr(C)]
struct Stream {
    buffer: *mut c_void,
    processor: *mut c_void,
    rate: u32,
    bits: u32,
    channels: u32,
}

unsafe extern "C" {
    fn W_CheckNumForName(key: Text) -> i32;
    fn W_LumpLength(id: i32) -> i32;
    fn W_ReadLump(id: i32, data: *mut c_void);
    fn malloc(n: usize) -> *mut c_void;
    fn InitAudioDevice();
    fn IsAudioDeviceReady() -> bool;
    fn CloseAudioDevice();
    fn SetAudioStreamBufferSizeDefault(size: i32);
    fn rlLoadStream(stream: *mut Stream, rate: u32, bits: u32, channels: u32);
    fn rlStreamReady(stream: *const Stream) -> i32;
    fn rlStreamProcessed(stream: *const Stream) -> i32;
    fn rlStartStream(stream: *const Stream);
    fn rlSubmitStream(stream: *const Stream, data: *const i16, frames: i32);
    fn rlReleaseStream(stream: *const Stream);
}

struct Voice {
    data: *mut u8,
    pos: usize,
    limit: usize,
    rate: u32,
    phase: u32,
    gains: [i32; 2],
}

impl Drop for Voice {
    fn drop(&mut self) {
        unsafe { free(self.data.cast()) }
    }
}

impl Voice {
    unsafe fn load(id: i32) -> Option<Self> {
        let n = unsafe { W_LumpLength(id) };
        if n <= 40 {
            return None;
        }
        let data = unsafe { malloc(n as usize) }.cast::<u8>();
        if data.is_null() {
            return None;
        }
        unsafe { W_ReadLump(id, data.cast()) };
        let bytes = unsafe { *data.cast::<[u8; 8]>() };
        let rate = u16::from_le_bytes([bytes[2], bytes[3]]);
        let count = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        if bytes[..2] != [3, 0] || rate == 0 || count <= 32 || count > (n - 8) as u32 {
            unsafe { free(data.cast()) };
            return None;
        }
        // Skip the DMX header and 16 guard samples at each end.
        Some(Self {
            data,
            pos: 24,
            limit: count as usize - 8,
            rate: u32::from(rate),
            phase: 0,
            gains: [0; 2],
        })
    }

    fn params(&mut self, volume: i32, pan: i32) {
        self.gains = [volume * (255 - pan) / 128, volume * pan / 128];
    }

    fn sample(&mut self) -> [i32; 2] {
        let value = i32::from(unsafe { *self.data.add(self.pos) }) - 128;
        self.phase += self.rate;
        self.pos += (self.phase / RATE) as usize;
        self.phase %= RATE;
        [value * self.gains[0], value * self.gains[1]]
    }
}

static mut OUTPUT: Stream = Stream {
    buffer: ptr::null_mut(),
    processor: ptr::null_mut(),
    rate: 0,
    bits: 0,
    channels: 0,
};
static mut VOICES: [Option<Voice>; 32] = [const { None }; 32];
static mut EFFECTS: bool = false;
static mut ENABLED: bool = false;
static mut SAVED: bool = false;

#[unsafe(no_mangle)]
unsafe extern "C" fn I_InitSound(_: i32) {
    unsafe {
        if M_CheckParm(c"-nosound".as_ptr()) != 0 {
            return;
        }
        EFFECTS = M_CheckParm(c"-nosfx".as_ptr()) == 0;
        if TESTING {
            ENABLED = true;
            return;
        }
        InitAudioDevice();
        if !IsAudioDeviceReady() {
            return;
        }
        SetAudioStreamBufferSizeDefault(1024);
        rlLoadStream(&raw mut OUTPUT, RATE, 16, 2);
        if rlStreamReady(&raw const OUTPUT) == 0 {
            CloseAudioDevice();
            return;
        }
        rlStartStream(&raw const OUTPUT);
        ENABLED = true;
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn I_GetSfxLumpNum(s: *const Sound) -> i32 {
    unsafe {
        let src = (*s).link.as_ref().unwrap_or(&*s);
        let mut name = *b"DS\0\0\0\0\0\0\0";
        name[2..8].copy_from_slice(&src.name[..6]);
        W_CheckNumForName(name.as_ptr().cast())
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn I_StopSound(channel: i32) {
    if let Some(slot) = unsafe { &mut VOICES[..] }.get_mut(channel as usize) {
        *slot = None;
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn I_SoundIsPlaying(channel: i32) -> i32 {
    unsafe { &VOICES[..] }
        .get(channel as usize)
        .is_some_and(Option::is_some) as i32
}

#[unsafe(no_mangle)]
unsafe extern "C" fn I_UpdateSoundParams(channel: i32, volume: i32, pan: i32) {
    if let Some(Some(v)) = unsafe { &mut VOICES[..] }.get_mut(channel as usize) {
        v.params(volume, pan);
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn I_StartSound(s: *const Sound, channel: i32, volume: i32, pan: i32) -> i32 {
    let id = unsafe { (*s).lump };
    if !unsafe { ENABLED && EFFECTS } || id < 0 {
        return -1;
    }
    let Some(slot) = unsafe { &mut VOICES[..] }.get_mut(channel as usize) else {
        return -1;
    };
    *slot = unsafe { Voice::load(id) };
    let Some(v) = slot else { return -1 };
    v.params(volume, pan);
    channel
}

fn mix(voices: &mut [Option<Voice>], samples: &mut [i16]) -> bool {
    let mut audible = false;
    for frame in samples.as_chunks_mut::<2>().0 {
        let mut pair = [0; 2];
        for slot in voices.iter_mut() {
            let Some(v) = slot else { continue };
            let [l, r] = v.sample();
            pair[0] += l;
            pair[1] += r;
            if v.pos >= v.limit {
                *slot = None;
            }
        }
        let music = unsafe { super::music::sample() };
        audible |= pair != [0, 0] || (!unsafe { EFFECTS } && music != [0, 0]);
        pair[0] += music[0];
        pair[1] += music[1];
        for (out, value) in frame.iter_mut().zip(pair) {
            *out = value.clamp(-32768, 32767) as i16;
        }
    }
    audible
}

#[unsafe(no_mangle)]
pub(super) unsafe extern "C" fn I_UpdateSound() {
    unsafe {
        if !ENABLED {
            return;
        }
        let mut samples = [0i16; 2048];
        let voices = &mut VOICES[..];
        if TESTING {
            if mix(voices, &mut samples) && !SAVED {
                SAVED = SaveFileData(c"sound.pcm".as_ptr(), samples.as_ptr().cast(), 4096);
            }
            return;
        }
        for _ in 0..2 {
            if rlStreamProcessed(&raw const OUTPUT) == 0 {
                break;
            }
            mix(voices, &mut samples);
            rlSubmitStream(&raw const OUTPUT, samples.as_ptr(), 1024);
        }
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn I_ShutdownSound() {
    unsafe {
        if !ENABLED {
            return;
        }
        ENABLED = false;
        VOICES = [const { None }; 32];
        if !TESTING {
            rlReleaseStream(&raw const OUTPUT);
            CloseAudioDevice();
        }
    }
}
#[unsafe(export_name = "I_PrecacheSounds")]
pub extern "C" fn preload(_: *mut c_void, _: i32) {}
