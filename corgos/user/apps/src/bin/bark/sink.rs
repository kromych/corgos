//! One independent mixer input for a console or desktop Bark player.
use corgos_abi::{
    cap::{CapId, CAP_SELF_ASPACE},
    ipc::IpcMsg,
    vm::VmPerms,
};
pub use corgos_audio::protocol::Feed;
use corgos_audio::{
    mp3::Mp3StreamDecoder,
    protocol::{
        AudioInfo, PendingPcm, AUDIO_MAX_IPC_BYTES, AUDIO_OP_ADJUST_VOLUME, AUDIO_OP_CLEAR_QUEUE,
        AUDIO_OP_GET_INFO, AUDIO_OP_GET_QUEUED, AUDIO_OP_TOGGLE_MUTE, AUDIO_OP_WRITE_PCM,
        AUDIO_OUTPUT_RATE,
    },
};
use libcorgo::{heap, sys};

const PAGES: usize = AUDIO_MAX_IPC_BYTES.div_ceil(4096);
const BYTES: u64 = (PAGES * 4096) as u64;
const TARGET: u64 = AUDIO_OUTPUT_RATE as u64 * 300 / 1000;

pub struct AudioSink {
    cap: CapId,
    va: u64,
    pending: PendingPcm,
}

impl AudioSink {
    pub fn new() -> Option<Self> {
        let (cap, _) = sys::frame_alloc(PAGES).ok()?;
        let va = heap::reserve_va_range(BYTES);
        let perms = VmPerms::READ | VmPerms::WRITE | VmPerms::SHARED;
        if sys::vm_map(CAP_SELF_ASPACE, cap, va, perms, PAGES as u64).is_err() {
            heap::release_va_range(va, BYTES);
            let _ = sys::cap_delete(cap);
            return None;
        }
        Some(Self {
            cap,
            va,
            pending: PendingPcm::default(),
        })
    }

    fn request(&self, tag: u64, value: u64) -> Option<[u64; 6]> {
        let req = IpcMsg {
            tag,
            words: [value, 0, 0, 0, 0, 0],
            ..IpcMsg::default()
        };
        Some(libposix::audio_output(req).ok()?.words)
    }

    pub fn query_info(&self) -> Option<AudioInfo> {
        self.request(AUDIO_OP_GET_INFO, 0)
            .map(AudioInfo::unpack_words)
    }

    pub fn adjust_volume(&self, delta: i32) -> Option<(u32, bool)> {
        let r = self.request(AUDIO_OP_ADJUST_VOLUME, delta as u64)?;
        Some((r[0] as u32, r[1] != 0))
    }

    pub fn toggle_mute(&self) -> Option<(u32, bool)> {
        let r = self.request(AUDIO_OP_TOGGLE_MUTE, 0)?;
        Some((r[0] as u32, r[1] != 0))
    }

    pub fn clear_queue(&mut self) {
        self.pending.clear();
        let _ = self.request(AUDIO_OP_CLEAR_QUEUE, 0);
    }

    /// Submit at most one chunk per poll so playback never waits for space
    /// in the UI thread. A query cannot reserve the last free mixer slot.
    pub fn pump(&mut self, decoder: &mut Mp3StreamDecoder) -> Result<Feed, &'static str> {
        let Some([queued, free, ..]) = self.request(AUDIO_OP_GET_QUEUED, 0) else {
            return Err("audio unavailable or session not authorized");
        };
        if queued >= TARGET || free == 0 {
            return Ok(Feed::Wait);
        }
        let mut result = Ok(());
        let progress = self.pending.pump(
            |pcm| decoder.decode_chunk(pcm, 16_384),
            |pcm, rate, channels| {
                // SAFETY: new mapped BYTES >= pcm.len() writable bytes. The
                // private pending vector and shared mapping are disjoint.
                unsafe {
                    core::ptr::copy_nonoverlapping(pcm.as_ptr(), self.va as *mut u8, pcm.len());
                }
                let mut req = IpcMsg {
                    tag: AUDIO_OP_WRITE_PCM,
                    words: [pcm.len() as u64, rate as u64, channels as u64, 0, 0, 0],
                    cap_count: 1,
                    ..IpcMsg::default()
                };
                req.caps[0] = self.cap;
                match libposix::audio_output(req) {
                    Ok(reply) => reply.words[0] as usize,
                    Err(e) => {
                        result = Err(if e == -corgos_abi::posix::EBUSY {
                            "audio output is in use by a call"
                        } else {
                            "audio unavailable or session not authorized"
                        });
                        0
                    }
                }
            },
        );
        result.map(|()| progress)
    }
}

impl Drop for AudioSink {
    fn drop(&mut self) {
        if sys::vm_unmap(CAP_SELF_ASPACE, self.va, PAGES as u64).is_ok() {
            heap::release_va_range(self.va, BYTES);
        }
        let _ = sys::cap_delete(self.cap);
    }
}
