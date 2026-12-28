//! Dedicated HDA input descriptor. No input DMA, pin enable, or buffer
//! allocation until an authenticated foreground grant arrives from posixd.
use super::*;
use corgos_abi::microphone as mic;
use corgos_abi::posix::{EAGAIN, EBUSY, EFAULT, EINVAL, EIO, ENODEV, ENOMEM, EPERM, ETIMEDOUT};
use corgos_audio::capture::MicrophonePath;

const INPUT_TAG: u8 = 2;
const BYTES: usize = mic::FRAMES * 4;
const TOTAL: usize = BYTES * BDL_PERIODS;
const _: () = assert!(BYTES.is_multiple_of(128) && BYTES <= PAGE_SIZE);

impl HdaHw {
    fn input_ctl(&self, ctl: u32) -> bool {
        let addr = hda_sd_base(0) + HDA_SD_CTL;
        self.w32(addr, ctl);
        for _ in 0..50 {
            if (self.r32(addr) ^ ctl) & (SD_CTL_RUN | SD_CTL_SRST) == 0 {
                return true;
            }
            sys::thread_sleep_ns(100_000);
        }
        false
    }

    fn select_input(&mut self, path: MicrophonePath) -> Option<()> {
        let codec = self.codec_addr;
        self.verb(codec, path.adc, VERB_SET_POWER_STATE, 0)?;
        self.verb(codec, path.pin, VERB_SET_POWER_STATE, 0)?;
        if let Some((node, index)) = path.selector {
            self.verb(codec, node, VERB_SET_CONN_SELECT, index)?;
        }
        self.verb(codec, path.adc, VERB_SET_CONN_SELECT, path.adc_index)?;
        self.verb4(
            codec,
            path.adc,
            VERB_SET_STREAM_FORMAT,
            HDA_FMT_48KHZ_16BIT_STEREO,
        )?;
        self.verb(codec, path.adc, VERB_SET_CONV_STREAM_CHAN, INPUT_TAG << 4)?;
        if let Some(gain) = path.gain {
            self.send_raw_verb(hda_amp_verb(
                codec,
                path.adc,
                false,
                true,
                path.adc_index,
                false,
                gain,
            ))?;
        }
        self.verb(codec, path.pin, VERB_SET_PIN_WIDGET_CTRL, path.pin_control)?;
        Some(())
    }

    fn stop_input(&mut self, path: MicrophonePath) -> bool {
        let stopped = self.input_ctl(0);
        let codec = self.codec_addr;
        let _ = self.verb(codec, path.pin, VERB_SET_PIN_WIDGET_CTRL, 0);
        let _ = self.verb(codec, path.adc, VERB_SET_CONV_STREAM_CHAN, 0);
        if path.gain.is_some() {
            let _ = self.send_raw_verb(hda_amp_verb(
                codec,
                path.adc,
                false,
                true,
                path.adc_index,
                true,
                0,
            ));
        }
        if stopped {
            let base = hda_sd_base(0);
            self.w32(base + HDA_SD_BDPL, 0);
            self.w32(base + HDA_SD_BDPU, 0);
        } else {
            self.microphone = None;
            uprintln!("[audiod] input DMA did not stop, capture disabled until reboot");
        }
        stopped
    }
}

struct Active {
    bdl: DmaBuffer,
    pcm: DmaBuffer,
    path: MicrophonePath,
    lease: mic::Lease,
    last: usize,
    last_ns: u64,
    dropped: u64,
}

impl Active {
    fn start(hw: &mut HdaHw, token: u64, now: u64) -> Result<Self, i32> {
        let path = hw.microphone.ok_or(-ENODEV)?;
        if hw.iss == 0 || hw.out_sd_idx == 0 {
            return Err(-ENODEV);
        }
        let bdl = DmaBuffer::allocate(1).ok_or(-ENOMEM)?;
        let Some(pcm) = DmaBuffer::allocate(BDL_PERIODS) else {
            bdl.release();
            return Err(-ENOMEM);
        };
        let active = Self {
            bdl,
            pcm,
            path,
            lease: mic::Lease::new(token, now),
            last: 0,
            last_ns: now,
            dropped: 0,
        };
        // SAFETY: Both mappings are newly allocated, have enough space
        // for the checked ring, and have not yet been exposed to hardware.
        unsafe {
            core::ptr::write_bytes(active.pcm.va as *mut u8, 0, TOTAL);
            for (i, entry) in build_bdl_ring(active.pcm.phys, BYTES as u32, BDL_PERIODS)
                .iter()
                .enumerate()
            {
                write_volatile((active.bdl.va as *mut HdaBdlEntry).add(i), *entry);
            }
        }
        if !hw.input_ctl(0)
            || !hw.input_ctl(SD_CTL_SRST)
            || !hw.input_ctl(0)
            || hw.select_input(path).is_none()
        {
            active.stop(hw);
            return Err(-EIO);
        }
        let base = hda_sd_base(0);
        hw.w8(base + HDA_SD_STS, SD_STS_BCIS | SD_STS_FIFOE | SD_STS_DESE);
        hw.w32(base + HDA_SD_CBL, TOTAL as u32);
        hw.w16(base + HDA_SD_LVI, (BDL_PERIODS - 1) as u16);
        hw.w16(base + HDA_SD_FMT, HDA_FMT_48KHZ_16BIT_STEREO);
        hw.w32(base + HDA_SD_BDPL, active.bdl.phys as u32);
        hw.w32(base + HDA_SD_BDPU, (active.bdl.phys >> 32) as u32);
        // Read calls poll LPIB. No extra interrupt or playback-mask change.
        core::sync::atomic::fence(core::sync::atomic::Ordering::Release);
        if !hw.input_ctl(SD_CTL_RUN | (u32::from(INPUT_TAG) << 20)) {
            active.stop(hw);
            return Err(-EIO);
        }
        Ok(active)
    }

    fn stop(self, hw: &mut HdaHw) {
        if hw.stop_input(self.path) {
            // SAFETY: RUN has cleared. The input pages are exclusively
            // owned by audiod and remain mapped until release below.
            unsafe { core::ptr::write_bytes(self.pcm.va as *mut u8, 0, TOTAL) };
            self.pcm.release();
            self.bdl.release();
        }
    }

    fn read(&mut self, hw: &HdaHw, cap: CapId, va: u64, now: u64) -> Result<[u64; 2], i32> {
        let base = hda_sd_base(0);
        let sts = hw.r8(base + HDA_SD_STS);
        let pos = hw.r32(base + HDA_SD_LPIB) as usize;
        if pos >= TOTAL
            || sts & (SD_STS_FIFOE | SD_STS_DESE) != 0
            || hw.r32(base + HDA_SD_CTL) & SD_CTL_RUN == 0
        {
            return Err(-EIO);
        }
        let current = pos / BYTES;
        if current == self.last {
            return Err(-EAGAIN);
        }
        let elapsed = now.saturating_sub(self.last_ns) / mic::PERIOD_NS;
        let advanced = ((current + BDL_PERIODS - self.last) % BDL_PERIODS) as u64;
        let skipped = advanced.max(if elapsed >= BDL_PERIODS as u64 {
            elapsed
        } else {
            0
        }) - 1;
        let completed = (current + BDL_PERIODS - 1) % BDL_PERIODS;
        let src = (self.pcm.va as usize + completed * BYTES) as *const i16;
        sys::vm_map(CAP_SELF_ASPACE, cap, va, VmPerms::READ | VmPerms::WRITE, 1)
            .map_err(|_| -EFAULT)?;
        core::sync::atomic::fence(core::sync::atomic::Ordering::Acquire);
        // SAFETY: Only the completed DMA period is read. It holds 960
        // stereo pairs. The destination is posixd's private 4 KiB frame.
        unsafe {
            for i in 0..mic::FRAMES {
                let l = i32::from(read_volatile(src.add(i * 2)));
                let r = i32::from(read_volatile(src.add(i * 2 + 1)));
                (va as *mut i16).add(i).write(((l + r) / 2) as i16);
            }
        }
        sys::vm_unmap(CAP_SELF_ASPACE, va, 1).map_err(|_| -EIO)?;
        let end = sys::clock_ns();
        if !self.lease.delivered(end) || end.saturating_sub(now) >= mic::PERIOD_NS * 2 {
            return Err(-ETIMEDOUT);
        }
        self.last = current;
        self.last_ns = now;
        self.dropped += skipped * mic::FRAMES as u64;
        let age = mic::PERIOD_NS + (pos % BYTES) as u64 * mic::PERIOD_NS / BYTES as u64;
        Ok([now.saturating_sub(age), self.dropped])
    }
}

#[derive(Default)]
pub(super) struct Microphone(Option<Active>);

impl Microphone {
    pub(super) fn active(&self) -> bool {
        self.0.is_some()
    }

    fn stop(&mut self, hw: &mut HdaHw) {
        if let Some(active) = self.0.take() {
            active.stop(hw);
        }
    }

    pub(super) fn expire(&mut self, hw: &mut Option<HdaHw>) {
        if self
            .0
            .as_ref()
            .is_some_and(|s| sys::clock_ns() >= s.lease.deadline)
        {
            if let Some(hw) = hw {
                self.stop(hw);
            }
        }
    }

    fn request(&mut self, hw: &mut HdaHw, msg: &IpcMsg, va: u64) -> Result<IpcMsg, i32> {
        let now = sys::clock_ns();
        mic::validate(msg, now)?;
        if msg.badge != mic::BADGE {
            return Err(-EPERM);
        }
        let [op, token, ..] = msg.words;
        let mut info = [0; 2];
        if op == mic::START {
            if self.active() {
                return Err(-EBUSY);
            }
            self.0 = Some(Active::start(hw, token, now)?);
        } else {
            let active = self.0.as_mut().ok_or(-ETIMEDOUT)?;
            if token != active.lease.token {
                return Err(-EPERM);
            }
            match op {
                mic::CLOSE => self.stop(hw),
                mic::READ => match active.read(hw, msg.caps[0], va, now) {
                    Ok(frame) => info = frame,
                    Err(e) => {
                        if e != -EAGAIN {
                            self.stop(hw);
                        }
                        return Err(e);
                    }
                },
                _ => return Err(-EINVAL),
            }
        }
        Ok(IpcMsg {
            words: [0, token, info[0], info[1], 0, 0],
            ..IpcMsg::default()
        })
    }

    pub(super) fn handle(&mut self, hw: &mut Option<HdaHw>, msg: &IpcMsg, cap: CapId, va: u64) {
        self.expire(hw);
        if cap != 0 {
            let result = hw
                .as_mut()
                .ok_or(-ENODEV)
                .and_then(|h| self.request(h, msg, va));
            let reply = result.unwrap_or_else(|e| IpcMsg {
                words: [e as u64, 0, 0, 0, 0, 0],
                ..IpcMsg::default()
            });
            if sys::ipc_reply(cap, &reply).is_err() && result.is_ok() {
                if let Some(h) = hw {
                    self.stop(h);
                }
            }
        }
        for &frame in msg.caps.iter().take(msg.cap_count as usize) {
            let _ = sys::cap_delete(frame);
        }
    }
}
