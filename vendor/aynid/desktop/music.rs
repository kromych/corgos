// SPDX-License-Identifier: GPL-2.0-or-later
//! A sample-clock MUS and MIDI sequencer and two-operator GENMIDI synthesizer.
//! Registration builds the event schedule. Playback needs no allocator or I/O.
use core::ffi::{c_char, c_void};
use core::{ptr, slice};

unsafe extern "C" {
    fn M_CheckParm(name: *const c_char) -> i32;
    fn W_CheckNumForName(name: *const c_char) -> i32;
    fn W_LumpLength(id: i32) -> i32;
    fn W_CacheLumpNum(id: i32, tag: i32) -> *const u8;
    fn W_ReleaseLumpNum(id: i32);
}

type Bank = [u8; 8 + 175 * 36];

#[derive(Clone, Copy)]
struct Event {
    time: i32,
    status: u8,
    a: i32,
    b: i32,
}

struct Score {
    events: [Event; 32768],
    order: [usize; 32768],
    count: usize,
    duration: i32,
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (part, tail) = self.0.split_at_checked(n)?;
        self.0 = tail;
        Some(part)
    }

    fn byte(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }

    fn variable(&mut self) -> Option<i32> {
        let mut x = 0;
        for _ in 0..4 {
            let b = self.byte()?;
            x = x * 128 + i32::from(b & 127);
            if b < 128 {
                return Some(x);
            }
        }
        None
    }

    fn chunk(&mut self, name: &[u8; 4]) -> Option<Reader<'a>> {
        if self.take(4)? != name {
            return None;
        }
        let n = u32::from_be_bytes(self.take(4)?.try_into().ok()?);
        Some(Reader(self.take(n as usize)?))
    }

    fn word(&mut self) -> Option<u16> {
        Some(u16::from_be_bytes(self.take(2)?.try_into().ok()?))
    }
}

impl Score {
    fn track(&mut self, mut r: Reader<'_>) -> Option<()> {
        let mut tick = 0;
        let mut running = 0;
        while !r.0.is_empty() {
            let delta = r.variable()?;
            if delta > 16_000_000 - tick {
                return None;
            }
            tick += delta;
            let mut status = r.byte()?;
            let mut a = 0;
            let mut b = 0;
            match status {
                0xf0 | 0xf7 | 0xff => {
                    let tag = if status == 0xff { r.byte()? } else { 0 };
                    let n = r.variable()?;
                    let data = r.take(n as usize)?;
                    match tag {
                        0x51 => {
                            let [x, y, z] = *data else { return None };
                            a = i32::from_be_bytes([0, x, y, z]);
                            if a == 0 {
                                return None;
                            }
                        }
                        0x2f => {
                            if n != 0 {
                                return None;
                            }
                            r.0 = &[];
                        }
                        _ => {}
                    }
                    status = 0;
                    running = 0;
                }
                0xf1.. => return None,
                _ => {
                    if status < 128 {
                        if running == 0 {
                            return None;
                        }
                        a = i32::from(status);
                        status = running;
                    } else {
                        running = status;
                        a = i32::from(r.byte()?);
                    }
                    if !matches!(status >> 4, 12 | 13) {
                        b = i32::from(r.byte()?);
                    }
                    if a > 127 || b > 127 {
                        return None;
                    }
                }
            }
            *self.events.get_mut(self.count)? = Event {
                time: tick,
                status,
                a,
                b,
            };
            self.count += 1;
        }
        Some(())
    }

    fn mus(&mut self, bytes: &[u8]) -> Option<()> {
        const CONTROLS: [i32; 15] = [0, 32, 1, 7, 10, 11, 91, 93, 64, 67, 120, 123, 126, 127, 121];
        let header = bytes.get(..16)?;
        let word = |pos: usize| usize::from(u16::from_le_bytes([header[pos], header[pos + 1]]));
        let (length, start) = (word(4), word(6));
        if start < 16 + 2 * word(12) || word(8) > 15 || word(10) > 15 {
            return None;
        }
        let mut r = Reader(bytes.get(start..start + length)?);
        let mut velocity = [127; 16];
        let mut ticks = 0_i64;
        self.count = 0;
        self.duration = 0;
        loop {
            let desc = r.byte()?;
            let ch = match desc & 15 {
                15 => 9, // percussion
                src @ 9..=14 => src + 1,
                src => src,
            };
            let kind = (desc >> 4) & 7;
            if kind == 6 {
                return (self.count != 0 && self.duration > 0).then_some(());
            }
            let arg = r.byte()?;
            let (status, a, b) = match kind {
                0 if arg < 128 => (0x80, i32::from(arg), 0),
                1 => {
                    let v = &mut velocity[usize::from(ch)];
                    if arg & 128 != 0 {
                        *v = i32::from(r.byte()?);
                        if *v > 127 {
                            return None;
                        }
                    }
                    (0x90, i32::from(arg & 127), *v)
                }
                2 => (0xe0, i32::from(arg & 1) * 64, i32::from(arg >> 1)),
                3 if (10..=14).contains(&arg) => (0xb0, CONTROLS[usize::from(arg)], 0),
                4 if arg == 0 => {
                    let patch = r.byte()?;
                    if patch > 127 {
                        return None;
                    }
                    (0xc0, i32::from(patch), 0)
                }
                4 if arg <= 9 => (
                    0xb0,
                    CONTROLS[usize::from(arg)],
                    i32::from(r.byte()?.min(127)),
                ),
                _ => return None,
            };
            *self.events.get_mut(self.count)? = Event {
                time: self.duration,
                status: status | ch,
                a,
                b,
            };
            self.order[self.count] = self.count;
            self.count += 1;
            // The last event in each group specifies a delay in 1/140 s.
            // Convert absolute ticks so half samples never accumulate.
            if desc & 128 != 0 {
                ticks += i64::from(r.variable()?);
                let sample = ticks * 22050 / 140;
                if sample > 2_000_000_000 {
                    return None;
                }
                self.duration = sample as i32;
            }
        }
    }

    fn decode(&mut self, bytes: &[u8]) -> Option<()> {
        if bytes.starts_with(b"MUS\x1a") {
            return self.mus(bytes);
        }
        let mut r = Reader(bytes);
        let mut header = r.chunk(b"MThd")?;
        let format = header.word()?;
        let tracks = usize::from(header.word()?);
        let division = i64::from(header.word()?);
        if format > 1 || tracks == 0 || !(1..=32767).contains(&division) {
            return None;
        }
        let mut parts = [const { 0..0 }; 64];
        let parts = parts.get_mut(..tracks)?;
        self.count = 0;
        for part in parts.iter_mut() {
            let start = self.count;
            self.track(r.chunk(b"MTrk")?)?;
            *part = start..self.count;
        }

        // Merge by tick then by track. Accumulating tick-microseconds
        // preserves fractional samples even when the tempo changes.
        let mut elapsed = 0_i64;
        let mut tempo = 500_000_i64;
        let mut last = 0;
        for index in &mut self.order[..self.count] {
            let part = parts
                .iter_mut()
                .filter(|p| p.start < p.end)
                .min_by_key(|p| self.events[p.start].time)?;
            *index = part.next()?;
            let event = &mut self.events[*index];
            elapsed += i64::from(event.time - last) * tempo;
            last = event.time;
            let sample = elapsed * 22050 / (division * 1_000_000);
            if sample > 2_000_000_000 {
                return None;
            }
            self.duration = sample as i32;
            event.time = self.duration;
            if event.status == 0 && event.a != 0 {
                tempo = i64::from(event.a);
            }
        }
        (self.count != 0 && self.duration > 0).then_some(())
    }
}

struct Channel {
    program: i32,
    level: i32,
    pan: i32,
    expression: i32,
    bend: i32,
    range: i32,
    rpn: i32,
    pedal: bool,
    vibrato: i32,
}

impl Default for Channel {
    fn default() -> Self {
        Self {
            program: 0,
            level: 100,
            pan: 64,
            expression: 127,
            bend: 0,
            range: 2,
            rpn: 16383,
            pedal: false,
            vibrato: 0,
        }
    }
}

impl Channel {
    fn control(&mut self, a: i32, b: i32) {
        match a {
            1 => self.vibrato = b,
            7 => self.level = b,
            10 => self.pan = b,
            11 => self.expression = b,
            64 => self.pedal = b >= 64,
            100 => self.rpn = self.rpn / 128 * 128 + b,
            101 => self.rpn = b * 128 + self.rpn % 128,
            6 if self.rpn == 0 => self.range = b,
            121 => {
                *self = Self {
                    program: self.program,
                    ..Default::default()
                }
            }
            _ => {}
        }
    }
}

struct Operator {
    phase: i32,
    step: i32,
    multiple: i32,
    flags: u8,
    wave: u8,
    gain: i32,
    env: i32,
    attack: i32,
    decay: i32,
    sustain: i32,
    tail: i32,
}

impl Operator {
    fn new(data: &[u8]) -> Self {
        const MULT: [i32; 16] = [1, 2, 4, 6, 8, 10, 12, 14, 16, 18, 20, 20, 24, 24, 30, 30];
        const GAINS: [i32; 8] = [4096, 3756, 3444, 3158, 2896, 2656, 2435, 2233];
        let (flags, ad, sr) = (data[0], data[1], data[2]);
        let level = usize::from(data[5] & 63);
        Self {
            phase: 0,
            step: 0,
            multiple: MULT[usize::from(flags & 15)],
            flags,
            wave: data[3] & 3,
            gain: GAINS[level % 8] >> (level / 8),
            env: 0,
            attack: 1 << (ad >> 4),
            decay: if ad & 15 == 0 { 0 } else { 1 << (ad & 15) },
            sustain: if sr >> 4 == 15 {
                0
            } else {
                (GAINS[usize::from(sr >> 4 & 1) * 4] * 8) >> (sr >> 5)
            },
            tail: 1 << (sr & 15).max(4),
        }
    }

    fn sample(&mut self, sine: &[i32; 1024], shift: i32, off: bool, lfo: i32, depth: i32) -> i32 {
        if !off && self.attack != 0 {
            self.env += self.attack;
            if self.env >= 32768 {
                self.env = 32768;
                self.attack = 0;
            }
        } else {
            let speed = if off || (self.env <= self.sustain && self.flags & 32 == 0) {
                self.tail
            } else if self.env <= self.sustain {
                0
            } else {
                self.decay
            };
            self.env -= (self.env * speed + 262143) / 262144;
        }
        let mut step = self.step;
        if self.flags & 64 != 0 || depth != 0 {
            step += step / 2048 * lfo;
        }
        self.phase = (self.phase + step) & 0xfffff;
        let x = ((self.phase / 1024 + shift) & 1023) as usize;
        let mut y = match self.wave {
            1 => sine[x].max(0),
            3 if x & 256 != 0 => 0,
            2 | 3 => sine[x].abs(),
            _ => sine[x],
        };
        if self.flags & 128 != 0 {
            y = y * (240 + lfo) / 256;
        }
        y * (self.env * self.gain / 32768) / 4096
    }
}

#[derive(PartialEq, Eq, PartialOrd, Ord, Clone, Copy)]
#[repr(u8)]
enum State {
    Idle = 0,
    Playing,
    Held,
    Releasing,
}

struct Voice {
    state: State,
    channel: usize,
    key: i32,
    velocity: i32,
    pitch: i32,
    age: i32,
    modulator: Operator,
    carrier: Operator,
    feedback: i32,
    prior: i32,
    additive: bool,
}

fn frequency(key: usize) -> i32 {
    const OCTAVE: [i32; 12] = [
        199063, 210900, 223441, 236728, 250804, 265718, 281518, 298258, 315993, 334783, 354691,
        375782,
    ];
    (OCTAVE[key % 12] * 2) >> (10 - key / 12)
}

impl Voice {
    fn tune(&mut self, c: &Channel) {
        let pitch = (self.pitch + c.bend * c.range / 64).clamp(0, 127 * 128);
        let key = (pitch / 128) as usize;
        let a = frequency(key);
        let step = a + (frequency(key + 1) - a) * (pitch % 128) / 128;
        self.modulator.step = step * self.modulator.multiple / 2;
        self.carrier.step = step * self.carrier.multiple / 2;
    }

    fn sample(&mut self, c: &Channel, sine: &[i32; 1024], lfo: i32) -> [i32; 2] {
        let off = self.state == State::Releasing;
        let feedback = self.prior * self.feedback / 1024;
        self.prior = self.modulator.sample(sine, feedback, off, lfo, c.vibrato);
        let shift = if self.additive { 0 } else { self.prior / 4 };
        let mut y = self.carrier.sample(sine, shift, off, lfo, c.vibrato);
        if self.additive {
            y += self.prior;
        }
        if self.carrier.env == 0 && (!self.additive || self.modulator.env == 0) {
            self.state = State::Idle;
        }
        y = (y * self.velocity * c.level / 16384) * c.expression / 128;
        [y * (127 - c.pan) / 64, y * c.pan / 64]
    }
}

struct Player {
    bank: Option<&'static Bank>,
    bank_id: i32,
    score: Score,
    channels: [Channel; 16],
    voices: [Voice; 48],
    sine: [i32; 1024],
    volume: i32,
    active: bool,
    paused: bool,
    looping: bool,
    cursor: usize,
    frame: i32,
    bias: [i32; 2],
}

impl Player {
    fn note(&mut self, ch: usize, key: i32, velocity: i32) {
        let Some(bank) = self.bank else { return };
        let channel = &self.channels[ch];
        let patch = match ch {
            9 if (35..=81).contains(&key) => 128 + key - 35,
            9 => return,
            _ => channel.program,
        };
        let base = 8 + 36 * patch as usize;
        let data = &bank[base..base + 36];
        let layers = if data[0] & 4 != 0 { 2 } else { 1 };
        for (layer, raw) in data[4..]
            .as_chunks::<16>()
            .0
            .iter()
            .take(layers)
            .enumerate()
        {
            let shift = i16::from_le_bytes([raw[14], raw[15]]);
            let pitch = if data[0] & 1 != 0 {
                i32::from(data[3])
            } else {
                key + i32::from(shift)
            };
            let fine = if layer == 0 {
                0
            } else {
                (i32::from(data[2]) - 128) / 2
            };
            // Prefer a free voice, then the oldest one already fading out.
            let mut slot = 0;
            for (i, v) in self.voices.iter().enumerate() {
                if v.state == State::Idle {
                    slot = i;
                    break;
                }
                let prev = &self.voices[slot];
                if v.state > prev.state || (v.state == prev.state && v.age < prev.age) {
                    slot = i;
                }
            }
            let v = &mut self.voices[slot];
            *v = Voice {
                state: State::Playing,
                channel: ch,
                key,
                velocity,
                pitch: (pitch + 12) * 128 + fine,
                age: self.frame,
                modulator: Operator::new(raw),
                carrier: Operator::new(&raw[7..]),
                feedback: 1 << ((raw[6] >> 1) & 7),
                prior: 0,
                additive: raw[6] & 1 != 0,
            };
            v.tune(channel);
        }
    }

    fn dispatch(&mut self, event: Event) {
        let Event { status, a, b, .. } = event;
        let cmd = status >> 4;
        let ch = usize::from(status & 15);
        let c = &mut self.channels[ch];
        match cmd {
            9 if b != 0 => return self.note(ch, a, b),
            12 => c.program = a,
            14 => c.bend = a + b * 128 - 8192,
            11 => c.control(a, b),
            _ => {}
        }
        for v in &mut self.voices {
            if v.state == State::Idle || v.channel != ch {
                continue;
            }
            if (matches!(cmd, 8 | 9) && a == v.key) || (cmd == 11 && a == 123) {
                v.state = if c.pedal {
                    State::Held
                } else {
                    State::Releasing
                };
            }
            if v.state == State::Held && !c.pedal {
                v.state = State::Releasing
            }
            if cmd == 11 && a == 120 {
                v.state = State::Idle
            }
            if cmd == 14 || (cmd == 11 && matches!(a, 6 | 121)) {
                v.tune(c)
            }
        }
    }

    fn rewind(&mut self) {
        self.cursor = 0;
        self.frame = 0;
        self.bias = [0; 2];
        self.channels = Default::default();
        for v in &mut self.voices {
            v.state = State::Idle
        }
    }

    fn render(&mut self) -> [i32; 2] {
        if !self.active || self.paused {
            return [0; 2];
        }
        while self.cursor < self.score.count {
            let event = self.score.events[self.score.order[self.cursor]];
            if event.time > self.frame {
                break;
            }
            self.dispatch(event);
            self.cursor += 1;
        }
        let lfo = 16 - (self.frame / 128 % 64 - 32).abs();
        let mut pair = [0, 0];
        for v in &mut self.voices {
            if v.state != State::Idle {
                let [l, r] = v.sample(&self.channels[v.channel], &self.sine, lfo);
                pair[0] += l;
                pair[1] += r;
            }
        }
        // Remove DC from rectified waves before adjusting the music volume.
        for (value, bias) in pair.iter_mut().zip(&mut self.bias) {
            *value -= *bias / 256;
            *bias += *value;
        }
        self.frame += 1;
        if self.frame >= self.score.duration {
            if self.looping {
                self.rewind()
            } else {
                self.active = false
            }
        }
        pair.map(|x| x * self.volume / 128)
    }
}

// Only the game thread renders samples. Raylib receives completed PCM blocks.
// Zero initializes the numeric fields, idle voices and absent bank in BSS.
static mut PLAYER: Player = unsafe { core::mem::zeroed() };

pub(super) unsafe fn sample() -> [i32; 2] {
    let player = &raw mut PLAYER;
    unsafe { (*player).render() }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn DoomMusicFrame(left: *mut i32, right: *mut i32) {
    let [l, r] = unsafe { sample() };
    unsafe {
        *left = l;
        *right = r;
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn I_InitMusic() {
    let player = &raw mut PLAYER;
    unsafe {
        if (*player).bank.is_some() {
            return;
        }
        if M_CheckParm(c"-nosound".as_ptr()) != 0 || M_CheckParm(c"-nomusic".as_ptr()) != 0 {
            return;
        }
        let id = W_CheckNumForName(c"GENMIDI".as_ptr());
        if id < 0 || W_LumpLength(id) < size_of::<Bank>() as i32 {
            return;
        }
        // PU_STATIC pins this bank until I_ShutdownMusic releases the lump.
        let bank = &*W_CacheLumpNum(id, 1).cast::<Bank>();
        if &bank[..8] != b"#OPL_II#" {
            W_ReleaseLumpNum(id);
            return;
        }
        PLAYER.bank = Some(bank);
        PLAYER.bank_id = id;
        PLAYER.volume = 64;
        for (i, value) in PLAYER.sine[..].iter_mut().enumerate() {
            let x = (i % 512) as i32;
            let y = x * (512 - x) / 4;
            let amp = (y - y * (16384 - y) / 72818) / 4;
            *value = if i < 512 { amp } else { -amp };
        }
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn I_ShutdownMusic() {
    let player = &raw mut PLAYER;
    unsafe {
        (*player).active = false;
        if (*player).bank.take().is_some() {
            W_ReleaseLumpNum((*player).bank_id);
        }
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn I_SetMusicVolume(n: i32) {
    if (0..=127).contains(&n) {
        unsafe { PLAYER.volume = n }
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn I_PauseSong() {
    unsafe { PLAYER.paused = true }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn I_ResumeSong() {
    unsafe { PLAYER.paused = false }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn I_RegisterSong(data: *const u8, length: i32) -> *mut c_void {
    let p = &raw mut PLAYER;
    unsafe {
        (*p).active = false;
        if (*p).bank.is_none() || data.is_null() || !(14..=16_777_216).contains(&length) {
            return ptr::null_mut();
        }
        let bytes = slice::from_raw_parts(data, length as usize);
        if (*p).score.decode(bytes).is_none() {
            return ptr::null_mut();
        }
        p.cast()
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn I_UnRegisterSong(_: *mut c_void) {
    unsafe {
        PLAYER.active = false;
        PLAYER.score.count = 0;
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn I_PlaySong(handle: *mut c_void, looping: i32) {
    let p = &raw mut PLAYER;
    unsafe {
        if handle.is_null() || (*p).score.count == 0 || (*p).bank.is_none() {
            return;
        }
        (*p).rewind();
        (*p).paused = false;
        (*p).looping = looping != 0;
        (*p).active = true;
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn I_StopSong() {
    unsafe { PLAYER.active = false }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn I_MusicIsPlaying() -> i32 {
    i32::from(unsafe { PLAYER.active })
}
