//! Bark — CorgOS Console MP3 Player (`/bin/bark`).
//!
//! Decodes MPEG-1/2/2.5 Layer III audio files in `#![no_std]` Rust via
//! `corgos_audio::mp3` (`sori-mp3-dec`), reads ID3v1/ID3v2 metadata, and
//! streams 16-bit stereo PCM to `audiod` (`CAP_AUDIO_ENDPOINT`).
//!
//! Usage:
//!   bark                       Open interactive TUI for `/usr/share/music`
//!   bark <file.mp3 | dir> ...  Play specific MP3 file(s) or directory
//!   bark --list [dir]          List available tracks and ID3 metadata
//!   bark --bench [file.mp3]    Decode track end-to-end and report decode speed
//!   bark --play-sec <N> [file] Stream N seconds of audio non-interactively

#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use corgos_abi::cap::{CapId, CAP_AUDIO_ENDPOINT, CAP_SELF_ASPACE};
use corgos_abi::ipc::IpcMsg;
use corgos_abi::posix::{O_RDONLY, S_IFDIR, S_IFMT};
use corgos_abi::vm::VmPerms;
use corgos_apps::terminal::Terminal;
use corgos_audio::mp3::{parse_mp3_metadata, Mp3Metadata, Mp3StreamDecoder};
use corgos_audio::protocol::{
    AudioInfo, AUDIO_MAX_IPC_BYTES, AUDIO_OP_ADJUST_VOLUME, AUDIO_OP_CLEAR_QUEUE,
    AUDIO_OP_GET_INFO, AUDIO_OP_GET_QUEUED, AUDIO_OP_TOGGLE_MUTE, AUDIO_OP_WRITE_PCM,
};
use corgos_elf_posix::terminal::KeyEvent::*;
use libcorgo::{heap, sys};
use libposix::{self as posix, pprintln};

const DEFAULT_MUSIC_DIR: &str = "/usr/share/music";
/// Target ~300 ms buffered in `audiod` @ 48 kHz stereo (`14,400` frames) for zero underruns.
const TARGET_QUEUED_FRAMES: usize = 14_400;

struct TrackEntry {
    path: String,
    meta: Mp3Metadata,
}

struct AudioSink {
    shm_cap: CapId,
    shm_va: u64,
    shm_pages: u64,
}

impl AudioSink {
    fn new() -> Option<Self> {
        let pages = AUDIO_MAX_IPC_BYTES.div_ceil(4096);
        let (shm_cap, _) = sys::frame_alloc(pages).ok()?;
        let shm_va = heap::reserve_va_range((pages * 4096) as u64);
        if sys::vm_map(
            CAP_SELF_ASPACE,
            shm_cap,
            shm_va,
            VmPerms::READ | VmPerms::WRITE | VmPerms::SHARED,
            pages as u64,
        )
        .is_err()
        {
            let _ = sys::cap_delete(shm_cap);
            return None;
        }
        Some(Self {
            shm_cap,
            shm_va,
            shm_pages: pages as u64,
        })
    }

    fn query_info(&self) -> AudioInfo {
        let req = IpcMsg {
            tag: AUDIO_OP_GET_INFO,
            ..IpcMsg::default()
        };
        sys::ipc_call(CAP_AUDIO_ENDPOINT, &req)
            .map(|r| AudioInfo::unpack_words(r.words))
            .unwrap_or_default()
    }

    fn queued_frames(&self) -> usize {
        let req = IpcMsg {
            tag: AUDIO_OP_GET_QUEUED,
            ..IpcMsg::default()
        };
        sys::ipc_call(CAP_AUDIO_ENDPOINT, &req)
            .map(|r| r.words[0] as usize)
            .unwrap_or(0)
    }

    fn adjust_volume(&self, delta: i32) {
        let mut req = IpcMsg {
            tag: AUDIO_OP_ADJUST_VOLUME,
            ..IpcMsg::default()
        };
        req.words[0] = (delta as i64) as u64;
        let _ = sys::ipc_call(CAP_AUDIO_ENDPOINT, &req);
    }

    fn toggle_mute(&self) {
        let req = IpcMsg {
            tag: AUDIO_OP_TOGGLE_MUTE,
            ..IpcMsg::default()
        };
        let _ = sys::ipc_call(CAP_AUDIO_ENDPOINT, &req);
    }

    fn clear_queue(&self) {
        let req = IpcMsg {
            tag: AUDIO_OP_CLEAR_QUEUE,
            ..IpcMsg::default()
        };
        let _ = sys::ipc_call(CAP_AUDIO_ENDPOINT, &req);
    }

    fn write_pcm(&self, pcm: &[u8], sample_rate: u32, channels: u32) -> usize {
        let mut off = 0usize;
        while off < pcm.len() {
            let chunk = (pcm.len() - off).min(AUDIO_MAX_IPC_BYTES);
            // SAFETY: `self.shm_va` maps `self.shm_pages * 4096 >= chunk` RW bytes exclusively here.
            unsafe {
                core::ptr::copy_nonoverlapping(
                    pcm.as_ptr().add(off),
                    self.shm_va as *mut u8,
                    chunk,
                );
            }
            let mut req = IpcMsg {
                tag: AUDIO_OP_WRITE_PCM,
                ..IpcMsg::default()
            };
            req.words[0] = chunk as u64;
            req.words[1] = sample_rate as u64;
            req.words[2] = channels as u64;
            req.caps[0] = self.shm_cap;
            req.cap_count = 1;
            let Ok(rep) = sys::ipc_call(CAP_AUDIO_ENDPOINT, &req) else {
                break;
            };
            let accepted = rep.words[0] as usize;
            if accepted == 0 {
                break;
            }
            off += accepted;
        }
        off
    }
}

impl Drop for AudioSink {
    fn drop(&mut self) {
        let _ = sys::vm_unmap(CAP_SELF_ASPACE, self.shm_va, self.shm_pages);
        let _ = sys::cap_delete(self.shm_cap);
    }
}

fn read_file_bytes(path: &str) -> Option<Vec<u8>> {
    let fd = posix::open(path, O_RDONLY, 0);
    if fd < 0 {
        return None;
    }
    let mut out = Vec::new();
    let mut buf = [0u8; 16_384];
    loop {
        let n = posix::read(fd, &mut buf);
        if n <= 0 {
            break;
        }
        out.extend_from_slice(&buf[..n as usize]);
        if out.len() >= 32 * 1024 * 1024 {
            break;
        }
    }
    posix::close(fd);
    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

fn basename_clean(path: &str) -> &str {
    let name = path.rsplit('/').next().unwrap_or(path);
    name.strip_suffix(".mp3")
        .or_else(|| name.strip_suffix(".MP3"))
        .unwrap_or(name)
}

fn collect_tracks(inputs: &[String]) -> Vec<TrackEntry> {
    let mut paths: Vec<String> = Vec::new();
    let targets: Vec<String> = if inputs.is_empty() {
        vec![String::from(DEFAULT_MUSIC_DIR)]
    } else {
        inputs.to_vec()
    };

    for t in targets {
        if let Ok(st) = posix::stat(&t) {
            if (st.st_mode & S_IFMT) == S_IFDIR {
                if let Ok(entries) = posix::getdents(&t) {
                    let mut names: Vec<String> = entries
                        .into_iter()
                        .filter_map(|e| {
                            let len = (e.d_namlen as usize).min(e.d_name.len());
                            let s = core::str::from_utf8(&e.d_name[..len]).ok()?;
                            if s.to_ascii_lowercase().ends_with(".mp3") {
                                Some(String::from(s))
                            } else {
                                None
                            }
                        })
                        .collect();
                    names.sort();
                    for name in names {
                        let p = if t == "/" {
                            format!("/{name}")
                        } else {
                            format!("{}/{name}", t.trim_end_matches('/'))
                        };
                        paths.push(p);
                    }
                }
                continue;
            }
        }
        paths.push(t);
    }

    let mut tracks = Vec::new();
    for path in paths {
        if let Some(data) = read_file_bytes(&path) {
            let mut meta = parse_mp3_metadata(&data);
            if meta.total_frames == 0 {
                continue;
            }
            if meta.title.is_empty() {
                meta.title = String::from(basename_clean(&path));
            }
            if meta.artist.is_empty() {
                meta.artist = String::from("Unknown Artist");
            }
            // Metadata and filenames are text, never terminal commands.
            meta.title = meta.title.replace(char::is_control, " ");
            meta.artist = meta.artist.replace(char::is_control, " ");
            tracks.push(TrackEntry { path, meta });
        }
    }
    tracks
}

fn fmt_mmss(ms: u32) -> String {
    let secs = ms / 1000;
    format!("{:02}:{:02}", secs / 60, secs % 60)
}

fn render_tui(
    tracks: &[TrackEntry],
    (cur_idx, sel_idx): (usize, usize),
    rows: usize,
    dec: Option<&Mp3StreamDecoder>,
    playing: bool,
    repeat: bool,
    info: AudioInfo,
) -> String {
    let mut s = String::with_capacity(2048);
    s.push_str("\x1b[1;36m+----------------------------------------------------------------------+\x1b[0m\n");
    s.push_str("\x1b[1;36m|\x1b[0m \x1b[1;33m/^ ^\\ BARK\x1b[0m  CorgOS Console MP3 Player   \x1b[90mAlt+- / Alt++ / Alt+= Mute\x1b[0m \x1b[1;36m|\x1b[0m\n");
    s.push_str("\x1b[1;36m+----------------------------------------------------------------------+\x1b[0m\n");

    let cur = &tracks[cur_idx];
    let pos_ms = dec.map_or(0, |d| d.position_ms());
    let dur_ms = dec.map_or(cur.meta.duration_ms, |d| d.duration_ms());
    let state_badge = if playing {
        "\x1b[1;32m[PLAYING]\x1b[0m"
    } else {
        "\x1b[1;33m[PAUSED ]\x1b[0m"
    };
    let rpt_badge = if repeat { " [REPEAT]" } else { "" };

    s.push_str(&format!(
        "  {}  \x1b[1;37m{:.28}\x1b[0m - {:.16}{}\n",
        state_badge, cur.meta.title, cur.meta.artist, rpt_badge
    ));
    s.push_str(&format!(
        "  \x1b[90mFormat: {} Hz {}ch {} kbps | Output: {} ({} Hz)\x1b[0m\n\n",
        cur.meta.sample_rate,
        cur.meta.channels,
        cur.meta.bitrate_kbps,
        if info.hw_present { "Intel HDA" } else { "Virtual" },
        info.sample_rate
    ));

    // Progress bar (44 columns).
    let bar_w = 44usize;
    let filled = if dur_ms > 0 {
        ((pos_ms as usize) * bar_w / (dur_ms as usize)).min(bar_w)
    } else {
        0
    };
    s.push_str("  \x1b[36m[\x1b[0m");
    for i in 0..bar_w {
        if i < filled {
            s.push('=');
        } else if i == filled {
            s.push('>');
        } else {
            s.push('-');
        }
    }
    s.push_str(&format!(
        "\x1b[36m]\x1b[0m {} / {}\n\n",
        fmt_mmss(pos_ms),
        fmt_mmss(dur_ms)
    ));

    // Live 8-band visualizer + stereo VU meters.
    let bars = dec.map_or([0u8; 8], |d| d.bars);
    let peak_l = dec.map_or(0u8, |d| d.peak_l);
    let peak_r = dec.map_or(0u8, |d| d.peak_r);
    s.push_str("  Spectrum: ");
    for &b in &bars {
        let lvl = ((b as usize) * 8 / 100).min(8);
        let ch = match lvl {
            0 => '.',
            1..=2 => '_',
            3..=4 => '=',
            5..=6 => '#',
            _ => '@',
        };
        let col = if lvl >= 6 {
            "\x1b[1;31m"
        } else if lvl >= 3 {
            "\x1b[1;33m"
        } else {
            "\x1b[1;32m"
        };
        s.push_str(&format!("{col}[{ch}{ch}]\x1b[0m "));
    }
    s.push('\n');

    let vu_bar = |pct: u8| -> String {
        let n = ((pct as usize) * 18 / 100).min(18);
        let mut b = String::with_capacity(20);
        for i in 0..18 {
            b.push(if i < n { '#' } else { '.' });
        }
        b
    };
    s.push_str(&format!(
        "  VU  L:[\x1b[32m{}\x1b[0m]   R:[\x1b[32m{}\x1b[0m]\n",
        vu_bar(peak_l),
        vu_bar(peak_r)
    ));

    // Volume / mute bar.
    let vfill = ((info.volume_pct as usize) * 20 / 100).min(20);
    let mut vbar = String::with_capacity(20);
    for i in 0..20 {
        vbar.push(if i < vfill { '#' } else { '-' });
    }
    if info.muted {
        s.push_str(&format!(
            "  Volume: [{}] \x1b[1;31mMUTED\x1b[0m ({}%)\n\n",
            vbar, info.volume_pct
        ));
    } else {
        s.push_str(&format!(
            "  Volume: [\x1b[1;33m{}\x1b[0m] {:>3}%\n\n",
            vbar, info.volume_pct
        ));
    }

    // Leave room for the header, meters and key legend.
    let visible = rows.saturating_sub(16).max(1);
    let first = (sel_idx + 1).saturating_sub(visible);
    s.push_str("  \x1b[1;37mPlaylist:\x1b[0m\n");
    for (i, t) in tracks.iter().enumerate().skip(first).take(visible) {
        let cur_mk = if i == cur_idx { ">" } else { " " };
        let line = format!(
            "  {} {:>2}. {:<28.28} {:<16.16} {}",
            cur_mk,
            i + 1,
            t.meta.title,
            t.meta.artist,
            fmt_mmss(t.meta.duration_ms)
        );
        if i == sel_idx {
            s.push_str(&format!("\x1b[7m{line}\x1b[0m\n"));
        } else if i == cur_idx {
            s.push_str(&format!("\x1b[1;32m{line}\x1b[0m\n"));
        } else {
            s.push_str(&format!("{line}\n"));
        }
    }
    s.push_str("\n  \x1b[90m[Space] Play/Pause  [n/p] Next/Prev  [Left/Right] Seek +-5s  [Up/Down] Select\x1b[0m\n");
    s.push_str("  \x1b[90m[Enter] Play Track  [+/-] Volume     [m] Mute  [r] Repeat   [q] Quit\x1b[0m\n");
    s
}

fn load_decoder(path: &str) -> Option<Mp3StreamDecoder> {
    let data = read_file_bytes(path)?;
    Mp3StreamDecoder::from_bytes(data)
}

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(arg0: u64) -> ! {
    let args = posix::read_args(arg0);
    let mut list_only = false;
    let mut bench_mode = false;
    let mut play_secs: Option<u32> = None;
    let mut inputs: Vec<String> = Vec::new();

    let mut i = 1usize;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                pprintln!("Usage: bark [options] [file.mp3 | dir ...]");
                pprintln!("  --list            List tracks in /usr/share/music (or given dir)");
                pprintln!("  --bench           Decode track end-to-end and report decode speed");
                pprintln!("  --play-sec <N>    Play N seconds of audio non-interactively");
                pprintln!("  Global hotkeys:   Alt+- (vol down), Alt++ (vol up), Alt+= (mute)");
                posix::exit(0);
            }
            "--list" | "-l" => {
                list_only = true;
                i += 1;
            }
            "--bench" => {
                bench_mode = true;
                i += 1;
            }
            "--play-sec" if i + 1 < args.len() => {
                play_secs = Some(args[i + 1].parse::<u32>().unwrap_or(2).clamp(1, 60));
                i += 2;
            }
            _ => {
                inputs.push(args[i].clone());
                i += 1;
            }
        }
    }

    let tracks = collect_tracks(&inputs);
    if tracks.is_empty() {
        pprintln!("bark: no .mp3 tracks found (checked /usr/share/music)");
        posix::exit(1);
    }

    if list_only {
        for (idx, t) in tracks.iter().enumerate() {
            pprintln!(
                "{:>2}. {} - {} [{}] ({}Hz {}ch {}kbps) {}",
                idx + 1,
                t.meta.title,
                t.meta.artist,
                fmt_mmss(t.meta.duration_ms),
                t.meta.sample_rate,
                t.meta.channels,
                t.meta.bitrate_kbps,
                t.path
            );
        }
        posix::exit(0);
    }

    if bench_mode {
        let t = &tracks[0];
        let t0 = sys::clock_ns();
        let Some(mut dec) = load_decoder(&t.path) else {
            pprintln!("bark: failed to open {}", t.path);
            posix::exit(1);
        };
        let mut pcm = Vec::with_capacity(AUDIO_MAX_IPC_BYTES);
        let mut total_bytes = 0usize;
        let mut chunks = 0u32;
        while dec.decode_chunk(&mut pcm, AUDIO_MAX_IPC_BYTES).is_some() {
            total_bytes += pcm.len();
            chunks += 1;
        }
        let elapsed_ms = (sys::clock_ns().saturating_sub(t0) / 1_000_000).max(1);
        let rt_x10 = (t.meta.duration_ms as u64 * 10) / elapsed_ms;
        pprintln!(
            "[bark-bench] '{}' ({} ms): decoded {} KiB in {} chunks in {} ms ({}.{}x realtime)",
            t.meta.title,
            t.meta.duration_ms,
            total_bytes / 1024,
            chunks,
            elapsed_ms,
            rt_x10 / 10,
            rt_x10 % 10
        );
        posix::exit(0);
    }

    let Some(sink) = AudioSink::new() else {
        pprintln!("bark: failed to allocate PCM shared memory");
        posix::exit(1);
    };

    if let Some(secs) = play_secs {
        let t = &tracks[0];
        let Some(mut dec) = load_decoder(&t.path) else {
            pprintln!("bark: failed to open {}", t.path);
            posix::exit(1);
        };
        let info = sink.query_info();
        pprintln!(
            "[bark] Playing '{}' ({}) for {}s (vol={}%{})",
            t.meta.title,
            t.path,
            secs,
            info.volume_pct,
            if info.muted { " muted" } else { "" }
        );
        let end_ns = sys::clock_ns().saturating_add((secs as u64) * 1_000_000_000);
        let mut pcm = Vec::with_capacity(AUDIO_MAX_IPC_BYTES);
        while sys::clock_ns() < end_ns && !dec.is_finished() {
            if sink.queued_frames() < TARGET_QUEUED_FRAMES {
                if let Some((sr, ch)) = dec.decode_chunk(&mut pcm, 16_384) {
                    let _ = sink.write_pcm(&pcm, sr, ch);
                }
            } else {
                posix::nanosleep(25_000_000);
            }
        }
        let after = sink.query_info();
        pprintln!(
            "[bark] Done: pos={} played_frames={} irqs={} underruns={}",
            fmt_mmss(dec.position_ms()),
            after.frames_played,
            after.irq_count,
            after.underruns
        );
        posix::exit(0);
    }

    // Interactive TUI mode.
    let mut term = Terminal::open();
    let mut cur_idx = 0usize;
    let mut sel_idx = 0usize;
    let mut playing = true;
    let mut repeat = false;
    let mut dec = load_decoder(&tracks[cur_idx].path);
    let mut pcm = Vec::with_capacity(AUDIO_MAX_IPC_BYTES);
    let mut last_draw_ns = 0u64;
    let mut last_audio = None;
    let mut dirty = true;

    'session: loop {
        if playing {
            if let Some(ref mut d) = dec {
                if sink.queued_frames() < TARGET_QUEUED_FRAMES {
                    if let Some((sr, ch)) = d.decode_chunk(&mut pcm, 16_384) {
                        let _ = sink.write_pcm(&pcm, sr, ch);
                    } else if d.is_finished() {
                        if repeat {
                            d.seek_ms(0);
                        } else {
                            cur_idx = (cur_idx + 1) % tracks.len();
                            sel_idx = cur_idx;
                            dec = load_decoder(&tracks[cur_idx].path);
                        }
                        dirty = true;
                    }
                }
            }
        }

        let now = sys::clock_ns();
        if dirty || now.saturating_sub(last_draw_ns) >= 150_000_000 {
            let info = sink.query_info();
            let audio = (info.volume_pct, info.muted, info.hw_present, info.sample_rate);
            if !term.draw(dirty || playing || last_audio != Some(audio), |rows| {
                render_tui(&tracks, (cur_idx, sel_idx), rows, dec.as_ref(), playing, repeat, info)
            }) {
                break;
            }
            last_audio = Some(audio);
            last_draw_ns = now;
            dirty = false;
        }

        let Some(events) = term.read(if playing { 30 } else { 250 }) else {
            break;
        };
        for event in events {
            match event {
                Up => {
                    sel_idx = sel_idx.saturating_sub(1);
                    dirty = true;
                }
                Down => {
                    if sel_idx + 1 < tracks.len() {
                        sel_idx += 1;
                        dirty = true;
                    }
                }
                Char(b'q' | b'Q') | CtrlC | CtrlD => break 'session,
                Space => {
                    playing = !playing;
                    if !playing {
                        sink.clear_queue();
                    }
                    dirty = true;
                }
                Enter => {
                    cur_idx = sel_idx;
                    sink.clear_queue();
                    dec = load_decoder(&tracks[cur_idx].path);
                    playing = true;
                    dirty = true;
                }
                Char(b'n' | b'N') => {
                    cur_idx = (cur_idx + 1) % tracks.len();
                    sel_idx = cur_idx;
                    sink.clear_queue();
                    dec = load_decoder(&tracks[cur_idx].path);
                    playing = true;
                    dirty = true;
                }
                Char(b'p' | b'P') => {
                    cur_idx = if cur_idx == 0 {
                        tracks.len() - 1
                    } else {
                        cur_idx - 1
                    };
                    sel_idx = cur_idx;
                    sink.clear_queue();
                    dec = load_decoder(&tracks[cur_idx].path);
                    playing = true;
                    dirty = true;
                }
                Right | Char(b'f' | b'F') => {
                    if let Some(ref mut d) = dec {
                        let tgt = d.position_ms().saturating_add(5_000);
                        sink.clear_queue();
                        d.seek_ms(tgt);
                        dirty = true;
                    }
                }
                Left | Char(b'b' | b'B') => {
                    if let Some(ref mut d) = dec {
                        let tgt = d.position_ms().saturating_sub(5_000);
                        sink.clear_queue();
                        d.seek_ms(tgt);
                        dirty = true;
                    }
                }
                Char(b'+' | b'=') => {
                    sink.adjust_volume(5);
                    dirty = true;
                }
                Char(b'-' | b'_') => {
                    sink.adjust_volume(-5);
                    dirty = true;
                }
                Char(b'm' | b'M') => {
                    sink.toggle_mute();
                    dirty = true;
                }
                Char(b'r' | b'R') => {
                    repeat = !repeat;
                    dirty = true;
                }
                _ => {}
            }
        }
    }
    sink.clear_queue();
    term.close();
    posix::exit(0);
}
