//! Passive USB Video Class inventory. Only VideoStreaming input interfaces
//! describe capture. Stream negotiation is separately requested by the caller.

#![forbid(unsafe_code)]

pub mod capture;

use crate::descriptors::{
    USB_DESC_CONFIG, USB_DESC_CS_INTERFACE, USB_DESC_ENDPOINT, USB_DESC_INTERFACE,
    USB_DESC_SS_EP_COMPANION, USB_EP_TYPE_BULK, USB_EP_TYPE_ISOCH, USB_EP_TYPE_MASK,
};
use alloc::{format, string::String, vec::Vec};
use core::fmt::Write;

const VIDEO: u8 = 0x0e;
const STREAMING: u8 = 2;
const VS_INPUT_HEADER: u8 = 1;
const VS_FORMAT_UNCOMPRESSED: u8 = 4;
const VS_FRAME_UNCOMPRESSED: u8 = 5;
const VS_FORMAT_MJPEG: u8 = 6;
const VS_FRAME_MJPEG: u8 = 7;
const YUY2: &[u8; 16] = b"YUY2\0\0\x10\0\x80\0\0\xaa\0\x38\x9b\x71";

// One EP0 staging page. Never size a buffer from a descriptor's counts.
const MAX_CONFIG: usize = 4096;
const MAX_ENDPOINTS: usize = 64;
const MAX_MODES: usize = 96;
const MAX_REPORT: usize = 16 * 1024;
// Frame intervals in 100 ns ticks. Prefer 15 fps, bounded to 2–60 fps.
const MIN_INTERVAL: u32 = 166_666;
const MAX_INTERVAL: u32 = 5_000_000;
const PREFERRED_INTERVAL: u32 = 666_667;
const STREAM_INTERVAL: u32 = 333_333;

#[derive(Debug)]
struct Endpoint {
    interface: u8,
    alt: u8,
    addr: u8,
    isoch: bool,
    packet: u16,
    transactions: u8,
    interval: u8,
    companion: Option<(u8, u8, u16)>,
}

#[derive(Debug)]
struct Mode {
    interface: u8,
    format: &'static str,
    format_index: u8,
    frame_index: u8,
    interval: Option<u32>,
    stream_interval: Option<u32>,
    width: u16,
    height: u16,
    frame_bytes: u32,
    rates: String,
}

#[derive(Debug, Default)]
pub struct VideoConfig {
    endpoints: Vec<Endpoint>,
    modes: Vec<Mode>,
    versions: Vec<(u8, u16)>,
    incomplete: bool,
}

// UVC expresses frame intervals in 100 ns units. Preserve fractional
// rates, including 29.97 Hz, without floating point or division by zero.
fn fps(ticks: u32) -> Option<String> {
    if ticks == 0 {
        return None;
    }
    let ticks = u64::from(ticks);
    let milli = (10_000_000_000 + ticks / 2) / ticks;
    let mut s = format!("{}.{:03}", milli / 1000, milli % 1000);
    s.truncate(s.trim_end_matches('0').trim_end_matches('.').len());
    Some(s)
}

// Continuous descriptors still require min + n * step. Find the nearest
// allowed n without walking a potentially enormous device-provided range.
fn continuous_interval(min: u32, max: u32, step: u32, target: u32) -> Option<u32> {
    let first = MIN_INTERVAL.saturating_sub(min).div_ceil(step);
    let last = max.min(MAX_INTERVAL).checked_sub(min)? / step;
    if first > last {
        return None;
    }
    let nearest = (target.saturating_sub(min) + step / 2) / step;
    Some(min + nearest.clamp(first, last) * step)
}

fn frame(d: &[u8], interface: u8, format: &'static str, format_index: u8) -> Option<Mode> {
    let count = usize::from(*d.get(25)?);
    let width = u16::from_le_bytes([d[5], d[6]]);
    let height = u16::from_le_bytes([d[7], d[8]]);
    if d[3] == 0 || width == 0 || height == 0 {
        return None;
    }
    let n = if count == 0 { 3 } else { count };
    let intervals = d.get(26..26 + n * 4)?.as_chunks::<4>().0;
    let mut rates = String::new();
    let mut interval: Option<u32> = None;
    let mut stream_interval: Option<u32> = None;
    if count == 0 {
        let min = u32::from_le_bytes(intervals[0]);
        let max = u32::from_le_bytes(intervals[1]);
        let step = u32::from_le_bytes(intervals[2]);
        if min > max || step == 0 {
            return None;
        }
        // The largest interval yields the lowest frame rate.
        rates = format!("{}-{} step_100ns={step}", fps(max)?, fps(min)?);
        interval = continuous_interval(min, max, step, PREFERRED_INTERVAL);
        stream_interval = continuous_interval(min, max, step, STREAM_INTERVAL);
    } else {
        for &value in intervals {
            if !rates.is_empty() {
                rates.push(',');
            }
            let ticks = u32::from_le_bytes(value);
            rates.push_str(&fps(ticks)?);
            if (MIN_INTERVAL..=MAX_INTERVAL).contains(&ticks) {
                for (chosen, target) in [
                    (&mut interval, PREFERRED_INTERVAL),
                    (&mut stream_interval, STREAM_INTERVAL),
                ] {
                    if chosen.is_none_or(|old| ticks.abs_diff(target) < old.abs_diff(target)) {
                        *chosen = Some(ticks);
                    }
                }
            }
        }
    }
    Some(Mode {
        interface,
        format,
        format_index,
        frame_index: d[3],
        interval,
        stream_interval,
        width,
        height,
        frame_bytes: u32::from_le_bytes(d[17..21].try_into().ok()?),
        rates,
    })
}

fn input_endpoint(addr: u8) -> bool {
    (0x81..=0x8f).contains(&addr)
}

/// Parse the bytes actually returned by GET_DESCRIPTOR(CONFIGURATION).
/// Keep complete records from short reads and label partial reports.
pub fn parse_config(raw: &[u8]) -> Option<VideoConfig> {
    if raw.len() < 9 || raw[1] != USB_DESC_CONFIG || raw[0] < 9 {
        return None;
    }
    let total = usize::from(u16::from_le_bytes([raw[2], raw[3]]));
    let end = total.min(raw.len()).min(MAX_CONFIG);
    let mut rest = raw.get(usize::from(raw[0])..end)?;
    let mut config = VideoConfig {
        incomplete: end < total,
        ..VideoConfig::default()
    };
    let mut stream = None;
    let mut control = false;
    let mut saw_video = false;
    let mut inputs = [0u8; 256];
    let mut format = None;
    let mut previous_ep = false;
    while !rest.is_empty() {
        let len = usize::from(rest[0]);
        if len < 2 || len > rest.len() {
            config.incomplete = true;
            break;
        }
        let (d, next) = rest.split_at(len);
        rest = next;
        let follows_ep = core::mem::take(&mut previous_ep);
        if d[1] == USB_DESC_INTERFACE {
            stream = None;
            control = false;
            format = None;
            if len < 9 {
                config.incomplete = true;
            } else if d[5] == VIDEO {
                saw_video = true;
                control = d[6] == 1 && d[3] == 0;
                if d[6] == STREAMING {
                    stream = Some((d[2], d[3]));
                }
            }
            continue;
        }
        // VC_HEADER associates each streaming interface with a UVC version.
        // Composite devices can contain more than one video function.
        if control && len >= 12 && d[1] == USB_DESC_CS_INTERFACE && d[2] == 1 {
            if let Some(interfaces) = d.get(12..12 + usize::from(d[11])) {
                let version = u16::from_le_bytes([d[3], d[4]]);
                config.versions.extend(interfaces.iter().map(|&i| (i, version)));
            }
        }
        let Some((interface, alt)) = stream else {
            continue;
        };
        let input = &mut inputs[usize::from(interface)];
        match d[1] {
            USB_DESC_CS_INTERFACE if alt == 0 => {
                let Some(&subtype) = d.get(2) else {
                    format = None;
                    config.incomplete = true;
                    continue;
                };
                match subtype {
                    VS_INPUT_HEADER => {
                        format = None;
                        if len >= 13
                            && input_endpoint(d[6])
                            && d[3] != 0
                            && *input == 0
                            && len >= 13 + usize::from(d[3]) * usize::from(d[12])
                        {
                            *input = d[6];
                            let declared = usize::from(u16::from_le_bytes([d[4], d[5]]));
                            if declared < len || declared > len + rest.len() {
                                config.incomplete = true;
                            }
                        } else {
                            config.incomplete = true;
                        }
                    }
                    _ if *input == 0 => {}
                    VS_FORMAT_MJPEG | VS_FORMAT_UNCOMPRESSED => {
                        format = None;
                        let minimum = if subtype == VS_FORMAT_MJPEG { 11 } else { 27 };
                        if len < minimum || d[3] == 0 || d[4] == 0 {
                            config.incomplete = true;
                        } else if subtype == VS_FORMAT_MJPEG {
                            format = Some((VS_FRAME_MJPEG, "MJPEG", d[3]));
                        } else if d[5..21] == *YUY2 && d[21] == 16 {
                            format = Some((VS_FRAME_UNCOMPRESSED, "YUY2", d[3]));
                        }
                    }
                    VS_FRAME_UNCOMPRESSED | VS_FRAME_MJPEG => {
                        if let Some((expected, name, index)) = format {
                            if subtype != expected || config.modes.len() == MAX_MODES {
                                config.incomplete = true;
                            } else if let Some(mode) = frame(d, interface, name, index) {
                                config.modes.push(mode);
                            } else {
                                config.incomplete = true;
                            }
                        }
                    }
                    _ => format = None,
                }
            }
            USB_DESC_ENDPOINT => {
                if len < 7 {
                    config.incomplete = true;
                    continue;
                }
                let kind = d[3] & USB_EP_TYPE_MASK;
                if !input_endpoint(d[2]) || !matches!(kind, USB_EP_TYPE_BULK | USB_EP_TYPE_ISOCH) {
                    continue;
                }
                let isoch = kind == USB_EP_TYPE_ISOCH;
                // An isochronous feedback pipe cannot carry a video stream.
                if (isoch && d[3] & 0x30 != 0) || (!isoch && d[3] != USB_EP_TYPE_BULK) {
                    continue;
                }
                let raw_packet = u16::from_le_bytes([d[4], d[5]]);
                let packet = raw_packet & 0x7ff;
                let extra = raw_packet >> 11;
                if !(1..=1024).contains(&packet)
                    || extra > if isoch { 2 } else { 0 }
                    || (isoch && !(1..=16).contains(&d[6]))
                    || config.endpoints.len() == MAX_ENDPOINTS
                {
                    config.incomplete = true;
                    continue;
                }
                config.endpoints.push(Endpoint {
                    interface,
                    alt,
                    addr: d[2],
                    isoch,
                    packet,
                    transactions: 1 + extra as u8,
                    interval: d[6],
                    companion: None,
                });
                previous_ep = true;
            }
            USB_DESC_SS_EP_COMPANION if follows_ep => {
                if let Some(ep) = config.endpoints.last_mut() {
                    if len < 6 || d[2] > 15 || (ep.isoch && d[3] & 3 == 3) {
                        config.incomplete = true;
                    } else {
                        ep.companion = Some((d[2], d[3] & 3, u16::from_le_bytes([d[4], d[5]])));
                    }
                }
            }
            _ => {}
        }
    }

    // Alternate settings may precede the input header. Exclude unrelated
    // endpoints such as a dedicated still-image pipe on the same interface.
    config
        .endpoints
        .retain(|ep| inputs[usize::from(ep.interface)] == ep.addr);
    let mut found = false;
    for (interface, &addr) in inputs.iter().enumerate() {
        if addr != 0 {
            found = true;
            if !config
                .endpoints
                .iter()
                .any(|ep| usize::from(ep.interface) == interface)
            {
                config.incomplete = true;
            }
        }
    }
    // A short configuration read can stop after the VideoControl interface,
    // before even the first stream header. Avoid reporting an empty bus.
    (found || (saw_video && config.incomplete)).then_some(config)
}

impl VideoConfig {
    /// Emit only locally generated ASCII. Never copy arbitrary USB strings,
    /// GUIDs or descriptor payloads into a terminal or log.
    pub fn report(&self, bus: u8, slot: u8, vid: u16, pid: u16) -> String {
        self.report_at_speed(bus, slot, vid, pid, 0)
    }

    pub fn report_at_speed(&self, bus: u8, slot: u8, vid: u16, pid: u16, speed: u8) -> String {
        let mut out = format!("camera {bus}:{slot} {vid:04x}:{pid:04x}");
        if speed != 0 {
            let _ = write!(out, " speed={}", crate::descriptors::usb_speed_name(speed));
        }
        if let Some((_, version)) = self.versions.first() {
            let _ = write!(out, " bcdUVC={version:04x}");
        }
        out.push('\n');
        let endpoints = self.endpoints.iter().map(|ep| {
            let kind = if ep.isoch { "isochronous" } else { "bulk" };
            let mut line = format!(
                "endpoint {bus}:{slot} if={} alt={} ep={:02x} {kind} packet={} interval={}",
                ep.interface, ep.alt, ep.addr, ep.packet, ep.interval
            );
            if let Some((burst, mult, bytes)) = ep.companion {
                let _ = write!(line, " burst={}", burst + 1);
                if ep.isoch {
                    let _ = write!(line, " mult={} bytes_per_interval={bytes}", mult + 1);
                }
            } else if ep.isoch {
                let _ = write!(line, " transactions={}", ep.transactions);
            }
            line
        });
        let modes = self.modes.iter().map(|m| {
            format!(
                "mode {bus}:{slot} if={} {} {}x{} fps={}",
                m.interface, m.format, m.width, m.height, m.rates
            )
        });
        let footer = format!("incomplete {bus}:{slot}\n");
        for line in endpoints.chain(modes) {
            if out.len() + line.len() + 1 + footer.len() > MAX_REPORT {
                out.push_str(&footer);
                return out;
            }
            out.push_str(&line);
            out.push('\n');
        }
        if self.incomplete {
            out.push_str(&footer);
        }
        out
    }
}
