//! Bounded UVC VideoStreaming probe/commit and MJPEG or YUY2 reassembly.
//! No USB access here. xhcid issues the requests only for an authorized camera job.

use super::{Endpoint, VideoConfig};
use crate::descriptors::UsbSetupPacket;
use crate::xhci_hcd::{XhciEpConfig, EP_TYPE_BULK_IN, EP_TYPE_ISOCH_IN};
use alloc::vec::Vec;
use corgos_abi::posix::{
    camera_yuy2_len, BLK_PROC_MAX_BYTES, CAMERA_MJPEG, CAMERA_MJPEG_STREAM, CAMERA_YUY2, EINVAL,
    EIO, ENOSPC, EOPNOTSUPP,
};

#[derive(Clone, Copy, Debug)]
pub struct Proposal {
    pub interface: u8,
    pub width: u16,
    pub height: u16,
    speed: u8,
    selector: u64,
    yuy2_bytes: Option<usize>,
    format: u8,
    frame: u8,
    interval: u32,
    control_size: u16,
}

#[derive(Clone, Copy, Debug)]
pub struct Stream {
    pub endpoint: XhciEpConfig,
    pub alt: u8,
    pub bytes: usize,
}

impl Endpoint {
    fn video_endpoint(&self, speed: u8) -> Option<XhciEpConfig> {
        if self.companion.is_some()
            || self.isoch != (self.alt != 0)
            || (self.isoch && self.interval > 4)
        {
            return None;
        }
        let ep = XhciEpConfig {
            dci: (self.addr & 15) * 2 + 1,
            ep_type: if self.isoch {
                EP_TYPE_ISOCH_IN
            } else {
                EP_TYPE_BULK_IN
            },
            max_packet_size: self.packet,
            max_burst: self.transactions - 1,
            interval: self.interval,
        };
        ep.video_supported(speed).then_some(ep)
    }
}

impl VideoConfig {
    /// A partial inventory cannot authorize an alt. Select only the requested
    /// wire format, preferring VGA for JPEG and QVGA for uncompressed snapshots.
    pub fn propose(&self, speed: u8, format: u64) -> Result<Proposal, i32> {
        let (name, width, height) = match format {
            CAMERA_MJPEG_STREAM if speed == 3 => ("MJPEG", 320, 240),
            CAMERA_MJPEG if speed == 3 => ("MJPEG", 640, 480),
            CAMERA_YUY2 => ("YUY2", 320, 240),
            CAMERA_MJPEG | CAMERA_MJPEG_STREAM => return Err(-EOPNOTSUPP),
            _ => return Err(-EINVAL),
        };
        if self.incomplete {
            return Err(-EOPNOTSUPP);
        }
        self.modes
            .iter()
            .filter_map(|m| {
                if m.format != name
                    || m.width > 1280
                    || m.height > 720
                    || !self
                        .endpoints
                        .iter()
                        .any(|ep| ep.interface == m.interface && ep.video_endpoint(speed).is_some())
                {
                    return None;
                }
                let yuy2_bytes = if format == CAMERA_YUY2 {
                    let n = camera_yuy2_len(m.width.into(), m.height.into())?;
                    if n != m.frame_bytes as usize {
                        return None;
                    }
                    Some(n)
                } else {
                    None
                };
                let mut versions = self.versions.iter().filter(|(i, _)| *i == m.interface);
                let control_size = match versions.next()?.1 {
                    0x0100 => 26,
                    0x0110 => 34,
                    0x0150 => 48,
                    _ => return None,
                };
                if versions.next().is_some() {
                    return None;
                }
                Some(Proposal {
                    interface: m.interface,
                    width: m.width,
                    height: m.height,
                    speed,
                    selector: format,
                    yuy2_bytes,
                    format: m.format_index,
                    frame: m.frame_index,
                    interval: if format == CAMERA_MJPEG_STREAM {
                        m.stream_interval?
                    } else {
                        m.interval?
                    },
                    control_size,
                })
            })
            .min_by_key(|p| {
                let slow = format == CAMERA_MJPEG_STREAM && p.interval > 666_667;
                (
                    slow,
                    u32::from(p.width.abs_diff(width)) + u32::from(p.height.abs_diff(height)),
                )
            })
            .ok_or(-EOPNOTSUPP)
    }

    /// The camera can change the bandwidth request. Never silently accept a
    /// different mode or program an endpoint that cannot carry the response.
    pub fn negotiated(&self, request: Proposal, reply: &[u8]) -> Result<Stream, i32> {
        if reply.len() != usize::from(request.control_size)
            || reply[2] != request.format
            || reply[3] != request.frame
            || reply[4..8] != request.interval.to_le_bytes()
        {
            return Err(-EIO);
        }
        let max_frame = u32::from_le_bytes(reply[18..22].try_into().unwrap());
        let payload = u32::from_le_bytes(reply[22..26].try_into().unwrap()) as usize;
        if max_frame == 0
            || request.yuy2_bytes.is_some_and(|n| n != max_frame as usize)
            || !(3..=65536).contains(&payload)
        {
            return Err(-EOPNOTSUPP);
        }
        self.endpoints
            .iter()
            .filter(|e| e.interface == request.interface)
            .filter_map(|ep| {
                let endpoint = ep.video_endpoint(request.speed)?;
                let bytes = if ep.isoch {
                    usize::from(ep.packet) * usize::from(ep.transactions)
                } else {
                    payload
                };
                (bytes >= payload).then_some(Stream {
                    endpoint,
                    alt: ep.alt,
                    bytes,
                })
            })
            .min_by_key(|s| s.bytes)
            .ok_or(-EOPNOTSUPP)
    }
}

impl Proposal {
    pub fn pixel_format(self) -> u64 {
        self.selector
    }

    pub fn new_frame(self) -> Frame {
        Frame {
            yuy2_bytes: self.yuy2_bytes,
            fid: None,
            bad: false,
            data: Vec::new(),
        }
    }

    pub fn probe(self) -> [u8; 48] {
        let mut buf = [0; 48];
        buf[0] = 1; // bmHint.dwFrameInterval
        buf[2] = self.format;
        buf[3] = self.frame;
        buf[4..8].copy_from_slice(&self.interval.to_le_bytes());
        buf
    }

    fn request(self, selector: u8, get: bool) -> UsbSetupPacket {
        UsbSetupPacket {
            bm_request_type: if get { 0xa1 } else { 0x21 },
            b_request: if get { 0x81 } else { 0x01 },
            w_value: u16::from(selector) << 8,
            w_index: self.interface.into(),
            w_length: self.control_size,
        }
    }

    pub fn set_probe(self) -> UsbSetupPacket {
        self.request(1, false)
    }
    pub fn get_probe(self) -> UsbSetupPacket {
        self.request(1, true)
    }
    pub fn commit(self) -> UsbSetupPacket {
        self.request(2, false)
    }
}

/// One negotiated payload per completion. A FID change without EOF can
/// finish an intact frame. Discard incomplete or damaged frames on resync.
#[derive(Default)]
pub struct Frame {
    yuy2_bytes: Option<usize>,
    fid: Option<u8>,
    bad: bool,
    data: Vec<u8>,
}

impl Frame {
    pub fn bytes(&self) -> &[u8] {
        &self.data
    }

    fn complete(&self) -> bool {
        !self.bad
            && match self.yuy2_bytes {
                // A pixel pair can span two packets, even at an odd byte offset.
                Some(n) => self.data.len() == n,
                None => self.data.starts_with(&[0xff, 0xd8]) && self.data.ends_with(&[0xff, 0xd9]),
            }
    }

    /// Keep a single complete frame available while assembling the next.
    /// A FID transition can both complete the previous JPEG and supply the
    /// first bytes of its successor. Always consume the packet exactly once.
    pub fn stream_payload(&mut self, packet: &[u8], latest: &mut Frame) -> Result<(), i32> {
        if let Some(&flags) = packet.get(1) {
            if self.fid.is_some_and(|fid| fid != flags & 1) && self.complete() {
                core::mem::swap(self, latest);
                self.clear();
            }
        }
        if self.payload(packet)? {
            core::mem::swap(self, latest);
            self.clear();
        }
        Ok(())
    }

    pub fn clear(&mut self) {
        self.fid = None;
        self.bad = false;
        self.data.fill(0);
        core::hint::black_box(&self.data);
        self.data.clear();
    }

    pub fn payload(&mut self, packet: &[u8]) -> Result<bool, i32> {
        if packet.is_empty() {
            return Ok(false);
        }
        let [header, flags, ..] = *packet else {
            return Err(-EIO);
        };
        let min_len = 2 + 4 * u8::from(flags & 4 != 0) + 6 * u8::from(flags & 8 != 0);
        if header < min_len || usize::from(header) > packet.len() {
            return Err(-EIO);
        }
        let fid = flags & 1;
        if self.fid != Some(fid) {
            if self.fid.is_some() && self.complete() {
                // A snapshot needs only the previous frame. Never append
                // the first payload of the next frame to it.
                self.fid = None;
                return Ok(true);
            }
            self.clear();
            self.bad = false;
            self.fid = Some(fid);
        }
        self.bad |= flags & 0x40 != 0;
        if !self.bad {
            let part = &packet[usize::from(header)..];
            let limit = self.yuy2_bytes.unwrap_or(BLK_PROC_MAX_BYTES);
            if part.len() > limit - self.data.len() {
                return Err(-ENOSPC);
            }
            // Reserve once so growing the frame never frees an unwiped copy.
            if !part.is_empty() && self.data.capacity() == 0 {
                self.data.try_reserve_exact(limit).map_err(|_| -ENOSPC)?;
            }
            self.data.extend_from_slice(part);
        }
        if flags & 2 != 0 {
            self.fid = None;
            return Ok(self.complete());
        }
        Ok(false)
    }
}

impl Drop for Frame {
    fn drop(&mut self) {
        self.clear();
    }
}
