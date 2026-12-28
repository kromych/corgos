//! Narrow offer/answer profile used by a LiveKit subscriber. Require BUNDLE,
//! ICE lite, DTLS with SHA-256 pinning, rtcp-mux and a known MSID per track.
use crate::{signal::Track, Result};
use alloc::{format, string::String, vec::Vec};
use base64ct::{Base64Unpadded, Encoding};
use core::{fmt::Write, net::Ipv4Addr};
const BAD: &str = "unsupported LiveKit SDP offer";

#[derive(PartialEq, Eq)]
pub struct Remote {
    pub user: String,
    pub password: String,
    pub pin: [u8; 32],
}
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub struct Stream {
    pub ssrc: u32,
    pub pt: u8,
}
pub struct Offer<'a> {
    pub remote: Remote,
    pub media: Vec<Section<'a>>,
    pub video: Option<Stream>,
    pub audio: Option<Stream>,
}
pub struct Local {
    pub addr: (u32, u16),
    pub user: String,
    pub(crate) password: String,
    session: u64,
    version: u64,
    pub tie: [u8; 8],
}
pub struct Section<'a> {
    mid: &'a str,
    kind: &'a str,
    pt: Option<u8>,
}
fn unique<'a>(s: &'a str, name: &str) -> Result<&'a str> {
    let mut it = s.lines().filter_map(|l| l.strip_prefix(name));
    let first = it.next().ok_or(BAD)?;
    if first.is_empty() || it.any(|v| v != first) {
        return Err(BAD);
    }
    Ok(first)
}
fn credential<'a>(s: &'a str, key: &str, min: usize) -> Result<&'a str> {
    let value = unique(s, key)?;
    if !(min..=256).contains(&value.len())
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"+/".contains(&b))
    {
        return Err(BAD);
    }
    Ok(value)
}
fn fingerprint(s: &str) -> Result<[u8; 32]> {
    let value = unique(s, "a=fingerprint:")?;
    let (kind, h) = value.split_once(' ').ok_or(BAD)?;
    if !kind.eq_ignore_ascii_case("sha-256") || h.len() != 95 {
        return Err(BAD);
    }
    let mut data = [0; 32];
    let mut parts = h.split(':');
    for byte in &mut data {
        let pair = parts
            .next()
            .filter(|s| s.len() == 2 && s.bytes().all(|b| b.is_ascii_hexdigit()))
            .ok_or(BAD)?;
        *byte = u8::from_str_radix(pair, 16).map_err(|_| BAD)?;
    }
    Ok(data)
}

fn stream(section: &str, track: &Track, encoding: &str) -> Result<Stream> {
    let msid = unique(section, "a=msid:")?;
    let (stream, id) = msid.split_once(' ').ok_or(BAD)?;
    if stream.split('|').next() != Some(&track.participant) || id != track.sid {
        return Err("LiveKit stream does not match participant");
    }
    let line = section
        .lines()
        .filter_map(|l| l.strip_prefix("a=rtpmap:"))
        .find_map(|s| {
            let (n, codec) = s.split_once(' ')?;
            codec.eq_ignore_ascii_case(encoding).then_some(n)
        })
        .ok_or("no supported codec in LiveKit offer")?;
    let pt = line.parse::<u8>().map_err(|_| BAD)?;
    if !(96..=127).contains(&pt)
        || !section
            .lines()
            .next()
            .unwrap_or("")
            .split_ascii_whitespace()
            .skip(3)
            .any(|v| v == line)
        || !section.lines().any(|l| l == "a=rtcp-mux")
    {
        return Err(BAD);
    }
    let ssrc = section
        .lines()
        .find_map(|l| {
            l.strip_prefix("a=ssrc:")
                .and_then(|v| v.split_once(' '))
                .and_then(|(n, _)| n.parse::<u32>().ok())
        })
        .filter(|&v| v != 0)
        .ok_or(BAD)?;
    Ok(Stream { pt, ssrc })
}
impl<'a> Offer<'a> {
    pub fn parse(s: &'a str, track: Option<&Track>, sound: Option<&Track>) -> Result<Self> {
        if s.len() > 65536
            || !s.starts_with("v=0\r\n")
            || !s.lines().any(|l| l == "a=ice-lite")
            || !matches!(unique(s, "a=setup:")?, "actpass" | "passive")
        {
            return Err(BAD);
        }
        let remote = Remote {
            user: credential(s, "a=ice-ufrag:", 4)?.into(),
            password: credential(s, "a=ice-pwd:", 22)?.into(),
            pin: fingerprint(s)?,
        };
        let mut media: Vec<Section> = Vec::new();
        let mut video = None;
        let mut audio = None;
        let mut bundle = unique(s, "a=group:BUNDLE ")?.split_ascii_whitespace();
        for section in s.split("\r\nm=").skip(1) {
            let mid = unique(section, "a=mid:")?;
            if mid.len() > 8
                || !mid.bytes().all(|b| b.is_ascii_digit())
                || media.iter().any(|m| m.mid == mid)
                || media.len() >= 8
                || bundle.next() != Some(mid)
            {
                return Err(BAD);
            }
            let mut parts = section.split_ascii_whitespace();
            let kind = parts.next().ok_or(BAD)?;
            if parts.next() == Some("0") {
                return Err(BAD);
            }
            let proto = parts.next().ok_or(BAD)?;
            let pt = match (kind, proto) {
                ("application", "UDP/DTLS/SCTP")
                    if media.is_empty() && parts.next() == Some("webrtc-datachannel") =>
                {
                    None
                }
                ("video", "UDP/TLS/RTP/SAVPF") if video.is_none() => {
                    let selected = stream(
                        section,
                        track.ok_or("unsolicited LiveKit video")?,
                        "VP8/90000",
                    )?;
                    video = Some(selected);
                    Some(selected.pt)
                }
                ("audio", "UDP/TLS/RTP/SAVPF") if audio.is_none() => {
                    let selected = stream(
                        section,
                        sound.ok_or("unsolicited LiveKit audio")?,
                        "opus/48000/2",
                    )?;
                    audio = Some(selected);
                    Some(selected.pt)
                }
                _ => return Err(BAD),
            };
            media.push(Section { kind, mid, pt });
        }
        if media.is_empty()
            || bundle.next().is_some()
            || video.zip(audio).is_some_and(|(v, a)| v.ssrc == a.ssrc)
        {
            return Err(BAD);
        }
        Ok(Self {
            remote,
            media,
            video,
            audio,
        })
    }
}
impl Local {
    pub fn new(addr: (u32, u16), random: fn(&mut [u8])) -> Self {
        let mut entropy = [0; 48];
        random(&mut entropy);
        let out = Self {
            addr,
            user: Base64Unpadded::encode_string(&entropy[..6]),
            password: Base64Unpadded::encode_string(&entropy[6..30]),
            session: u64::from_be_bytes(entropy[30..38].try_into().unwrap()) >> 1,
            version: 0,
            tie: entropy[38..46].try_into().unwrap(),
        };
        entropy.fill(0);
        core::hint::black_box(&entropy);
        out
    }
    pub fn answer(&mut self, offer: &Offer<'_>, fingerprint: &[u8; 32]) -> String {
        self.version += 1;
        let mut s = format!(
            "v=0\r\no=- {} {} IN IP4 0.0.0.0\r\ns=-\r\nt=0 0\r\na=group:BUNDLE",
            self.session, self.version
        );
        for m in &offer.media {
            let _ = write!(s, " {}", m.mid);
        }
        s.push_str("\r\na=msid-semantic: WMS *\r\n");
        for m in &offer.media {
            if let Some(pt) = m.pt {
                let _ = write!(s, "m={} 9 UDP/TLS/RTP/SAVPF {pt}\r\n", m.kind);
            } else {
                s.push_str("m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n");
            }
            let _=write!(s,"c=IN IP4 0.0.0.0\r\na=mid:{}\r\na=ice-ufrag:{}\r\na=ice-pwd:{}\r\na=fingerprint:sha-256 ",m.mid,self.user,self.password);
            for (i, b) in fingerprint.iter().enumerate() {
                if i != 0 {
                    s.push(':');
                }
                let _ = write!(s, "{b:02X}");
            }
            s.push_str("\r\na=setup:active\r\n");
            let _ = write!(
                s,
                "a=candidate:1 1 udp 2130706431 {} {} typ host\r\na=end-of-candidates\r\n",
                Ipv4Addr::from(self.addr.0),
                self.addr.1
            );
            if let Some(pt) = m.pt {
                if m.kind == "audio" {
                    let _=write!(s,"a=recvonly\r\na=rtcp-mux\r\na=rtpmap:{pt} opus/48000/2\r\na=fmtp:{pt} minptime=10;useinbandfec=1\r\n");
                } else {
                    let _=write!(s,"a=recvonly\r\na=rtcp-mux\r\na=rtpmap:{pt} VP8/90000\r\na=rtcp-fb:{pt} nack pli\r\n");
                }
            } else {
                s.push_str("a=sctp-port:5000\r\na=max-message-size:65535\r\n");
            }
        }
        s
    }
}

impl Local {
    pub(crate) fn publish(&mut self, pin: &[u8; 32], ssrc: u32, voice: Option<u32>) -> String {
        self.version += 1;
        let mut fingerprint = String::new();
        for (i, b) in pin.iter().enumerate() {
            if i != 0 {
                fingerprint.push(':');
            }
            let _ = write!(fingerprint, "{b:02X}");
        }
        let mut sdp = format!(
            concat!(
                "v=0\r\no=- {} {} IN IP4 0.0.0.0\r\ns=-\r\nt=0 0\r\n",
                "a=group:BUNDLE 0{}\r\na=msid-semantic: WMS *\r\n",
                "m=video 9 UDP/TLS/RTP/SAVPF 96\r\nc=IN IP4 0.0.0.0\r\na=mid:0\r\n",
                "a=ice-ufrag:{}\r\na=ice-pwd:{}\r\na=fingerprint:sha-256 {}\r\n",
                "a=setup:actpass\r\na=sendonly\r\na=rtcp-mux\r\na=rtpmap:96 VP8/90000\r\n",
                "a=rtcp-fb:96 nack pli\r\na=msid:snout snout-video\r\n",
                "a=ssrc:{} cname:snout\r\na=ssrc:{} msid:snout snout-video\r\n",
                "a=candidate:1 1 udp 2130706431 {} {} typ host\r\na=end-of-candidates\r\n"
            ),
            self.session,
            self.version,
            if voice.is_some() { " 1" } else { "" },
            self.user,
            self.password,
            fingerprint,
            ssrc,
            ssrc,
            Ipv4Addr::from(self.addr.0),
            self.addr.1
        );
        if let Some(ssrc) = voice {
            let _ = write!(
                sdp,
                concat!(
                    "m=audio 9 UDP/TLS/RTP/SAVPF 111\r\nc=IN IP4 0.0.0.0\r\na=mid:1\r\n",
                    "a=ice-ufrag:{}\r\na=ice-pwd:{}\r\na=fingerprint:sha-256 {}\r\n",
                    "a=setup:actpass\r\na=sendonly\r\na=rtcp-mux\r\na=rtpmap:111 opus/48000/2\r\n",
                    "a=fmtp:111 minptime=10;useinbandfec=1\r\na=msid:snout snout-voice\r\n",
                    "a=ssrc:{} cname:snout\r\na=ssrc:{} msid:snout snout-voice\r\n"
                ),
                self.user, self.password, fingerprint, ssrc, ssrc
            );
        }
        sdp
    }
}
impl Remote {
    pub(crate) fn subscriber(s: &str, voice: bool) -> Result<Self> {
        if !s.starts_with("v=0\r\n")
            || unique(s, "a=setup:")? != "passive"
            || unique(s, "a=group:BUNDLE ")? != if voice { "0 1" } else { "0" }
        {
            return Err(BAD);
        }
        let mut parts = s.split("\r\nm=").skip(1);
        let expected = [
            (
                "0",
                "video 9 UDP/TLS/RTP/SAVPF 96",
                "a=rtpmap:96 ",
                "VP8/90000",
            ),
            (
                "1",
                "audio 9 UDP/TLS/RTP/SAVPF 111",
                "a=rtpmap:111 ",
                "opus/48000/2",
            ),
        ];
        for &(mid, kind, map, codec) in &expected[..1 + usize::from(voice)] {
            let part = parts.next().ok_or(BAD)?;
            if part.lines().next() != Some(kind)
                || unique(part, "a=mid:")? != mid
                || !unique(part, map)?.eq_ignore_ascii_case(codec)
                || !part.lines().any(|l| l == "a=rtcp-mux")
                || !part.lines().any(|l| l == "a=recvonly")
            {
                return Err("unsupported LiveKit publisher answer");
            }
        }
        if parts.next().is_some() {
            return Err(BAD);
        }
        Ok(Self {
            user: credential(s, "a=ice-ufrag:", 4)?.into(),
            password: credential(s, "a=ice-pwd:", 22)?.into(),
            pin: fingerprint(s)?,
        })
    }
}
