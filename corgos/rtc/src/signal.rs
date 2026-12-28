//! LiveKit protocol 13, subscriber peer connection. Only parse fields used for
//! authorization or media. Limit repeated fields and reject ambiguous oneofs.
use super::Result;
use alloc::{string::String, vec::Vec};

const INVALID: &str = "invalid LiveKit signal";
const DENIED: &str = "LiveKit subscription revoked";

#[derive(Default)]
pub(crate) struct Message(Vec<u8>);
impl Message {
    fn var(&mut self, mut n: u64) {
        while n >= 128 {
            self.0.push(n as u8 | 128);
            n >>= 7;
        }
        self.0.push(n as u8);
    }
    fn bytes(&mut self, id: u32, data: &[u8]) {
        self.var(u64::from(id) * 8 + 2);
        self.var(data.len() as u64);
        self.0.extend_from_slice(data);
    }
    fn number(&mut self, id: u32, n: u64) {
        self.var(u64::from(id) * 8);
        self.var(n);
    }
    fn envelope(self, id: u32) -> Vec<u8> {
        let mut outer = Message::default();
        outer.bytes(id, &self.0);
        outer.0
    }
}

fn take<'a>(input: &mut &'a [u8], size: usize) -> Result<&'a [u8]> {
    let (a, b) = input.split_at_checked(size).ok_or(INVALID)?;
    *input = b;
    Ok(a)
}
fn var(input: &mut &[u8]) -> Result<u64> {
    let mut n = 0;
    for shift in (0..=63).step_by(7) {
        let x = take(input, 1)?[0];
        if shift == 63 && x > 1 {
            return Err(INVALID);
        }
        n |= u64::from(x & 127) << shift;
        if x & 128 == 0 {
            return Ok(n);
        }
    }
    Err(INVALID)
}

#[derive(Clone, Copy)]
enum Value<'a> {
    Bytes(&'a [u8]),
    Number(u64),
    Fixed,
}
struct Fields<'a>(Vec<(u32, Value<'a>)>);
impl<'a> Fields<'a> {
    fn parse(mut data: &'a [u8]) -> Result<Self> {
        let mut out = Vec::new();
        while !data.is_empty() {
            let key = var(&mut data)?;
            if !(8..=u32::MAX as u64).contains(&key) || out.len() >= 512 {
                return Err(INVALID);
            }
            let value = match key & 7 {
                0 => Value::Number(var(&mut data)?),
                2 => {
                    let n = usize::try_from(var(&mut data)?).map_err(|_| INVALID)?;
                    Value::Bytes(take(&mut data, n)?)
                }
                1 | 5 => {
                    take(&mut data, if key & 7 == 1 { 8 } else { 4 })?;
                    Value::Fixed
                }
                _ => return Err(INVALID),
            };
            out.push(((key >> 3) as u32, value));
        }
        Ok(Self(out))
    }
    fn value(&self, id: u32) -> Result<Option<Value<'a>>> {
        let mut it = self.0.iter().filter(|(k, _)| *k == id);
        let value = it.next().map(|(_, v)| *v);
        if it.next().is_some() {
            return Err(INVALID);
        }
        Ok(value)
    }
    fn number(&self, id: u32) -> Result<u64> {
        match self.value(id)? {
            Some(Value::Number(n)) => Ok(n),
            None => Ok(0),
            _ => Err(INVALID),
        }
    }
    fn bytes(&self, id: u32) -> Result<&'a [u8]> {
        match self.value(id)? {
            Some(Value::Bytes(v)) => Ok(v),
            None => Ok(&[]),
            _ => Err(INVALID),
        }
    }
    fn text(&self, id: u32) -> Result<&'a str> {
        core::str::from_utf8(self.bytes(id)?).map_err(|_| INVALID)
    }
    fn required(&self, id: u32) -> Result<&'a str> {
        let s = self.text(id)?;
        if s.is_empty() || s.len() > 512 || !s.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(INVALID);
        }
        Ok(s)
    }
    fn children(&self, id: u32) -> impl Iterator<Item = Result<Fields<'a>>> + '_ {
        self.0
            .iter()
            .filter(move |(k, _)| *k == id)
            .map(|(_, v)| match v {
                Value::Bytes(v) => Fields::parse(v),
                _ => Err(INVALID),
            })
    }
}

pub enum Action<'a> {
    Offer(&'a str, u64),
    Published(&'a str, bool),
    Answer(&'a str, u64),
    PublishCandidate(String),
    Candidate(String),
    Send(Vec<u8>),
    None,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Track {
    pub identity: String,
    pub participant: String,
    pub sid: String,
}
#[derive(Default)]
pub struct Signal {
    pub track: Option<Track>,
    pub audio: Option<Track>,
    // Keep the original publication IDs across a mute. Neither a different
    // device nor a replacement track can inherit a negotiated SSRC.
    pub(crate) video_paused: bool,
    pub(crate) audio_paused: bool,
    pub joined: bool,
    pub can_publish: bool,
    pub can_speak: bool,
    pub(crate) protected: bool,
    pub unrecognized: bool,
    ping_at: u64,
    interval: u64,
    timeout: u64,
    last_pong: u64,
    local_sid: String,
    version: u64,
}

fn publication(peer: &Fields<'_>, audio: bool, protected: bool) -> Result<Option<Track>> {
    for track in peer.children(4) {
        let t = track?;
        if t.number(2)? != u64::from(!audio)
            || t.number(9)? != if audio { 2 } else { 1 }
            || t.number(4)? != 0
        {
            continue;
        }
        if protected {
            if t.number(16)? != 1 {
                return Err("expected protected LiveKit media");
            }
        } else if t.number(16)? != 0 {
            return Err("encrypted track needs verified Matrix media keys");
        }
        let mime = t.text(11)?;
        let supported = if audio {
            mime.eq_ignore_ascii_case("audio/opus") || mime.eq_ignore_ascii_case("audio/red")
        } else {
            mime.eq_ignore_ascii_case("video/vp8")
        };
        if !supported {
            continue;
        }
        return Ok(Some(Track {
            identity: peer.required(2)?.into(),
            participant: peer.required(1)?.into(),
            sid: t.required(1)?.into(),
        }));
    }
    Ok(None)
}

// LiveKit can restrict a publisher to a subset of track sources. Handle
// both protobuf encodings for a repeated enum, including split packed fields.
fn permissions(peer: &Fields<'_>) -> Result<(bool, bool)> {
    let grant = Fields::parse(peer.bytes(11)?)?;
    if grant.number(2)? != 1 {
        return Ok((false, false));
    }
    let mut any = false;
    let mut video = false;
    let mut audio = false;
    let mut source = |id| {
        any = true;
        video |= id == 1;
        audio |= id == 2;
    };
    for (kind, value) in grant.0 {
        if kind == 9 {
            match value {
                Value::Number(n) => source(n),
                Value::Bytes(mut bytes) if bytes.len() <= 32 => {
                    while !bytes.is_empty() {
                        source(var(&mut bytes)?);
                    }
                }
                _ => return Err(INVALID),
            }
        }
    }
    Ok((!any || video, !any || audio))
}

impl Signal {
    pub(crate) fn selected(&self) -> Option<&Track> {
        self.track.as_ref().or(self.audio.as_ref())
    }
    fn require_track(&self) -> Result<()> {
        if (self.track.is_none() || self.video_paused)
            && (self.audio.is_none() || self.audio_paused)
        {
            return Err(DENIED);
        }
        Ok(())
    }

    fn participants<'a>(
        &mut self,
        peers: impl Iterator<Item = Result<Fields<'a>>>,
        expected: &str,
        allowed: &[String],
    ) -> Result<Action<'static>> {
        let mut sub = Message::default();
        for p in peers {
            let peer = p?;
            let (identity, sid) = (peer.required(2)?, peer.required(1)?);
            let gone = peer.number(3)? == 3;
            if identity == expected || sid == self.local_sid {
                (self.can_publish, self.can_speak) = permissions(&peer)?;
                if gone || identity != expected || sid != self.local_sid {
                    return Err("LiveKit session changed");
                }
                continue;
            }
            if self.protected && !gone && !allowed.iter().any(|p| p == identity) {
                return Err("protected call has an unexpected participant");
            }
            if let Some(current) = self.selected() {
                if current.participant != sid && current.identity != identity {
                    continue;
                }
                if current.participant != sid || current.identity != identity {
                    return Err("LiveKit participant changed");
                }
                if peer.number(10)? < self.version {
                    continue;
                }
                if gone || !allowed.contains(&current.identity) {
                    return Err("LiveKit participant left");
                }
            } else if gone {
                continue;
            } else if !allowed.iter().any(|s| s == identity) {
                self.unrecognized = true;
                continue;
            }
            for (audio, pinned, paused) in [
                (false, &mut self.track, &mut self.video_paused),
                (true, &mut self.audio, &mut self.audio_paused),
            ] {
                let incoming = publication(&peer, audio, self.protected)?;
                *paused = incoming.is_none();
                if let Some(t) = incoming {
                    if let Some(old) = pinned {
                        if *old != t {
                            return Err("LiveKit publication changed");
                        }
                    } else {
                        sub.bytes(1, t.sid.as_bytes());
                        *pinned = Some(t);
                    }
                }
            }
            if self.selected().is_some() {
                self.require_track()?;
                if self.track.is_some() && self.track == self.audio {
                    return Err(INVALID);
                }
                self.version = peer.number(10)?;
            }
        }
        if sub.0.is_empty() {
            return Ok(Action::None);
        }
        sub.number(2, 1);
        Ok(Action::Send(sub.envelope(6)))
    }

    pub fn receive<'a>(
        &mut self,
        data: &'a [u8],
        ms: u64,
        expected: &str,
        allowed: &[String],
    ) -> Result<Action<'a>> {
        let outer = Fields::parse(data)?;
        let [(kind, _)] = outer.0.as_slice() else {
            return Err(INVALID);
        };
        if (*kind == 1) == self.joined {
            return Err(INVALID);
        }
        let fields = || Fields::parse(outer.bytes(*kind)?);
        match *kind {
            1 => {
                let join = fields()?;
                let me = Fields::parse(join.bytes(2)?)?;
                if me.required(2)? != expected
                    || me.number(3)? == 3
                    || join.number(6)? != 1
                    || !join.bytes(7)?.is_empty()
                {
                    return Err("unexpected LiveKit identity or server");
                }
                self.local_sid = me.required(1)?.into();
                (self.can_publish, self.can_speak) = permissions(&me)?;
                self.joined = true;
                self.interval = join.number(11)?.clamp(1, 5) * 1000;
                self.timeout = join.number(10)?.clamp(10, 30) * 1000;
                self.last_pong = ms;
                self.ping_at = ms + self.interval;
                self.participants(join.children(3), expected, allowed)
            }
            2 => {
                let answer = fields()?;
                let sdp = answer.text(2)?;
                if sdp.len() > 65536 || answer.text(1)? != "answer" {
                    return Err(INVALID);
                }
                Ok(Action::Answer(sdp, answer.number(3)?))
            }
            6 => {
                let published = fields()?;
                let t = Fields::parse(published.bytes(2)?)?;
                let voice = match published.required(1)? {
                    CHART => false,
                    VOICE => true,
                    _ => return Err("unknown publication id"),
                };
                if t.number(2)? != u64::from(!voice)
                    || t.number(9)? != if voice { 2 } else { 1 }
                    || t.number(16)? != u64::from(self.protected)
                {
                    return Err("unexpected LiveKit publication");
                }
                Ok(Action::Published(t.required(1)?, voice))
            }
            3 => {
                let offer = fields()?;
                let text = offer.text(2)?;
                if text.len() > 65536 || offer.text(1)? != "offer" {
                    return Err(INVALID);
                }
                Ok(Action::Offer(text, offer.number(3)?))
            }
            4 => {
                let msg = fields()?;
                if msg.number(2)? > 1 {
                    return Ok(Action::None);
                }
                let b = msg.bytes(1)?;
                if b.len() > 2048 {
                    return Err(INVALID);
                }
                let v: serde_json::Value = serde_json::from_slice(b).map_err(|_| INVALID)?;
                let Some(s) = v.get("candidate").and_then(|s| s.as_str()) else {
                    return Err(INVALID);
                };
                Ok(if msg.number(2)? == 1 {
                    Action::Candidate(s.into())
                } else {
                    Action::PublishCandidate(s.into())
                })
            }
            5 => self.participants(fields()?.children(1), expected, allowed),
            8 | 19 | 24 => Err("LiveKit session ended"),
            9 | 15 | 17 | 21 => {
                let f = fields()?;
                let track = f.text(if *kind == 15 { 2 } else { 1 })?;
                let revoked = match *kind {
                    15 => f.number(3)? != 1,
                    17 => true,
                    _ => f.number(2)? != 0,
                };
                let audio = self.audio.as_ref().is_some_and(|t| t.sid == track);
                let video = self.track.as_ref().is_some_and(|t| t.sid == track);
                if revoked && (audio || video) {
                    if *kind != 9 {
                        return Err(DENIED);
                    }
                    self.audio_paused |= audio;
                    self.video_paused |= video;
                    self.require_track()?;
                }
                Ok(Action::None)
            }
            18 | 20 => {
                self.last_pong = ms;
                Ok(Action::None)
            }
            // No reconnect using a refresh token. A rejoin needs fresh Matrix
            // state and a new scoped grant. Never persist a replacement token.
            _ => Ok(Action::None),
        }
    }
    pub fn heartbeat(&mut self, ms: u64) -> Result<Option<Vec<u8>>> {
        if !self.joined {
            return Ok(None);
        }
        if ms.saturating_sub(self.last_pong) > self.timeout {
            return Err("LiveKit heartbeat expired");
        }
        if ms < self.ping_at {
            return Ok(None);
        }
        self.ping_at = ms + self.interval;
        let mut m = Message::default();
        m.number(1, ms);
        Ok(Some(m.envelope(16)))
    }
}

const VOICE: &str = "snout-voice";
const CHART: &str = "snout-video";
pub(crate) fn add_voice(protected: bool) -> Vec<u8> {
    let mut m = Message::default();
    m.bytes(1, VOICE.as_bytes());
    m.bytes(2, b"Snout voice");
    m.number(6, 1); // No audio until a fresh microphone grant.
    m.number(8, 2);
    m.number(13, 1);
    if protected {
        m.number(14, 1);
    }
    m.envelope(4)
}
pub(crate) fn add_chart(protected: bool, muted: bool) -> Vec<u8> {
    let mut m = Message::default();
    m.bytes(1, CHART.as_bytes());
    m.bytes(2, b"Snout video");
    if muted {
        m.number(6, 1);
    }
    m.number(3, 1);
    m.number(4, 320);
    m.number(5, 240);
    m.number(8, 1);
    if protected {
        m.number(14, 1);
    }
    m.envelope(4)
}
pub(crate) fn mute(sid: &str, paused: bool) -> Vec<u8> {
    let mut m = Message::default();
    m.bytes(1, sid.as_bytes());
    m.number(2, u64::from(paused));
    m.envelope(5)
}
pub(crate) fn offer(sdp: &str) -> Vec<u8> {
    let mut m = Message::default();
    m.bytes(1, b"offer");
    m.bytes(2, sdp.as_bytes());
    m.number(3, 1);
    m.envelope(1)
}
pub fn answer(sdp: &str, id: u64) -> Vec<u8> {
    let mut msg = Message::default();
    msg.bytes(1, b"answer");
    msg.bytes(2, sdp.as_bytes());
    msg.number(3, id);
    msg.envelope(2)
}
pub fn leave() -> Vec<u8> {
    Message::default().envelope(8)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn restrict_publication_by_source() {
        let test = |bytes: &[u8]| {
            permissions(&Fields::parse(&Message(bytes.to_vec()).envelope(11)).unwrap())
        };
        assert_eq!(test(&[]), Ok((false, false)));
        assert_eq!(test(&[16, 1]), Ok((true, true)));
        assert_eq!(test(&[16, 1, 74, 1, 1]), Ok((true, false)));
        assert_eq!(test(&[16, 1, 72, 2]), Ok((false, true)));
        assert_eq!(test(&[16, 1, 74, 1, 3]), Ok((false, false)));
        assert!(test(&[16, 1, 74, 1, 128]).is_err());
    }
    fn join(identity: &str, encryption: u64) -> Vec<u8> {
        let mut t = Message::default();
        t.bytes(1, b"TR_1");
        t.number(2, 1);
        t.number(9, 1);
        t.bytes(11, b"video/VP8");
        t.number(16, encryption);
        let mut p = Message::default();
        p.bytes(1, b"PA_1");
        p.bytes(2, identity.as_bytes());
        p.bytes(4, &t.0);
        let mut me = Message::default();
        me.bytes(1, b"PA_2");
        me.bytes(2, b"local");
        let mut join = Message::default();
        join.bytes(2, &me.0);
        join.bytes(3, &p.0);
        join.number(6, 1);
        join.envelope(1)
    }
    #[test]
    fn allow_only_a_matched_publisher() {
        let mut s = Signal::default();
        let peers = ["known".into()];
        assert!(matches!(
            s.receive(&join("known", 0), 0, "local", &peers),
            Ok(Action::Send(_))
        ));
        assert!(s.receive(&join("known", 0), 0, "local", &peers).is_err());
        assert!(Signal::default()
            .receive(&join("known", 1), 0, "local", &peers)
            .is_err());
        assert!(Signal::default()
            .receive(&join("known", 0), 0, "other", &peers)
            .is_err());
        let mut s = Signal::default();
        assert!(matches!(
            s.receive(&join("unknown", 0), 0, "local", &peers),
            Ok(Action::None)
        ));
        assert!(s.track.is_none() && s.unrecognized);
    }
    #[test]
    fn protected_room_requires_the_verified_participant_and_gcm() {
        let expected = ["known".into()];
        for (name, mode, valid) in [
            ("known", 1, true),
            ("known", 0, false),
            ("known", 2, false),
            ("unknown", 1, false),
        ] {
            let mut s = Signal {
                protected: true,
                ..Default::default()
            };
            let result = s
                .receive(&join(name, mode), 0, "local", &expected)
                .map(|a| matches!(a, Action::Send(_)));
            assert_eq!(result == Ok(true), valid);
            assert_eq!(s.track.is_some(), valid);
        }
    }

    fn peer(
        participant: &str,
        identity: &str,
        version: u64,
        audio: Option<&str>,
        video: Option<bool>,
    ) -> Vec<u8> {
        let mut p = Message::default();
        p.bytes(1, participant.as_bytes());
        p.bytes(2, identity.as_bytes());
        p.number(10, version);
        if let Some(sid) = audio {
            let mut t = Message::default();
            t.bytes(1, sid.as_bytes());
            t.number(9, 2);
            t.bytes(11, b"audio/opus");
            p.bytes(4, &t.0);
        }
        if let Some(muted) = video {
            let mut t = Message::default();
            t.bytes(1, b"camera");
            t.number(2, 1);
            t.number(9, 1);
            t.number(4, u64::from(muted));
            t.bytes(11, b"video/VP8");
            p.bytes(4, &t.0);
        }
        p.0
    }

    fn update(s: &mut Signal, peers: &[Vec<u8>]) -> Result<Option<Vec<u8>>> {
        let mut msg = Message::default();
        for p in peers {
            msg.bytes(1, p);
        }
        let allowed = ["known".into(), "other".into()];
        Ok(match s.receive(&msg.envelope(5), 1, "local", &allowed)? {
            Action::Send(m) => Some(m),
            Action::None => None,
            _ => panic!(),
        })
    }

    #[test]
    fn audio_first_pins_one_participant_and_keeps_voice_during_camera_mute() {
        let mut s = Signal {
            joined: true,
            ..Default::default()
        };
        let voice = |v, camera| peer("PA_1", "known", v, Some("voice"), camera);
        let other = peer("PA_2", "other", 2, None, Some(false));
        let msg = update(&mut s, &[voice(1, None), other]).unwrap().unwrap();
        let sub = Fields::parse(Fields::parse(&msg).unwrap().bytes(6).unwrap()).unwrap();
        assert_eq!(sub.required(1).unwrap(), "voice");
        assert_eq!(sub.number(2).unwrap(), 1);
        assert_eq!(s.selected().unwrap().identity, "known");
        assert!(s.track.is_none() && !s.audio_paused);
        let msg = update(&mut s, &[voice(2, Some(false))]).unwrap().unwrap();
        let sub = Fields::parse(Fields::parse(&msg).unwrap().bytes(6).unwrap()).unwrap();
        assert_eq!(sub.required(1).unwrap(), "camera");
        assert!(update(&mut s, &[voice(3, Some(true))]).unwrap().is_none());
        assert!(s.video_paused && !s.audio_paused);
        assert!(update(&mut s, &[voice(2, Some(false))]).unwrap().is_none());
        assert!(s.video_paused);
        assert!(update(&mut s, &[voice(4, Some(false))]).unwrap().is_none());
        assert!(!s.video_paused && !s.audio_paused);
        assert_eq!(
            update(&mut s, &[peer("PA_1", "known", 5, None, None)]),
            Err(DENIED)
        );
    }

    #[test]
    fn audio_only_rejects_rebinding_downgrade_and_revocation() {
        let p = peer("PA_1", "known", 1, Some("voice"), None);
        let init = || Signal {
            joined: true,
            ..Default::default()
        };
        let mut encrypted = Signal {
            protected: true,
            ..init()
        };
        assert!(update(&mut encrypted, core::slice::from_ref(&p)).is_err());
        assert!(encrypted.selected().is_none());
        for replacement in [
            peer("PA_1", "other", 2, Some("voice"), None),
            peer("PA_2", "known", 2, Some("voice"), None),
            peer("PA_1", "known", 2, Some("replacement"), None),
        ] {
            let mut s = init();
            update(&mut s, core::slice::from_ref(&p)).unwrap();
            assert!(update(&mut s, &[replacement]).is_err());
        }
        let mut s = init();
        update(&mut s, &[p]).unwrap();
        let mut revoke = Message::default();
        revoke.bytes(2, b"voice");
        assert!(matches!(
            s.receive(&revoke.envelope(15), 10, "local", &[]),
            Err(DENIED)
        ));
    }

    #[test]
    fn reject_truncation_and_ambiguous_fields() {
        let full = join("known", 0);
        for n in 0..full.len() {
            assert!(Signal::default()
                .receive(&full[..n], 0, "local", &[])
                .is_err());
        }
        assert!(Fields::parse(&[255; 16]).is_err());
        assert!(Fields::parse(&[8, 1, 8, 2]).unwrap().number(1).is_err());
    }
}
