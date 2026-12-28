//! One bounded, in-memory MatrixRTC sync stream. Timeouts are on the local
//! monotonic clock. A long download cannot extend a peer's publishing lease.
use super::*;
use alloc::{collections::BTreeSet, vec::Vec};

type Result<T> = core::result::Result<T, &'static str>;

#[derive(Clone, Copy)]
pub struct Time {
    pub request: u64,
    pub now: u64,
    /// Unix milliseconds at receipt. Zero for an offline recording.
    pub wall: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Member {
    pub sender: String,
    pub id: String,
    pub event_id: String,
    pub expires: u64,
    pub created: u64,
    pub url: Option<String>,
    pub server: Option<String>,
    pub device: Option<String>,
    pub signal: Option<String>,
    pub generation: Option<u64>,
    oldest: bool,
}

#[derive(Clone)]
struct Winner {
    rank: u64,
    event: String,
    member: Option<Member>,
}

#[derive(Clone, Default)]
pub struct Room {
    pub room: String,
    pub cursor: String,
    pub signals: calls::Signals,
    users: BTreeMap<String, bool>,
    state: BTreeMap<String, Member>,
    sticky: BTreeMap<(String, String), Winner>,
    removed: BTreeSet<String>,
    slot: Option<(String, bool)>,
    created: bool,
}

impl Room {
    pub fn new(room: &str) -> Self {
        Self {
            room: room.into(),
            ..Self::default()
        }
    }
    pub(super) fn removed(&self, id: &str) -> bool {
        self.removed.contains(id)
    }
    pub fn partner(&self, uid: &str) -> Result<&str> {
        let mut other = self
            .users
            .iter()
            .filter(|(id, joined)| id.as_str() != uid && **joined);
        match (self.joined(uid), other.next(), other.next()) {
            (true, Some((user, _)), None) => Ok(user),
            _ => Err("start requires exactly two joined users"),
        }
    }
    pub fn open(&self) -> bool {
        self.slot.as_ref().is_some_and(|s| s.1)
    }
    pub fn joined(&self, uid: &str) -> bool {
        self.users.get(uid) == Some(&true)
    }

    /// Return only active room members. For Element's oldest-member policy
    /// the elected service is recomputed after each leave or expiration.
    pub fn members(&self, now: u64) -> Vec<Member> {
        let eligible = |m: &&Member| {
            m.expires > now && self.joined(&m.sender) && !self.removed.contains(&m.event_id)
        };
        let mut out: Vec<_> = self.state.values().filter(eligible).cloned().collect();
        let oldest = out
            .iter()
            .min_by_key(|m| (m.created, &m.event_id))
            .map(|m| (m.url.clone(), m.signal.clone()))
            .unwrap_or_default();
        for m in &mut out {
            if m.oldest {
                m.url.clone_from(&oldest.0);
                m.signal.clone_from(&oldest.1);
            }
        }
        if self.open() {
            out.extend(
                self.sticky
                    .values()
                    .filter_map(|entry| entry.member.as_ref())
                    .filter(eligible)
                    .cloned(),
            );
        }
        out
    }

    /// Commit the cursor and its complete batch together. This client has
    /// no to-device store, so it cannot acknowledge another device's events.
    pub fn apply(&mut self, doc: &Value, time: Time, live: bool) -> Result<()> {
        if live && !events(doc, "to_device")?.is_empty() {
            return Err("dedicated device required, pending to-device events");
        }
        let cursor = doc["next_batch"]
            .as_str()
            .filter(|s| !s.is_empty() && s.len() <= 1024 && s.bytes().all(|b| b.is_ascii_graphic()))
            .ok_or(INCOMPLETE)?;
        if doc["rooms"]["leave"].get(&self.room).is_some() {
            return Err("left the Matrix room");
        }
        let mut next = self.clone();
        let initial = self.cursor.is_empty();
        if let Some(joined) = doc["rooms"]["join"].get(&self.room) {
            if !joined.is_object()
                || joined.get("state").is_some()
                || (initial
                    && (joined.get("state_after").is_none() || joined.get("timeline").is_none()))
            {
                return Err(INCOMPLETE);
            }
            if live && !initial && joined["timeline"]["limited"] == true {
                return Err("Matrix sync gap");
            }
            next.state_after(events(joined, "state_after")?, time)?;
            next.timeline(joined, time)?;
        } else if initial {
            return Err("room missing from joined rooms");
        }
        if !next.created || !next.users.values().any(|v| *v) {
            return Err(INCOMPLETE);
        }
        if next.state.len() + next.users.len() > 1024
            || next.sticky.len() + next.removed.len() > 512
        {
            return Err(LIMIT);
        }
        next.cursor = cursor.into();
        *self = next;
        Ok(())
    }

    fn state_after(&mut self, rows: &[Value], time: Time) -> Result<()> {
        if rows.len() > 1024 {
            return Err(LIMIT);
        }
        let mut seen = BTreeSet::new();
        for e in rows {
            check_room(e, &self.room)?;
            let key = e["state_key"]
                .as_str()
                .filter(|k| k.len() <= 768)
                .ok_or(INCOMPLETE)?;
            let t = e["type"].as_str().ok_or(INCOMPLETE)?;
            if !seen.insert((t, key)) {
                return Err(INCOMPLETE);
            }
            let c = &e["content"];
            match t {
                "m.room.encryption" | "m.room.encrypted" => return Err(ENCRYPTED),
                "m.room.create" if key.is_empty() && c.is_object() => self.created = true,
                "m.room.create" => return Err(INCOMPLETE),
                "m.room.member" => {
                    let sender = user(&e["state_key"]).ok_or(INCOMPLETE)?;
                    let active = c["membership"] == "join" && !redacted(e);
                    self.users.insert(sender.into(), active);
                    if !active {
                        self.state.retain(|_, m| m.sender != sender);
                        self.sticky.retain(|(s, _), _| s != sender);
                    }
                }
                SLOT_EVENT | SLOT_MSC if key == SLOT => {
                    if self.slot.as_ref().is_some_and(|s| s.0 != t) {
                        return Err(INCOMPLETE);
                    }
                    if c.get("encryption").is_some() {
                        return Err(ENCRYPTED);
                    }
                    let open = c["status"] == "open"
                        && c["application"]["type"] == "m.call"
                        && !redacted(e);
                    self.slot = Some((t.into(), open));
                    if !open {
                        self.sticky.clear()
                    }
                }
                LEGACY => {
                    self.state.remove(key);
                    if let Some(m) = element(e, &self.room, time)? {
                        self.state.insert(key.into(), m);
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn timeline(&mut self, joined: &Value, time: Time) -> Result<()> {
        let tl = events(joined, "timeline")?;
        let sticky = events(joined, "sticky")?;
        let msc = events(joined, "msc4354_sticky")?;
        if tl.len() + sticky.len() + msc.len() > 512 {
            return Err(LIMIT);
        }
        let mut seen = BTreeMap::new();
        for e in tl.iter().chain(sticky).chain(msc) {
            check_room(e, &self.room)?;
            self.signals.record(e, time)?;
            match e["type"].as_str().ok_or(INVALID)? {
                "m.room.encrypted" | "m.room.encryption" => return Err(ENCRYPTED),
                "m.room.redaction" => {
                    for target in [&e["redacts"], &e["content"]["redacts"]] {
                        if let Some(id) = ident(target) {
                            self.removed.insert(id.into());
                        }
                    }
                    continue;
                }
                MEMBER | MEMBER_MSC => {}
                _ => continue,
            }
            let id = ident(&e["event_id"])
                .filter(|s| s.starts_with('$'))
                .ok_or(INVALID)?;
            if redacted(e) {
                self.removed.insert(id.into());
                continue;
            }
            let c = &e["content"];
            let sender = user(&e["sender"]).ok_or(INVALID)?;
            let Some(key) = alias(c, "sticky_key", "msc4354_sticky_key")?.and_then(ident) else {
                continue;
            };
            let Some(sticky) = alias(e, "sticky", "msc4354_sticky")? else {
                continue;
            };
            let duration = sticky["duration_ms"]
                .as_u64()
                .filter(|x| *x > 0)
                .ok_or(INVALID)?;
            let origin = e["origin_server_ts"].as_u64().ok_or(INVALID)?;
            let rank = origin.checked_add(duration).ok_or(INVALID)?;
            let ttl = alias(
                &e["unsigned"],
                "sticky_duration_remaining_ms",
                "msc4354_sticky_duration_ttl_ms",
            )?
            .map(|v| v.as_u64().ok_or(INVALID))
            .transpose()?
            .unwrap_or(0);
            if ttl > duration.min(3_600_000) {
                return Err(INVALID);
            }
            if seen
                .insert(id, (sender, rank, c))
                .is_some_and(|prev| prev != (sender, rank, c))
            {
                return Err(INCOMPLETE);
            }
            // Keep invalidations and expired winners. An older join arriving
            // in a later batch must not resurrect a departed participant.
            let lookup = (sender.into(), key.into());
            let expires = time.request.saturating_add(ttl);
            if let Some(prev) = self.sticky.get_mut(&lookup) {
                if (prev.rank, prev.event.as_str()) >= (rank, id) {
                    if prev.event == id {
                        if let Some(m) = &mut prev.member {
                            m.expires = m.expires.min(expires);
                        }
                    }
                    continue;
                }
            }
            let mut member = None;
            if self.open() && eligible(e) {
                if let Ok(transport) = published(c) {
                    let server = transport
                        .and_then(|t| t["server_name"].as_str())
                        .unwrap_or_else(|| sender.split_once(':').unwrap().1);
                    if text::server(server, 443).is_ok() {
                        member = Some(Member {
                            sender: sender.into(),
                            id: key.into(),
                            event_id: id.into(),
                            expires,
                            created: origin,
                            url: transport.and_then(|t| t["url"].as_str()).map(String::from),
                            server: Some(server.into()),
                            device: None,
                            signal: None,
                            generation: None,
                            oldest: false,
                        })
                    }
                }
            }
            self.sticky.insert(
                lookup,
                Winner {
                    rank,
                    event: id.into(),
                    member,
                },
            );
        }
        Ok(())
    }
}

fn element(e: &Value, room: &str, time: Time) -> Result<Option<Member>> {
    let c = &e["content"];
    if redacted(e) || c.as_object().is_some_and(|v| v.is_empty()) {
        return Ok(None);
    }
    if c.get("memberships").is_some() {
        return Err("per-user call memberships unsupported");
    }
    if c["application"] != "m.call" || c["call_id"] != "" || c["scope"] != "m.room" {
        return Ok(None);
    }
    if c.get("encryption").is_some() {
        return Err(ENCRYPTED);
    }
    let sender = user(&e["sender"]).ok_or(INVALID)?;
    let device = ident(&c["device_id"]).ok_or(INVALID)?;
    if device.contains(':')
        || !matches!(e["state_key"].as_str(), Some(key) if key == format!("_{sender}_{device}_m.call") || key == format!("{sender}_{device}_m.call"))
    {
        return Err(INVALID);
    }
    let id = format!("{sender}:{device}");
    if c.get("membershipID").is_some_and(|v| v != &id) {
        return Err(INVALID);
    }
    let event_id = ident(&e["event_id"])
        .filter(|v| v.starts_with('$'))
        .ok_or(INVALID)?;
    let origin = e["origin_server_ts"].as_u64().ok_or(INVALID)?;
    let created = c["created_ts"].as_u64().unwrap_or(origin).min(origin);
    let ttl = c["expires"].as_u64().unwrap_or(4 * 60 * 60 * 1000);
    let age = e["unsigned"]["age"].as_u64().unwrap_or(0);
    let at_receipt = time.wall.max(origin.saturating_add(age));
    let remaining = created
        .checked_add(ttl)
        .ok_or(INVALID)?
        .saturating_sub(at_receipt)
        .min(4 * 60 * 60 * 1000);
    let expires = time.request.saturating_add(remaining);
    if expires <= time.now {
        return Ok(None);
    }
    let oldest = match c["focus_active"]["focus_selection"].as_str() {
        Some("oldest_membership") | None => true,
        Some("multi_sfu") => false,
        _ => return Err(BAD_TRANSPORT),
    };
    let mut signal = None;
    let url = match c["foci_preferred"].as_array().and_then(|f| f.first()) {
        Some(t)
            if t["type"] == "livekit"
                && t.get("livekit_alias").is_none_or(|alias| alias == room) =>
        {
            let base = endpoint(
                t["livekit_service_url"].as_str().ok_or(BAD_TRANSPORT)?,
                "https://",
            )?;
            if let Some(url) = t.get("url") {
                signal = Some(
                    endpoint(url.as_str().ok_or(BAD_TRANSPORT)?, "wss://")?
                        .trim_end_matches('/')
                        .into(),
                );
            }
            Some(base.trim_end_matches('/').into())
        }
        None if oldest => None,
        _ => return Err(BAD_TRANSPORT),
    };
    Ok(Some(Member {
        sender: sender.into(),
        id,
        event_id: event_id.into(),
        expires,
        created,
        url,
        server: None,
        device: Some(device.into()),
        signal,
        generation: c["org.corgos.generation"].as_u64(),
        oldest,
    }))
}
