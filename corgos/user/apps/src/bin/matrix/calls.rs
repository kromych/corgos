//! A notification is a reference to an active call membership. It cannot
//! nominate a media service or confer permission to join, publish or ring.
use super::{
    room::{Room, Time},
    *,
};
use alloc::collections::BTreeSet;

pub const NOTICE: &str = "org.matrix.msc4075.rtc.notification";
pub const DECLINE: &str = "org.matrix.msc4310.rtc.decline";
pub const LIFETIME: u64 = 30_000;
const MAX_SIGNALS: usize = 128;

#[derive(Clone, Debug, Eq, PartialEq)]
struct Notice {
    sender: String,
    membership: String,
    origin: u64,
    expires: u64,
    room_wide: bool,
    mentions: BTreeSet<String>,
}
#[derive(Clone, Default)]
pub struct Signals {
    notices: BTreeMap<String, Notice>,
    declines: BTreeMap<String, (String, String, u64)>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Incoming {
    pub caller: String,
    pub event: String,
    member: String,
    created: u64,
    expires: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Status {
    Active,
    Missed,
    AnsweredElsewhere,
    DeclinedElsewhere,
    Cancelled,
}

fn reference(c: &Value) -> Option<&str> {
    let relation = &c["m.relates_to"];
    if relation["rel_type"] != "m.reference" {
        return None;
    }
    ident(&relation["event_id"]).filter(|id| id.starts_with('$'))
}

impl Signals {
    pub(super) fn record(&mut self, event: &Value, time: Time) -> Result<(), &'static str> {
        let kind = match event["type"].as_str() {
            Some(kind @ (NOTICE | "m.rtc.notification" | DECLINE | "m.rtc.decline")) => kind,
            _ => return Ok(()),
        };
        let c = &event["content"];
        let (Some(id), Some(sender), Some(target), Some(origin)) = (
            ident(&event["event_id"]),
            user(&event["sender"]),
            reference(c),
            event["origin_server_ts"].as_u64(),
        ) else {
            return Ok(());
        };
        if !id.starts_with('$') || redacted(event) || event.get("state_key").is_some() {
            return Ok(());
        }
        self.notices.retain(|_, v| v.expires > time.now);
        self.declines.retain(|_, v| v.2 > time.now);
        let age = event["unsigned"]["age"].as_u64().unwrap_or(0);
        let wall = time.wall.max(origin.saturating_add(age));
        if matches!(kind, DECLINE | "m.rtc.decline") {
            let exp = time
                .request
                .saturating_add(origin.saturating_add(120_000).saturating_sub(wall));
            if exp > time.now {
                self.declines
                    .entry(id.into())
                    .or_insert_with(|| (sender.into(), target.into(), exp));
            }
        } else {
            if !matches!(
                c["notification_type"].as_str(),
                Some("ring" | "notification")
            ) || !matches!(c["slot_id"].as_str(), Some("m.call#ROOM" | SLOT))
                || c.get("m.call.intent").is_some_and(|v| v != "video")
                || c.get("encryption").is_some()
            {
                return Ok(());
            }
            let (Some(sent), Some(ttl)) = (c["sender_ts"].as_u64(), c["lifetime"].as_u64()) else {
                return Ok(());
            };
            let remaining = sent
                .min(origin)
                .saturating_add(ttl.min(120_000))
                .saturating_sub(wall);
            let expires = time.request.saturating_add(remaining);
            if expires <= time.now {
                return Ok(());
            }
            let recipients = &c["m.mentions"];
            let mut mentions = BTreeSet::new();
            if let Some(ids) = recipients["user_ids"].as_array() {
                if ids.len() > 32 {
                    return Ok(());
                }
                mentions.extend(ids.iter().filter_map(user).map(String::from));
            }
            let mut notice = Notice {
                sender: sender.into(),
                membership: target.into(),
                origin,
                expires,
                room_wide: recipients["room"] == true,
                mentions,
            };
            if let Some(previous) = self.notices.get_mut(id) {
                previous.expires = previous.expires.min(expires);
                notice.expires = previous.expires;
                if *previous != notice {
                    return Err(INCOMPLETE);
                }
            } else {
                self.notices.insert(id.into(), notice);
            }
        }
        if self.notices.len() + self.declines.len() > MAX_SIGNALS {
            return Err(LIMIT);
        }
        Ok(())
    }
    pub fn declined(&self, room: &Room, uid: &str, reference: &str, now: u64) -> bool {
        self.declines.iter().any(|(id, (from, target, until))| {
            uid == from && reference == target && *until > now && !room.removed(id)
        })
    }
    pub fn incoming(&self, room: &Room, uid: &str, now: u64) -> Option<Incoming> {
        if !room.joined(uid) || room.open() {
            return None;
        }
        let members = room.members(now);
        if members.iter().any(|m| m.sender == uid) {
            return None;
        }
        self.notices
            .iter()
            .filter_map(|(id, n)| {
                if n.sender == uid
                    || n.expires <= now
                    || (!n.room_wide && !n.mentions.contains(uid))
                    || room.removed(id)
                    || self.declined(room, uid, id, now)
                {
                    return None;
                }
                let member = members.iter().find(|m| {
                    m.sender == n.sender
                        && m.event_id == n.membership
                        && m.device.is_some()
                        && m.url.is_some()
                })?;
                Some((
                    (n.origin, id),
                    Incoming {
                        caller: n.sender.clone(),
                        event: id.clone(),
                        member: member.id.clone(),
                        created: member.created,
                        expires: n.expires,
                    },
                ))
            })
            .max_by_key(|(rank, _)| *rank)
            .map(|(_, call)| call)
    }
}

impl Incoming {
    pub fn status(&self, room: &Room, uid: &str, now: u64) -> Status {
        let members = room.members(now);
        if members.iter().any(|m| m.sender == uid) {
            return Status::AnsweredElsewhere;
        }
        if room.signals.declined(room, uid, &self.event, now) {
            return Status::DeclinedElsewhere;
        }
        if self.expires <= now {
            return Status::Missed;
        }
        if !room.joined(uid)
            || room.removed(&self.event)
            || !members.iter().any(|m| {
                m.sender == self.caller
                    && m.id == self.member
                    && m.created == self.created
                    && m.url.is_some()
            })
        {
            return Status::Cancelled;
        }
        Status::Active
    }
}

pub fn notification(event: &str, sent: u64) -> Value {
    serde_json::json!({"notification_type":"ring","lifetime":LIFETIME,"sender_ts":sent,
        "m.call.intent":"video","slot_id":"m.call#ROOM","msc4354_sticky_key":"m.call#ROOM",
        "m.mentions":{"room":true,"user_ids":[]},
        "m.relates_to":{"rel_type":"m.reference","event_id":event}})
}

pub fn decline(event: &str) -> Value {
    serde_json::json!({"m.relates_to":{"rel_type":"m.reference","event_id":event}})
}
