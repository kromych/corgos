//! Element room-state profile. Plain membership only selects a candidate.
//! Media keys must separately come from the pinned device over Olm.
use crate::rtc::{
    calls::{DECLINE, NOTICE},
    room::{Room, Time},
    service::{Account, Target},
};
use alloc::{string::String, vec::Vec};
use serde_json::Value;

type Result<T> = core::result::Result<T, &'static str>;
const POLICY: &str = "expected unchanged encrypted Element room state";
const PEER: &str = "protected call requires exactly one Element peer";
const WRONG: &str = "Matrix media key does not match this device and call";
const ENCRYPTION: &str = "m.room.encryption";
pub const KEYS: &str = "io.element.call.encryption_keys";
pub const STABLE_KEYS: &str = "m.rtc.encryption_key";
pub const ENCRYPTED: &str = "m.room.encrypted";

pub struct Events {
    pub messages: Vec<Value>,
    pub timeline: Vec<Value>,
}

/// Claim exactly one signed one-time key for the pinned device. Verification
/// of the key's signature belongs to Device::establish.
pub fn claimed<'a>(doc: &'a Value, user: &str, device: &str) -> Result<&'a Value> {
    let invalid = "no signed one-time key for the verified Matrix device";
    if doc
        .get("failures")
        .is_some_and(|v| !v.as_object().is_some_and(|m| m.is_empty()))
    {
        return Err(invalid);
    }
    let keys = doc["one_time_keys"][user][device]
        .as_object()
        .ok_or(invalid)?;
    let (name, claim) = keys.iter().next().ok_or(invalid)?;
    if keys.len() != 1
        || !name
            .strip_prefix("signed_curve25519:")
            .is_some_and(|id| !id.is_empty())
        || !claim.is_object()
    {
        return Err(invalid);
    }
    Ok(claim)
}

#[derive(Default, PartialEq, Eq)]
pub struct Profile {
    encryption_event: Option<String>,
}

fn event(event: &Value, room: &str) -> Result<String> {
    if event["state_key"] != ""
        || event["content"]["algorithm"] != "m.megolm.v1.aes-sha2"
        || event.get("room_id").is_some_and(|v| v != room)
        || event["unsigned"].get("redacted_because").is_some()
    {
        return Err(POLICY);
    }
    event["event_id"]
        .as_str()
        .filter(|id| {
            id.starts_with('$')
                && (2..=255).contains(&id.len())
                && id.bytes().all(|b| b.is_ascii_graphic())
        })
        .map(String::from)
        .ok_or(POLICY)
}

impl Profile {
    // Validate the policy event before handing the remaining public state
    // to the same bounded reducer as ordinary calls. A policy change, even
    // to another supported algorithm, requires new consent.
    pub fn apply(&mut self, room: &mut Room, mut doc: Value, time: Time) -> Result<Events> {
        let mut policy = self.encryption_event.clone();
        let mut timeline = Vec::new();
        let initial = room.cursor.is_empty();
        if let Some(joined) = doc
            .pointer_mut("/rooms/join")
            .and_then(|map| map.get_mut(&room.room))
        {
            // Check the original limits before removing any policy events.
            let count = |section: &str| joined[section]["events"].as_array().map_or(0, Vec::len);
            if count("state_after") > 1024
                || count("timeline") + count("sticky") + count("msc4354_sticky") > 512
            {
                return Err("MatrixRTC snapshot exceeds limits");
            }
            for section in ["state_after", "timeline", "sticky", "msc4354_sticky"] {
                let Some(rows) = joined
                    .get_mut(section)
                    .and_then(|s| s.get_mut("events"))
                    .and_then(Value::as_array_mut)
                else {
                    continue;
                };
                let mut found = false;
                for row in rows.iter_mut() {
                    if !row.is_object() || row.get("room_id").is_some_and(|id| id != &room.room) {
                        return Err(POLICY);
                    }
                    match row["type"].as_str() {
                        Some(ENCRYPTION) => {
                            let id = event(row, &room.room)?;
                            if found
                                || (section != "state_after" && policy.is_none())
                                || policy.as_ref().is_some_and(|old| old != &id)
                            {
                                return Err(POLICY);
                            }
                            policy = Some(id);
                            found = true;
                        }
                        Some("m.room.redaction")
                            if policy.as_ref().is_some_and(|id| {
                                row["redacts"] == *id || row["content"]["redacts"] == *id
                            }) =>
                        {
                            return Err(POLICY)
                        }
                        Some("m.rtc.member" | "org.matrix.msc4143.rtc.member") => {
                            return Err(POLICY)
                        }
                        // Never pass a plaintext control into the ordinary
                        // reducer. Decryption waits for the same batch's Olm
                        // messages, including any new room session.
                        Some(ENCRYPTED) if section != "state_after" => {
                            if row.get("state_key").is_some() {
                                return Err(POLICY);
                            }
                            timeline.push(row.take());
                        }
                        _ => (),
                    }
                }
                if initial && section == "state_after" && !found {
                    return Err(POLICY);
                }
                rows.retain(|row| {
                    !row.is_null()
                        && !matches!(
                            row["type"].as_str(),
                            Some(
                                ENCRYPTION
                                    | NOTICE
                                    | DECLINE
                                    | "m.rtc.notification"
                                    | "m.rtc.decline"
                            )
                        )
                });
            }
        }
        if policy.is_none() {
            return Err(POLICY);
        }
        let mut pending = Vec::new();
        if let Some(batch) = doc.get_mut("to_device") {
            let rows = batch
                .get_mut("events")
                .and_then(Value::as_array_mut)
                .ok_or(WRONG)?;
            if rows.len() > 128 {
                return Err("too many pending Matrix device events");
            }
            pending = core::mem::take(rows);
            if pending
                .iter()
                .any(|e| matches!(e["type"].as_str(), Some(KEYS | STABLE_KEYS)))
            {
                return Err("refusing cleartext Matrix media keys");
            }
        }
        room.apply(&doc, time, true)?;
        self.encryption_event = policy;
        Ok(Events {
            messages: pending,
            timeline,
        })
    }
}

#[derive(PartialEq, Eq)]
pub struct Peer {
    pub account: Account,
    pub member: String,
    pub participant: String,
    created: u64,
    generation: Option<u64>,
}

impl Peer {
    pub fn select(room: &Room, local: &Account, target: &Target, now: u64) -> Result<Self> {
        if room.open() || target.service.element.is_none() || target.peers.len() != 1 {
            return Err(PEER);
        }
        let mut members = room
            .members(now)
            .into_iter()
            .filter(|m| m.sender != local.user || m.device.as_ref() != Some(&local.device));
        let selected = members.next().ok_or(PEER)?;
        if members.next().is_some() || selected.id.len() > 255 {
            return Err(PEER);
        }
        let participant = target.service.identity(&selected.sender, &selected.id)?;
        if target.peers.get(&participant) != Some(&selected.sender) {
            return Err(PEER);
        }
        Ok(Self {
            account: Account {
                user: selected.sender,
                device: selected.device.ok_or(PEER)?,
            },
            member: selected.id,
            participant,
            created: selected.created,
            generation: selected.generation,
        })
    }

    // The caller has already authenticated sender, device and Curve25519
    // identity from the Olm envelope. Never recover those from claimed IDs.
    pub fn media<'a>(&self, room: &str, kind: &str, content: &'a Value) -> Result<(u8, &'a str)> {
        let key = &content["media_key"];
        let member = &content["member"];
        if !matches!(kind, KEYS | STABLE_KEYS)
            || content["room_id"] != room
            || content["member_id"] != self.member
            || member["claimed_device_id"] != self.account.device
            || member.get("id").is_some_and(|id| id != &self.member)
            || content
                .get("device_id")
                .is_some_and(|id| id != &self.account.device)
            || content.get("keys").is_some_and(|legacy| legacy != key)
        {
            return Err(WRONG);
        }
        let index = key["index"]
            .as_u64()
            .and_then(|n| u8::try_from(n).ok())
            .ok_or(WRONG)?;
        let raw = key["key"].as_str().ok_or(WRONG)?;
        // A 32-byte key has 43 base64 characters and two unused low
        // bits in the last sextet. Element includes the optional '='.
        let raw = raw.strip_suffix('=').unwrap_or(raw);
        if raw.len() != 43
            || !raw
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"+/".contains(&b))
            || !b"AEIMQUYcgkosw048".contains(&raw.as_bytes()[42])
            || raw.bytes().all(|b| b == b'A')
        {
            return Err(WRONG);
        }
        Ok((index, raw))
    }
}
