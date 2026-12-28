//! Discovery only contacts the configured homeserver. Interactive joining
//! is a separate operation with explicit local consent.
use crate::{json, matrix, text};
use alloc::{
    collections::BTreeMap,
    format,
    string::{String, ToString},
};
use core::fmt::Write;
use serde_json::Value;

#[path = "calls.rs"]
pub mod calls;
#[cfg(not(test))]
#[path = "join.rs"]
pub mod join;
#[path = "room.rs"]
pub mod room;
#[path = "service.rs"]
pub mod service;

use corgos_net::matrix::SLOT;
const SLOT_EVENT: &str = "m.rtc.slot";
const MEMBER: &str = "m.rtc.member";
const SLOT_MSC: &str = "org.matrix.msc4143.rtc.slot";
const MEMBER_MSC: &str = "org.matrix.msc4143.rtc.member";
const LEGACY: &str = "org.matrix.msc3401.call.member";
const TRANSPORTS: &str = "/_matrix/client/v1/rtc/transports";
const TRANSPORTS_MSC: &str = "/_matrix/client/unstable/org.matrix.msc4143/rtc/transports";
const ENCRYPTED: &str = "encrypted room or call, MatrixRTC decryption unavailable";
const INCOMPLETE: &str = "incomplete or ambiguous MatrixRTC snapshot";
const INVALID: &str = "invalid MatrixRTC event";
const LIMIT: &str = "MatrixRTC snapshot exceeds limits";
const BAD_TRANSPORT: &str = "invalid MatrixRTC transport response";
const TIMEOUT: &str = "MatrixRTC discovery timed out";
pub const BUDGET_MS: u64 = 45_000;

fn transport_path(body: &str) -> Result<&'static str, &'static str> {
    let doc = json::parse(body)?;
    let versions = doc["versions"]
        .as_array()
        .ok_or("missing Matrix API versions")?;
    let version = versions
        .iter()
        .filter_map(|v| v.as_str()?.strip_prefix("v1.")?.parse::<u32>().ok())
        .max()
        .unwrap_or(0);
    let flags = &doc["unstable_features"];
    if version >= 20 {
        return Ok(TRANSPORTS);
    }
    if version < 16 || flags["org.matrix.msc4354"] != true {
        return Err("homeserver lacks MatrixRTC sticky events or state_after");
    }
    if flags["org.matrix.msc4143.stable"] == true {
        return Ok(TRANSPORTS);
    }
    if flags["org.matrix.msc4143"] == true {
        return Ok(TRANSPORTS_MSC);
    }
    Err("homeserver does not advertise MatrixRTC")
}

fn sync_path(room: &str, since: Option<&str>, timeout: u16) -> Result<String, &'static str> {
    sync_path_for(room, since, timeout, false)
}

pub(super) fn sync_path_for(
    room: &str,
    since: Option<&str>,
    timeout: u16,
    ringing: bool,
) -> Result<String, &'static str> {
    matrix::room_path(room)?;
    let mut filter = serde_json::json!({
        "presence": {"types":[]}, "account_data": {"types":[]},
        "room": {
            "rooms": [room],
            "account_data": {"types":[]}, "ephemeral": {"types":[]},
            "state": {
                "types":["m.room.create","m.room.encryption","m.room.member",SLOT_EVENT,SLOT_MSC,LEGACY],
                "lazy_load_members":false
            },
            "timeline": {"limit":100, "types":[MEMBER,MEMBER_MSC,"m.room.redaction",
                "m.room.create","m.room.encryption","m.room.member",SLOT_EVENT,SLOT_MSC,LEGACY]}
        }
    });
    let types = filter["room"]["timeline"]["types"]
        .as_array_mut()
        .ok_or(INVALID)?;
    if ringing {
        types.push(Value::from("m.room.encrypted"));
    } else {
        types.extend(
            [
                calls::NOTICE,
                calls::DECLINE,
                "m.rtc.notification",
                "m.rtc.decline",
            ]
            .map(Value::from),
        );
    }
    let params = match since {
        None => String::from("full_state=true&use_state_after=true&set_presence=offline&timeout=0"),
        Some(cursor) => format!(
            "since={}&use_state_after=true&set_presence=offline&timeout={timeout}",
            matrix::encode(cursor)
        ),
    };
    Ok(format!(
        "/_matrix/client/v3/sync?{params}&filter={}",
        matrix::encode(&filter.to_string())
    ))
}

/// A single initial sync does not acknowledge to-device messages by
/// advancing a device cursor. A large room can span more than one response.
pub fn discover(
    server: &str,
    room: &str,
    mut get: impl FnMut(&str, bool) -> Result<String, &'static str>,
    now_ms: impl Fn() -> u64,
) -> Result<String, &'static str> {
    text::server(server, 443)?;
    let sync = sync_path(room, None, 0)?;
    let start = now_ms();
    let mut fetch = |path: &str, authenticated| {
        let result = get(&format!("https://{server}{path}"), authenticated);
        if now_ms().saturating_sub(start) >= BUDGET_MS {
            return Err(TIMEOUT);
        }
        result
    };
    let path = transport_path(&fetch("/_matrix/client/versions", false)?)?;
    let service = match fetch(path, true) {
        Ok(body) => transports(&body, path == TRANSPORTS_MSC)?,
        Err("not found") => "no RTC transport endpoint",
        Err(e) => return Err(e),
    };
    let requested = now_ms();
    let mut doc = json::parse(&fetch(&sync, true)?)?;
    complete_create(&mut doc, room, |path| json::parse(&fetch(path, true)?))?;
    // A server's TTL is relative to the response. Count the whole round
    // trip against it so a slow download cannot extend a membership.
    snapshot(room, &doc, now_ms().saturating_sub(requested), service)
}

// Synapse omits the creation event from room-scoped sync for v12 rooms
// because the event itself has no room_id. Never drop the room filter or
// import unrelated rooms. Only recover the immutable event from this room's
// authenticated state. The protected profile also compares both policies.
fn complete_create(
    doc: &mut Value,
    room: &str,
    get: impl FnOnce(&str) -> Result<Value, &'static str>,
) -> Result<(), &'static str> {
    complete_create_for(doc, room, false, get)
}

pub(super) fn complete_create_for(
    doc: &mut Value,
    room: &str,
    protected: bool,
    get: impl FnOnce(&str) -> Result<Value, &'static str>,
) -> Result<(), &'static str> {
    if room.contains(':') || room.len() != 44 {
        return Ok(());
    }
    let Some(rows) = doc
        .pointer_mut("/rooms/join")
        .and_then(|rooms| rooms.get_mut(room))
        .and_then(|room| room.pointer_mut("/state_after/events"))
        .and_then(Value::as_array_mut)
    else {
        return Ok(());
    };
    if rows.iter().any(|e| e["type"] == "m.room.create") {
        return Ok(());
    }
    let state = get(&format!("{}/state", matrix::room_path(room)?))?;
    let events = state.as_array().ok_or(INCOMPLETE)?;
    if events.len() > 1024 || rows.len() >= 1024 {
        return Err(LIMIT);
    }
    let mut create = None;
    let mut confirmed = false;
    for event in events {
        check_room(event, room)?;
        match event["type"].as_str().ok_or(INCOMPLETE)? {
            "m.room.encryption" if protected => {
                // The fallback may only confirm the exact policy already
                // present in state_after. It cannot supply or change it.
                if confirmed
                    || event["state_key"] != ""
                    || redacted(event)
                    || event["content"]["algorithm"] != "m.megolm.v1.aes-sha2"
                    || ident(&event["event_id"]).is_none()
                    || !rows.iter().any(|row| {
                        row["type"] == "m.room.encryption"
                            && row["event_id"] == event["event_id"]
                            && row["content"] == event["content"]
                    })
                {
                    return Err(INCOMPLETE);
                }
                confirmed = true;
            }
            "m.room.encryption" | "m.room.encrypted" => return Err(ENCRYPTED),
            "m.room.create" => {
                if create.is_some()
                    || event["state_key"] != ""
                    || event["content"]["room_version"] != "12"
                {
                    return Err(INCOMPLETE);
                }
                create = Some(event);
            }
            _ => {}
        }
    }
    if protected && !confirmed {
        return Err(INCOMPLETE);
    }
    rows.push(create.ok_or(INCOMPLETE)?.clone());
    Ok(())
}

pub fn saved(room: &str, data: &str) -> Result<String, &'static str> {
    matrix::room_path(room)?;
    snapshot(
        room,
        &json::parse(data)?,
        0,
        "offline, transports not queried",
    )
}

fn namespace(value: &Value) -> Option<&str> {
    ident(value).filter(|s| {
        s.as_bytes()[0].is_ascii_lowercase()
            && s.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"-_.".contains(&b))
    })
}

fn livekit(transport: &Value) -> Result<bool, &'static str> {
    let kind = namespace(&transport["type"]).ok_or(BAD_TRANSPORT)?;
    if !matches!(kind, "m.livekit" | "livekit") {
        return Ok(false);
    }
    let url = transport["url"].as_str().ok_or(BAD_TRANSPORT)?;
    endpoint(url, "wss://")?;
    Ok(true)
}

fn endpoint<'a>(url: &'a str, scheme: &str) -> Result<&'a str, &'static str> {
    let rest = url.strip_prefix(scheme).ok_or(BAD_TRANSPORT)?;
    if url.len() > 2048
        || rest.split('/').any(|p| matches!(p, "." | ".."))
        || rest.contains('%')
        || !url.bytes().all(|b| b.is_ascii_graphic())
        || rest.contains(['@', '#', '?', '\\'])
        || text::server(rest.split('/').next().unwrap_or(""), 443).is_err()
    {
        return Err(BAD_TRANSPORT);
    }
    Ok(url)
}

fn transports(body: &str, unstable: bool) -> Result<&'static str, &'static str> {
    let doc = json::parse(body)?;
    let key = if unstable {
        "rtc_transports"
    } else {
        "transports"
    };
    let list = doc[key].as_array().ok_or(BAD_TRANSPORT)?;
    if list.len() > 32 {
        return Err(LIMIT);
    }
    for item in list {
        if item["type"] == "livekit" && item.get("url").is_none() {
            endpoint(
                item["livekit_service_url"].as_str().ok_or(BAD_TRANSPORT)?,
                "https://",
            )?;
            return Ok("LiveKit authorization service advertised");
        }
        if livekit(item)? {
            return Ok("m.livekit advertised");
        }
    }
    Ok(if list.is_empty() {
        "no advertised transports"
    } else {
        "unsupported transports"
    })
}

fn ident(value: &Value) -> Option<&str> {
    let id = value.as_str()?;
    ((1..=255).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_graphic())).then_some(id)
}

fn user(value: &Value) -> Option<&str> {
    let id = ident(value)?;
    let (name, host) = id.strip_prefix('@')?.split_once(':')?;
    (!name.is_empty() && !host.is_empty()).then_some(id)
}

fn check_room(event: &Value, room: &str) -> Result<(), &'static str> {
    if event.get("room_id").is_some_and(|v| v != room) {
        return Err("event from a different room");
    }
    Ok(())
}

fn events<'a>(room: &'a Value, section: &str) -> Result<&'a [Value], &'static str> {
    match room.get(section) {
        None => Ok(&[]),
        Some(block) => block["events"]
            .as_array()
            .map(|v| v.as_slice())
            .ok_or(INCOMPLETE),
    }
}

fn snapshot(room: &str, doc: &Value, age: u64, service: &str) -> Result<String, &'static str> {
    let mut state = room::Room::new(room);
    state.apply(
        doc,
        room::Time {
            request: 0,
            now: age,
            wall: 0,
        },
        false,
    )?;
    let mut out = format!("MatrixRTC snapshot for {room} (unencrypted)\nHomeserver  {service}\n");
    let roster = state.members(age);
    if !state.open() && roster.is_empty() {
        out.push_str("No open m.call#room slot in this snapshot\n");
    } else {
        let mut members = BTreeMap::new();
        let mut publishers = 0;
        for member in &roster {
            publishers += usize::from(member.url.is_some());
            *members.entry(&member.sender).or_insert(0usize) += 1;
        }
        let kind = if state.open() {
            "m.call#room open"
        } else {
            "Element room call"
        };
        let _ = writeln!(
            out,
            "{kind}    Users {}    LiveKit publishers {publishers}",
            members.len()
        );
        for (sender, count) in members {
            let _ = writeln!(out, "  {sender} ({count})");
        }
    }
    out.push_str("Discovery only. No call joined. Matrix media unavailable.\n");
    Ok(out)
}

fn redacted(event: &Value) -> bool {
    event["unsigned"].get("redacted_because").is_some()
}

fn alias<'a>(node: &'a Value, stable: &str, msc: &str) -> Result<Option<&'a Value>, &'static str> {
    match (node.get(stable), node.get(msc)) {
        (Some(a), Some(b)) if a != b => Err(INCOMPLETE),
        (a, b) => Ok(a.or(b)),
    }
}

fn eligible(event: &Value) -> bool {
    let c = &event["content"];
    let app = &c["application"];
    let member = &c["member"];
    event.get("state_key").is_none()
        && c["slot_id"] == SLOT
        && app["type"] == "m.call"
        && member["membership"] == "join"
        && c.get("leave_reason").is_none()
        && ident(&member["id"])
            .is_some_and(|id| c["sticky_key"] == id || c["msc4354_sticky_key"] == id)
        && app
            .get("intent")
            .is_none_or(|v| v == "m.audio" || v == "m.video")
        && app.get("capabilities").is_none_or(|v| {
            v.as_array()
                .is_some_and(|a| a.iter().all(|t| namespace(t).is_some()))
        })
}

fn published(content: &Value) -> Result<Option<&Value>, &'static str> {
    let Some(t) = content.get("transports") else {
        return Ok(None);
    };
    if !t.is_object()
        || t.get("can_subscribe").is_some_and(|v| {
            v.as_array()
                .is_none_or(|a| a.iter().any(|k| namespace(k).is_none()))
        })
    {
        return Err(INVALID);
    }
    let mut result = None;
    if let Some(items) = t.get("published") {
        for transport in items.as_array().ok_or(INVALID)? {
            if livekit(transport)? && result.replace(transport).is_some() {
                return Err("multiple LiveKit transports unsupported");
            }
        }
    }
    Ok(result)
}
