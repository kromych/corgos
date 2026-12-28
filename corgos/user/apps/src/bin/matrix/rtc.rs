//! Read-only MatrixRTC room call discovery. Only the configured homeserver
//! receives requests. No URL in a transport or a room event is followed.
use crate::{json, matrix, text};
use alloc::{
    collections::{BTreeMap, BTreeSet},
    format,
    string::{String, ToString},
};
use core::fmt::Write;
use serde_json::Value;

const SLOT: &str = "m.call#room";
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

fn sync_path(room: &str) -> Result<String, &'static str> {
    matrix::room_path(room)?;
    let filter = serde_json::json!({
        "presence": {"types":[]}, "account_data": {"types":[]},
        "room": {
            "rooms": [room],
            "account_data": {"types":[]}, "ephemeral": {"types":[]},
            "state": {
                "types":["m.room.create","m.room.encryption","m.room.member",SLOT_EVENT,SLOT_MSC,LEGACY],
                "lazy_load_members":false
            },
            "timeline": {"limit":100, "types":[MEMBER,MEMBER_MSC,"m.room.redaction"]}
        }
    });
    Ok(format!("/_matrix/client/v3/sync?full_state=true&use_state_after=true&set_presence=offline&timeout=0&filter={}",
        matrix::encode(&filter.to_string())))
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
    let sync = sync_path(room)?;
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
    let doc = json::parse(&fetch(&sync, true)?)?;
    // A server's TTL is relative to the response. Count the whole round
    // trip against it so a slow download cannot extend a membership.
    snapshot(room, &doc, now_ms().saturating_sub(requested), service)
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
    if kind != "m.livekit" {
        return Ok(false);
    }
    let url = transport["url"].as_str().ok_or(BAD_TRANSPORT)?;
    let rest = url.strip_prefix("wss://").ok_or(BAD_TRANSPORT)?;
    if url.len() > 2048
        || !url.bytes().all(|b| b.is_ascii_graphic())
        || rest.contains(['@', '#', '?', '\\'])
        || text::server(rest.split('/').next().unwrap_or(""), 443).is_err()
    {
        return Err(BAD_TRANSPORT);
    }
    Ok(true)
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
        None if section != "state_after" && section != "timeline" => Ok(&[]),
        Some(block) => block["events"]
            .as_array()
            .map(|v| v.as_slice())
            .ok_or(INCOMPLETE),
        None => Err(INCOMPLETE),
    }
}

fn snapshot(room: &str, doc: &Value, age: u64, service: &str) -> Result<String, &'static str> {
    let joined = doc["rooms"]["join"]
        .get(room)
        .ok_or("room missing from joined rooms")?;
    if joined.get("state").is_some()
        || doc["rooms"]["leave"].get(room).is_some()
        || doc["next_batch"].as_str().is_none_or(str::is_empty)
    {
        return Err(INCOMPLETE);
    }
    let mut created = false;
    let mut slot = None;
    let mut legacy = false;
    let mut users = BTreeMap::new();
    let state = events(joined, "state_after")?;
    if state.len() > 1024 {
        return Err(LIMIT);
    }
    for event in state {
        check_room(event, room)?;
        let key = event["state_key"].as_str().ok_or(INCOMPLETE)?;
        let content = &event["content"];
        match event["type"].as_str().ok_or(INCOMPLETE)? {
            "m.room.encryption" => return Err(ENCRYPTED),
            "m.room.create" if key.is_empty() && !created && content.is_object() => created = true,
            "m.room.create" => return Err(INCOMPLETE),
            "m.room.member" => {
                let id = user(&event["state_key"]).ok_or(INCOMPLETE)?;
                let active = content["membership"] == "join" && !redacted(event);
                if users.insert(id, active).is_some() {
                    return Err(INCOMPLETE);
                }
            }
            SLOT_EVENT | SLOT_MSC if key == SLOT => {
                if slot.is_some() {
                    return Err(INCOMPLETE);
                }
                if content.get("encryption").is_some() {
                    return Err(ENCRYPTED);
                }
                slot = Some(
                    content["status"] == "open"
                        && content["application"]["type"] == "m.call"
                        && !redacted(event),
                );
            }
            LEGACY => legacy = true,
            _ => {}
        }
    }
    if !created || !users.values().any(|m| *m) {
        return Err(INCOMPLETE);
    }
    let mut out = format!("MatrixRTC snapshot for {room} (unencrypted)\nHomeserver  {service}\n");
    if slot != Some(true) {
        if legacy {
            return Err("legacy Matrix room-state calls unsupported");
        }
        out.push_str("No open m.call#room slot in this snapshot\n");
    } else {
        let mut members = BTreeMap::new();
        let mut publishers = 0;
        for event in winners(joined, room, age)? {
            let sender = user(&event["sender"]).ok_or(INVALID)?;
            if users.get(sender) != Some(&true) || !eligible(event) {
                continue;
            }
            let publishes = match published(&event["content"]) {
                Ok(publishes) => publishes,
                Err(_) => continue,
            };
            publishers += usize::from(publishes);
            *members.entry(sender).or_insert(0usize) += 1;
        }
        let _ = writeln!(
            out,
            "{SLOT} open    Users {}    LiveKit publishers {publishers}",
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

// Do not treat a later invalidation as a join just because an older valid
// member has the same key. Resolve collisions before testing eligibility.
fn winners<'a>(
    joined: &'a Value,
    room: &str,
    age: u64,
) -> Result<alloc::vec::Vec<&'a Value>, &'static str> {
    let timeline = events(joined, "timeline")?;
    let sticky = events(joined, "sticky")?;
    let msc = events(joined, "msc4354_sticky")?;
    if timeline.len() + sticky.len() + msc.len() > 512 {
        return Err(LIMIT);
    }
    let mut removed = BTreeSet::new();
    let mut seen = BTreeMap::new();
    let mut map = BTreeMap::new();
    for event in timeline.iter().chain(sticky).chain(msc) {
        check_room(event, room)?;
        match event["type"].as_str().ok_or(INVALID)? {
            "m.room.encrypted" => return Err(ENCRYPTED),
            "m.room.redaction" => {
                for target in [&event["redacts"], &event["content"]["redacts"]] {
                    if let Some(id) = ident(target) {
                        removed.insert(id);
                    }
                }
                continue;
            }
            MEMBER | MEMBER_MSC => {}
            _ => continue,
        }
        let id = ident(&event["event_id"])
            .filter(|id| id.starts_with('$'))
            .ok_or(INVALID)?;
        if redacted(event) {
            removed.insert(id);
            continue;
        }
        let content = &event["content"];
        let sender = user(&event["sender"]).ok_or(INVALID)?;
        let Some(key) = alias(content, "sticky_key", "msc4354_sticky_key")?.and_then(ident) else {
            continue;
        };
        let Some(stickiness) = alias(event, "sticky", "msc4354_sticky")? else {
            continue;
        };
        let duration = stickiness["duration_ms"]
            .as_u64()
            .filter(|v| *v > 0)
            .ok_or(INVALID)?;
        let rank = event["origin_server_ts"]
            .as_u64()
            .and_then(|v| v.checked_add(duration))
            .ok_or(INVALID)?;
        let ttl = alias(
            &event["unsigned"],
            "sticky_duration_remaining_ms",
            "msc4354_sticky_duration_ttl_ms",
        )?
        .map(|v| v.as_u64().ok_or(INVALID))
        .transpose()?
        .unwrap_or(0);
        if ttl > duration.min(3_600_000) {
            return Err(INVALID);
        }
        if let Some(previous) = seen.insert(id, (sender, rank, content)) {
            if previous != (sender, rank, content) {
                return Err(INCOMPLETE);
            }
        }
        let entry = map.entry((sender, key)).or_insert(((rank, id), ttl, event));
        if (rank, id) > entry.0 {
            *entry = ((rank, id), ttl, event);
        } else if (rank, id) == entry.0 {
            entry.1 = entry.1.min(ttl);
        }
    }
    Ok(map
        .into_values()
        .filter_map(|((_, id), ttl, event)| (ttl > age && !removed.contains(id)).then_some(event))
        .collect())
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

fn published(content: &Value) -> Result<bool, &'static str> {
    let Some(t) = content.get("transports") else {
        return Ok(false);
    };
    if !t.is_object()
        || t.get("can_subscribe").is_some_and(|v| {
            v.as_array()
                .is_none_or(|a| a.iter().any(|k| namespace(k).is_none()))
        })
    {
        return Err(INVALID);
    }
    let mut publishes = false;
    if let Some(items) = t.get("published") {
        for transport in items.as_array().ok_or(INVALID)? {
            publishes |= livekit(transport)?;
        }
    }
    Ok(publishes)
}
