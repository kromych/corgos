use super::{json, rtc};
use serde_json::{json, Value};
use std::cell::Cell;

const ROOM: &str = "!lab:example.org";
const SNAPSHOT: &str = include_str!("../fixtures/social/matrixrtc.json");
const VERSIONS: &str = r#"{"versions":["r0.6.1","v1.20"]}"#;
const SERVICES: &str = r#"{"transports":[{"type":"m.livekit","url":"wss://sfu.example.org"}]}"#;

fn parsed() -> Value {
    json::parse(SNAPSHOT).unwrap()
}

fn saved(data: &Value) -> Result<String, &'static str> {
    rtc::saved(ROOM, &data.to_string())
}

#[test]
fn recorded_snapshot_honors_leave_and_never_displays_transport_or_private_data() {
    let listing = rtc::saved(ROOM, SNAPSHOT).unwrap();
    assert!(listing.contains("offline") && listing.contains("No call joined"));
    assert!(listing.contains("@ada:example.org (1)") && listing.contains("LiveKit publishers 1"));
    for forbidden in ["@bob", "sfu.example", "snapshot-v1", "room_version"] {
        assert!(!listing.contains(forbidden));
    }
    assert!(rtc::saved("!other:example.org", SNAPSHOT).is_err());
    for bad in [
        r#"{"rooms":{},"rooms":{}}"#,
        r#"{"data":[{"type":"m.room.encryption","t\u0079pe":"m.room.create"}]}"#,
    ] {
        assert!(json::parse(bad).is_err());
    }
    assert!(json::parse(r#"{"a:b":"c:d","a":{"b":2}}"#).is_ok());
}

#[test]
fn strict_room_snapshot_and_slot_eligibility() {
    for (pointer, replacement) in [
        ("/state_after/events/0/type", json!("m.room.encryption")),
        ("/state_after/events/1/room_id", json!("!other")),
        (
            "/state_after/events/3/content/encryption",
            json!({"type":"m.per_member"}),
        ),
        ("/timeline/events/0/type", json!("m.room.encrypted")),
        ("/sticky/events/0/room_id", json!("!other")),
        ("/state_after/events/3/state_key", Value::Null),
        ("/state", json!({"events":[]})),
    ] {
        let mut doc = parsed();
        let (parent, key) = pointer.rsplit_once('/').unwrap();
        doc["rooms"]["join"][ROOM].pointer_mut(parent).unwrap()[key] = replacement;
        assert!(saved(&doc).is_err(), "{pointer}");
    }
    for (pointer, replacement) in [
        ("/state_after/events/1/content/membership", json!("leave")),
        (
            "/state_after/events/3/content/application/type",
            json!("org.other"),
        ),
        ("/state_after/events/3/content/status", json!("closed")),
        (
            "/sticky/events/0/content/application/type",
            json!("org.other"),
        ),
        ("/sticky/events/0/content/slot_id", json!("m.call#other")),
        ("/sticky/events/0/content/member/id", json!("other")),
        ("/sticky/events/0/content/member/membership", json!("leave")),
        (
            "/sticky/events/0/content/application/intent",
            json!("unknown"),
        ),
        (
            "/sticky/events/0/content/transports/published/0/url",
            json!("ws://invalid"),
        ),
        (
            "/sticky/events/0/unsigned/sticky_duration_remaining_ms",
            json!(0),
        ),
    ] {
        let mut doc = parsed();
        *doc["rooms"]["join"][ROOM].pointer_mut(pointer).unwrap() = replacement;
        assert!(!saved(&doc).unwrap().contains("@ada"), "{pointer}");
    }
}

#[test]
fn ephemeral_map_is_order_independent_and_resolves_before_validation() {
    for (timestamp, id, visible) in [
        (48, "$Z", true),
        (50, "$0", true),
        (50, "$Z", false),
        (51, "$0", false),
    ] {
        let mut doc = parsed();
        let events = doc["rooms"]["join"][ROOM]["sticky"]["events"]
            .as_array_mut()
            .unwrap();
        let mut invalidation = events[0].clone();
        invalidation["origin_server_ts"] = json!(timestamp);
        invalidation["event_id"] = json!(id);
        invalidation["content"] = json!({"sticky_key":"aa"});
        events.push(invalidation);
        let result = saved(&doc).unwrap();
        assert_eq!(result.contains("@ada"), visible);
        doc["rooms"]["join"][ROOM]["sticky"]["events"]
            .as_array_mut()
            .unwrap()
            .reverse();
        assert_eq!(saved(&doc).unwrap(), result);
    }
    let mut doc = parsed();
    let room = &mut doc["rooms"]["join"][ROOM];
    let member = room["sticky"]["events"][0].clone();
    room["timeline"]["events"]
        .as_array_mut()
        .unwrap()
        .push(member);
    assert!(saved(&doc).unwrap().contains("@ada:example.org (1)"));
    doc["rooms"]["join"][ROOM]["timeline"]["events"][1]["content"]["sticky_key"] =
        json!("different");
    assert!(saved(&doc).is_err());
    let mut doc = parsed();
    doc["rooms"]["join"][ROOM]["timeline"]["events"]
        .as_array_mut()
        .unwrap()
        .push(json!({"type":"m.room.redaction","content":{"redacts":"$A"}}));
    assert!(!saved(&doc).unwrap().contains("@ada"));
}

#[test]
fn only_origin_bound_discovery_and_server_ttl_apply() {
    for (age, visible) in [(0, true), (19_999, true), (20_000, false)] {
        let clock = Cell::new(100);
        let mut calls = 0;
        let listing = rtc::discover(
            "hs.example:8448",
            ROOM,
            |url, auth| {
                let path = url
                    .strip_prefix("https://hs.example:8448/_matrix/client/")
                    .unwrap();
                calls += 1;
                match path {
                    "versions" if !auth => Ok(VERSIONS.into()),
                    "v1/rtc/transports" if auth => Ok(SERVICES.into()),
                    _ => {
                        assert!(
                            auth && path
                                .starts_with("v3/sync?full_state=true&use_state_after=true")
                        );
                        assert!(path.contains("set_presence=offline") && !path.contains("since="));
                        assert!(
                            path.contains("%21lab%3Aexample.org") && path.contains("m.rtc.member")
                        );
                        clock.set(clock.get() + age);
                        Ok(SNAPSHOT.replace("57000", "20000"))
                    }
                }
            },
            || clock.get(),
        )
        .unwrap();
        assert_eq!(calls, 3);
        assert_eq!(listing.contains("@ada"), visible);
        assert!(listing.contains("m.livekit advertised"));
    }
    for bad in [
        "hs.example@evil",
        "hs.example/a",
        "hs.example?evil",
        "bad\nhost",
    ] {
        assert!(rtc::discover(bad, ROOM, |_, _| panic!(), || 0).is_err());
    }
}

#[test]
fn msc_aliases_and_transport_failures_are_explicit() {
    let msc = SNAPSHOT
        .replace("m.rtc.", "org.matrix.msc4143.rtc.")
        .replace("\"sticky\"", "\"msc4354_sticky\"")
        .replace("\"sticky_key\"", "\"msc4354_sticky_key\"")
        .replace(
            "sticky_duration_remaining_ms",
            "msc4354_sticky_duration_ttl_ms",
        );
    let listing = rtc::discover("hs.example", ROOM, |url, _| {
        if url.ends_with("/versions") {
            Ok(r#"{"versions":["v1.18"],"unstable_features":{"org.matrix.msc4143":true,"org.matrix.msc4354":true}}"#.into())
        } else if url.contains("/sync?") {
            Ok(msc.clone())
        } else {
            assert!(url.ends_with("/unstable/org.matrix.msc4143/rtc/transports"));
            Ok(SERVICES.replace("transports", "rtc_transports"))
        }
    }, || 0).unwrap();
    assert!(listing.contains("@ada") && listing.contains("m.livekit advertised"));
    let inspect = |response: Result<String, &'static str>| {
        rtc::discover(
            "hs.example",
            ROOM,
            |url, _| {
                if url.ends_with("/versions") {
                    Ok(VERSIONS.into())
                } else if url.ends_with("/transports") {
                    response.clone()
                } else {
                    Ok(SNAPSHOT.into())
                }
            },
            || 0,
        )
    };
    assert!(inspect(Err("not found"))
        .unwrap()
        .contains("no RTC transport endpoint"));
    assert!(inspect(Ok(r#"{"transports":[]}"#.into()))
        .unwrap()
        .contains("no advertised"));
    assert!(inspect(Ok(SERVICES.replace("m.livekit", "other")))
        .unwrap()
        .contains("unsupported transports"));
    for bad in [
        "ws://sfu",
        "wss://user@sfu",
        "wss://sfu?token=SECRET",
        "https://sfu",
    ] {
        assert!(inspect(Ok(SERVICES.replace("wss://sfu.example.org", bad))).is_err());
    }
    for reason in [
        "access denied",
        "rate limited",
        "redirect refused",
        "TLS failed",
    ] {
        assert_eq!(inspect(Err(reason)), Err(reason));
    }
    assert!(rtc::discover(
        "hs.example",
        ROOM,
        |_, _| Ok(r#"{"versions":["v1.19"]}"#.into()),
        || 0
    )
    .is_err());
}

#[test]
fn late_responses_ambiguous_state_and_large_event_sets_are_rejected() {
    let now = Cell::new(0u64);
    assert_eq!(
        rtc::discover(
            "hs.example",
            ROOM,
            |_, _| {
                now.set(rtc::BUDGET_MS);
                Ok(VERSIONS.into())
            },
            || now.get()
        ),
        Err("MatrixRTC discovery timed out")
    );
    let mut doc = parsed();
    let room = &mut doc["rooms"]["join"][ROOM];
    let mut slot = room["state_after"]["events"][3].clone();
    slot["type"] = json!("org.matrix.msc4143.rtc.slot");
    room["state_after"]["events"]
        .as_array_mut()
        .unwrap()
        .push(slot);
    assert!(saved(&doc).is_err());
    let mut doc = parsed();
    let event = &mut doc["rooms"]["join"][ROOM]["sticky"]["events"][0];
    event["content"]["msc4354_sticky_key"] = json!("bb");
    assert!(saved(&doc).is_err());
    let mut doc = parsed();
    doc["rooms"]["join"][ROOM]["sticky"]["events"] = json!(vec![Value::Null; 513]);
    assert!(saved(&doc).is_err());
}
