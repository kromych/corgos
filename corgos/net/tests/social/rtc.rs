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

use corgos_net::{
    matrix::{mapping, SLOT},
    pki::encode_base64,
};
use rtc::{
    room::{Room, Time},
    service::{grant_expiry, Account, Directory},
};

fn element() -> Value {
    json::parse(include_str!("../fixtures/social/matrixrtc-element.json")).unwrap()
}

fn clock(request: u64) -> Time {
    Time {
        request,
        now: request + 1,
        wall: request + 1000,
    }
}

fn update(batch: &str, joined: Value) -> Value {
    json!({"next_batch":batch,"rooms":{"join":{ROOM:joined}}})
}

#[test]
fn element_state_replacement_and_expiration() {
    let mut state = Room::new(ROOM);
    let mut full = element();
    assert!(saved(&full).unwrap().contains("Element room call"));
    let event = &mut full["rooms"]["join"][ROOM]["state_after"]["events"][3];
    event["content"]["expires"] = json!(60_000);
    let mut item = event.clone();
    state.apply(&full, clock(0), true).unwrap();
    assert!(!state.open());
    assert_eq!(state.members(0)[0].id, "@ada:example.org:CAM");
    let first = state.members(0);
    let mut partial = full.clone();
    partial["rooms"]["join"][ROOM]["state_after"]["events"]
        .as_array_mut()
        .unwrap()
        .pop();
    let mut incremental = Room::new(ROOM);
    incremental.apply(&partial, clock(0), true).unwrap();
    let patch = |event: &Value| update("element-2", json!({"state_after":{"events":[event]}}));
    incremental.apply(&patch(&item), clock(0), true).unwrap();
    assert_eq!(incremental.members(0), first);
    incremental
        .apply(&patch(&item), clock(40_000), true)
        .unwrap();
    assert!(incremental.members(60_000).is_empty());
    item["event_id"] = json!("$renew");
    item["content"]["created_ts"] = json!(1000);
    item["content"]["expires"] = json!(90_000);
    item["origin_server_ts"] = json!(50_000);
    incremental
        .apply(&patch(&item), clock(51_000), true)
        .unwrap();
    assert_eq!(incremental.members(60_000)[0].expires, 90_000);
    item["event_id"] = json!("$bye");
    item["content"] = json!({});
    incremental
        .apply(&patch(&item), clock(60_000), true)
        .unwrap();
    assert!(incremental.members(60_000).is_empty());
}

#[test]
fn live_cursor_is_transactional_and_sticky_receipts_cannot_extend_a_lease() {
    let mut state = Room::new(ROOM);
    let mut snapshot = parsed();
    let events = snapshot["rooms"]["join"][ROOM]
        .as_object_mut()
        .unwrap()
        .remove("sticky")
        .unwrap();
    state.apply(&snapshot, clock(0), true).unwrap();
    state
        .apply(&update("split", json!({"sticky":events})), clock(0), true)
        .unwrap();
    let mut from_full = Room::new(ROOM);
    from_full.apply(&parsed(), clock(0), true).unwrap();
    assert_eq!(state.members(10), from_full.members(10));
    let members = state.members(10);
    for malformed in [
        json!({"next_batch":"lost","to_device":{"events":[{}]}}),
        json!({"next_batch":"lost","rooms":{"leave":{ROOM:{}}}}),
        update("lost", json!({"timeline":{"limited":true,"events":[]}})),
        update(
            "lost",
            json!({"state_after":{"events":[{"type":"m.room.encryption","state_key":""}]}}),
        ),
    ] {
        assert!(state.apply(&malformed, clock(10), true).is_err());
        assert_eq!(state.cursor, "split");
        assert_eq!(state.members(10), members);
    }
    state
        .apply(
            &update("copy", json!({"sticky":events})),
            clock(15_000),
            true,
        )
        .unwrap();
    assert!(state.members(57_000).is_empty());
    state
        .apply(
            &update(
                "redacted",
                json!({"timeline":{"events":[{"type":"m.room.redaction","redacts":"$A"}]}}),
            ),
            clock(20_000),
            true,
        )
        .unwrap();
    assert!(state.members(20_000).is_empty());
}

#[test]
fn activation_requires_one_trusted_service_and_the_right_device() {
    let account =
        Account::parse(&json!({"user_id":"@bob:example.org","device_id":"VIEW"})).unwrap();
    assert!(Account::parse(&json!({"user_id":"@bob:example.org"})).is_err());
    assert!(Account::parse(
        &json!({"user_id":"@bob:example.org","device_id":"VIEW","is_guest":true})
    )
    .is_err());
    let directory = json!({"transports":[{"type":"m.livekit","url":"wss://sfu.example.org",
        "livekit_service_url":"https://auth.example.org"}]});
    let dir = Directory::parse(&directory, true, true).unwrap();
    let mut state = Room::new(ROOM);
    state.apply(&element(), clock(0), true).unwrap();
    let (target, _) = dir.target(&state, &account, 0, None).unwrap();
    assert!(target.service.via_home);
    let id = account.element_id();
    let body = target.service.token_request(&target.server, ROOM, &id);
    assert_eq!(body["member_id"], "@bob:example.org:VIEW");
    assert_eq!(body["slot_id"], "m.call#ROOM");
    assert_eq!(body["server_name"], "example.org");
    assert_eq!(
        target.peers[&mapping("@ada:example.org", "@ada:example.org:CAM").unwrap()],
        "@ada:example.org"
    );
    assert!(dir.target(&state, &account, 0, Some((&id, 42))).is_err());
    let openid = Directory::parse(&directory, false, false).unwrap();
    let (old, _) = openid.target(&state, &account, 0, None).unwrap();
    assert_eq!(old.service.identity(&account.user, &id).unwrap(), id);
    for key in ["url", "livekit_service_url"] {
        let mut forged = element();
        forged["rooms"]["join"][ROOM]["state_after"]["events"][3]["content"]["foci_preferred"][0]
            [key] = json!(if key == "url" {
            "wss://other.example.org"
        } else {
            "https://other.example.org"
        });
        let mut state = Room::new(ROOM);
        state.apply(&forged, clock(0), true).unwrap();
        assert!(dir.target(&state, &account, 0, None).is_err());
    }
    let mut modern = Room::new(ROOM);
    modern.apply(&parsed(), clock(0), true).unwrap();
    assert!(openid.target(&modern, &account, 0, None).is_err());
    let (call, _) = dir.target(&modern, &account, 0, None).unwrap();
    assert_eq!(
        call.service.token_request(&call.server, ROOM, "123")["slot_id"],
        SLOT
    );
}

#[test]
fn grant_matches_room_and_participant_on_the_authenticated_channel() {
    assert_eq!(
        mapping("@alice:example.com", "memberABC").unwrap(),
        "M3VnsLXrkbxIDINXO64u8PZzFyD9ZYFiQULR2dshWYs"
    );
    let compact = |field: &Value| {
        encode_base64(field.to_string().as_bytes())
            .trim_end_matches('=')
            .replace('+', "-")
            .replace('/', "_")
    };
    let grant = |claims: &Value| {
        format!(
            "{}.{}.signature",
            compact(&json!({"alg":"HS256"})),
            compact(claims)
        )
    };
    let claims = json!({"sub":"receiver","exp":1000,"nbf":5,"video":{"roomJoin":true,"room":mapping(ROOM,SLOT)}});
    let token = grant(&claims);
    assert_eq!(grant_expiry(&token, ROOM, "receiver", 100), Ok(1000));
    for (room, identity, t) in [
        ("!elsewhere", "receiver", 100),
        (ROOM, "other", 100),
        (ROOM, "receiver", 999),
    ] {
        assert!(grant_expiry(&token, room, identity, t).is_err());
    }
    for invalid in ["a.b.c", "a.b.c.d", "", "bad token"] {
        assert!(grant_expiry(invalid, ROOM, "receiver", 100).is_err());
    }
    for key in ["roomJoin", "canSubscribe"] {
        let mut doc = claims.clone();
        doc["video"][key] = json!(false);
        assert!(grant_expiry(&grant(&doc), ROOM, "receiver", 100).is_err());
    }
}

#[test]
fn room_v12_missing_create_recovers_only_from_the_same_authenticated_room() {
    let id = "!0123456789012345678901234567890123456789012";
    let mut doc = element();
    let mut room = doc["rooms"]["join"][ROOM].take();
    let events = room["state_after"]["events"].as_array_mut().unwrap();
    events.remove(0);
    events[2]["content"]["foci_preferred"][0]["livekit_alias"] = json!(id);
    let snapshot = json!({"next_batch":"a","rooms":{"join":{id:room}}});
    let discover = |state: Value| {
        let mut count = 0;
        let result = rtc::discover(
            "hs.example",
            id,
            |url, auth| {
                count += 1;
                match count {
                    1 => Ok(VERSIONS.into()),
                    2 => Ok(SERVICES.into()),
                    3 => Ok(snapshot.to_string()),
                    4 => {
                        assert!(auth);
                        assert_eq!(
                            url,
                            format!(
                                "https://hs.example/_matrix/client/v3/rooms/%21{}/state",
                                &id[1..]
                            )
                        );
                        Ok(state.to_string())
                    }
                    _ => panic!(),
                }
            },
            || 0,
        );
        assert_eq!(count, 4);
        result
    };
    let create = json!({"type":"m.room.create","state_key":"","content":{"room_version":"12"}});
    assert!(discover(json!([create]))
        .unwrap()
        .contains("Element room call"));
    for bad in [
        json!([create, create]),
        json!([create,{"type":"m.room.encryption"}]),
        json!([]),
    ] {
        assert!(discover(bad).is_err());
    }
}

use rtc::calls::{self, Status};
const VIEWER: &str = "@bob:example.org";

fn ringing() -> Value {
    let mut doc = element();
    doc["rooms"]["join"][ROOM]["timeline"]["events"] = json!([{
        "type":calls::NOTICE,"event_id":"$ring","sender":"@ada:example.org","origin_server_ts":1000,
        "content":calls::notification("$call",1000)
    }]);
    doc
}

#[test]
fn ringing_requires_a_fresh_reference_to_the_actual_caller() {
    let mut room = Room::new(ROOM);
    room.apply(&ringing(), clock(0), true).unwrap();
    let incoming = room.signals.incoming(&room, VIEWER, 5).unwrap();
    assert_eq!(incoming.caller, "@ada:example.org");
    assert_eq!(incoming.status(&room, VIEWER, 1), Status::Active);
    assert_eq!(
        incoming.status(&room, VIEWER, calls::LIFETIME),
        Status::Missed
    );
    assert!(room
        .signals
        .incoming(&room, VIEWER, calls::LIFETIME)
        .is_none());
    for (path, value) in [
        ("/sender", json!("@else:example.org")),
        ("/content/m.relates_to/event_id", json!("$other")),
        ("/content/m.relates_to/rel_type", json!("m.replace")),
        (
            "/content/m.mentions",
            json!({"user_ids":["@other:example.org"]}),
        ),
        ("/content/lifetime", json!(0)),
        ("/content/slot_id", json!("unrelated")),
        ("/content/m.call.intent", json!("audio")),
    ] {
        let mut doc = ringing();
        *doc["rooms"]["join"][ROOM]["timeline"]["events"][0]
            .pointer_mut(path)
            .unwrap() = value;
        let mut room = Room::new(ROOM);
        room.apply(&doc, clock(0), true).unwrap();
        assert!(room.signals.incoming(&room, VIEWER, 5).is_none(), "{path}");
    }
}

#[test]
fn caller_departure_redaction_and_another_device_resolve_the_prompt() {
    let mut room = Room::new(ROOM);
    room.apply(&ringing(), clock(0), true).unwrap();
    let incoming = room.signals.incoming(&room, VIEWER, 10).unwrap();
    let mut caller = element()["rooms"]["join"][ROOM]["state_after"]["events"][3].clone();
    let mut second = caller.clone();
    second["sender"] = json!(VIEWER);
    second["content"]["membershipID"] = json!("@bob:example.org:CAM");
    second["state_key"] = json!("_@bob:example.org_CAM_m.call");
    second["event_id"] = json!("$other");
    caller["content"] = json!({});
    caller["event_id"] = json!("$bye");
    for (batch, result) in [
        (
            json!({"state_after":{"events":[caller]}}),
            Status::Cancelled,
        ),
        (
            json!({"state_after":{"events":[second]}}),
            Status::AnsweredElsewhere,
        ),
        (
            json!({"timeline":{"events":[{"type":"m.room.redaction","redacts":"$ring"}]}}),
            Status::Cancelled,
        ),
        (
            json!({"timeline":{"events":[{"type":calls::DECLINE,"event_id":"$declined","sender":VIEWER,
            "origin_server_ts":1000,"content":calls::decline("$ring")}]}}),
            Status::DeclinedElsewhere,
        ),
    ] {
        let mut current = room.clone();
        current
            .apply(&update("reply", batch), clock(50), true)
            .unwrap();
        assert_eq!(incoming.status(&current, VIEWER, 51), result);
        assert!(current.signals.incoming(&current, VIEWER, 51).is_none());
    }
}

#[test]
fn starts_are_scoped_to_one_other_local_room_member_and_one_service() {
    let mut doc = element();
    let mut room = Room::new(ROOM);
    room.apply(&doc, clock(0), true).unwrap();
    let user = Account::parse(&json!({"user_id":VIEWER,"device_id":"VIEW"})).unwrap();
    let service = json!({"type":"livekit","url":"wss://sfu.example.org","livekit_service_url":"https://auth.example.org"});
    let dir = Directory::parse(&json!({"transports":[service,service]}), true, false).unwrap();
    assert!(dir.start(&room, &user, 0).is_err());
    let state = &mut doc["rooms"]["join"][ROOM]["state_after"]["events"];
    state.as_array_mut().unwrap().pop();
    let mut room = Room::new(ROOM);
    room.apply(&doc, clock(0), true).unwrap();
    let (peer, target) = dir.start(&room, &user, 0).unwrap();
    assert_eq!(peer, "@ada:example.org");
    assert!(target.peers.is_empty() && target.service.via_home);
    let mut other = service.clone();
    other["url"] = json!("wss://other.example.org");
    let ambiguous = Directory::parse(&json!({"transports":[service,other]}), true, false).unwrap();
    assert!(ambiguous.start(&room, &user, 0).is_err());
    let extra = json!({"type":"m.room.member","state_key":"@carol:example.org","content":{"membership":"join"}});
    room.apply(
        &update("three", json!({"state_after":{"events":[extra]}})),
        clock(10),
        true,
    )
    .unwrap();
    assert!(dir.start(&room, &user, 10).is_err());
}
