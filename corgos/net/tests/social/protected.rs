use super::{
    protection::{claimed, Peer, Profile, KEYS},
    rtc::{
        room::{Room, Time},
        service::{Account, Service, Target},
    },
};
use serde_json::{json, Value};
const ROOM: &str = "!lab:example.org";
const USER: &str = "@ada:example.org";
const MEMBER: &str = "@ada:example.org:CAM";
const NOW: Time = Time {
    request: 0,
    now: 10,
    wall: 1000,
};

fn initial() -> Value {
    let mut data: Value =
        serde_json::from_str(include_str!("../fixtures/social/matrixrtc-element.json")).unwrap();
    data["rooms"]["join"][ROOM]["state_after"]["events"].as_array_mut().unwrap().push(
        json!({"type":"m.room.encryption","event_id":"$encryption","state_key":"","content":{"algorithm":"m.megolm.v1.aes-sha2"}}));
    data
}

fn selected(room: &Room) -> Result<Peer, &'static str> {
    let service = Service {
        element: Some("https://auth.example.org".into()),
        signal: "wss://sfu.example.org".into(),
        via_home: true,
    };
    let id = service.identity(USER, MEMBER).unwrap();
    let target = Target {
        service,
        server: "example.org".into(),
        peers: [(id, USER.into())].into(),
    };
    let local = Account {
        user: "@bob:example.org".into(),
        device: "LOCAL".into(),
    };
    Peer::select(room, &local, &target, NOW.now)
}

#[test]
fn protected_calls_require_unambiguous_room_encryption() {
    let mut profile = Profile::default();
    let mut room = Room::new(ROOM);
    let mut bad = initial();
    let proof = &mut bad["rooms"]["join"][ROOM]["state_after"]["events"][4];
    proof["content"]["algorithm"] = json!("unknown");
    assert!(profile.apply(&mut room, bad, NOW).is_err());
    let mut missing = initial();
    missing["rooms"]["join"][ROOM]["state_after"]["events"]
        .as_array_mut()
        .unwrap()
        .pop();
    assert!(profile.apply(&mut room, missing, NOW).is_err());
    assert!(room.cursor.is_empty());
    assert!(room.apply(&initial(), NOW, true).is_err());
    profile.apply(&mut room, initial(), NOW).unwrap();
    for event in [
        json!({"type":"m.room.redaction","redacts":"$encryption"}),
        json!({"type":"m.room.encryption","state_key":"","event_id":"$replacement","content":{"algorithm":"m.megolm.v1.aes-sha2"}}),
        json!({"type":"m.room.encryption","state_key":"","event_id":"$encryption","content":{}}),
        json!({"type":"m.rtc.member"}),
    ] {
        let change =
            json!({"next_batch":"more","rooms":{"join":{ROOM:{"timeline":{"events":[event]}}}}});
        assert!(profile.apply(&mut room, change, NOW).is_err());
        assert_eq!(room.cursor, "element-1");
    }
}

#[test]
fn protected_calls_bind_every_key_to_the_verified_membership() {
    let mut profile = Profile::default();
    let mut room = Room::new(ROOM);
    let mut batch = initial();
    batch["to_device"] = json!({"events":[{"type":KEYS}]});
    assert!(profile.apply(&mut room, batch, NOW).is_err());
    let mut batch = initial();
    batch["to_device"] = json!({"events":[{"type":"m.room.encrypted"}]});
    assert_eq!(
        profile.apply(&mut room, batch, NOW).unwrap().messages.len(),
        1
    );
    let peer = selected(&room).unwrap();
    let key = corgos_net::pki::encode_base64(&[9; 32]);
    let media = json!({"index":7,"key":key});
    let content = json!({"member_id":MEMBER, "room_id":ROOM, "media_key":media,
        "keys":media,"member":{"id":MEMBER,"claimed_device_id":"CAM"}});
    assert_eq!(
        peer.media(ROOM, KEYS, &content).unwrap(),
        (7, key.trim_end_matches('='))
    );
    assert!(peer.media(ROOM, "m.room_key", &content).is_err());
    for (path, value) in [
        ("/member_id", json!("other")),
        ("/room_id", json!("!other:example.org")),
        ("/keys/index", json!(8)),
        ("/member/id", json!("other")),
        ("/member/claimed_device_id", json!("SOMEONE_ELSE")),
    ] {
        let mut bad = content.clone();
        *bad.pointer_mut(path).unwrap() = value;
        assert!(peer.media(ROOM, KEYS, &bad).is_err());
    }
    for bad in [
        json!({"index":256,"key":key}),
        json!({"index":1,"key":"abc"}),
        json!({"index":1,"key":"A".repeat(43)}),
    ] {
        let mut changed = content.clone();
        changed["media_key"] = bad.clone();
        changed["keys"] = bad;
        assert!(peer.media(ROOM, KEYS, &changed).is_err());
    }
    let mut other = initial();
    let row = &mut other["rooms"]["join"][ROOM]["state_after"]["events"][3];
    row["origin_server_ts"] = json!(2000);
    profile.apply(&mut room, other, NOW).unwrap();
    assert!(selected(&room).unwrap() != peer);
}

#[test]
fn ringing_sync_collects_ciphertexts_without_trusting_cleartext_signals() {
    use super::rtc::{calls, sync_path_for};
    let path = sync_path_for(ROOM, Some("cursor"), 750, true).unwrap();
    assert!(path.contains("m.room.encrypted"));
    assert!(!path.contains(calls::NOTICE));
    assert!(!sync_path_for(ROOM, None, 0, false)
        .unwrap()
        .contains("m.room.encrypted"));
    let mut profile = Profile::default();
    let mut room = Room::new(ROOM);
    let mut batch = initial();
    let ctrl = json!({"type":calls::NOTICE, "event_id":"$forged","sender":USER,"origin_server_ts":1000,
        "content":calls::notification("$call",1000)});
    let cipher = json!({"type":"m.room.encrypted","event_id":"$cipher","sender":USER,
        "content":{"algorithm":"m.megolm.v1.aes-sha2"}});
    let joined = &mut batch["rooms"]["join"][ROOM];
    for key in ["timeline", "sticky", "msc4354_sticky"] {
        joined[key] = json!({"events":[ctrl,cipher]});
    }
    let events = profile.apply(&mut room, batch, NOW).unwrap();
    assert_eq!(events.timeline, [cipher.clone(), cipher.clone(), cipher]);
    assert!(room
        .signals
        .incoming(&room, "@bob:example.org", NOW.now)
        .is_none());
    let bad = json!({"next_batch":"changed","rooms":{"join":{ROOM:{"timeline":{"events":[
        {"type":"m.room.encrypted","room_id":"!another:example.org"}]}}}}});
    assert!(profile.apply(&mut room, bad, NOW).is_err());
    assert_eq!(room.cursor, "element-1");
}

#[test]
fn calls_claim_a_single_signed_one_time_key_for_the_verified_peer() {
    let mut doc =
        json!({"one_time_keys":{USER:{"CAM":{"signed_curve25519:123":{"key":"example"}}}}});
    assert_eq!(claimed(&doc, USER, "CAM").unwrap()["key"], "example");
    assert!(claimed(&doc, USER, "SECOND").is_err());
    assert!(claimed(&doc, "@second:example.org", "CAM").is_err());
    doc["failures"] = json!({"server":{}});
    assert!(claimed(&doc, USER, "CAM").is_err());
    doc["failures"] = json!({});
    for bad in [
        json!({}),
        json!({"curve25519:one":{}}),
        json!({"signed_curve25519:":{}}),
        json!({"signed_curve25519:one":{},"signed_curve25519:two":{}}),
    ] {
        doc["one_time_keys"][USER]["CAM"] = bad;
        assert!(claimed(&doc, USER, "CAM").is_err());
    }
}

#[test]
fn protected_v12_creation_fallback_requires_the_same_policy() {
    let name = format!("!{}", "a".repeat(43));
    let room = name.as_str();
    let proof = json!({"type":"m.room.encryption", "state_key":"", "event_id":"$encryption",
        "content":{"algorithm":"m.megolm.v1.aes-sha2"}});
    let create = json!({"type":"m.room.create","state_key":"","content":{"room_version":"12"}});
    let doc = json!({"rooms":{"join":{room:{"state_after":{"events":[proof]}}}}});
    let check = |protected: bool, rows: Value| {
        let mut data = doc.clone();
        super::rtc::complete_create_for(&mut data, room, protected, |_| Ok(rows))
    };
    assert!(check(false, json!([create, proof])).is_err());
    assert!(check(true, json!([create, proof])).is_ok());
    assert!(check(true, json!([create])).is_err());
    assert!(check(true, json!([create, proof, proof])).is_err());
    let mut changed = proof.clone();
    changed["event_id"] = json!("$other");
    assert!(check(true, json!([create, changed])).is_err());
    let mut changed = proof.clone();
    changed["content"]["algorithm"] = json!("other");
    assert!(check(true, json!([create, changed])).is_err());
}
