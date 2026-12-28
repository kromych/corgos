use super::*;
use vodozemac::megolm::{GroupSession, SessionConfig as GroupConfig};

const NOTICE: &str = "org.matrix.msc4075.rtc.notification";
const DECLINE: &str = "org.matrix.msc4310.rtc.decline";

fn pair() -> (Device, Device, VerifiedDevice, VerifiedDevice) {
    let mut a = Device::new(ALICE, "A").unwrap();
    let mut b = Device::new(BOB, "B").unwrap();
    let alice = peer(&a.prepare_upload(50).unwrap());
    let upload = b.prepare_upload(49).unwrap();
    let bob = peer(&upload);
    b.mark_uploaded();
    a.trust(&bob).unwrap();
    b.trust(&alice).unwrap();
    a.establish(&bob, claim(&upload)).unwrap();
    (a, b, alice, bob)
}

fn notice() -> Value {
    json!({"notification_type":"ring","lifetime":30000,"sender_ts":123456,
        "m.call.intent":"video","slot_id":"m.call#ROOM","msc4354_sticky_key":"m.call#ROOM",
        "m.mentions":{"room":true,"user_ids":[]},
        "m.relates_to":{"rel_type":"m.reference","event_id":"$membership"}})
}

fn timeline(sender: &str, id: &str, content: Value) -> Value {
    json!({"type":"m.room.encrypted","sender":sender,"room_id":ROOM,
        "event_id":id,"origin_server_ts":123456,"content":content})
}

#[test]
fn ring_and_decline_use_fresh_sessions_and_persist_the_replay_floor() {
    let (mut a, mut b, alice, bob) = pair();
    let (delivery, content) = a.prepare_ring(&bob, ROOM, NOTICE, &notice()).unwrap();
    let event = timeline(ALICE, "$signal", content);
    assert!(matches!(
        b.decrypt_ring(&alice, ROOM, &event),
        Err(Error::MissingSession)
    ));
    let key = b.decrypt(ALICE, &delivery).unwrap();
    assert_eq!(key.event_type(), "m.room_key");
    b.import_room_key(&key, ROOM).unwrap();
    let mut b = restart(&b);
    let signal = b.decrypt_ring(&alice, ROOM, &event).unwrap();
    assert_eq!(signal.event_type(), NOTICE);
    assert_eq!(signal.content(), &notice());
    assert_eq!(signal.user_id(), ALICE);
    assert_eq!(signal.device_id(), "A");
    assert_eq!(signal.event_id(), "$signal");
    b.set_cursor(ROOM, "batch_after_notice").unwrap();
    let mut b = restart(&b);
    assert_eq!(b.cursor(ROOM), Some("batch_after_notice"));
    b.import_room_key(&key, ROOM).unwrap();
    let mut duplicate = event.clone();
    duplicate["event_id"] = json!("$different-id");
    assert!(matches!(
        b.decrypt_ring(&alice, ROOM, &duplicate),
        Err(Error::Replay)
    ));

    let decline = json!({"m.relates_to":{"rel_type":"m.reference","event_id":signal.event_id()}});
    let (key, reply) = b.prepare_ring(&alice, ROOM, DECLINE, &decline).unwrap();
    let key = a.decrypt(BOB, &key).unwrap();
    a.import_room_key(&key, ROOM).unwrap();
    let answer = a
        .decrypt_ring(&bob, ROOM, &timeline(BOB, "$reply", reply))
        .unwrap();
    assert_eq!(answer.event_type(), DECLINE);
    assert_eq!(answer.content(), &decline);
    let (_, fresh) = a.prepare_ring(&bob, ROOM, NOTICE, &notice()).unwrap();
    assert_ne!(event["content"]["session_id"], fresh["session_id"]);
}

#[test]
fn authenticated_reference_and_envelope_bindings_are_mandatory() {
    let (mut a, mut b, alice, bob) = pair();
    let (delivery, content) = a.prepare_ring(&bob, ROOM, NOTICE, &notice()).unwrap();
    let event = timeline(ALICE, "$signal", content);
    let key = b.decrypt(ALICE, &delivery).unwrap();
    assert_eq!(b.import_room_key(&key, "!other"), Err(Error::Message));
    b.import_room_key(&key, ROOM).unwrap();
    for field in [
        "/room_id",
        "/sender",
        "/event_id",
        "/content/device_id",
        "/content/sender_key",
        "/content/m.relates_to/event_id",
        "/content/m.relates_to/rel_type",
        "/content/ciphertext",
    ] {
        let mut invalid = event.clone();
        *invalid.pointer_mut(field).unwrap() = json!("changed");
        assert!(b.decrypt_ring(&alice, ROOM, &invalid).is_err());
    }
    let mut redirected = event.clone();
    redirected["content"]["m.relates_to"]["event_id"] = json!("$other");
    assert!(matches!(
        b.decrypt_ring(&alice, ROOM, &redirected),
        Err(Error::Message)
    ));
    let mut redacted = event.clone();
    redacted["unsigned"] = json!({"redacted_because":{}});
    assert!(b.decrypt_ring(&alice, ROOM, &redacted).is_err());
    assert!(b.decrypt_ring(&alice, ROOM, &event).is_ok());
    b.revoke(ALICE, "A");
    assert!(matches!(
        b.decrypt_ring(&alice, ROOM, &event),
        Err(Error::Trust)
    ));
    b.trust(&alice).unwrap();
    assert!(matches!(
        b.decrypt_ring(&alice, ROOM, &event),
        Err(Error::MissingSession)
    ));
}

#[test]
fn only_the_intended_device_accepts_direct_room_keys() {
    let (mut a, mut b, alice, bob) = pair();
    let mut different = Device::new(BOB, "OTHER").unwrap();
    different.trust(&alice).unwrap();
    let (delivery, _) = a.prepare_ring(&bob, ROOM, NOTICE, &notice()).unwrap();
    let key = b.decrypt(ALICE, &delivery).unwrap();
    assert_eq!(different.import_room_key(&key, ROOM), Err(Error::Trust));
    let forwarded = a
        .encrypt(&bob, "m.forwarded_room_key", key.content())
        .unwrap();
    let forwarded = b.decrypt(ALICE, &forwarded).unwrap();
    assert_eq!(b.import_room_key(&forwarded, ROOM), Err(Error::Unsupported));
    let mut wrong = key.content().clone();
    wrong["session_id"] = json!("another-session");
    let wrong = a.encrypt(&bob, "m.room_key", &wrong).unwrap();
    let wrong = b.decrypt(ALICE, &wrong).unwrap();
    assert_eq!(b.import_room_key(&wrong, ROOM), Err(Error::Message));
    let added = peer(&different.prepare_upload(50).unwrap());
    assert_eq!(a.only_trusted(BOB).unwrap().ed25519(), bob.ed25519());
    a.trust(&added).unwrap();
    assert!(matches!(a.only_trusted(BOB), Err(Error::Trust)));
    a.revoke(BOB, "B");
    assert_eq!(a.only_trusted(BOB).unwrap().ed25519(), added.ed25519());
    a.revoke(BOB, "OTHER");
    assert!(matches!(a.only_trusted(BOB), Err(Error::Trust)));
}

#[test]
fn a_call_only_device_cannot_send_or_open_chat() {
    let (mut a, mut b, alice, bob) = pair();
    assert_eq!(
        a.prepare_ring(&bob, ROOM, "m.room.message", &notice()),
        Err(Error::Unsupported)
    );
    let mut bad = notice();
    bad["m.call.intent"] = json!("audio");
    assert_eq!(
        a.prepare_ring(&bob, ROOM, NOTICE, &bad),
        Err(Error::Message)
    );
    let mut extension = notice();
    extension["m.relates_to"]["private"] = json!("must stay encrypted");
    assert_eq!(
        a.prepare_ring(&bob, ROOM, NOTICE, &extension),
        Err(Error::Message)
    );
    let mut group = GroupSession::new(GroupConfig::version_1());
    let key = json!({"room_id":ROOM,"algorithm":MEGOLM,"session_id":group.session_id(),"session_key":group.session_key().to_base64()});
    let delivery = a.encrypt(&bob, "m.room_key", &key).unwrap();
    let key = b.decrypt(ALICE, &delivery).unwrap();
    b.import_room_key(&key, ROOM).unwrap();
    for (room, kind, result) in [
        (ROOM, "m.room.message", Error::Unsupported),
        ("!other", NOTICE, Error::Message),
    ] {
        let plain = json!({"room_id":room,"type":kind,"content":notice()});
        let encrypted = group.encrypt(serde_json::to_vec(&plain).unwrap());
        let event = timeline(
            ALICE,
            "$signal",
            json!({"sender_key":alice.curve25519(),"device_id":"A",
            "algorithm":MEGOLM,"session_id":group.session_id(),"ciphertext":encrypted.to_base64(),
            "m.relates_to":notice()["m.relates_to"]}),
        );
        assert_eq!(b.decrypt_ring(&alice, ROOM, &event).err(), Some(result));
    }
}

#[test]
fn bounded_room_keys_do_not_displace_the_sync_cursor() {
    let (mut a, mut b, alice, bob) = pair();
    b.set_cursor(ROOM, "last_batch").unwrap();
    let mut events = Vec::new();
    for _ in 0..=crate::ring::MAX_SESSIONS {
        let (key, wire) = a.prepare_ring(&bob, ROOM, NOTICE, &notice()).unwrap();
        let delivered = b.decrypt(ALICE, &key).unwrap();
        b.import_room_key(&delivered, ROOM).unwrap();
        events.push(timeline(ALICE, "$event", wire));
    }
    let mut b = restart(&b);
    assert_eq!(b.rooms.len(), crate::ring::MAX_SESSIONS);
    assert_eq!(b.cursor(ROOM), Some("last_batch"));
    assert!(matches!(
        b.decrypt_ring(&alice, ROOM, &events[0]),
        Err(Error::MissingSession)
    ));
    assert!(b.decrypt_ring(&alice, ROOM, events.last().unwrap()).is_ok());
}
