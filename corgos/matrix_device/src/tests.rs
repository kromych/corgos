//! Fresh, disposable devices only. Verify the wire envelope against a peer that
//! uses the upstream Olm and SAS APIs directly.
mod ring;

use super::*;
use vodozemac::{
    olm::{OlmMessage, SessionConfig},
    sas::Sas,
};

const ALICE: &str = "@alice:matrix.test";
const BOB: &str = "@bob:matrix.test";
const ROOM: &str = "!call:matrix.test";
const KIND: &str = "m.rtc.encryption_key";

fn restart(device: &Device) -> Device {
    let sealed = device.seal().unwrap();
    Device::restore(
        device.user_id(),
        device.device_id(),
        &sealed.key,
        &sealed.text,
    )
    .unwrap()
}

fn peer(upload: &Value) -> VerifiedDevice {
    let doc = &upload["device_keys"];
    VerifiedDevice::parse(
        doc["user_id"].as_str().unwrap(),
        doc["device_id"].as_str().unwrap(),
        doc,
    )
    .unwrap()
}

fn claim(upload: &Value) -> &Value {
    upload["one_time_keys"]
        .as_object()
        .unwrap()
        .values()
        .next()
        .unwrap()
}

#[test]
fn persisted_pending_upload_reuses_signed_keys_after_a_lost_response() {
    let mut device = Device::new(ALICE, "A").unwrap();
    let upload = device.prepare_upload(0).unwrap();
    let count = upload["one_time_keys"].as_object().unwrap().len();
    assert_eq!(count, 50);
    let mut restored = restart(&device);
    assert_eq!(restored.prepare_upload(count).unwrap(), upload);
    restored.mark_uploaded();
    let mut renewed = restart(&restored);
    assert_eq!(
        renewed.prepare_upload(count).unwrap()["one_time_keys"],
        json!({})
    );
    let refreshed = renewed.prepare_upload(count - 1).unwrap();
    assert_eq!(refreshed["device_keys"], upload["device_keys"]);
    assert_eq!(refreshed["one_time_keys"].as_object().unwrap().len(), 1);
    assert_ne!(claim(&refreshed), claim(&upload));
    peer(&upload).one_time_key(claim(&refreshed)).unwrap();
}

#[test]
fn user_device_and_fingerprints_are_pinned_together() {
    let mut a = Device::new(ALICE, "A").unwrap();
    let b = Device::new(BOB, "B").unwrap().prepare_upload(0).unwrap();
    let mut doc = b["device_keys"].clone();
    assert!(VerifiedDevice::parse(ALICE, "B", &doc).is_err());
    assert!(VerifiedDevice::parse(BOB, "A", &doc).is_err());
    doc["unsigned"] = json!({"device_display_name":"updated by server"});
    let bob = VerifiedDevice::parse(BOB, "B", &doc).unwrap();
    assert_eq!(a.establish(&bob, claim(&b)), Err(Error::Trust));
    a.trust(&bob).unwrap();
    assert!(restart(&a).is_trusted(&bob));
    doc["keys"]["curve25519:B"] = json!(a.curve25519());
    assert!(matches!(
        VerifiedDevice::parse(BOB, "B", &doc),
        Err(Error::Signature)
    ));
    let replacement = peer(&Device::new(BOB, "B").unwrap().prepare_upload(0).unwrap());
    assert_eq!(a.trust(&replacement), Err(Error::Trust));
    let mut incomplete = claim(&b).clone();
    incomplete["signatures"] = json!({});
    assert_eq!(a.establish(&bob, &incomplete), Err(Error::Signature));
    assert!(!a.has_session(&bob));
}

#[test]
fn peer_exchange_survives_restart_and_rejects_replay_and_revocation() {
    let mut a = Device::new(ALICE, "A").unwrap();
    let mut b = Device::new(BOB, "B").unwrap();
    let alice = peer(&a.prepare_upload(0).unwrap());
    let upload = b.prepare_upload(0).unwrap();
    let bob = peer(&upload);
    b.mark_uploaded();
    a.trust(&bob).unwrap();
    b.trust(&alice).unwrap();
    a.establish(&bob, claim(&upload)).unwrap();
    let body = json!({"room_id":ROOM,"member_id":"test"});
    let msg = a.encrypt(&bob, KIND, &body).unwrap();
    assert!(b.decrypt(BOB, &msg).is_err());
    let received = b.decrypt(ALICE, &msg).unwrap();
    assert_eq!(received.user_id(), ALICE);
    assert_eq!(received.device_id(), "A");
    assert_eq!(received.curve25519(), a.curve25519());
    assert_eq!(received.event_type(), KIND);
    assert_eq!(received.content(), &body);
    b.set_cursor(ROOM, "batch_123").unwrap();
    let mut b = restart(&b);
    assert_eq!(b.cursor(ROOM), Some("batch_123"));
    assert_eq!(b.cursor("!other"), None);
    assert!(b.decrypt(ALICE, &msg).is_err());
    let reply = b.encrypt(&alice, KIND, &body).unwrap();
    assert_eq!(restart(&a).decrypt(BOB, &reply).unwrap().content(), &body);
    b.revoke(ALICE, "A");
    assert!(!b.is_trusted(&alice));
    b.trust(&alice).unwrap();
    assert!(!b.has_session(&alice));
}

#[test]
fn checkpoint_requires_the_correct_commit_record_and_device() {
    let mut a = Device::new(ALICE, "A").unwrap();
    a.prepare_upload(0).unwrap();
    let mut snapshot = a.seal().unwrap();
    assert!(snapshot.text.len() > 4096);
    let other = a.seal().unwrap();
    assert!(Device::restore(ALICE, "B", &snapshot.key, &snapshot.text).is_err());
    assert!(Device::restore(BOB, "A", &snapshot.key, &snapshot.text).is_err());
    assert!(Device::restore(ALICE, "A", &other.key, &snapshot.text).is_err());
    snapshot.text.truncate(snapshot.text.len() - 5);
    assert!(Device::restore(ALICE, "A", &snapshot.key, &snapshot.text).is_err());
}

#[test]
fn reference_peer_verifies_the_upload_and_exchanges_olm() {
    let mut a = Device::new(ALICE, "A").unwrap();
    let upload = a.prepare_upload(0).unwrap();
    let alice = peer(&upload);
    a.mark_uploaded();
    let b = Account::new();
    let ed = b.ed25519_key().to_base64();
    let curve = b.curve25519_key().to_base64();
    let mut keys = json!({"user_id":BOB,"device_id":"B","algorithms":[OLM,MEGOLM],
        "keys":{"ed25519:B":ed,"curve25519:B":curve}});
    keys["signatures"] =
        json!({BOB:{"ed25519:B":b.sign(serde_json::to_vec(&keys).unwrap()).to_base64()}});
    let bob = VerifiedDevice::parse(BOB, "B", &keys).unwrap();

    let one = Sas::new();
    let two = Sas::new();
    let public = one.public_key();
    let initiator = one.diffie_hellman(two.public_key()).unwrap();
    let responder = two.diffie_hellman(public).unwrap();
    let info = "Matrix device verification fixture";
    assert_eq!(
        initiator.bytes(info).emoji_indices(),
        responder.bytes(info).emoji_indices()
    );
    let tag = responder.calculate_mac(&ed, info);
    initiator.verify_mac(bob.ed25519(), info, &tag).unwrap();
    a.trust(&bob).unwrap();

    let mut session = b
        .create_outbound_session(
            SessionConfig::version_1(),
            keys::curve(alice.curve25519()).unwrap(),
            alice.one_time_key(claim(&upload)).unwrap(),
        )
        .unwrap();
    let mut inner = json!({"sender":BOB,"keys":{"ed25519":ed},"recipient":ALICE,
        "recipient_keys":{"ed25519":alice.ed25519()},"type":KIND,"content":{"room_id":ROOM}});
    let mut send = |value: &Value| {
        json!({"algorithm":OLM,"sender_key":curve,"ciphertext":{
            alice.curve25519():session.encrypt(serde_json::to_vec(value).unwrap()).unwrap()
        }})
    };
    inner["recipient"] = json!(BOB);
    assert!(a.decrypt(BOB, &send(&inner)).is_err());
    assert!(!a.has_session(&bob));
    inner["recipient"] = json!(ALICE);
    let received = a.decrypt(BOB, &send(&inner)).unwrap();
    assert_eq!(received.content()["room_id"], ROOM);
    let reply = a.encrypt(&bob, KIND, &json!({"room_id":ROOM})).unwrap();
    let msg: OlmMessage = serde_json::from_value(reply["ciphertext"][curve].clone()).unwrap();
    let payload: Value = serde_json::from_slice(&session.decrypt(&msg).unwrap()).unwrap();
    assert_eq!(payload["sender"], ALICE);
    assert_eq!(payload["sender_device"], "A");
    assert_eq!(payload["recipient_keys"]["ed25519"], ed);
}
