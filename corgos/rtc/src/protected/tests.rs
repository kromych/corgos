extern crate std;

use super::{bridge::Authority, *};
use alloc::{format, vec};
use base64ct::{Base64Unpadded, Encoding};
use std::io::{Read, Write};

const ALICE: &str = "@alice:test:DEVICE";
const BOB: &str = "@bob:test:OTHER";
const OPUS: &[u8] = &[0xf8, 0xff, 0xfe];
const KEY: &[u8] = &[0x10, 0, 0, 0x9d, 1, 0x2a, 16, 0, 16, 0, 0x55, 0x22];
const DELTA: &[u8] = &[0x11, 0, 0, 0x56, 0x7b];

fn random() -> [u8; 32] {
    let mut key = [0; 32];
    std::fs::File::open("/dev/urandom")
        .unwrap()
        .read_exact(&mut key)
        .unwrap();
    key
}

fn authority<'a>(sending: bool, peers: &'a [String]) -> Authority<'a> {
    Authority {
        owner: 42,
        generation: 7,
        expires_ms: 15_000,
        room: "!room:test",
        local: if sending { ALICE } else { BOB },
        peers,
    }
}

struct Fixture {
    curve: [u8; 32],
    key: [u8; 32],
}

impl Fixture {
    fn new() -> Self {
        Self {
            curve: random(),
            key: random(),
        }
    }

    fn rotate(&self) -> Self {
        Self {
            curve: self.curve,
            key: random(),
        }
    }

    fn wire(&self, sending: bool, index: u8, expires: u64, len: usize) -> String {
        let direction = if sending { "tx" } else { "rx" };
        let curve = Base64Unpadded::encode_string(&self.curve);
        let key = Base64Unpadded::encode_string(&self.key[..len]);
        format!("key-v1\0{}\0{}\0{expires}\0{direction}\0!room:test\0member\0@alice:test\0DEVICE\0{curve}\0{ALICE}\0{index}\0{key}", 42, 7)
    }

    fn grant(&self, sending: bool, index: u8, expires: u64) -> VerifiedKey {
        let frame = self.wire(sending, index, expires, 32);
        let peers = [ALICE.into()];
        let auth = authority(sending, if sending { &[] } else { &peers });
        bridge::parse(frame.as_bytes(), &auth, 100).unwrap()
    }

    fn pair(&self) -> (Keys, Keys) {
        let mut tx = Keys::default();
        let mut rx = Keys::default();
        tx.install(self.grant(true, 255, 10_000), 100).unwrap();
        rx.install(self.grant(false, 255, 10_000), 100).unwrap();
        (tx, rx)
    }
}

#[test]
fn strict_authenticated_lease_and_identity() {
    let f = Fixture::new();
    let wire = f.wire(false, 255, 10_000, 32);
    let peers = [ALICE.into()];
    let auth = authority(false, &peers);
    let parse = |s: &str| bridge::parse(s.as_bytes(), &auth, 100);
    let grant = parse(&wire).unwrap();
    assert_eq!(grant.participant(), ALICE);
    assert_eq!(grant.index(), 255);
    assert!(!grant.sending());
    for i in 0..wire.len() {
        assert!(parse(&wire[..i]).is_err());
    }
    for (field, value) in [
        (0, "key-v2"),
        (1, "1"),
        (1, "042"),
        (1, "43"),
        (2, "8"),
        (3, "15001"),
        (3, "100"),
        (4, "tx"),
        (4, "raw"),
        (5, "!other:test"),
        (6, ""),
        (7, "alice:test"),
        (7, "@alice:"),
        (8, "invalid\n"),
        (9, "x"),
        (10, BOB),
        (10, "@eve:test:OTHER"),
        (11, "256"),
        (11, "00"),
        (11, "-1"),
        (11, "+1"),
        (12, "malformed"),
    ] {
        let mut fields = wire.split('\0').collect::<Vec<_>>();
        fields[field] = value;
        assert!(parse(&fields.join("\0")).is_err());
    }
    assert!(parse(&(wire.clone() + "\0")).is_err());
    assert!(parse(&(wire.clone() + "\n")).is_err());
    assert!(parse(&"a".repeat(2049)).is_err());
    assert!(bridge::parse(wire.as_bytes(), &authority(false, &[]), 100).is_err());
    let duplicate = [ALICE.into(), ALICE.into()];
    assert!(bridge::parse(wire.as_bytes(), &authority(false, &duplicate), 100).is_err());
    let long = Authority {
        expires_ms: 15_101,
        ..auth
    };
    assert!(bridge::parse(wire.as_bytes(), &long, 100).is_err());
    let short = f.wire(false, 255, 10_000, 16);
    assert!(parse(&short).is_err());
}

#[test]
fn headers_tags_and_replay() {
    let (mut tx, mut rx) = Fixture::new().pair();
    for (codec, plain, clear, id, ts) in [
        (Codec::Opus, OPUS, 1, 1, 10),
        (Codec::Vp8, KEY, 10, 2, 20),
        (Codec::Vp8, DELTA, 3, 2, 30),
    ] {
        let encoded = tx.encrypt(codec, id, ts, plain, 100).unwrap();
        assert_eq!(encoded.len(), plain.len() + OVERHEAD);
        assert_eq!(&encoded[..clear], &plain[..clear]);
        assert_eq!(&encoded[encoded.len() - 2..], &[12, 255]);
        assert!(tx.decrypt(codec, &encoded, 100).is_err());
        assert!(rx.encrypt(codec, id, ts, plain, 100).is_err());
        for i in 0..encoded.len() {
            assert!(rx.decrypt(codec, &encoded[..i], 100).is_err());
            let mut bad = encoded.clone();
            bad[i] ^= 2;
            assert!(rx.decrypt(codec, &bad, 100).is_err());
        }
        assert_eq!(rx.decrypt(codec, &encoded, 100).unwrap(), plain);
        assert!(rx.decrypt(codec, &encoded, 100).is_err());
        assert!(tx.encrypt(codec, id, ts, plain, 100).is_err());
    }
}

#[test]
fn lease_refresh_cannot_change_identity_or_reset_replay() {
    let f = Fixture::new();
    let (mut tx, mut rx) = f.pair();
    let first = tx.encrypt(Codec::Opus, 1, 100, OPUS, 200).unwrap();
    rx.decrypt(Codec::Opus, &first, 200).unwrap();
    assert!(rx.install(f.grant(true, 255, 12_000), 300).is_err());
    assert!(rx
        .install(Fixture::new().grant(false, 0, 12_000), 300)
        .is_err());
    let mut other = f.grant(false, 255, 12_000);
    other.binding.member = "replacement".into();
    assert!(rx.install(other, 300).is_err());
    assert!(rx.install(f.grant(false, 255, 9_000), 300).is_err());
    assert!(rx
        .install(f.rotate().grant(false, 255, 12_000), 300)
        .is_err());
    tx.install(f.grant(true, 255, 12_000), 300).unwrap();
    rx.install(f.grant(false, 255, 12_000), 300).unwrap();
    assert!(rx.decrypt(Codec::Opus, &first, 10_100).is_err());
    assert!(tx.encrypt(Codec::Opus, 1, 100, OPUS, 10_100).is_err());
    let next = tx.encrypt(Codec::Opus, 1, 200, OPUS, 10_100).unwrap();
    assert_eq!(rx.decrypt(Codec::Opus, &next, 10_100).unwrap(), OPUS);
    assert!(rx.active(11_999));
    assert!(!rx.active(12_000));
    rx.expire(12_000);
    assert!(rx.install(f.grant(false, 255, 15_000), 12_001).is_err());
    assert!(tx.encrypt(Codec::Opus, 1, 300, OPUS, 12_000).is_err());
    assert!(tx.current.is_none() && rx.current.is_none());
}

#[test]
fn rotation_wrap_grace_and_revocation() {
    let f = Fixture::new();
    let (mut tx, mut rx) = f.pair();
    let old1 = tx.encrypt(Codec::Opus, 1, 100, OPUS, 100).unwrap();
    let old2 = tx.encrypt(Codec::Opus, 1, 200, OPUS, 100).unwrap();
    let next = f.rotate();
    assert!(rx.install(f.grant(false, 0, 10_000), 200).is_err());
    assert!(rx.install(next.grant(false, 1, 10_000), 200).is_err());
    rx.install(next.grant(false, 0, 10_000), 200).unwrap();
    tx.install(next.grant(true, 0, 10_000), 200).unwrap();
    assert!(tx.previous.is_none());
    let new = tx.encrypt(Codec::Opus, 1, 300, OPUS, 200).unwrap();
    assert_eq!(new.last(), Some(&0));
    assert_eq!(rx.decrypt(Codec::Opus, &new, 200).unwrap(), OPUS);
    assert_eq!(rx.decrypt(Codec::Opus, &old1, 3_199).unwrap(), OPUS);
    assert!(rx.decrypt(Codec::Opus, &old2, 3_200).is_err());
    assert!(rx.previous.is_none());
    assert!(rx.install(f.grant(false, 1, 11_000), 3_300).is_err());
    rx.install(next.rotate().grant(false, 1, 11_000), 3_300)
        .unwrap();
    let delayed = tx.encrypt(Codec::Opus, 1, 400, OPUS, 3_300).unwrap();
    rx.revoke();
    assert!(rx.decrypt(Codec::Opus, &delayed, 3_400).is_err());
    assert!(rx.current.is_none() && rx.previous.is_none());
    assert!(rx
        .install(next.rotate().grant(false, 2, 11_000), 3_400)
        .is_err());
}

#[test]
fn source_and_clock_bounds() {
    let (mut tx, mut rx) = Fixture::new().pair();
    let mut frames = Vec::new();
    for i in 0..130 {
        frames.push(
            tx.encrypt(Codec::Opus, 1, (u32::MAX - 1).wrapping_add(i), OPUS, 200)
                .unwrap(),
        );
    }
    for i in [0, 129, 2, 127] {
        assert_eq!(rx.decrypt(Codec::Opus, &frames[i], 200).unwrap(), OPUS);
    }
    for i in [1, 127, 129] {
        assert!(rx.decrypt(Codec::Opus, &frames[i], 200).is_err());
    }
    assert!(tx.encrypt(Codec::Vp8, 1, 3000, KEY, 200).is_err());
    assert!(tx.encrypt(Codec::Vp8, 2, 3000, &KEY[..9], 200).is_err());
    assert!(tx.encrypt(Codec::Opus, 2, 3000, &[], 200).is_err());
    assert!(tx.encrypt(Codec::Opus, 2, 3000, &[0; 1473], 200).is_err());
    assert!(tx
        .encrypt(Codec::Vp8, 2, 3000, &vec![0; 524289], 200)
        .is_err());
    for id in 2..=MAX_SOURCES as u32 {
        tx.encrypt(Codec::Opus, id, 100, OPUS, 200).unwrap();
    }
    assert!(tx.encrypt(Codec::Opus, 9, 100, OPUS, 200).is_err());
    let mut source = Source::first(7, Codec::Opus, 100, MODULUS - 1);
    source
        .accept(Source::first(7, Codec::Opus, 110, 0))
        .unwrap();
    source.elapsed = u32::MAX as u64;
    assert!(source
        .accept(Source::first(7, Codec::Opus, 120, 1))
        .is_err());
}

#[test]
#[ignore = "requires Node and the pinned Element desktop fixture"]
fn stock_worker() {
    use serde_json::{json, Value};
    use std::process::{Command, Stdio};

    let f = Fixture::new();
    let (mut tx, mut rx) = f.pair();
    let mut raw = Vec::new();
    let mut sealed = Vec::new();
    let frames = [
        (Codec::Opus, OPUS, None),
        (Codec::Vp8, KEY, Some("key")),
        (Codec::Vp8, DELTA, Some("delta")),
    ];
    for (i, (codec, frame, kind)) in frames.iter().enumerate() {
        raw.push(json!({"data":frame,"type":kind}));
        let data = tx.encrypt(*codec, i as u32 + 8, 1234, frame, 100).unwrap();
        sealed.push(json!({"data":data,"type":kind}));
    }
    // Fresh synthetic input key, never passed on argv, on disk or in logs.
    let input = json!({"key":&f.key,"index":255,"raw":raw,"sealed":sealed});
    let mut child = Command::new("node")
            .arg("src/protected/element_worker.mjs")
            .arg("../../target/element-fixture/element-v1.12.38/widgets/element-call/assets/livekit-client.e2ee.worker-DvT-EaAv.js.map")
            .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(&serde_json::to_vec(&input).unwrap())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "stock LiveKit worker failed: {}",
        output.status
    );
    let result: Value = serde_json::from_slice(&output.stdout).unwrap();
    for (i, (codec, frame, _)) in frames.iter().enumerate() {
        assert_eq!(result["decoded"][i], json!(frame));
        let packet: Vec<u8> = serde_json::from_value(result["encoded"][i].clone()).unwrap();
        assert_eq!(packet.last(), Some(&255));
        assert_eq!(rx.decrypt(*codec, &packet, 100).unwrap(), *frame);
    }
}
