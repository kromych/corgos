use super::*;
use crate::classic::{Link, LinkId};
use alloc::vec;

// Attribute rows in wire order, without the enclosing sequence headers.
const HF: &[u8] = b"\x09\x00\x00\x0a\x00\x01\x00\x01\
    \x09\x00\x01\x35\x06\x19\x11\x1e\x19\x12\x03\
    \x09\x00\x04\x35\x0c\x35\x03\x19\x01\x00\x35\x05\x19\x00\x03\x08\x0b\
    \x09\x00\x09\x35\x08\x35\x06\x19\x11\x1e\x09\x01\x09\
    \x09\x03\x11\x09\x00\x07";
const SINK: &[u8] = b"\x09\x00\x00\x0a\x00\x01\x00\x02\
    \x09\x00\x01\x35\x03\x19\x11\x0b\
    \x09\x00\x04\x35\x10\x35\x06\x19\x01\x00\x09\x00\x19\x35\x06\x19\x00\x19\x09\x01\x03\
    \x09\x00\x09\x35\x08\x35\x06\x19\x11\x0d\x09\x01\x04";
const HEADSET: Service = Service {
    handle: 0x10001,
    profile_version: 0x109,
    features: Some(7),
    endpoint: Endpoint::HandsFree { channel: 11 },
};

fn channel(generation: u64, psm: Psm) -> ChannelId {
    let id = LinkId::new(generation).unwrap();
    Link::new(id, true).unwrap().connect(0, id, psm).unwrap()
}

fn client() -> Client {
    Client::new(channel(1, Psm::Sdp), 672).unwrap()
}

fn records(rows: &[&[u8]]) -> Vec<u8> {
    let mut bytes = vec![0x36, 0, 0];
    for row in rows {
        bytes.extend_from_slice(&[0x35, row.len() as u8]);
        bytes.extend_from_slice(row);
    }
    let len = (bytes.len() - 3) as u16;
    bytes[1..3].copy_from_slice(&len.to_be_bytes());
    bytes
}

fn response(transaction: u8, fragment: &[u8], state: &[u8]) -> Vec<u8> {
    let mut pdu = vec![7, 0, transaction];
    let n = fragment.len() as u16;
    pdu.extend_from_slice(&(n + 3 + state.len() as u16).to_be_bytes());
    pdu.extend_from_slice(&n.to_be_bytes());
    pdu.extend_from_slice(fragment);
    pdu.push(state.len() as u8);
    pdu.extend_from_slice(state);
    pdu
}

fn lookup(profile: Profile, attributes: &[u8]) -> Result<Reply, Error> {
    let mut c = client();
    c.start(0, profile).unwrap();
    c.receive(1, c.channel, &response(1, attributes, &[]))
}

#[test]
fn sequential_discovery_on_the_same_channel() {
    let mut c = client();
    assert_eq!(
        c.start(0, Profile::HandsFree).unwrap(),
        [
            6, 0, 1, 0, 25, 0x35, 3, 0x19, 0x11, 0x1e, 2, 0x88, 0x35, 15, 9, 0, 0, 9, 0, 1, 9, 0,
            4, 9, 0, 9, 9, 3, 0x11, 0
        ]
    );
    assert_eq!(c.start(1, Profile::AudioSink), Err(Error::Busy));
    let hf = response(1, &records(&[HF]), &[]);
    assert_eq!(c.receive(2, c.channel, &hf), Ok(Reply::Found(HEADSET)));
    let next = c.start(3, Profile::AudioSink).unwrap();
    assert_eq!(&next[1..10], &[0, 2, 0, 25, 0x35, 3, 0x19, 0x11, 0x0b]);
    assert_eq!(c.receive(4, c.channel, &hf), Err(Error::Stale));
    let sink = Service {
        handle: 0x10002,
        profile_version: 0x104,
        features: None,
        endpoint: Endpoint::AudioSink {
            avdtp_version: 0x103,
        },
    };
    let reply = response(2, &records(&[SINK]), &[]);
    assert_eq!(c.receive(5, c.channel, &reply), Ok(Reply::Found(sink)));
    assert_eq!(c.deadline_ms(), None);
    let with_features = [SINK, &[9, 3, 0x11, 9, 0, 2]].concat();
    assert_eq!(
        lookup(Profile::AudioSink, &records(&[&with_features])),
        Ok(Reply::Found(Service {
            features: Some(2),
            ..sink
        }))
    );
}

#[test]
fn reassemble_every_legal_cut_and_echo_the_opaque_state() {
    let data = records(&[HF]);
    for split in 2..=data.len() - 2 {
        let mut c = client();
        let mut first = c.start(0, Profile::HandsFree).unwrap();
        let state = [0xa5; MAX_STATE];
        let pdu = response(1, &data[..split], &state);
        first[2] = 2;
        first[4] += state.len() as u8;
        *first.last_mut().unwrap() = state.len() as u8;
        first.extend_from_slice(&state);
        assert_eq!(c.receive(1, c.channel, &pdu), Ok(Reply::Continue(first)));
        assert_eq!(c.receive(2, c.channel, &pdu), Err(Error::Stale));
        let rest = response(2, &data[split..], &[]);
        assert_eq!(c.receive(3, c.channel, &rest), Ok(Reply::Found(HEADSET)));
    }
}

#[test]
fn skip_gateway_even_when_the_profile_uuid_matches() {
    let mut ag = HF.to_vec();
    ag[7] = 3;
    ag[15] = 0x1f;
    assert_eq!(
        lookup(Profile::HandsFree, &records(&[&ag])),
        Ok(Reply::Missing)
    );
    assert_eq!(
        lookup(Profile::HandsFree, &records(&[&ag, HF])),
        Ok(Reply::Found(HEADSET))
    );
    assert_eq!(lookup(Profile::AudioSink, &[0x35, 0]), Ok(Reply::Missing));
    assert_eq!(
        lookup(Profile::HandsFree, &records(&[HF, HF])),
        Err(Error::Malformed)
    );
}

#[test]
fn normalize_only_bluetooth_base_uuids() {
    let mut row = HF[..11].to_vec();
    row.extend_from_slice(&[
        0x35, 22, 0x1c, 0, 0, 0x11, 0x1e, 0, 0, 0x10, 0, 0x80, 0, 0, 0x80, 0x5f, 0x9b, 0x34, 0xfb,
        0x1a, 0, 0, 0x12, 3,
    ]);
    row.extend_from_slice(&HF[19..]);
    assert_eq!(
        lookup(Profile::HandsFree, &records(&[&row])),
        Ok(Reply::Found(HEADSET))
    );
    row[28] ^= 1;
    assert_eq!(
        lookup(Profile::HandsFree, &records(&[&row])),
        Ok(Reply::Missing)
    );
}

#[test]
fn reject_bad_types_handles_stacks_channels_and_record_lengths() {
    for (index, value) in [
        (3, 9),
        (5, 0),
        (23, 13),
        (28, 1),
        (33, 4),
        (34, 9),
        (35, 0),
        (35, 31),
        (38, 4),
        (45, 0x1f),
        (47, 0),
        (52, 8),
    ] {
        let mut row = HF.to_vec();
        row[index] = value;
        assert_eq!(
            lookup(Profile::HandsFree, &records(&[&row])),
            Err(Error::Malformed)
        );
    }
    for index in [28, 33, 46] {
        let mut row = SINK.to_vec();
        row[index] ^= 1;
        assert_eq!(
            lookup(Profile::AudioSink, &records(&[&row])),
            Err(Error::Malformed)
        );
    }
    let data = records(&[HF]);
    for n in 0..data.len() {
        assert_eq!(
            lookup(Profile::HandsFree, &data[..n]),
            Err(Error::Malformed)
        );
    }
    assert_eq!(
        lookup(Profile::HandsFree, &[0x37, 255, 255, 255, 255]),
        Err(Error::Malformed)
    );
}

#[test]
fn reject_malformed_responses_and_report_sdp_errors() {
    let mut c = client();
    c.start(0, Profile::HandsFree).unwrap();
    assert_eq!(
        c.receive(0, c.channel, &[1, 0, 1, 0, 2, 0, 5]),
        Ok(Reply::Rejected(5))
    );
    assert_eq!(c.deadline_ms(), None);
    let pdu = response(1, &[0x35, 0], &[]);
    for (index, value) in [(0, 5), (4, 4), (6, 1), (6, 3), (9, 1)] {
        let mut c = client();
        c.start(0, Profile::HandsFree).unwrap();
        let mut bad = pdu.clone();
        bad[index] = value;
        assert_eq!(c.receive(0, c.channel, &bad), Err(Error::Malformed));
        assert_eq!(c.receive(1, c.channel, &pdu), Err(Error::Stale));
    }
    let mut c = Client::new(c.channel, 48).unwrap();
    c.start(1, Profile::HandsFree).unwrap();
    assert_eq!(
        c.receive(2, c.channel, &response(1, &[0; 25], &[])),
        Err(Error::Malformed)
    );
    c.start(3, Profile::HandsFree).unwrap();
    assert_eq!(
        c.receive(4, c.channel, &response(2, &[0; 2], &[0; 17])),
        Err(Error::Malformed)
    );
}

#[test]
fn cancellation_generation_and_timeout_never_revive_partial_data() {
    assert!(matches!(
        Client::new(channel(1, Psm::Rfcomm), 672),
        Err(Error::Invalid)
    ));
    let mut c = client();
    c.start(0, Profile::HandsFree).unwrap();
    let pdu = response(1, &[0x35, 0], &[1]);
    assert_eq!(c.receive(1, channel(2, Psm::Sdp), &pdu), Err(Error::Stale));
    assert!(matches!(
        c.receive(1, c.channel, &pdu),
        Ok(Reply::Continue(_))
    ));
    c.cancel();
    c.start(2, Profile::HandsFree).unwrap();
    assert_eq!(
        c.receive(3, c.channel, &response(2, &[0x35, 0], &[])),
        Err(Error::Stale)
    );
    let due = c.deadline_ms().unwrap();
    let next = response(3, &[0x35, 0], &[2]);
    assert!(matches!(
        c.receive(due - 1, c.channel, &next),
        Ok(Reply::Continue(_))
    ));
    assert_eq!(c.tick(due), Err(Error::Timeout));
    assert_eq!(
        c.receive(due, c.channel, &response(4, &[0x35, 0], &[])),
        Err(Error::Stale)
    );
}

#[test]
fn bound_reassembly_by_fragment_count_and_total_bytes() {
    for (size, limit) in [(2, MAX_PARTS), (600, 7)] {
        let mut c = client();
        c.start(0, Profile::AudioSink).unwrap();
        let fragment = vec![0; size];
        for id in 1..=limit {
            let reply = c.receive(0, c.channel, &response(id, &fragment, &[1]));
            if id == limit {
                assert_eq!(reply, Err(Error::Overflow));
            } else {
                assert!(matches!(reply, Ok(Reply::Continue(_))));
            }
        }
        assert_eq!(c.deadline_ms(), None);
    }
}
