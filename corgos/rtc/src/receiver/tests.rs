use super::*;
use crate::signal::Track;
use alloc::{format, vec};

const SILENCE: &[u8] = &[0xf8, 0xff, 0xfe];
const AUDIO: Stream = Stream { ssrc: 9, pt: 111 };

fn receiver() -> Receiver {
    let (_, ws) = ws::Endpoint::parse("wss://localhost")
        .unwrap()
        .upgrade(&[1; 16], "fixture")
        .unwrap();
    Receiver::new(ws, (1, 5000), 2, 0, |b| b.fill(3)).unwrap()
}

fn track(sid: &str) -> Track {
    Track {
        participant: "PA_1".into(),
        identity: "peer".into(),
        sid: sid.into(),
    }
}

fn audio_only() -> Receiver {
    let mut rx = receiver();
    rx.signal.audio = Some(track("voice"));
    rx.audio = Some(AUDIO);
    rx.refresh_subscriptions().unwrap();
    rx
}

#[test]
fn audio_offer_binds_participant_publication_and_ssrc() {
    let fingerprint = "00:".repeat(31) + "01";
    let offer = format!(
        "v=0\r\na=ice-lite\r\na=group:BUNDLE 0\r\na=setup:actpass\r\n\
         a=ice-ufrag:name\r\na=ice-pwd:abcdefghijklmnopqrstuv\r\n\
         a=fingerprint:sha-256 {fingerprint}\r\n\
         m=audio 9 UDP/TLS/RTP/SAVPF 111\r\na=mid:0\r\na=rtcp-mux\r\n\
         a=msid:PA_1|stream voice\r\na=rtpmap:111 opus/48000/2\r\na=ssrc:9 cname:voice\r\n"
    );
    let mut rx = audio_only();
    assert_eq!(rx.selected(), Some("peer"));
    let parse = |s: &str| Offer::parse(s, None, rx.signal.audio.as_ref()).map(|o| o.audio);
    assert_eq!(parse(&offer), Ok(Some(AUDIO)));
    for (old, new) in [
        ("PA_1", "PA_2"),
        ("stream voice", "stream other"),
        ("ssrc:9", "ssrc:0"),
        ("opus/48000/2", "PCMU/8000"),
    ] {
        assert!(parse(&offer.replace(old, new)).is_err());
    }
    assert!(Offer::parse(&offer, None, None).is_err());
    assert_eq!(
        rx.offer(&offer.replace("ssrc:9", "ssrc:8"), 0),
        Err("audio track changed")
    );
    let both = offer.replace("BUNDLE 0", "BUNDLE 0 1")
        + "m=video 9 UDP/TLS/RTP/SAVPF 96\r\na=mid:1\r\na=rtcp-mux\r\n\
         a=msid:PA_1|stream camera\r\na=rtpmap:96 VP8/90000\r\na=ssrc:9 cname:camera\r\n";
    assert!(Offer::parse(&both, Some(&track("camera")), Some(&track("voice"))).is_err());
    assert!(Offer::parse(
        &both.replace("ssrc:9 cname:camera", "ssrc:10 cname:camera"),
        Some(&track("camera")),
        Some(&track("voice"))
    )
    .is_ok());
    let mut packet = [0x80, 111, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9, 0xf8, 0xff, 0xfe];
    assert!(rtp::matches(&packet, AUDIO));
    packet[11] = 10;
    assert!(!rtp::matches(&packet, AUDIO));
    packet[11] = 9;
    packet[1] = 96;
    assert!(!rtp::matches(&packet, AUDIO));
}

#[test]
fn only_decoded_media_renews_watchdog_even_while_speaker_is_suspended() {
    let mut rx = audio_only();
    assert!(rx.check_media(START_MS).is_ok());
    assert!(rx.check_media(START_MS + 1).is_err());
    assert!(!rx.receiving(0));
    for seq in 0..=800u16 {
        let ms = u64::from(seq) * 20;
        assert!(rx
            .sound
            .as_mut()
            .unwrap()
            .push(seq, u32::from(seq) * 960, SILENCE, ms));
        if seq == 0 {
            assert!(!rx.receiving(ms));
        }
        // This is the same sink-free playout as a half-duplex mic grant.
        while rx.playout(ms).unwrap().pop().is_some() {}
        rx.check_media(ms).unwrap();
        if ms >= 80 {
            assert!(rx.receiving(ms));
            assert!(!rx.verified(ms)); // Transport protection cannot authorize capture.
        }
    }
    assert_eq!(rx.decoded, 0);
    assert!(rx.last_size.is_none());
    assert!(rx.check_media(16_000 + STALL_MS).is_ok());
    assert!(rx
        .sound
        .as_mut()
        .unwrap()
        .push(801, 801 * 960, SILENCE, 21_001));
    assert!(!rx.receiving(21_001));
    assert_eq!(rx.check_media(21_001), Err("media stalled"));
}

#[test]
fn stalled_or_muted_camera_clears_image_and_preserves_audio_only() {
    let mut rx = audio_only();
    rx.signal.track = Some(track("camera"));
    rx.video = Some(Stream { ssrc: 8, pt: 96 });
    rx.last_video = Some(100);
    rx.last_size = Some((2, 2));
    rx.pixels = vec![0xff0000; 4];
    rx.sound.as_mut().unwrap().push(1, 960, SILENCE, 1600);
    assert!(rx.sound.as_mut().unwrap().pop(1680).is_some());
    rx.check_media(1680).unwrap();
    assert!(rx.pixels.is_empty() && rx.last_size.is_none());
    assert!(rx.receiving(1680));
    rx.last_video = Some(1700);
    rx.last_size = Some((2, 2));
    rx.pixels = vec![0x00ff00; 4];
    rx.signal.video_paused = true;
    rx.refresh_subscriptions().unwrap();
    assert!(rx.pixels.is_empty() && rx.last_size.is_none());
    assert!(rx.receiving(1700));
    rx.signal.video_paused = false;
    rx.signal.audio_paused = true;
    rx.refresh_subscriptions().unwrap();
    assert!(rx.sound.is_none() && !rx.receiving(1701));
    rx.signal.audio_paused = false;
    rx.refresh_subscriptions().unwrap();
    assert!(rx.sound.is_some() && !rx.receiving(1702));
}

#[test]
fn protected_voice_needs_authenticated_decode_and_both_unexpired_grants() {
    extern crate std;
    use crate::protected::bridge::{self, Authority};
    use base64ct::{Base64Unpadded, Encoding};
    use std::io::Read;

    let random = || {
        let mut bytes = [0; 32];
        std::fs::File::open("/dev/urandom")
            .unwrap()
            .read_exact(&mut bytes)
            .unwrap();
        Base64Unpadded::encode_string(&bytes)
    };
    let curve = random();
    let grant = |local: &str, participant: &str, key: &str, end: u64| {
        let direction = if local == participant { "tx" } else { "rx" };
        let frame = format!("key-v1\0{}\0{}\0{end}\0{direction}\0!room:test\0member\0@{participant}:test\0DEVICE\0{curve}\0{participant}\0{}\0{key}", 12, 1, 7);
        bridge::parse(
            frame.as_bytes(),
            &Authority {
                owner: 12,
                generation: 1,
                expires_ms: 1000,
                room: "!room:test",
                local,
                peers: &[participant.into()],
            },
            0,
        )
        .unwrap()
    };
    let mut rx = audio_only();
    rx.protect("viewer", "peer").unwrap();
    let key = random();
    let mut sender = Keys::default();
    sender
        .install(grant("peer", "peer", &key, 1000), 0)
        .unwrap();
    rx.install(grant("viewer", "peer", &key, 1000), 0).unwrap();
    let mut packet = vec![0x80, 111, 0, 1, 0, 0, 0, 0, 0, 0, 0, 9];
    let mut forged = packet.clone();
    forged.extend_from_slice(SILENCE);
    rx.audio_packet(&forged, 1);
    assert_eq!(rx.rejected, 1);
    assert!(!rx.playout(90).unwrap().has_pending() && !rx.receiving(90));
    packet.extend(
        sender
            .encrypt(Codec::Opus, AUDIO.ssrc, 0, SILENCE, 100)
            .unwrap(),
    );
    rx.audio_packet(&packet, 100);
    assert!(!rx.receiving(100));
    assert!(rx.playout(180).unwrap().pop().is_some());
    assert!(rx.receiving(180) && !rx.verified(180));
    rx.install(grant("viewer", "viewer", &random(), 900), 200)
        .unwrap();
    assert!(rx.verified(200));
    rx.audio_packet(&packet, 220);
    assert_eq!(rx.rejected, 2);
    assert!(!rx.verified(900) && rx.receiving(900));
    assert!(!rx.receiving(1000) && rx.playout(1000).is_none());
}
