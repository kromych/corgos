//! Round 1 adversarial security, protocol-state, and fuzz tests for `corgos_net`.

use corgos_net::mdns::{
    build_mdns_a_response, decode_dns_name, parse_mdns_a_answers, parse_mdns_queries,
};
use corgos_net::ntp::parse_and_validate_sntp_reply;
use corgos_net::pcap::{parse_filter_tokens, parse_pcap_bytes, CaptureFilter};
use corgos_net::router::{try_forward_ipv4_in_place, ForwardDecision, NeighborTable, RouteTable};
use corgos_net::ssh::{SshServerConfig, SshServerSession};
use corgos_net::stack::CorgosNetStack;

struct XorShift64(u64);
impl XorShift64 {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn fill(&mut self, buf: &mut [u8]) {
        for b in buf.iter_mut() {
            *b = (self.next_u64() & 0xFF) as u8;
        }
    }
}

fn make_plaintext_ssh_pkt(payload: &[u8]) -> Vec<u8> {
    let mut pad_len = 8 - ((4 + 1 + payload.len()) % 8);
    if pad_len < 4 {
        pad_len += 8;
    }
    let pkt_len = (1 + payload.len() + pad_len) as u32;
    let mut out = Vec::with_capacity(4 + pkt_len as usize);
    out.extend_from_slice(&pkt_len.to_be_bytes());
    out.push(pad_len as u8);
    out.extend_from_slice(payload);
    out.resize(out.len() + pad_len, 0);
    out
}

#[test]
fn test_ssh_rejects_plaintext_userauth_before_kex() {
    let cfg = SshServerConfig::default_dev([0xAA; 32]);
    let mut sess = SshServerSession::new(cfg);
    sess.feed_rx(b"SSH-2.0-RedTeam\r\n");
    assert!(!sess.is_closed());

    // Attempt to bypass KEX+NEWKEYS by sending SSH_MSG_USERAUTH_REQUEST (50) in plaintext.
    let mut ua = Vec::new();
    ua.push(50u8);
    for s in [b"root".as_slice(), b"ssh-connection", b"password"] {
        ua.extend_from_slice(&(s.len() as u32).to_be_bytes());
        ua.extend_from_slice(s);
    }
    ua.push(0);
    let pw = b"corgos";
    ua.extend_from_slice(&(pw.len() as u32).to_be_bytes());
    ua.extend_from_slice(pw);
    sess.feed_rx(&make_plaintext_ssh_pkt(&ua));
    assert!(
        sess.is_closed() && !sess.is_authenticated(),
        "server must disconnect plaintext userauth before KEX/NEWKEYS"
    );
}

#[test]
fn test_ssh_rejects_preauth_channel_data_and_oversized_rx_buf() {
    // 1. Pre-auth SSH_MSG_CHANNEL_DATA (94) must disconnect immediately without invoking callback.
    let mut sess = SshServerSession::new(SshServerConfig::default_dev([0xBB; 32]));
    sess.feed_rx(b"SSH-2.0-RedTeam\r\n");
    let mut cd = Vec::new();
    cd.push(94u8);
    cd.extend_from_slice(&0u32.to_be_bytes());
    cd.extend_from_slice(&4u32.to_be_bytes());
    cd.extend_from_slice(b"PWN!");
    let mut cb_called = false;
    sess.feed_rx_with(&make_plaintext_ssh_pkt(&cd), |_, _| cb_called = true);
    assert!(!cb_called, "unauthenticated channel data must never reach app callback");
    assert!(sess.is_closed(), "pre-auth channel data must close session");

    // 2. Oversized RX buffer (> 512 KiB) must disconnect without OOM.
    let mut sess2 = SshServerSession::new(SshServerConfig::default_dev([0xCC; 32]));
    sess2.feed_rx(b"SSH-2.0-RedTeam\r\n");
    let big = vec![0x41u8; 600 * 1024];
    sess2.feed_rx(&big);
    assert!(sess2.is_closed(), "RX buffer flood must close session");
}

#[test]
fn test_ssh_fuzz_500_hostile_streams_no_panic() {
    let mut rng = XorShift64(0xDEAD_BEEF_CAFE_0001);
    for i in 0..500usize {
        let mut sess = SshServerSession::new(SshServerConfig::default_dev([0x12; 32]));
        if i % 2 == 0 {
            sess.feed_rx(b"SSH-2.0-Fuzz\r\n");
        }
        let len = (rng.next_u64() as usize % 512) + 1;
        let mut buf = vec![0u8; len];
        rng.fill(&mut buf);
        sess.feed_rx(&buf);
        let _ = sess.take_events();
        let _ = sess.take_tx();
    }
}

#[test]
fn test_mdns_rejects_non_local_dns_cache_poisoning() {
    let mut now = 1_000_000_000u64;
    let mut victim = CorgosNetStack::new(
        [0x02, 0x00, 0x00, 0x00, 0x01, 0x10],
        [192, 168, 1, 10],
        [192, 168, 1, 1],
    );
    let mut attacker = CorgosNetStack::new(
        [0x02, 0x00, 0x00, 0x00, 0x01, 0x66],
        [192, 168, 1, 66],
        [192, 168, 1, 1],
    );
    victim.poll(now);
    attacker.poll(now);

    // Craft an unsolicited multicast mDNS A response claiming `github.com` -> `192.168.1.66`.
    let poison_dns = build_mdns_a_response("github.com", &[[192, 168, 1, 66]], 120, true).unwrap();
    // Wrap in Ethernet + IPv4 + UDP (224.0.0.251:5353).
    let udp_len = (8 + poison_dns.len()) as u16;
    let ip_len = (20 + udp_len as usize) as u16;
    let mut frame = Vec::with_capacity(14 + ip_len as usize);
    frame.extend_from_slice(&[0x01, 0x00, 0x5E, 0x00, 0x00, 0xFB]);
    frame.extend_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x01, 0x66]);
    frame.extend_from_slice(&0x0800u16.to_be_bytes());
    let ip_start = frame.len();
    frame.extend_from_slice(&[
        0x45, 0x00, (ip_len >> 8) as u8, ip_len as u8, 0x00, 0x01, 0x00, 0x00, 0xFF, 17, 0, 0,
        192, 168, 1, 66, 224, 0, 0, 251,
    ]);
    let mut csum = 0u32;
    for i in (0..20).step_by(2) {
        csum += u16::from_be_bytes([frame[ip_start + i], frame[ip_start + i + 1]]) as u32;
    }
    while (csum >> 16) != 0 {
        csum = (csum & 0xFFFF) + (csum >> 16);
    }
    let hc = !(csum as u16);
    frame[ip_start + 10..ip_start + 12].copy_from_slice(&hc.to_be_bytes());
    frame.extend_from_slice(&5353u16.to_be_bytes());
    frame.extend_from_slice(&5353u16.to_be_bytes());
    frame.extend_from_slice(&udp_len.to_be_bytes());
    frame.extend_from_slice(&0u16.to_be_bytes());
    frame.extend_from_slice(&poison_dns);

    victim.ingest_rx_slice(&frame);
    now += 10_000_000;
    victim.poll(now);
    assert_eq!(
        victim.dns_lookup_cached("github.com", now),
        None,
        "mDNS responder must never cache non-.local public domains"
    );
}

#[test]
fn test_net_parsers_and_router_fuzz_1000_hostile_packets() {
    let mut rng = XorShift64(0x1337_5AFE_9999_0002);
    let mut routes = RouteTable::new();
    routes.sync_interface(0, [10, 0, 1, 1], 24, None, 0);
    routes.sync_interface(1, [10, 0, 2, 1], 24, None, 1);
    let mut neigh = NeighborTable::new();
    let local_ips = [([10, 0, 1, 1], 24u8), ([10, 0, 2, 1], 24u8)];
    let macs = [[0x02, 0, 0, 0, 0, 1], [0x02, 0, 0, 0, 0, 2]];

    for i in 0..1000usize {
        let len = rng.next_u64() as usize % 256;
        let mut buf = vec![0u8; len];
        rng.fill(&mut buf);

        let _ = parse_mdns_queries(&buf);
        let _ = parse_mdns_a_answers(&buf);
        let _ = decode_dns_name(&buf, i % (len + 1));
        let _ = parse_and_validate_sntp_reply(&buf, 0, 0, 0);
        neigh.learn_from_arp(0, &buf, i as u64 * 1000);
        let _ = try_forward_ipv4_in_place(0, macs[0], &mut buf, true, &local_ips, &macs, &routes, &neigh, i as u64);
        let _ = parse_pcap_bytes(&buf);
        if let Ok(s) = core::str::from_utf8(&buf) {
            let toks: Vec<&str> = s.split_whitespace().collect();
            let _ = parse_filter_tokens(&toks, CaptureFilter::default());
        }
    }

    // Explicitly verify router drops bogon source IP (127.0.0.1) even with valid header.
    let mut bogon = vec![0u8; 64];
    bogon[0..6].copy_from_slice(&macs[0]);
    bogon[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    bogon[14] = 0x45;
    bogon[16..18].copy_from_slice(&40u16.to_be_bytes());
    bogon[22] = 64;
    bogon[23] = 6;
    bogon[26..30].copy_from_slice(&[127, 0, 0, 1]); // spoofed loopback src
    bogon[30..34].copy_from_slice(&[10, 0, 2, 55]);
    assert_eq!(
        try_forward_ipv4_in_place(0, macs[0], &mut bogon, true, &local_ips, &macs, &routes, &neigh, 1000),
        ForwardDecision::DropMalformed
    );
}

#[test]
fn test_round2_ssh_multiuser_auth_isolation() {
    use corgos_net::ssh::{SshEvent, SshUserAccount};
    use corgos_net::ssh_client::{SshClientAuth, SshClientConfig, SshClientSession};
    use corgos_net::tls::P256TlsSigningKey;

    fn test_verifier(user: &str, pw: &str) -> bool {
        (user == "root" && pw == "rootsecret") || (user == "alice" && pw == "alicesecret")
    }

    let alice_key = P256TlsSigningKey::from_raw_bytes(&[0x44u8; 32]).unwrap();
    let alice_pub = alice_key.verifying_key_sec1();

    let mut srv_cfg = SshServerConfig::default_dev([0xC0u8; 32]);
    srv_cfg.password_verifier = Some(test_verifier);
    srv_cfg.users = vec![
        SshUserAccount {
            username: String::from("root"),
            authorized_p256_keys: Vec::new(),
        },
        SshUserAccount {
            username: String::from("alice"),
            authorized_p256_keys: vec![alice_pub],
        },
    ];

    let mk_cli_cfg = |username: &str, auth: SshClientAuth| SshClientConfig {
        username: String::from(username),
        auth,
        command: Some(String::from("id")),
        request_pty: false,
        term: String::from("vt100"),
        cols: 80,
        rows: 24,
        expected_host_sha256: None,
    };

    // 1. Alice's P-256 public key MUST NOT authenticate as `root`.
    let mut srv = SshServerSession::new(srv_cfg.clone());
    let mut cli = SshClientSession::new(mk_cli_cfg(
        "root",
        SshClientAuth::PublicKeyP256(alice_key.clone()),
    ));
    for _ in 0..16 {
        let c_tx = cli.take_tx();
        if !c_tx.is_empty() {
            srv.feed_rx(&c_tx);
        }
        let s_tx = srv.take_tx();
        if !s_tx.is_empty() {
            cli.feed_rx(&s_tx);
        }
    }
    assert!(
        !srv.is_authenticated(),
        "alice's SSH key must never authenticate as root"
    );

    assert!(srv.take_events().iter().any(|ev| matches!(ev,
        SshEvent::AuthResult { username, method: "key-offer", success: false } if username == "root"
    )));

    // 2. Alice's P-256 key MUST authenticate as `alice`.
    let mut srv2 = SshServerSession::new(srv_cfg.clone());
    let mut cli2 = SshClientSession::new(mk_cli_cfg(
        "alice",
        SshClientAuth::PublicKeyP256(alice_key),
    ));
    for _ in 0..16 {
        let c_tx = cli2.take_tx();
        if !c_tx.is_empty() {
            srv2.feed_rx(&c_tx);
        }
        let s_tx = srv2.take_tx();
        if !s_tx.is_empty() {
            cli2.feed_rx(&s_tx);
        }
    }
    assert!(srv2.is_authenticated());
    let events = srv2.take_events();
    assert_eq!(events.iter().filter(|e| matches!(e, SshEvent::AuthResult { .. })).count(), 1);
    assert!(events.iter().any(|ev| matches!(ev,
        SshEvent::AuthResult { username, method: "publickey", success: true } if username == "alice"
    )));
    assert!(events.iter()
        .any(|e| matches!(e, SshEvent::Authenticated { username } if username == "alice")));

    // 3. Unknown user with valid root password must be rejected.
    let mut srv3 = SshServerSession::new(srv_cfg);
    let mut cli3 = SshClientSession::new(mk_cli_cfg(
        "mallory",
        SshClientAuth::Password(String::from("rootsecret")),
    ));
    for _ in 0..16 {
        let c_tx = cli3.take_tx();
        if !c_tx.is_empty() {
            srv3.feed_rx(&c_tx);
        }
        let s_tx = srv3.take_tx();
        if !s_tx.is_empty() {
            cli3.feed_rx(&s_tx);
        }
    }
    assert!(!srv3.is_authenticated());
    assert!(srv3.take_events().iter().any(|ev| matches!(ev,
        SshEvent::AuthResult { username, method: "password", success: false } if username == "mallory"
    )));
}
