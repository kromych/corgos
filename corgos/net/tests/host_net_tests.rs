//! Host integration tests for `corgos_net`:
//! 1. RFC 8439 ChaCha20-Poly1305 official test vector verification
//! 2. FIPS 186-4 ECDSA P-256 SHA-256 sign/verify + tamper rejection
//! 3. Virtual Ethernet cable connecting two `smoltcp 0.14` stacks:
//!    ARP + ICMPv4 Echo Ping + UDP + RFC 793 TCP 3-way handshake + 12 KiB stream + FIN
//! 4. End-to-end `no_std` `rustls 0.23` Unbuffered TLS 1.3 handshake and encrypted HTTPS
//!    request/response over `smoltcp 0.14` TCP

use corgos_abi::posix::{SOCK_DGRAM, SOCK_STREAM};
use corgos_net::poly1305;
use corgos_net::stack::CorgosNetStack;
use corgos_net::tls::{
    self, build_default_tls_client_config, crypto_provider, verify_ecdsa_p256_sha256,
    CorgosTimeProvider, P256TlsSigningKey,
};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::UnbufferedClientConnection;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::server::UnbufferedServerConnection;
use rustls::unbuffered::{ConnectionState, EncodeError, UnbufferedStatus};
use rustls::{ClientConfig, DigitallySignedStruct, Error, ServerConfig, SignatureScheme};
use std::sync::Arc;

fn pump_wire(a: &mut CorgosNetStack, b: &mut CorgosNetStack, now_ns: &mut u64, rounds: usize) {
    for _ in 0..rounds {
        *now_ns += 5_000_000;
        a.poll(*now_ns);
        b.poll(*now_ns);
        while let Some(f) = a.pop_tx_frame() {
            b.ingest_rx_frame(f);
        }
        while let Some(f) = b.pop_tx_frame() {
            a.ingest_rx_frame(f);
        }
        a.poll(*now_ns);
        b.poll(*now_ns);
    }
}

#[test]
fn test_rfc8439_chacha20_poly1305_and_ecdsa_p256() {
    // Official RFC 8439 §2.8.2 test vector.
    let key: [u8; 32] = [
        0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d, 0x8e,
        0x8f, 0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a, 0x9b, 0x9c, 0x9d,
        0x9e, 0x9f,
    ];
    let nonce: [u8; 12] = [
        0x07, 0x00, 0x00, 0x00, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47,
    ];
    let aad: [u8; 12] = [
        0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7,
    ];
    let plaintext = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
    let expected_tag: [u8; 16] = [
        0x1a, 0xe1, 0x0b, 0x59, 0x4f, 0x09, 0xe2, 0x6a, 0x7e, 0x90, 0x2e, 0xcb, 0xd0, 0x60, 0x06,
        0x91,
    ];

    let mut buf = plaintext.to_vec();
    let tag = poly1305::seal_in_place(&key, &nonce, &aad, &mut buf);
    assert_eq!(tag, expected_tag, "RFC 8439 Poly1305 tag mismatch!");
    assert!(poly1305::open_in_place(&key, &nonce, &aad, &mut buf, &tag));
    assert_eq!(buf.as_slice(), plaintext.as_slice());

    let mut bad_tag = tag;
    bad_tag[0] ^= 1;
    assert!(!poly1305::open_in_place(&key, &nonce, &aad, &mut buf, &bad_tag));

    // Official RFC 8439 §2.5.2 standalone Poly1305 vector + carry-stress edge cases.
    let poly_key: [u8; 32] = [
        0x85, 0xd6, 0xbe, 0x78, 0x57, 0x55, 0x6d, 0x33, 0x7f, 0x44, 0x52, 0xfe, 0x42, 0xd5, 0x06,
        0xa8, 0x01, 0x03, 0x80, 0x8a, 0xfb, 0x0d, 0xb2, 0xfd, 0x4a, 0xbf, 0xf6, 0xaf, 0x41, 0x49,
        0xf5, 0x1b,
    ];
    let poly_msg = b"Cryptographic Forum Research Group";
    let poly_expected: [u8; 16] = [
        0xa8, 0x06, 0x1d, 0xc1, 0x30, 0x51, 0x36, 0xc6, 0xc2, 0x2b, 0x8b, 0xaf, 0x0c, 0x01, 0x27,
        0xa9,
    ];
    assert_eq!(poly1305::mac_raw(&poly_key, poly_msg), poly_expected);

    // Worst-case clamped r (all 1s) + all-0xFF multi-block message: verify incremental vs one-shot.
    let max_key = [0xFFu8; 32];
    let ff_msg = [0xFFu8; 519];
    let oneshot = poly1305::mac_raw(&max_key, &ff_msg);
    let mut inc = poly1305::Poly1305::new(&max_key);
    for chunk in ff_msg.chunks(16) {
        inc.update_block(chunk, chunk.len() == 16);
    }
    assert_eq!(oneshot, inc.finish());

    // FIPS 186-4 ECDSA P-256 SHA-256 sign/verify and tamper check.
    let sk = P256TlsSigningKey::from_raw_bytes(&[0x37; 32]).unwrap();
    let pk = sk.verifying_key_sec1();
    let sig = sk.sign_sha256_der(b"CorgOS-TLS13-Transcript").unwrap();
    assert!(verify_ecdsa_p256_sha256(&pk, b"CorgOS-TLS13-Transcript", &sig));
    assert!(!verify_ecdsa_p256_sha256(&pk, b"Tampered-Transcript", &sig));
}

#[test]
fn test_smoltcp_virtual_wire_arp_icmp_udp_and_rfc793_tcp() {
    let mut client =
        CorgosNetStack::new([0x52, 0x54, 0x00, 0x00, 0x00, 0x01], [10, 0, 2, 15], [10, 0, 2, 2]);
    let mut server =
        CorgosNetStack::new([0x52, 0x54, 0x00, 0x00, 0x00, 0x02], [10, 0, 2, 2], [10, 0, 2, 15]);
    let mut now = 1_000_000u64;

    client.send_icmp_ping([10, 0, 2, 2], 7, now);
    pump_wire(&mut client, &mut server, &mut now, 6);
    assert!(client.take_ping_reply(7), "ICMP Echo Reply must arrive via smoltcp!");
    assert_eq!(client.icmp_replies, 1);

    let srv_ip = u32::from_be_bytes([10, 0, 2, 2]);
    let cli_ip = u32::from_be_bytes([10, 0, 2, 15]);
    let u_srv = server.create_socket(SOCK_DGRAM).unwrap();
    server.bind(u_srv, srv_ip, 5353).unwrap();
    let u_cli = client.create_socket(SOCK_DGRAM).unwrap();
    client
        .send_data(u_cli, srv_ip, 5353, b"dns-query-payload", now)
        .unwrap();
    pump_wire(&mut client, &mut server, &mut now, 4);
    let (rx_udp, sip, _) = server.try_recv_now(u_srv, 256, now).unwrap().expect("udp rx");
    assert_eq!(rx_udp, b"dns-query-payload");
    assert_eq!(sip, cli_ip);

    let t_srv = server.create_socket(SOCK_STREAM).unwrap();
    server.bind(t_srv, srv_ip, 8080).unwrap();
    server.listen(t_srv).unwrap();

    let t_cli = client.create_socket(SOCK_STREAM).unwrap();
    client.connect(t_cli, srv_ip, 8080, now).unwrap();
    pump_wire(&mut client, &mut server, &mut now, 8);
    assert!(client.is_tcp_established(t_cli));
    assert!(server.is_tcp_established(t_srv));

    let payload: Vec<u8> = (0..12000).map(|i| (i * 31) as u8).collect();
    let mut sent = 0usize;
    let mut received = Vec::new();
    while received.len() < payload.len() {
        if sent < payload.len() {
            let chunk = (payload.len() - sent).min(1400);
            if let Ok((n, _)) = client.send_data(t_cli, 0, 0, &payload[sent..sent + chunk], now) {
                sent += n;
            }
        }
        pump_wire(&mut client, &mut server, &mut now, 3);
        if let Ok(Some((data, _, _))) = server.try_recv_now(t_srv, 4096, now) {
            received.extend_from_slice(&data);
        }
    }
    assert_eq!(received, payload);
    client.close_socket(t_cli, now);
    pump_wire(&mut client, &mut server, &mut now, 6);
}

#[derive(Debug)]
struct PinnedKeyVerifier {
    expected_pub_sec1: Vec<u8>,
}

impl ServerCertVerifier for PinnedKeyVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(Error::InvalidCertificate(rustls::CertificateError::BadSignature))
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        _cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        // Verify the TLS 1.3 ServerVerify signature using ECDSA P-256 SHA-256.
        if verify_ecdsa_p256_sha256(&self.expected_pub_sec1, message, dss.signature()) {
            Ok(HandshakeSignatureValid::assertion())
        } else {
            Err(Error::InvalidCertificate(rustls::CertificateError::BadSignature))
        }
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ECDSA_NISTP256_SHA256]
    }
}

#[test]
fn test_nostd_rustls_tls13_over_smoltcp_tcp_end_to_end() {
    tls::mix_entropy(b"host-test-seed-2026");

    // Verify the Mozilla WebPKI root CA ClientConfig builds in `no_std`.
    let _prod_cfg = build_default_tls_client_config(1_760_000_000).expect("Mozilla root CA config");

    let provider = Arc::new(crypto_provider());
    let time_prov = Arc::new(CorgosTimeProvider(1_760_000_000));
    let sk = Arc::new(P256TlsSigningKey::from_raw_bytes(&[0x42; 32]).unwrap());
    let expected_pub = sk.verifying_key_sec1();
    let dummy_cert = CertificateDer::from(vec![0x30, 0x00]);

    struct FixedCertResolver(Arc<rustls::sign::CertifiedKey>);
    impl std::fmt::Debug for FixedCertResolver {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("FixedCertResolver")
        }
    }
    impl rustls::server::ResolvesServerCert for FixedCertResolver {
        fn resolve(
            &self,
            _ch: rustls::server::ClientHello<'_>,
        ) -> Option<Arc<rustls::sign::CertifiedKey>> {
            Some(self.0.clone())
        }
    }
    let ck = Arc::new(rustls::sign::CertifiedKey::new(vec![dummy_cert], sk));

    let srv_cfg = ServerConfig::builder_with_details(provider.clone(), time_prov.clone())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(FixedCertResolver(ck)));

    let cli_cfg = ClientConfig::builder_with_details(provider, time_prov)
        .with_safe_default_protocol_versions()
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PinnedKeyVerifier {
            expected_pub_sec1: expected_pub,
        }))
        .with_no_client_auth();

    let mut tls_cli = UnbufferedClientConnection::new(
        Arc::new(cli_cfg),
        ServerName::try_from("git.corgos.local").unwrap(),
    )
    .unwrap();
    let mut tls_srv = UnbufferedServerConnection::new(Arc::new(srv_cfg)).unwrap();

    // Establish a `smoltcp 0.14` TCP connection across virtual Ethernet.
    let mut net_cli =
        CorgosNetStack::new([0x52, 0x54, 0x00, 0x00, 0x00, 0x11], [10, 0, 2, 15], [10, 0, 2, 2]);
    let mut net_srv =
        CorgosNetStack::new([0x52, 0x54, 0x00, 0x00, 0x00, 0x22], [10, 0, 2, 2], [10, 0, 2, 15]);
    let mut now = 10_000_000u64;
    let srv_ip = u32::from_be_bytes([10, 0, 2, 2]);

    let s_sock = net_srv.create_socket(SOCK_STREAM).unwrap();
    net_srv.bind(s_sock, srv_ip, 443).unwrap();
    net_srv.listen(s_sock).unwrap();

    let c_sock = net_cli.create_socket(SOCK_STREAM).unwrap();
    net_cli.connect(c_sock, srv_ip, 443, now).unwrap();
    pump_wire(&mut net_cli, &mut net_srv, &mut now, 8);
    assert!(net_cli.is_tcp_established(c_sock));

    let mut cli_in = Vec::new();
    let mut srv_in = Vec::new();
    let mut cli_out_pending = Vec::new();
    let mut srv_out_pending = Vec::new();
    let mut cli_sent_req = false;
    let mut srv_sent_resp = false;
    let mut srv_plain = Vec::new();
    let mut cli_plain = Vec::new();
    let mut out_buf = vec![0u8; 16384];

    for _ in 0..120 {
        // Drive client unbuffered TLS 1.3 state machine
        let UnbufferedStatus { discard, state } = tls_cli.process_tls_records(&mut cli_in);
        match state.expect("client TLS error") {
            ConnectionState::EncodeTlsData(mut enc) => {
                match enc.encode(&mut out_buf) {
                    Ok(n) => cli_out_pending.extend_from_slice(&out_buf[..n]),
                    Err(EncodeError::InsufficientSize(_)) => {}
                    Err(e) => panic!("cli encode: {e:?}"),
                }
            }
            ConnectionState::TransmitTlsData(mut state) => {
                if let Some(mut enc) = state.may_encrypt_app_data() {
                    if !cli_sent_req {
                        let n = enc
                            .encrypt(b"GET /git-2.48.1.tar.gz HTTP/1.1\r\n\r\n", &mut out_buf)
                            .expect("enc req");
                        cli_out_pending.extend_from_slice(&out_buf[..n]);
                        cli_sent_req = true;
                    }
                }
                if !cli_out_pending.is_empty() {
                    net_cli.send_data(c_sock, 0, 0, &cli_out_pending, now).unwrap();
                    cli_out_pending.clear();
                }
                state.done();
            }
            ConnectionState::WriteTraffic(mut wt) => {
                if !cli_sent_req {
                    let n = wt
                        .encrypt(b"GET /git-2.48.1.tar.gz HTTP/1.1\r\n\r\n", &mut out_buf)
                        .expect("enc req");
                    net_cli.send_data(c_sock, 0, 0, &out_buf[..n], now).unwrap();
                    cli_sent_req = true;
                }
            }
            ConnectionState::ReadTraffic(mut rt) => {
                while let Some(Ok(rec)) = rt.next_record() {
                    cli_plain.extend_from_slice(rec.payload);
                }
            }
            _ => {}
        }
        if discard > 0 {
            cli_in.drain(..discard);
        }

        // Drive server unbuffered TLS 1.3 state machine
        let UnbufferedStatus { discard, state } = tls_srv.process_tls_records(&mut srv_in);
        match state.expect("server TLS error") {
            ConnectionState::EncodeTlsData(mut enc) => {
                match enc.encode(&mut out_buf) {
                    Ok(n) => srv_out_pending.extend_from_slice(&out_buf[..n]),
                    Err(EncodeError::InsufficientSize(_)) => {}
                    Err(e) => panic!("srv encode: {e:?}"),
                }
            }
            ConnectionState::TransmitTlsData(state) => {
                if !srv_out_pending.is_empty() {
                    net_srv.send_data(s_sock, 0, 0, &srv_out_pending, now).unwrap();
                    srv_out_pending.clear();
                }
                state.done();
            }
            ConnectionState::WriteTraffic(mut wt) => {
                if !srv_sent_resp && srv_plain.starts_with(b"GET /git-2.48.1.tar.gz") {
                    let n = wt
                        .encrypt(b"HTTP/1.1 200 OK\r\n\r\nTLS13-OK!", &mut out_buf)
                        .expect("enc resp");
                    net_srv.send_data(s_sock, 0, 0, &out_buf[..n], now).unwrap();
                    srv_sent_resp = true;
                }
            }
            ConnectionState::ReadTraffic(mut rt) => {
                while let Some(Ok(rec)) = rt.next_record() {
                    srv_plain.extend_from_slice(rec.payload);
                }
            }
            _ => {}
        }
        if discard > 0 {
            srv_in.drain(..discard);
        }

        pump_wire(&mut net_cli, &mut net_srv, &mut now, 3);
        if let Ok(Some((rx, _, _))) = net_srv.try_recv_now(s_sock, 8192, now) {
            srv_in.extend_from_slice(&rx);
        }
        if let Ok(Some((rx, _, _))) = net_cli.try_recv_now(c_sock, 8192, now) {
            cli_in.extend_from_slice(&rx);
        }
        if cli_plain.ends_with(b"TLS13-OK!") {
            break;
        }
    }

    assert_eq!(srv_plain, b"GET /git-2.48.1.tar.gz HTTP/1.1\r\n\r\n");
    assert_eq!(cli_plain, b"HTTP/1.1 200 OK\r\n\r\nTLS13-OK!");
}

struct StdTcpStream(std::net::TcpStream);

impl corgos_net::http::HttpStream for StdTcpStream {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, corgos_net::http::HttpError> {
        use std::io::Read;
        self.0.read(buf).map_err(|_| corgos_net::http::HttpError::IoError)
    }
    fn write_all(&mut self, buf: &[u8]) -> Result<(), corgos_net::http::HttpError> {
        use std::io::Write;
        self.0
            .write_all(buf)
            .map_err(|_| corgos_net::http::HttpError::IoError)
    }
}

struct StdConnector;

impl corgos_net::http::HttpConnector for StdConnector {
    type Stream = StdTcpStream;
    fn connect(&mut self, host: &str, port: u16) -> Result<Self::Stream, corgos_net::http::HttpError> {
        let s = std::net::TcpStream::connect((host, port))
            .map_err(|_| corgos_net::http::HttpError::ConnectFailed)?;
        let _ = s.set_read_timeout(Some(std::time::Duration::from_secs(15)));
        let _ = s.set_write_timeout(Some(std::time::Duration::from_secs(15)));
        Ok(StdTcpStream(s))
    }
}

#[test]
fn test_http_client_redirect_and_chunked_loopback() {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();

    let server_thread = std::thread::spawn(move || {
        // First request: 302 redirect to `/chunked`
        if let Ok((mut s, _)) = listener.accept() {
            let mut req = [0u8; 512];
            let _ = s.read(&mut req);
            let _ = s.write_all(b"HTTP/1.1 302 Found\r\nLocation: /chunked\r\nContent-Length: 0\r\n\r\n");
        }
        // Second request: chunked response body
        if let Ok((mut s, _)) = listener.accept() {
            let mut req = [0u8; 512];
            let _ = s.read(&mut req);
            let _ = s.write_all(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n6\r\nCorgOS\r\n9\r\n-HTTP-OK!\r\n0\r\n\r\n",
            );
        }
    });

    let mut conn = StdConnector;
    let mut body = Vec::new();
    let meta = corgos_net::http::http_get_stream(
        &mut conn,
        &format!("http://127.0.0.1:{port}/start"),
        1_760_000_000,
        |chunk| {
            body.extend_from_slice(chunk);
            Ok(())
        },
    )
    .expect("http_get_stream redirect+chunked");
    server_thread.join().unwrap();

    assert_eq!(meta.status, 200);
    assert_eq!(meta.total_bytes, 15);
    assert_eq!(body, b"CorgOS-HTTP-OK!");
}

/// External HTTPS TLS 1.3 and Mozilla WebPKI verification test against live upstream servers.
/// Marked `#[ignore]` so offline CI never requires network; run manually with `--ignored`.
#[test]
#[ignore]
fn test_live_https_tls13_upstream_servers() {
    let now_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    tls::mix_entropy(&now_secs.to_le_bytes());

    let mut conn = StdConnector;
    for url in [
        "https://deb.debian.org/debian/dists/bookworm/Release",
        "https://mirrors.edge.kernel.org/pub/software/scm/git/sha256sums.asc",
        "https://zlib.net/",
    ] {
        let mut got = 0usize;
        let meta = corgos_net::http::http_get_stream(&mut conn, url, now_secs, |chunk| {
            got += chunk.len();
            Ok(())
        })
        .unwrap_or_else(|e| panic!("HTTPS fetch failed for {url}: {e:?}"));
        assert_eq!(meta.status, 200);
        assert!(got > 256, "Expected non-empty HTTPS body from {url}");
        eprintln!("[HTTPS OK] {url} -> {got} bytes verified via CorgOS no_std rustls TLS 1.3!");
    }
}

#[test]
fn test_pki_trust_store_mozilla_and_pem_parsing() {
    use corgos_net::pki::{decode_base64, parse_pem_certificates, TrustStore, MOZILLA_ROOT_COUNT};
    use corgos_net::tls::build_tls_client_config_with_store;

    const { assert!(MOZILLA_ROOT_COUNT >= 100) };
    let store = TrustStore::with_mozilla_roots();
    assert_eq!(store.root_count(), MOZILLA_ROOT_COUNT);
    assert_eq!(store.custom_root_count(), 0);
    let _cfg = build_tls_client_config_with_store(&store, 1_798_010_000)
        .expect("rustls ClientConfig from TrustStore");

    // Verify `no_std` Base64 decoding and PEM block extraction.
    assert_eq!(decode_base64("Q29yZ09T"), Some(b"CorgOS".to_vec()));
    assert_eq!(decode_base64("invalid!"), None);
    let sample_pem = "header\n-----BEGIN CERTIFICATE-----\nQ29y\nZ09T\n-----END CERTIFICATE-----\n";
    let certs = parse_pem_certificates(sample_pem);
    assert_eq!(certs.len(), 1);
    assert_eq!(certs[0].as_ref(), b"CorgOS");
}

#[test]
fn test_smoltcp_dhcpv4_discover_offer_request_ack_and_dns_reconfig() {
    use smoltcp::wire::{
        DhcpMessageType, DhcpPacket, DhcpRepr, EthernetAddress, EthernetFrame, EthernetProtocol,
        EthernetRepr, IpProtocol, Ipv4Address, Ipv4Packet, Ipv4Repr, UdpPacket, UdpRepr,
    };

    let cli_mac = [0x52, 0x54, 0x00, 0xCA, 0xFE, 0x01];
    let srv_mac = [0x52, 0x54, 0x00, 0xCA, 0xFE, 0xFE];
    let srv_ip = Ipv4Address::new(192, 168, 77, 1);
    let lease_ip = Ipv4Address::new(192, 168, 77, 42);
    let dns_ip = Ipv4Address::new(192, 168, 77, 53);

    let mut client = CorgosNetStack::new_with_dhcp(cli_mac, [10, 0, 2, 15], [10, 0, 2, 2], true);
    assert!(!client.dhcp_configured());

    let build_dhcp_reply = |xid: u32, msg_type: DhcpMessageType| -> Vec<u8> {
        let mut dns_vec = [None; 3];
        dns_vec[0] = Some(dns_ip);
        let dhcp = DhcpRepr {
            message_type: msg_type,
            transaction_id: xid,
            secs: 0,
            client_hardware_address: EthernetAddress(cli_mac),
            client_ip: Ipv4Address::UNSPECIFIED,
            your_ip: lease_ip,
            server_ip: srv_ip,
            router: Some(srv_ip),
            subnet_mask: Some(Ipv4Address::new(255, 255, 255, 0)),
            relay_agent_ip: Ipv4Address::UNSPECIFIED,
            broadcast: true,
            requested_ip: None,
            client_identifier: None,
            server_identifier: Some(srv_ip),
            parameter_request_list: None,
            dns_servers: Some(dns_vec.into_iter().flatten().collect()),
            max_size: None,
            lease_duration: Some(3600),
            renew_duration: Some(1800),
            rebind_duration: Some(3150),
            additional_options: &[],
        };
        let udp = UdpRepr {
            src_port: 67,
            dst_port: 68,
        };
        let ip = Ipv4Repr {
            src_addr: srv_ip,
            dst_addr: Ipv4Address::BROADCAST,
            next_header: IpProtocol::Udp,
            payload_len: udp.header_len() + dhcp.buffer_len(),
            hop_limit: 64,
        };
        let eth = EthernetRepr {
            src_addr: EthernetAddress(srv_mac),
            dst_addr: EthernetAddress::BROADCAST,
            ethertype: EthernetProtocol::Ipv4,
        };
        let total = eth.buffer_len() + ip.buffer_len() + ip.payload_len;
        let mut frame = vec![0u8; total];
        let mut ef = EthernetFrame::new_unchecked(&mut frame);
        eth.emit(&mut ef);
        let mut ip_pkt = Ipv4Packet::new_unchecked(ef.payload_mut());
        ip.emit(&mut ip_pkt, &smoltcp::phy::ChecksumCapabilities::default());
        let mut udp_pkt = UdpPacket::new_unchecked(ip_pkt.payload_mut());
        udp.emit(
            &mut udp_pkt,
            &ip.src_addr.into(),
            &ip.dst_addr.into(),
            dhcp.buffer_len(),
            |buf| {
                let mut dp = DhcpPacket::new_unchecked(buf);
                dhcp.emit(&mut dp).unwrap();
            },
            &smoltcp::phy::ChecksumCapabilities::default(),
        );
        frame
    };

    let mut now = 1_000_000u64;
    let mut saw_discover = false;
    let mut saw_request = false;
    for _ in 0..10 {
        now += 50_000_000;
        client.poll(now);
        while let Some(tx) = client.pop_tx_frame() {
            if let Ok(ef) = EthernetFrame::new_checked(&tx) {
                if ef.ethertype() == EthernetProtocol::Ipv4 {
                    if let Ok(ip_pkt) = Ipv4Packet::new_checked(ef.payload()) {
                        if ip_pkt.next_header() == IpProtocol::Udp {
                            if let Ok(udp_pkt) = UdpPacket::new_checked(ip_pkt.payload()) {
                                if udp_pkt.dst_port() == 67 {
                                    if let Ok(dp) = DhcpPacket::new_checked(udp_pkt.payload()) {
                                        if let Ok(repr) = DhcpRepr::parse(&dp) {
                                            match repr.message_type {
                                                DhcpMessageType::Discover => {
                                                    saw_discover = true;
                                                    client.ingest_rx_frame(build_dhcp_reply(
                                                        repr.transaction_id,
                                                        DhcpMessageType::Offer,
                                                    ));
                                                }
                                                DhcpMessageType::Request => {
                                                    saw_request = true;
                                                    client.ingest_rx_frame(build_dhcp_reply(
                                                        repr.transaction_id,
                                                        DhcpMessageType::Ack,
                                                    ));
                                                }
                                                _ => {}
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        if client.dhcp_configured() {
            break;
        }
    }

    assert!(saw_discover, "DHCPv4 client must emit DHCPDISCOVER");
    assert!(saw_request, "DHCPv4 client must emit DHCPREQUEST");
    assert!(client.dhcp_configured(), "DHCPv4 client must complete lease");
    assert_eq!(client.local_ip(), [192, 168, 77, 42]);
    assert_eq!(client.gateway_ip(), [192, 168, 77, 1]);
    assert_eq!(client.primary_dns(), [192, 168, 77, 53]);
}

#[test]
fn test_smoltcp_dns_query_response_and_ttl_cache() {
    use smoltcp::wire::{
        ArpOperation, ArpPacket, ArpRepr, EthernetAddress, EthernetFrame, EthernetProtocol,
        EthernetRepr, IpProtocol, Ipv4Address, Ipv4Packet, Ipv4Repr, UdpPacket, UdpRepr,
    };

    let cli_mac = [0x52, 0x54, 0x00, 0xD1, 0x50, 0x01];
    let dns_mac = [0x52, 0x54, 0x00, 0xD1, 0x50, 0x53];
    let cli_ip = Ipv4Address::new(10, 0, 2, 15);
    let dns_ip = Ipv4Address::new(10, 0, 2, 3);

    let mut client = CorgosNetStack::new(cli_mac, [10, 0, 2, 15], [10, 0, 2, 2]);
    client.set_dns_servers(&[[10, 0, 2, 3]]);
    let mut now = 1_000_000u64;
    let qh = client.dns_start("git.corgos.local", now).expect("dns_start");

    let mut resolved = None;
    for _ in 0..10 {
        now += 10_000_000;
        client.poll(now);
        while let Some(tx) = client.pop_tx_frame() {
            let Ok(ef) = EthernetFrame::new_checked(&tx) else { continue };
            if ef.ethertype() == EthernetProtocol::Arp {
                if let Ok(ap) = ArpPacket::new_checked(ef.payload()) {
                    if let Ok(ArpRepr::EthernetIpv4 {
                        operation: ArpOperation::Request,
                        source_hardware_addr,
                        source_protocol_addr,
                        target_protocol_addr,
                        ..
                    }) = ArpRepr::parse(&ap)
                    {
                        let rep = ArpRepr::EthernetIpv4 {
                            operation: ArpOperation::Reply,
                            source_hardware_addr: EthernetAddress(dns_mac),
                            source_protocol_addr: target_protocol_addr,
                            target_hardware_addr: source_hardware_addr,
                            target_protocol_addr: source_protocol_addr,
                        };
                        let eth = EthernetRepr {
                            src_addr: EthernetAddress(dns_mac),
                            dst_addr: source_hardware_addr,
                            ethertype: EthernetProtocol::Arp,
                        };
                        let mut frame = vec![0u8; eth.buffer_len() + rep.buffer_len()];
                        let mut f = EthernetFrame::new_unchecked(&mut frame);
                        eth.emit(&mut f);
                        rep.emit(&mut ArpPacket::new_unchecked(f.payload_mut()));
                        client.ingest_rx_frame(frame);
                    }
                }
            } else if ef.ethertype() == EthernetProtocol::Ipv4 {
                if let Ok(ip_pkt) = Ipv4Packet::new_checked(ef.payload()) {
                    if ip_pkt.next_header() == IpProtocol::Udp {
                        if let Ok(udp_pkt) = UdpPacket::new_checked(ip_pkt.payload()) {
                            if udp_pkt.dst_port() == 53 && udp_pkt.payload().len() >= 12 {
                                let req = udp_pkt.payload();
                                // Build minimal RFC 1035 DNS A-record response (`203.0.113.42`).
                                let mut resp = req.to_vec();
                                resp[2] = 0x81; // `QR=1`, `RD=1`
                                resp[3] = 0x80; // `RA=1`, `NOERROR`
                                resp[6] = 0;
                                resp[7] = 1; // `ANCOUNT` = 1
                                resp.extend_from_slice(&[
                                    0xC0, 0x0C, // Name pointer to `QNAME` at offset 12
                                    0x00, 0x01, // `TYPE` A
                                    0x00, 0x01, // `CLASS` `IN`
                                    0x00, 0x00, 0x01, 0x2C, // TTL = 300s
                                    0x00, 0x04, // `RDLENGTH` = 4
                                    203, 0, 113, 42,
                                ]);
                                let udp = UdpRepr {
                                    src_port: 53,
                                    dst_port: udp_pkt.src_port(),
                                };
                                let ip = Ipv4Repr {
                                    src_addr: dns_ip,
                                    dst_addr: cli_ip,
                                    next_header: IpProtocol::Udp,
                                    payload_len: udp.header_len() + resp.len(),
                                    hop_limit: 64,
                                };
                                let eth = EthernetRepr {
                                    src_addr: EthernetAddress(dns_mac),
                                    dst_addr: EthernetAddress(cli_mac),
                                    ethertype: EthernetProtocol::Ipv4,
                                };
                                let mut frame =
                                    vec![0u8; eth.buffer_len() + ip.buffer_len() + ip.payload_len];
                                let mut f = EthernetFrame::new_unchecked(&mut frame);
                                eth.emit(&mut f);
                                let mut ip_out = Ipv4Packet::new_unchecked(f.payload_mut());
                                ip.emit(&mut ip_out, &smoltcp::phy::ChecksumCapabilities::default());
                                let mut udp_out = UdpPacket::new_unchecked(ip_out.payload_mut());
                                udp.emit(
                                    &mut udp_out,
                                    &ip.src_addr.into(),
                                    &ip.dst_addr.into(),
                                    resp.len(),
                                    |b| b.copy_from_slice(&resp),
                                    &smoltcp::phy::ChecksumCapabilities::default(),
                                );
                                client.ingest_rx_frame(frame);
                            }
                        }
                    }
                }
            }
        }
        if let Ok(Some(ip)) = client.dns_poll(qh, now) {
            client.dns_cache_insert("git.corgos.local", ip, now);
            resolved = Some(ip);
            break;
        }
    }

    let expected = u32::from_be_bytes([203, 0, 113, 42]);
    assert_eq!(resolved, Some(expected), "DNS A-record resolution failed");
    assert_eq!(
        client.dns_lookup_cached("git.corgos.local", now + 1_000_000),
        Some(expected)
    );
    // Expired cache entry must miss.
    assert_eq!(
        client.dns_lookup_cached("git.corgos.local", now + 400_000_000_000),
        None
    );
}

#[test]
fn test_openssh_compatible_ssh2_server_live_client() {
    use corgos_net::ssh::{SshEvent, SshServerConfig, SshServerSession};
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::process::Command;

    // Skip when the host has no OpenSSH client installed.
    if Command::new("ssh").arg("-V").output().is_err()
        || Command::new("ssh-keygen").arg("-?").output().is_err()
    {
        return;
    }

    let tmp_dir = std::env::temp_dir().join(format!("corgos-ssh-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let key_path = tmp_dir.join("id_ecdsa");
    let pub_path = tmp_dir.join("id_ecdsa.pub");
    let st = Command::new("ssh-keygen")
        .args(["-q", "-t", "ecdsa", "-b", "256", "-N", "", "-f"])
        .arg(&key_path)
        .status()
        .expect("ssh-keygen");
    assert!(st.success(), "ssh-keygen failed");
    let pub_text = std::fs::read_to_string(&pub_path).expect("read .pub");

    let mut cfg = SshServerConfig::default_dev([0x5A; 32]);
    assert_eq!(cfg.load_authorized_keys(&pub_text), 1);

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ssh test listener");
    let port = listener.local_addr().unwrap().port();

    let srv = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept");
        stream
            .set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .unwrap();
        let mut sess = SshServerSession::new(cfg);
        let init_tx = sess.take_tx();
        stream.write_all(&init_tx).unwrap();

        let mut buf = [0u8; 4096];
        let mut ran_exec = false;
        while !sess.is_closed() {
            match stream.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    sess.feed_rx(&buf[..n]);
                    for ev in sess.take_events() {
                        if let SshEvent::Exec { command, .. } = ev {
                            ran_exec = true;
                            // Advance an idle session by one hour. Both the
                            // reply and its exit status must wait for new keys.
                            sess.poll_rekey(0).unwrap();
                            sess.poll_rekey(3_600_000_000_000).unwrap();
                            assert!(!sess.can_send_channel_data());
                            let reply = format!("CORGOS_SSH_EXEC:{command}\n");
                            sess.send_channel_data(reply.as_bytes());
                            sess.send_exit_and_close(0);
                        }
                    }
                    let tx = sess.take_tx();
                    if !tx.is_empty() {
                        stream.write_all(&tx).unwrap();
                    }
                }
                Err(_) => break,
            }
        }
        ran_exec
    });

    let out = Command::new("ssh")
        .args([
            "-i",
            key_path.to_str().unwrap(),
            "-o",
            "StrictHostKeyChecking=no",
            "-o",
            "UserKnownHostsFile=/dev/null",
            "-o",
            "IdentitiesOnly=yes",
            "-o",
            "BatchMode=yes",
            "-o",
            "ConnectTimeout=5",
            "-p",
            &port.to_string(),
            "root@127.0.0.1",
            "uname -a",
        ])
        .output()
        .expect("run host ssh client");

    let ran_exec = srv.join().unwrap();
    let _ = std::fs::remove_dir_all(&tmp_dir);

    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success() && ran_exec,
        "OpenSSH client failed (status={:?}): stdout={stdout:?} stderr={stderr:?}",
        out.status
    );
    assert_eq!(stdout.trim(), "CORGOS_SSH_EXEC:uname -a");
}

#[test]
fn test_openssh_ssh2_bulk_window_adjust_and_sftp_subsystem() {
    use corgos_net::ssh::{SshEvent, SshServerConfig, SshServerSession};
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::process::{Command, Stdio};

    if Command::new("ssh").arg("-V").output().is_err()
        || Command::new("ssh-keygen").arg("-?").output().is_err()
    {
        return;
    }

    let tmp_dir = std::env::temp_dir().join(format!("corgos_ssh_bulk_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let key_path = tmp_dir.join("id_ecdsa");
    let kg = Command::new("ssh-keygen")
        .args(["-t", "ecdsa", "-b", "256", "-N", "", "-f", key_path.to_str().unwrap()])
        .output()
        .expect("ssh-keygen");
    assert!(kg.status.success());
    let pub_text = std::fs::read_to_string(tmp_dir.join("id_ecdsa.pub")).unwrap();

    let mut cfg = SshServerConfig::default_dev([0x5A; 32]);
    assert_eq!(cfg.load_authorized_keys(&pub_text), 1);

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();

    // Cross several OpenSSH rekeys and replenish both channel windows in one duplex stream.
    let payload_len = 3 * 1024 * 1024usize;
    let payload: Vec<u8> = (0..payload_len).map(|i| ((i.wrapping_mul(31) ^ (i >> 7)) & 0xFF) as u8).collect();

    let srv = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let timeout = Some(std::time::Duration::from_secs(10));
        stream.set_read_timeout(timeout).unwrap();
        stream.set_write_timeout(timeout).unwrap();
        let mut sess = SshServerSession::new(cfg);
        stream.write_all(&sess.take_tx()).unwrap();
        let mut buf = [0u8; 32768];
        let mut received = 0usize;
        let mut saw_subsys = false;
        while !sess.is_closed() {
            match stream.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    sess.feed_rx(&buf[..n]);
                    for ev in sess.take_events() {
                        match ev {
                            SshEvent::Subsystem { name, .. } if name == "sftp" => {
                                saw_subsys = true;
                            }
                            SshEvent::ChannelData { data, .. } => {
                                received += data.len();
                                sess.send_channel_data(&data);
                            }
                            SshEvent::ChannelEof { .. } => {
                                sess.send_exit_and_close(0);
                            }
                            _ => {}
                        }
                    }
                    let tx = sess.take_tx();
                    if !tx.is_empty() {
                        stream.write_all(&tx).unwrap();
                    }
                }
                Err(_) => break,
            }
        }
        (saw_subsys, received)
    });

    let mut child = Command::new("ssh")
        .args([
            "-s",
            "-F",
            "/dev/null",
            "-o",
            "RekeyLimit=128K",
            "-i",
            key_path.to_str().unwrap(),
            "-o",
            "StrictHostKeyChecking=no",
            "-o",
            "UserKnownHostsFile=/dev/null",
            "-o",
            "IdentitiesOnly=yes",
            "-o",
            "BatchMode=yes",
            "-o",
            "ConnectTimeout=5",
            "-p",
            &port.to_string(),
            "root@127.0.0.1",
            "sftp",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn ssh -s sftp");

    let mut stdin = child.stdin.take().unwrap();
    let payload_for_tx = payload.clone();
    let writer = std::thread::spawn(move || {
        stdin.write_all(&payload_for_tx).unwrap();
    });
    let out = child.wait_with_output().unwrap();
    writer.join().unwrap();
    let (saw_subsys, received) = srv.join().unwrap();
    let _ = std::fs::remove_dir_all(&tmp_dir);

    assert!(out.status.success(), "ssh -s sftp failed: {}", String::from_utf8_lossy(&out.stderr));
    assert!(saw_subsys, "expected SshEvent::Subsystem(\"sftp\")");
    assert_eq!(received, payload_len);
    assert_eq!(out.stdout, payload);
}

#[test]
fn test_sntp_rfc4330_packet_encoding_validation_and_offset() {
    use corgos_net::ntp::{
        build_sntp_request, build_sntp_server_reply, ntp64_to_unix_ns,
        parse_and_validate_sntp_reply, unix_ns_to_ntp64, NtpError, NTP_PACKET_LEN,
    };

    // 1. Round-trip precision check across Era 0 (2026) and Era 1 (2040).
    for &ts_ns in &[
        1_798_085_677_123_456_789u64,
        1_700_000_000_000_000_000u64,
        2_220_000_000_987_654_321u64, // Post-2036 Era 1
    ] {
        let ntp = unix_ns_to_ntp64(ts_ns);
        let back = ntp64_to_unix_ns(ntp) as u64;
        let err = ts_ns.abs_diff(back);
        assert!(err <= 1, "NTP64 round-trip error {err} ns for {ts_ns}");
    }

    // 2. 4-timestamp offset and round-trip delay recovery:
    //    Client is 3.250s behind true server time, one-way network delay = 15ms, server proc = 2ms.
    let true_err_ns: i128 = 3_250_000_000;
    let one_way_ns: i128 = 15_000_000;
    let server_proc_ns: i128 = 2_000_000;

    let t1_local: i128 = 1_798_000_000_000_000_000;
    let t2_server = t1_local + true_err_ns + one_way_ns;
    let t3_server = t2_server + server_proc_ns;
    let t4_local = t1_local + 2 * one_way_ns + server_proc_ns;

    let t1_ntp = unix_ns_to_ntp64(t1_local as u64);
    let req = build_sntp_request(t1_ntp);
    assert_eq!(req.len(), NTP_PACKET_LEN);
    assert_eq!(req[0], 0x23); // LI=0, VN=4, Mode=3 (Client)

    let reply = build_sntp_server_reply(
        t1_ntp,
        unix_ns_to_ntp64(t2_server as u64),
        unix_ns_to_ntp64(t3_server as u64),
        1,
        *b"GPS\0",
    );
    let sample = parse_and_validate_sntp_reply(&reply, t1_ntp, t1_local, t4_local)
        .expect("valid SNTP reply");
    assert_eq!(sample.stratum, 1);
    assert_eq!(sample.ref_id, *b"GPS\0");
    assert!((sample.offset_ns as i128 - true_err_ns).abs() <= 2);
    assert!((sample.rtt_ns as i128 - 2 * one_way_ns).abs() <= 2);

    // 3. Adversarial RFC 4330 §5 rejections:
    assert_eq!(
        parse_and_validate_sntp_reply(&reply[..40], t1_ntp, t1_local, t4_local),
        Err(NtpError::PacketTooShort)
    );
    // Spoofed Originate Timestamp must be rejected.
    assert_eq!(
        parse_and_validate_sntp_reply(&reply, t1_ntp ^ 1, t1_local, t4_local),
        Err(NtpError::OriginateMismatch)
    );
    // Unsynchronized server alarm (LI=3) must be rejected.
    let mut alarm = reply;
    alarm[0] |= 0xC0;
    assert_eq!(
        parse_and_validate_sntp_reply(&alarm, t1_ntp, t1_local, t4_local),
        Err(NtpError::UnsynchronizedAlarm)
    );
    // Kiss-o'-Death (Stratum=0, `"RATE"`) must be rejected.
    let kod = build_sntp_server_reply(
        t1_ntp,
        unix_ns_to_ntp64(t2_server as u64),
        unix_ns_to_ntp64(t3_server as u64),
        0,
        *b"RATE",
    );
    assert_eq!(
        parse_and_validate_sntp_reply(&kod, t1_ntp, t1_local, t4_local),
        Err(NtpError::KissOfDeath(*b"RATE"))
    );
}

#[test]
fn test_smoltcp_udp_sntp_end_to_end() {
    use corgos_abi::posix::SOCK_DGRAM;
    use corgos_abi::time::{ClockSource, RealtimeClockAnchor};
    use corgos_net::ntp::{
        build_sntp_request, build_sntp_server_reply, parse_and_validate_sntp_reply,
        unix_ns_to_ntp64, NTP_PORT,
    };

    let client_ip = [10, 0, 2, 15];
    let ntp_srv_ip = [10, 0, 2, 123];
    let mut client = CorgosNetStack::new([0x52, 0x54, 0x00, 0xAA, 0x01, 0x01], client_ip, ntp_srv_ip);
    let mut server = CorgosNetStack::new([0x52, 0x54, 0x00, 0xBB, 0x02, 0x02], ntp_srv_ip, client_ip);

    // Bind mock Stratum-1 NTP server on UDP port 123.
    let srv_sid = server.create_socket(SOCK_DGRAM).unwrap();
    server
        .bind(srv_sid, u32::from_be_bytes(ntp_srv_ip), NTP_PORT)
        .unwrap();

    // Client starts 42 seconds behind server UTC time.
    let mut clock = RealtimeClockAnchor::new(1_798_000_000, 0, 0, ClockSource::FallbackEpoch);
    let server_true_offset_ns: i128 = 42_000_000_000;

    let cli_sid = client.create_socket(SOCK_DGRAM).unwrap();
    let mut now_ns = 10_000_000u64; // 10 ms monotonic

    // Prime ARP + send SNTP request (resend once after ARP completes if first UDP dropped).
    let mut synced = false;
    let mut orig_ntp = 0u64;
    let mut t1_ns = 0i128;
    for round in 0..40 {
        now_ns += 5_000_000; // +5 ms per simulated wire step
        if round == 0 || round == 6 {
            t1_ns = clock.realtime_ns_at(now_ns) as i128;
            orig_ntp = unix_ns_to_ntp64(t1_ns as u64);
            let req = build_sntp_request(orig_ntp);
            client
                .send_data(cli_sid, u32::from_be_bytes(ntp_srv_ip), NTP_PORT, &req, now_ns)
                .unwrap();
        }
        pump_wire(&mut client, &mut server, &mut now_ns, 2);

        // Mock Stratum-1 NTP server receives request and emits an RFC 4330 reply.
        if let Ok(Some((pkt, sip, sport))) = server.try_recv_now(srv_sid, 128, now_ns) {
            assert_eq!(pkt.len(), 48);
            let req_tx = u64::from_be_bytes(pkt[40..48].try_into().unwrap());
            let srv_rx_ns = (clock.realtime_ns_at(now_ns) as i128 + server_true_offset_ns) as u64;
            let srv_tx_ns = srv_rx_ns + 500_000;
            let rep = build_sntp_server_reply(
                req_tx,
                unix_ns_to_ntp64(srv_rx_ns),
                unix_ns_to_ntp64(srv_tx_ns),
                1,
                *b"CF01",
            );
            server.send_data(srv_sid, sip, sport, &rep, now_ns).unwrap();
        }
        pump_wire(&mut client, &mut server, &mut now_ns, 2);

        if let Ok(Some((pkt, _, sport))) = client.try_recv_now(cli_sid, 128, now_ns) {
            assert_eq!(sport, NTP_PORT);
            let t4_ns = clock.realtime_ns_at(now_ns) as i128;
            let sample = parse_and_validate_sntp_reply(&pkt, orig_ntp, t1_ns, t4_ns)
                .expect("client validates SNTP reply");
            clock.adjust_offset(
                sample.offset_ns,
                now_ns,
                ClockSource::NtpSntp,
                sample.stratum as u32,
                sample.rtt_ns,
            );
            synced = true;
            break;
        }
    }

    assert!(synced, "SNTP end-to-end exchange over smoltcp UDP did not complete");
    let snap = clock.snapshot_at(now_ns);
    assert_eq!(snap.source, ClockSource::NtpSntp as u32);
    assert_eq!(snap.stratum, 1);
    assert_eq!(snap.sync_count, 1);
    let expected_sec = 1_798_000_042i64;
    assert!(
        (snap.unix_sec - expected_sec).abs() <= 1,
        "Synced clock {}s should match server {}s",
        snap.unix_sec,
        expected_sec
    );
}

#[test]
fn test_http_range_206_resume_and_200_fallback() {
    use corgos_net::http::{http_get_stream_with_range, HttpConnector, HttpError, HttpStream};

    struct MockRangeStream {
        req_log: Vec<u8>,
        resp: Vec<u8>,
        pos: usize,
        reply_206: bool,
    }
    impl HttpStream for MockRangeStream {
        fn read(&mut self, buf: &mut [u8]) -> Result<usize, HttpError> {
            let rem = self.resp.len().saturating_sub(self.pos);
            let n = buf.len().min(rem);
            buf[..n].copy_from_slice(&self.resp[self.pos..self.pos + n]);
            self.pos += n;
            Ok(n)
        }
        fn write_all(&mut self, buf: &[u8]) -> Result<(), HttpError> {
            self.req_log.extend_from_slice(buf);
            let req = core::str::from_utf8(&self.req_log).unwrap_or("");
            if req.contains("\r\n\r\n") && self.resp.is_empty() {
                if self.reply_206 && req.contains("Range: bytes=10-\r\n") {
                    self.resp = b"HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 10-15/16\r\nContent-Length: 6\r\n\r\nABCDEF".to_vec();
                } else {
                    self.resp = b"HTTP/1.1 200 OK\r\nContent-Length: 16\r\n\r\n0123456789ABCDEF".to_vec();
                }
            }
            Ok(())
        }
    }
    struct MockConn {
        reply_206: bool,
    }
    impl HttpConnector for MockConn {
        type Stream = MockRangeStream;
        fn connect(&mut self, _host: &str, _port: u16) -> Result<Self::Stream, HttpError> {
            Ok(MockRangeStream {
                req_log: Vec::new(),
                resp: Vec::new(),
                pos: 0,
                reply_206: self.reply_206,
            })
        }
    }

    // 1. Server honors `Range: bytes=10-` with 206 Partial Content.
    let mut c206 = MockConn { reply_206: true };
    let mut hdr_info = (0u16, None, false);
    let mut body = Vec::new();
    let meta = http_get_stream_with_range(
        &mut c206,
        "http://mirror.test/ubuntu.iso",
        1_798_000_000,
        10,
        |st, total, resumed| {
            hdr_info = (st, total, resumed);
            Ok(())
        },
        |chunk| {
            body.extend_from_slice(chunk);
            Ok(())
        },
    )
    .expect("206 resume");
    assert_eq!(hdr_info, (206, Some(16), true));
    assert_eq!(meta.content_length, Some(16));
    assert_eq!(meta.total_bytes, 6);
    assert_eq!(body, b"ABCDEF");

    // 2. Server ignores Range and replies 200 OK -> `resumed == false`.
    let mut c200 = MockConn { reply_206: false };
    let mut body2 = Vec::new();
    let mut resumed2 = true;
    let meta2 = http_get_stream_with_range(
        &mut c200,
        "http://mirror.test/ubuntu.iso",
        1_798_000_000,
        10,
        |_st, _total, resumed| {
            resumed2 = resumed;
            Ok(())
        },
        |chunk| {
            body2.extend_from_slice(chunk);
            Ok(())
        },
    )
    .expect("200 fallback");
    assert!(!resumed2);
    assert_eq!(meta2.total_bytes, 16);
    assert_eq!(body2, b"0123456789ABCDEF");
}

#[test]
fn test_concurrent_16_external_tcp_accepts_and_list_sockets() {
    let mut net_srv = CorgosNetStack::new([0x02, 0, 0, 0, 0, 0x10], [10, 0, 2, 15], [10, 0, 2, 2]);
    let mut net_cli = CorgosNetStack::new([0x02, 0, 0, 0, 0, 0x20], [10, 0, 2, 2], [10, 0, 2, 15]);
    let mut now = 1_000_000u64;

    let lsid = net_srv.create_socket(SOCK_STREAM).unwrap();
    net_srv.bind(lsid, 0, 22).unwrap();
    net_srv.listen(lsid).unwrap();

    let srv_ip = u32::from_be_bytes([10, 0, 2, 15]);
    let mut cli_sids = Vec::new();
    for _ in 0..16 {
        let cs = net_cli.create_socket(SOCK_STREAM).unwrap();
        net_cli.connect(cs, srv_ip, 22, now).unwrap();
        cli_sids.push(cs);
    }

    let mut accepted = Vec::new();
    for _ in 0..40 {
        pump_wire(&mut net_cli, &mut net_srv, &mut now, 4);
        while let Ok(Some(psid)) = net_srv.accept_try(lsid) {
            accepted.push(psid);
        }
        if accepted.len() == 16 {
            break;
        }
    }
    assert_eq!(accepted.len(), 16, "all 16 simultaneous external TCP connections must be accepted");
    let listed = net_srv.list_sockets();
    assert!(listed.len() >= 17, "list_sockets must report listener + 16 established connections");
}

#[test]
fn test_activate_external_link_preserves_prebound_listeners() {
    // Simulate boot before Wi-Fi/NIC association: `sshd` binds and listens on 0.0.0.0:22
    // while no hardware NIC is active yet, then an external NIC comes up with its real MAC
    // and receives an IP address. Pre-bound listening sockets must remain intact and accept traffic.
    let mut net_srv = CorgosNetStack::new_with_dhcp(
        [0x52, 0x54, 0x00, 0x12, 0x34, 0x56],
        [10, 0, 2, 15],
        [10, 0, 2, 2],
        false,
    );
    let lsid = net_srv.create_socket(SOCK_STREAM).unwrap();
    net_srv.bind(lsid, 0, 22).unwrap();
    net_srv.listen(lsid).unwrap();

    // Activate external NIC with a different hardware MAC, drain initial DHCP Deconfigured
    // event, and apply static fallback IP (simulating post-link-up IP assignment).
    let mut now = 1_000_000u64;
    net_srv.activate_external_link([0x9c, 0xb6, 0xd0, 0x90, 0x8d, 0x9b]);
    net_srv.poll(now);
    net_srv.ensure_fallback_config();

    let mut net_cli = CorgosNetStack::new([0x02, 0, 0, 0, 0, 0x20], [10, 0, 2, 2], [10, 0, 2, 15]);
    let cs = net_cli.create_socket(SOCK_STREAM).unwrap();
    let srv_ip = u32::from_be_bytes([10, 0, 2, 15]);
    net_cli.connect(cs, srv_ip, 22, now).unwrap();

    let mut accepted = None;
    for _ in 0..30 {
        pump_wire(&mut net_cli, &mut net_srv, &mut now, 4);
        if let Ok(Some(psid)) = net_srv.accept_try(lsid) {
            accepted = Some(psid);
            break;
        }
    }
    assert!(
        accepted.is_some(),
        "pre-bound 0.0.0.0:22 listener must accept external connections after activate_external_link"
    );
}

#[test]
fn test_mdns_responder_disable_prevents_dual_nic_conflict() {
    let mut now = 1_000_000_000u64;
    // Simulate a dual-NIC host on the same /24 subnet (`eth0` = 192.168.1.24, `wlan0` = 192.168.1.22).
    // Disabling mDNS responder on `wlan0` must prevent it from answering queries with its own IP
    // while `eth0` remains authoritative.
    let mut eth0 = CorgosNetStack::new(
        [0x02, 0x00, 0x00, 0x00, 0x01, 0x24],
        [192, 168, 1, 24],
        [192, 168, 1, 1],
    );
    let mut wlan0 = CorgosNetStack::new(
        [0x02, 0x00, 0x00, 0x00, 0x01, 0x22],
        [192, 168, 1, 22],
        [192, 168, 1, 1],
    );
    let mut peer = CorgosNetStack::new(
        [0x02, 0x00, 0x00, 0x00, 0x01, 0x99],
        [192, 168, 1, 99],
        [192, 168, 1, 1],
    );
    wlan0.set_mdns_responder_enabled(false);
    assert!(!wlan0.mdns_responder_enabled());
    assert!(eth0.mdns_responder_enabled());
    eth0.set_hostname("gpd-corgos", now);
    wlan0.set_hostname("gpd-corgos", now);

    // Drain any initial IGMP joins / announcements; verify wlan0 emits zero UDP:5353 mDNS packets.
    eth0.poll(now);
    wlan0.poll(now);
    let is_mdns_udp = |f: &[u8]| {
        f.len() >= 42
            && f[12] == 0x08
            && f[13] == 0x00
            && f[23] == 17
            && u16::from_be_bytes([f[36], f[37]]) == 5353
    };
    assert!(
        !wlan0.dev.tx_queue.iter().any(|f| is_mdns_udp(f)),
        "suppressed secondary NIC must not broadcast mDNS announcements"
    );
    eth0.dev.tx_queue.clear();
    wlan0.dev.tx_queue.clear();

    // Peer queries `gpd-corgos.local`; deliver query to BOTH eth0 and wlan0.
    peer.mdns_start_query("gpd-corgos.local", now).unwrap();
    peer.poll(now);
    while let Some(frame) = peer.dev.tx_queue.pop_front() {
        eth0.ingest_rx_slice(&frame);
        wlan0.ingest_rx_slice(&frame);
    }
    now += 10_000_000;
    eth0.poll(now);
    wlan0.poll(now);

    assert!(
        !wlan0.dev.tx_queue.iter().any(|f| is_mdns_udp(f)),
        "suppressed secondary NIC must not reply to mDNS queries"
    );
    assert!(
        eth0.dev.tx_queue.iter().any(|f| is_mdns_udp(f)),
        "elected primary NIC must reply to mDNS queries"
    );
    while let Some(frame) = eth0.dev.tx_queue.pop_front() {
        peer.ingest_rx_slice(&frame);
    }
    now += 10_000_000;
    peer.poll(now);
    assert_eq!(
        peer.dns_lookup_cached("gpd-corgos.local", now),
        Some(u32::from_be_bytes([192, 168, 1, 24])),
        "peer must resolve gpd-corgos.local strictly to elected eth0 IP"
    );
}

#[test]
fn test_ssh_pty_req_emitted_for_openssh_tt_client() {
    use corgos_net::ssh::{SshEvent, SshServerConfig, SshServerSession};
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::process::{Command, Stdio};

    if Command::new("ssh").arg("-V").output().is_err()
        || Command::new("ssh-keygen").arg("-?").output().is_err()
    {
        return;
    }

    let tmp_dir = std::env::temp_dir().join(format!("corgos_ssh_pty_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let key_path = tmp_dir.join("id_ecdsa");
    let kg = Command::new("ssh-keygen")
        .args(["-t", "ecdsa", "-b", "256", "-N", "", "-f", key_path.to_str().unwrap()])
        .output()
        .expect("ssh-keygen");
    assert!(kg.status.success());
    let pub_text = std::fs::read_to_string(tmp_dir.join("id_ecdsa.pub")).unwrap();

    let mut cfg = SshServerConfig::default_dev([0x5B; 32]);
    assert_eq!(cfg.load_authorized_keys(&pub_text), 1);

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();

    let srv = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut sess = SshServerSession::new(cfg);
        stream.write_all(&sess.take_tx()).unwrap();
        let mut buf = [0u8; 4096];
        let mut saw_pty: Option<(String, u32, u32)> = None;
        let mut saw_shell = false;
        while !sess.is_closed() {
            match stream.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    sess.feed_rx(&buf[..n]);
                    for ev in sess.take_events() {
                        match ev {
                            SshEvent::PtyReq { term, cols, rows, .. } => {
                                saw_pty = Some((term, cols, rows));
                            }
                            SshEvent::Shell { .. } => {
                                saw_shell = true;
                                sess.send_channel_data(b"PTY_OK\r\n");
                                sess.send_exit_and_close(0);
                            }
                            _ => {}
                        }
                    }
                    let tx = sess.take_tx();
                    if !tx.is_empty() {
                        let _ = stream.write_all(&tx);
                    }
                }
                Err(_) => break,
            }
        }
        (saw_pty, saw_shell)
    });

    let out = Command::new("ssh")
        .args([
            "-tt",
            "-i",
            key_path.to_str().unwrap(),
            "-o",
            "StrictHostKeyChecking=no",
            "-o",
            "UserKnownHostsFile=/dev/null",
            "-o",
            "IdentitiesOnly=yes",
            "-o",
            "BatchMode=yes",
            "-p",
            &port.to_string(),
            "root@127.0.0.1",
        ])
        .stdin(Stdio::null())
        .output()
        .expect("run ssh -tt");
    let (saw_pty, saw_shell) = srv.join().unwrap();
    let _ = std::fs::remove_dir_all(&tmp_dir);

    assert!(saw_pty.is_some(), "server must emit SshEvent::PtyReq for ssh -tt");
    assert!(saw_shell, "server must emit SshEvent::ShellRequest");
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("PTY_OK"),
        "client stdout must receive PTY response"
    );
}

// --- In-process DER X.509 v3 + CRL test builders and strict/insecure HTTPS verification tests ---

fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(content.len() + 6);
    out.push(tag);
    let len = content.len();
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xFF {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push(len as u8);
    }
    out.extend_from_slice(content);
    out
}

fn der_seq(parts: &[&[u8]]) -> Vec<u8> {
    let mut body = Vec::new();
    for p in parts {
        body.extend_from_slice(p);
    }
    der_tlv(0x30, &body)
}

fn der_int_u64(v: u64) -> Vec<u8> {
    let be = v.to_be_bytes();
    let first = be.iter().position(|&b| b != 0).unwrap_or(7);
    let mut bytes = Vec::new();
    if (be[first] & 0x80) != 0 {
        bytes.push(0);
    }
    bytes.extend_from_slice(&be[first..]);
    der_tlv(0x02, &bytes)
}

fn der_bit_string(unused_bits: u8, payload: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(payload.len() + 1);
    body.push(unused_bits);
    body.extend_from_slice(payload);
    der_tlv(0x03, &body)
}

fn der_cn_name(cn: &str) -> Vec<u8> {
    // OID 2.5.4.3 (commonName)
    let oid_cn = der_tlv(0x06, &[0x55, 0x04, 0x03]);
    let val = der_tlv(0x0C, cn.as_bytes()); // UTF8String
    let atv = der_seq(&[&oid_cn, &val]);
    let rdn = der_tlv(0x31, &atv); // SET
    der_seq(&[&rdn])
}

fn der_ecdsa_sha256_alg() -> Vec<u8> {
    // OID 1.2.840.10045.4.3.2 (ecdsa-with-SHA256), no NULL params
    let oid = der_tlv(0x06, &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02]);
    der_seq(&[&oid])
}

fn der_p256_spki(pub_sec1: &[u8]) -> Vec<u8> {
    // id-ecPublicKey (1.2.840.10045.2.1) + prime256v1 (1.2.840.10045.3.1.7)
    let oid_ec = der_tlv(0x06, &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01]);
    let oid_p256 = der_tlv(0x06, &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07]);
    let alg = der_seq(&[&oid_ec, &oid_p256]);
    let bits = der_bit_string(0, pub_sec1);
    der_seq(&[&alg, &bits])
}

fn der_extension(oid_bytes: &[u8], critical: bool, value_der: &[u8]) -> Vec<u8> {
    let oid = der_tlv(0x06, oid_bytes);
    let oct = der_tlv(0x04, value_der);
    if critical {
        let crit = der_tlv(0x01, &[0xFF]);
        der_seq(&[&oid, &crit, &oct])
    } else {
        der_seq(&[&oid, &oct])
    }
}

fn sign_der_tbs(signer: &P256TlsSigningKey, tbs: &[u8]) -> Vec<u8> {
    use rustls::sign::SigningKey;
    let s = signer
        .choose_scheme(&[SignatureScheme::ECDSA_NISTP256_SHA256])
        .expect("P256 signer scheme");
    s.sign(tbs).expect("ECDSA P-256 sign")
}

#[allow(clippy::too_many_arguments)]
fn build_x509_cert(
    serial: u64,
    issuer_cn: &str,
    subject_cn: &str,
    not_before_utc: &str,
    not_after_utc: &str,
    subject_pub_sec1: &[u8],
    is_ca: bool,
    san_dns: Option<&str>,
    issuer_key: &P256TlsSigningKey,
) -> CertificateDer<'static> {
    let ver = der_tlv(0xA0, &der_int_u64(2)); // v3
    let ser = der_int_u64(serial);
    let alg = der_ecdsa_sha256_alg();
    let issuer = der_cn_name(issuer_cn);
    let nb = der_tlv(0x17, not_before_utc.as_bytes());
    let na = der_tlv(0x17, not_after_utc.as_bytes());
    let validity = der_seq(&[&nb, &na]);
    let subject = der_cn_name(subject_cn);
    let spki = der_p256_spki(subject_pub_sec1);

    let mut exts = Vec::new();
    if is_ca {
        // basicConstraints: CA=TRUE
        let bc = der_seq(&[&der_tlv(0x01, &[0xFF])]);
        exts.push(der_extension(&[0x55, 0x1D, 0x13], true, &bc));
        // keyUsage: keyCertSign (bit 5) + cRLSign (bit 6) => 0x06, 1 unused bit
        let ku = der_bit_string(1, &[0x06]);
        exts.push(der_extension(&[0x55, 0x1D, 0x0F], true, &ku));
    } else {
        // basicConstraints: CA=FALSE
        let bc = der_seq(&[]);
        exts.push(der_extension(&[0x55, 0x1D, 0x13], true, &bc));
        // keyUsage: digitalSignature (bit 0) => 0x80, 7 unused bits
        let ku = der_bit_string(7, &[0x80]);
        exts.push(der_extension(&[0x55, 0x1D, 0x0F], true, &ku));
        // extKeyUsage: id-kp-serverAuth (1.3.6.1.5.5.7.3.1)
        let eku_oid = der_tlv(0x06, &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01]);
        let eku = der_seq(&[&eku_oid]);
        exts.push(der_extension(&[0x55, 0x1D, 0x25], false, &eku));
        if let Some(dns) = san_dns {
            let gn = der_tlv(0x82, dns.as_bytes()); // dNSName [2] IMPLICIT IA5String
            let san = der_seq(&[&gn]);
            exts.push(der_extension(&[0x55, 0x1D, 0x11], false, &san));
        }
    }
    let ext_refs: Vec<&[u8]> = exts.iter().map(|v| v.as_slice()).collect();
    let exts_seq = der_seq(&ext_refs);
    let exts_tagged = der_tlv(0xA3, &exts_seq);

    let tbs = der_seq(&[&ver, &ser, &alg, &issuer, &validity, &subject, &spki, &exts_tagged]);
    let sig = sign_der_tbs(issuer_key, &tbs);
    let sig_bits = der_bit_string(0, &sig);
    CertificateDer::from(der_seq(&[&tbs, &alg, &sig_bits]))
}

fn build_x509_crl(
    issuer_cn: &str,
    this_update_utc: &str,
    next_update_utc: &str,
    revoked_serials: &[(u64, &str)],
    issuer_key: &P256TlsSigningKey,
) -> Vec<u8> {
    let ver = der_int_u64(1); // v2
    let alg = der_ecdsa_sha256_alg();
    let issuer = der_cn_name(issuer_cn);
    let this_u = der_tlv(0x17, this_update_utc.as_bytes());
    let next_u = der_tlv(0x17, next_update_utc.as_bytes());

    let mut entries = Vec::new();
    for &(serial, rev_date) in revoked_serials {
        let s = der_int_u64(serial);
        let d = der_tlv(0x17, rev_date.as_bytes());
        entries.push(der_seq(&[&s, &d]));
    }
    let ent_refs: Vec<&[u8]> = entries.iter().map(|v| v.as_slice()).collect();
    let rev_seq = der_seq(&ent_refs);

    // RFC 5280 v2 CRL extension: cRLNumber (OID 2.5.29.20) = INTEGER 1 wrapped in [0] EXPLICIT.
    let crl_num_ext = der_extension(&[0x55, 0x1D, 0x14], false, &der_int_u64(1));
    let crl_exts = der_tlv(0xA0, &der_seq(&[&crl_num_ext]));

    let tbs = if entries.is_empty() {
        der_seq(&[&ver, &alg, &issuer, &this_u, &next_u, &crl_exts])
    } else {
        der_seq(&[&ver, &alg, &issuer, &this_u, &next_u, &rev_seq, &crl_exts])
    };
    let sig = sign_der_tbs(issuer_key, &tbs);
    let sig_bits = der_bit_string(0, &sig);
    der_seq(&[&tbs, &alg, &sig_bits])
}

fn run_https_handshake_check(
    server_chain: Vec<CertificateDer<'static>>,
    server_key: Arc<P256TlsSigningKey>,
    client_host: &str,
    now_unix_secs: u64,
    trust_store: &corgos_net::pki::TrustStore,
    verify_mode: corgos_net::pki::TlsVerifyMode,
) -> Result<String, corgos_net::http::HttpError> {
    use corgos_net::http::{http_get_stream_with_options, HttpConnector, HttpError, HttpStream};
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};

    struct FixedResolver(Arc<rustls::sign::CertifiedKey>);
    impl std::fmt::Debug for FixedResolver {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("FixedResolver")
        }
    }
    impl rustls::server::ResolvesServerCert for FixedResolver {
        fn resolve(
            &self,
            _ch: rustls::server::ClientHello<'_>,
        ) -> Option<Arc<rustls::sign::CertifiedKey>> {
            Some(self.0.clone())
        }
    }

    let ck = Arc::new(rustls::sign::CertifiedKey::new(server_chain, server_key));
    let provider = Arc::new(crypto_provider());
    let time_prov = Arc::new(CorgosTimeProvider(now_unix_secs));
    let srv_cfg = Arc::new(
        ServerConfig::builder_with_details(provider, time_prov)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(FixedResolver(ck))),
    );

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind test https listener");
    let port = listener.local_addr().unwrap().port();
    let srv_thread = std::thread::spawn(move || {
        let Ok((mut tcp, _)) = listener.accept() else {
            return;
        };
        let _ = tcp.set_read_timeout(Some(std::time::Duration::from_secs(3)));
        let mut conn = UnbufferedServerConnection::new(srv_cfg).unwrap();
        let mut net_in = Vec::new();
        let mut net_out = Vec::new();
        let mut scratch = vec![0u8; 32768];
        let mut tmp = [0u8; 8192];
        let mut req_received = false;
        let mut resp_sent = false;
        for _ in 0..200 {
            let UnbufferedStatus { discard, state } = conn.process_tls_records(&mut net_in);
            let mut need_read = false;
            let mut done = false;
            match state {
                Ok(ConnectionState::EncodeTlsData(mut enc)) => {
                    if let Ok(n) = enc.encode(&mut scratch) {
                        net_out.extend_from_slice(&scratch[..n]);
                    }
                }
                Ok(ConnectionState::TransmitTlsData(st)) => {
                    if !net_out.is_empty() {
                        if tcp.write_all(&net_out).is_err() {
                            done = true;
                        }
                        net_out.clear();
                    }
                    st.done();
                }
                Ok(ConnectionState::BlockedHandshake) => need_read = true,
                Ok(ConnectionState::ReadTraffic(mut rt)) => {
                    while let Some(Ok(rec)) = rt.next_record() {
                        if !rec.payload.is_empty() {
                            req_received = true;
                        }
                    }
                    if !req_received {
                        need_read = true;
                    }
                }
                Ok(ConnectionState::WriteTraffic(mut wt)) => {
                    if req_received && !resp_sent {
                        let resp =
                            b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\nTLS-OK!";
                        if let Ok(n) = wt.encrypt(resp, &mut scratch) {
                            let _ = tcp.write_all(&scratch[..n]);
                        }
                        if let Ok(n) = wt.queue_close_notify(&mut scratch) {
                            let _ = tcp.write_all(&scratch[..n]);
                        }
                        resp_sent = true;
                        done = true;
                    } else {
                        need_read = true;
                    }
                }
                Ok(ConnectionState::Closed) | Err(_) => done = true,
                _ => need_read = true,
            }
            if discard > 0 {
                net_in.drain(..discard);
            }
            if done {
                break;
            }
            if need_read {
                match tcp.read(&mut tmp) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => net_in.extend_from_slice(&tmp[..n]),
                }
            }
        }
    });

    struct LoopbackStream(TcpStream);
    impl HttpStream for LoopbackStream {
        fn read(&mut self, buf: &mut [u8]) -> Result<usize, HttpError> {
            self.0.read(buf).map_err(|_| HttpError::IoError)
        }
        fn write_all(&mut self, buf: &[u8]) -> Result<(), HttpError> {
            self.0.write_all(buf).map_err(|_| HttpError::IoError)
        }
    }
    struct LoopbackConnector(u16);
    impl HttpConnector for LoopbackConnector {
        type Stream = LoopbackStream;
        fn connect(&mut self, _host: &str, _port: u16) -> Result<Self::Stream, HttpError> {
            let s = TcpStream::connect(("127.0.0.1", self.0)).map_err(|_| HttpError::ConnectFailed)?;
            let _ = s.set_read_timeout(Some(std::time::Duration::from_secs(3)));
            Ok(LoopbackStream(s))
        }
    }

    let url = format!("https://{client_host}:{port}/check");
    let mut body = Vec::new();
    let mut conn = LoopbackConnector(port);
    let res = http_get_stream_with_options(
        &mut conn,
        &url,
        now_unix_secs,
        Some(trust_store),
        verify_mode,
        0,
        &[],
        |_, _, _| Ok(()),
        |chunk| {
            body.extend_from_slice(chunk);
            Ok(())
        },
    );
    let _ = srv_thread.join();
    res.map(|_| String::from_utf8_lossy(&body).into_owned())
}

#[test]
fn test_https_strict_verification_rejects_untrusted_expired_mismatch_revoked_and_allows_insecure_override() {
    use corgos_net::http::HttpError;
    use corgos_net::pki::{encode_base64, TlsVerifyMode, TrustStore};

    tls::mix_entropy(b"tls-strict-verification-suite-2026");

    let ca_key = P256TlsSigningKey::from_raw_bytes(&[0x11; 32]).unwrap();
    let rogue_ca_key = P256TlsSigningKey::from_raw_bytes(&[0x22; 32]).unwrap();
    let leaf_key = Arc::new(P256TlsSigningKey::from_raw_bytes(&[0x33; 32]).unwrap());

    // Valid window: 2026-01-01 00:00:00Z .. 2027-01-01 00:00:00Z
    // Test "now":   2026-06-15 00:00:00Z = 1_781_481_600
    let now_valid: u64 = 1_781_481_600;
    let now_before: u64 = 1_735_689_600; // 2025-01-01 (before NotBefore)
    let now_expired: u64 = 1_830_297_600; // 2028-01-01 (after NotAfter)

    let ca_cert = build_x509_cert(
        1,
        "CorgOS Test Root CA",
        "CorgOS Test Root CA",
        "250101000000Z",
        "300101000000Z",
        &ca_key.verifying_key_sec1(),
        true,
        None,
        &ca_key,
    );
    let valid_leaf = build_x509_cert(
        42,
        "CorgOS Test Root CA",
        "pkg.corgos.test",
        "260101000000Z",
        "270101000000Z",
        &leaf_key.verifying_key_sec1(),
        false,
        Some("pkg.corgos.test"),
        &ca_key,
    );
    let untrusted_leaf = build_x509_cert(
        99,
        "Rogue Untrusted CA",
        "pkg.corgos.test",
        "260101000000Z",
        "270101000000Z",
        &leaf_key.verifying_key_sec1(),
        false,
        Some("pkg.corgos.test"),
        &rogue_ca_key,
    );

    let mut store = TrustStore::empty();
    store.add_der_cert(ca_cert.as_ref()).expect("add test CA");

    // 1. Valid trusted certificate succeeds under Strict.
    let ok = run_https_handshake_check(
        vec![valid_leaf.clone()],
        leaf_key.clone(),
        "pkg.corgos.test",
        now_valid,
        &store,
        TlsVerifyMode::Strict,
    );
    assert_eq!(ok.as_deref(), Ok("TLS-OK!"), "valid cert must succeed");

    // 2. Untrusted / unknown issuer is rejected under Strict, allowed under InsecureNoVerify.
    let err_untrusted = run_https_handshake_check(
        vec![untrusted_leaf.clone()],
        leaf_key.clone(),
        "pkg.corgos.test",
        now_valid,
        &store,
        TlsVerifyMode::Strict,
    );
    assert!(
        matches!(err_untrusted, Err(HttpError::TlsError(_))),
        "untrusted CA must fail strict TLS, got {err_untrusted:?}"
    );
    let ok_untrusted_k = run_https_handshake_check(
        vec![untrusted_leaf],
        leaf_key.clone(),
        "pkg.corgos.test",
        now_valid,
        &store,
        TlsVerifyMode::InsecureNoVerify,
    );
    assert_eq!(ok_untrusted_k.as_deref(), Ok("TLS-OK!"), "insecure override must allow untrusted CA");

    // 3. Expired certificate is rejected under Strict, allowed under InsecureNoVerify.
    let err_expired = run_https_handshake_check(
        vec![valid_leaf.clone()],
        leaf_key.clone(),
        "pkg.corgos.test",
        now_expired,
        &store,
        TlsVerifyMode::Strict,
    );
    assert!(
        matches!(err_expired, Err(HttpError::TlsError(_))),
        "expired cert must fail strict TLS, got {err_expired:?}"
    );
    let ok_expired_k = run_https_handshake_check(
        vec![valid_leaf.clone()],
        leaf_key.clone(),
        "pkg.corgos.test",
        now_expired,
        &store,
        TlsVerifyMode::InsecureNoVerify,
    );
    assert_eq!(ok_expired_k.as_deref(), Ok("TLS-OK!"), "insecure override must allow expired cert");

    // 4. Not-yet-valid certificate is rejected under Strict.
    let err_not_yet = run_https_handshake_check(
        vec![valid_leaf.clone()],
        leaf_key.clone(),
        "pkg.corgos.test",
        now_before,
        &store,
        TlsVerifyMode::Strict,
    );
    assert!(
        matches!(err_not_yet, Err(HttpError::TlsError(_))),
        "not-yet-valid cert must fail strict TLS, got {err_not_yet:?}"
    );

    // 5. Wrong hostname (SAN mismatch) is rejected under Strict, allowed under InsecureNoVerify.
    let err_host = run_https_handshake_check(
        vec![valid_leaf.clone()],
        leaf_key.clone(),
        "wrong.corgos.test",
        now_valid,
        &store,
        TlsVerifyMode::Strict,
    );
    assert!(
        matches!(err_host, Err(HttpError::TlsError(_))),
        "hostname mismatch must fail strict TLS, got {err_host:?}"
    );
    let ok_host_k = run_https_handshake_check(
        vec![valid_leaf.clone()],
        leaf_key.clone(),
        "wrong.corgos.test",
        now_valid,
        &store,
        TlsVerifyMode::InsecureNoVerify,
    );
    assert_eq!(ok_host_k.as_deref(), Ok("TLS-OK!"), "insecure override must allow hostname mismatch");

    // 6. Revoked certificate listed in a signed CA PEM CRL is rejected under Strict, allowed under InsecureNoVerify.
    let crl_der = build_x509_crl(
        "CorgOS Test Root CA",
        "260601000000Z",
        "270601000000Z",
        &[(42, "260602000000Z")],
        &ca_key,
    );
    let crl_pem = format!(
        "-----BEGIN X509 CRL-----\n{}\n-----END X509 CRL-----\n",
        encode_base64(&crl_der)
    );
    let mut store_with_crl = store.clone();
    assert_eq!(store_with_crl.add_crl_pem_bundle(&crl_pem), 1);
    assert_eq!(store_with_crl.crl_count(), 1);

    let err_revoked = run_https_handshake_check(
        vec![valid_leaf.clone()],
        leaf_key.clone(),
        "pkg.corgos.test",
        now_valid,
        &store_with_crl,
        TlsVerifyMode::Strict,
    );
    assert!(
        matches!(err_revoked, Err(HttpError::TlsError(_))),
        "CRL-revoked cert must fail strict TLS, got {err_revoked:?}"
    );
    let ok_revoked_k = run_https_handshake_check(
        vec![valid_leaf],
        leaf_key,
        "pkg.corgos.test",
        now_valid,
        &store_with_crl,
        TlsVerifyMode::InsecureNoVerify,
    );
    assert_eq!(ok_revoked_k.as_deref(), Ok("TLS-OK!"), "insecure override must allow revoked cert");
}

#[test]
fn implicit_tls_verifies_the_peer_before_server_first_mail() {
    use corgos_net::http::{HttpError, HttpStream, TlsHttpStream};
    use corgos_net::pki::TrustStore;
    use rustls::sign::{CertifiedKey, SingleCertAndKey};

    // A server-first protocol, unlike HTTP: no client application bytes
    // may be sent until the certificate and server greeting have arrived.
    struct MailServer {
        tls: UnbufferedServerConnection,
        incoming: Vec<u8>,
        outgoing: Vec<u8>,
        greeting: bool,
        request: Vec<u8>,
    }
    impl HttpStream for MailServer {
        fn write_all(&mut self, bytes: &[u8]) -> Result<(), HttpError> {
            self.incoming.extend_from_slice(bytes);
            Ok(())
        }

        fn read(&mut self, out: &mut [u8]) -> Result<usize, HttpError> {
            let mut buf = [0; 32768];
            for _ in 0..64 {
                let UnbufferedStatus { discard, state } = self.tls.process_tls_records(&mut self.incoming);
                let mut ready = false;
                match state.unwrap() {
                    ConnectionState::EncodeTlsData(mut enc) => {
                        let n = enc.encode(&mut buf).unwrap();
                        self.outgoing.extend_from_slice(&buf[..n]);
                    }
                    ConnectionState::TransmitTlsData(sent) => {
                        sent.done();
                        ready = true;
                    }
                    ConnectionState::ReadTraffic(mut data) => {
                        while let Some(record) = data.next_record() {
                            self.request.extend_from_slice(record.unwrap().payload);
                        }
                    }
                    ConnectionState::WriteTraffic(mut channel) => {
                        let reply = if !self.greeting {
                            assert!(self.request.is_empty());
                            self.greeting = true;
                            b"* OK ready\r\n".as_slice()
                        } else {
                            assert!(self.request == b"A1 NOOP\r\n" || self.request == vec![42; 100_000]);
                            b"A1 OK\r\n".as_slice()
                        };
                        let n = channel.encrypt(reply, &mut buf).unwrap();
                        self.outgoing.extend_from_slice(&buf[..n]);
                        if !self.request.is_empty() {
                            let n = channel.queue_close_notify(&mut buf).unwrap();
                            self.outgoing.extend_from_slice(&buf[..n]);
                        }
                        ready = true;
                    }
                    _ => return Err(HttpError::IoError),
                }
                self.incoming.drain(..discard);
                if ready {
                    let n = self.outgoing.len();
                    out[..n].copy_from_slice(&self.outgoing);
                    self.outgoing.clear();
                    return Ok(n);
                }
            }
            Err(HttpError::IoError)
        }
    }

    let now = 1_781_481_600;
    let ca = P256TlsSigningKey::from_raw_bytes(&[0x19; 32]).unwrap();
    let leaf = Arc::new(P256TlsSigningKey::from_raw_bytes(&[0x29; 32]).unwrap());
    let root = build_x509_cert(
        1, "Mail CA", "Mail CA", "250101000000Z", "300101000000Z",
        &ca.verifying_key_sec1(), true, None, &ca,
    );
    let cert = build_x509_cert(
        2, "Mail CA", "mail.test", "260101000000Z", "270101000000Z",
        &leaf.verifying_key_sec1(), false, Some("mail.test"), &ca,
    );
    let key = SingleCertAndKey::from(CertifiedKey::new(vec![cert], leaf));
    let cfg = ServerConfig::builder_with_details(Arc::new(crypto_provider()), Arc::new(CorgosTimeProvider(now)))
        .with_safe_default_protocol_versions().unwrap()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(key));
    let cfg = Arc::new(cfg);
    let server = || MailServer {
        tls: UnbufferedServerConnection::new(cfg.clone()).unwrap(),
        incoming: Vec::new(),
        outgoing: Vec::new(),
        greeting: false,
        request: Vec::new(),
    };
    let mut store = TrustStore::empty();
    store.add_der_cert(root.as_ref()).unwrap();
    assert!(TlsHttpStream::connect_strict(server(), "other.test", now, &store).is_err());
    let mut stream = TlsHttpStream::connect_strict(server(), "mail.test", now, &store).unwrap();
    let mut buf = [0; 32];
    let n = stream.read(&mut buf[..4]).unwrap();
    assert_eq!(&buf[..n], b"* OK");
    assert!(stream.has_buffered_data());
    let n = stream.read(&mut buf).unwrap();
    assert_eq!(&buf[..n], b" ready\r\n");
    stream.write_all(b"A1 NOOP\r\n").unwrap();
    let n = stream.read(&mut buf).unwrap();
    assert_eq!(&buf[..n], b"A1 OK\r\n");
    assert_eq!(stream.read(&mut buf).unwrap(), 0); // close_notify, no further TCP read
    assert!(stream.write_all(b"A2 NOOP\r\n").is_err());

    // A large submission spans multiple batches. Finish the buffered greeting
    // after writing, so the pending outbound message cannot mask unread data.
    let mut stream = TlsHttpStream::connect_strict(server(), "mail.test", now, &store).unwrap();
    assert_eq!(stream.read(&mut []).unwrap(), 0);
    assert_eq!(stream.read(&mut buf[..4]).unwrap(), 4);
    stream.write_all(&[42; 100_000]).unwrap();
    let n = stream.read(&mut buf).unwrap();
    assert_eq!(&buf[..n], b" ready\r\n");
    let n = stream.read(&mut buf).unwrap();
    assert_eq!(&buf[..n], b"A1 OK\r\n");
}

#[test]
fn http_chunk_size_line_is_bounded_before_waiting_for_the_next_fragment() {
    use corgos_net::http::{http_get_stream, HttpConnector, HttpError, HttpStream};

    struct OversizedChunk(bool);
    impl HttpConnector for OversizedChunk {
        type Stream = Self;
        fn connect(&mut self, _: &str, _: u16) -> Result<Self, HttpError> {
            Ok(Self(true))
        }
    }
    impl HttpStream for OversizedChunk {
        fn write_all(&mut self, _: &[u8]) -> Result<(), HttpError> {
            Ok(())
        }
        fn read(&mut self, buf: &mut [u8]) -> Result<usize, HttpError> {
            assert!(self.0, "waited for more input after exhausting line budget");
            self.0 = false;
            let start = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1;";
            buf[..start.len()].copy_from_slice(start);
            buf[start.len()..].fill(b'x');
            Ok(buf.len())
        }
    }
    let result = http_get_stream(&mut OversizedChunk(false), "http://example.test/", 0, |_| Ok(()));
    assert!(matches!(result, Err(HttpError::BadResponse)));
}

#[test]
fn http_request_headers_stay_on_origin() {
    use corgos_net::http::{http_get_stream_with_headers, HttpConnector, HttpError, HttpStream};
    struct Hop {
        next: &'static str,
        calls: usize,
    }
    impl HttpConnector for Hop {
        type Stream = Self;

        fn connect(&mut self, host: &str, port: u16) -> Result<Self, HttpError> {
            assert!(host.eq_ignore_ascii_case("service.test") && port == 80);
            self.calls += 1;
            Ok(Hop { next: self.next, calls: self.calls })
        }
    }

    impl HttpStream for Hop {
        fn write_all(&mut self, data: &[u8]) -> Result<(), HttpError> {
            let request = std::str::from_utf8(data).unwrap();
            assert!(request.contains("\r\nAuthorization: test\r\n"));
            Ok(())
        }

        fn read(&mut self, buf: &mut [u8]) -> Result<usize, HttpError> {
            let reply = if self.calls == 1 {
                format!("HTTP/1.1 302 Found\r\nLocation: {}\r\n\r\n", self.next)
            } else {
                "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".to_string()
            };
            buf[..reply.len()].copy_from_slice(reply.as_bytes());
            Ok(reply.len())
        }
    }

    for (location, token, calls) in [
        ("/continue", "test", 2),
        ("http://SERVICE.test:80/same", "test", 2),
        ("http://other.test/", "test", 1),
        ("//service.test:8080/", "test", 1),
        ("/continue", "bad\r\nExtra: header", 0),
    ] {
        let mut conn = Hop { next: location, calls: 0 };
        let result = http_get_stream_with_headers(
            &mut conn, "http://service.test/", 0, None, 0, &[("Authorization", token)],
            |_, _, _| Ok(()), |_| Ok(()),
        );
        assert_eq!(conn.calls, calls);
        assert_eq!(result.is_ok(), calls == 2);
    }
}

use corgos_net::http::{HttpConnector, HttpError, HttpStream};

struct Peer<'a>(&'a [u8]);
impl HttpConnector for Peer<'_> {
    type Stream = Self;
    fn connect(&mut self, _: &str, _: u16) -> Result<Self, HttpError> {
        Ok(Self(self.0))
    }
}
impl HttpStream for Peer<'_> {
    fn write_all(&mut self, _: &[u8]) -> Result<(), HttpError> {
        Ok(())
    }
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, HttpError> {
        let len = buf.len().min(256);
        std::io::Read::read(&mut self.0, &mut buf[..len]).map_err(|_| HttpError::IoError)
    }
}

#[test]
fn http_range_validates_the_entire_remainder_and_chunk_terminator() {
    use corgos_net::http::{http_get_stream_with_range, parse_url};

    let url = "http://mirror.test?file=/a#part";
    let parsed = parse_url(url).unwrap();
    assert_eq!((parsed.host.as_str(), parsed.path.as_str()), ("mirror.test", "/?file=/a"));

    let get = |range: &str, headers: &str, body: &str| {
        let reply = format!("HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {range}\r\n{headers}\r\n{body}");
        let mut data = Vec::new();
        http_get_stream_with_range(
            &mut Peer(reply.as_bytes()), url, 0, 10, |_, _, _| Ok(()),
            |chunk| { data.extend_from_slice(chunk); Ok(()) },
        ).map(|meta| (data, meta.content_length))
    };
    let range = "10-12/13";
    let chunks = "Transfer-Encoding: chunked\r\n";
    for bad in ["10-11/13", "10-13/13", "10-x/13", "10-9/10", "10-18446744073709551615/0"] {
        assert_eq!(get(bad, "", "abc"), Err(HttpError::BadResponse));
    }
    assert_eq!(get(range, "Content-Length: 2\r\n", "ab"), Err(HttpError::BadResponse));
    assert_eq!(get(range, "", "ab"), Err(HttpError::IoError));
    assert_eq!(get(range, "", "abcd"), Err(HttpError::BadResponse));
    assert_eq!(get(range, chunks, "3\r\nabc\r\n0\r\n"), Err(HttpError::BadResponse));
    assert_eq!(get(range, chunks, "3\r\nabc\r\n0\r\nX-Id: 1\r\n\r\n"), Ok((b"abc".to_vec(), Some(13))));
    let large = format!("X-Head: {}\r\n", "x".repeat(65520));
    assert_eq!(get(range, &large, "abc"), Err(HttpError::BadResponse));
}

#[test]
fn streaming_post_acknowledgements_are_complete_and_bounded() {
    use corgos_net::http::http_post_stream_with_store;
    let post = |headers: &str, body: &str| {
        let reply = format!("HTTP/1.1 200 OK\r\n{headers}\r\n{body}");
        http_post_stream_with_store(&mut Peer(reply.as_bytes()), "http://peer/ul/0", 0, None, 1, |_| Ok(1))
    };
    for headers in ["", "Content-Length: 4\r\n"] {
        assert_eq!(post(headers, "OK 1"), Ok((200, b"OK 1".to_vec())));
    }
    assert_eq!(post("Content-Length: 5\r\n", "OK 1"), Err(HttpError::IoError));
    for headers in [
        "Content-Length: 65537\r\n",
        "Content-Length: invalid\r\n",
        "Content-Length: 4\r\nContent-Length: 3\r\n",
        "Transfer-Encoding: chunked\r\n",
    ] {
        assert_eq!(post(headers, "OK 1"), Err(HttpError::BadResponse));
    }
    let full = "x".repeat(65536);
    assert_eq!(post("", &full).unwrap().1.len(), full.len());
    assert_eq!(post("", &(full + "x")), Err(HttpError::BadResponse));

    // The shared fixed-length sender must handle short source reads,
    // and must not treat a response as success after a short upload.
    let reply = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
    let mut left = 65537usize;
    http_post_stream_with_store(
        &mut Peer(reply), "http://peer/ul/0", 0, None, left as u64,
        |buf| {
            assert_eq!(buf.len(), left.min(65536));
            let n = buf.len().min(4093);
            left -= n;
            Ok(n)
        },
    ).unwrap();
    assert_eq!(left, 0);
    for n in [0, 2] {
        let result = http_post_stream_with_store(
            &mut Peer(reply), "http://peer/ul/0", 0, None, 1, |_| Ok(n),
        );
        assert_eq!(result, Err(HttpError::IoError));
    }
}

#[test]
fn udp_bound_endpoint_rejects_bad_sends_and_stale_addresses() {
    use corgos_abi::posix::{EADDRINUSE, EINVAL, EMSGSIZE, ENODEV, UDP_MAX_PAYLOAD};

    let ip = u32::from_be_bytes([10, 0, 2, 15]);
    let peer = u32::from_be_bytes([10, 0, 2, 2]);
    let mut net = CorgosNetStack::new([2, 0, 0, 0, 0, 1], ip.to_be_bytes(), peer.to_be_bytes());
    let first = net.create_socket(SOCK_DGRAM).unwrap();
    net.bind(first, ip, 40000).unwrap();
    let sid = net.create_socket(SOCK_DGRAM).unwrap();
    assert_eq!(net.udp_local_addr(sid), Err(-EINVAL));
    assert_eq!(net.bind(sid, ip, 40000), Err(-EADDRINUSE));
    net.bind(sid, ip, 0).unwrap();
    let endpoint = net.udp_local_addr(sid).unwrap();
    assert_eq!(endpoint.0, ip);
    assert_ne!(endpoint.1, 40000);
    assert_ne!(endpoint.1, 0);
    let too_large = [1; UDP_MAX_PAYLOAD + 1];
    for socket in [sid, net.create_socket(SOCK_DGRAM).unwrap()] {
        assert_eq!(net.send_data(socket, peer, 0, b"x", 1), Err(-EINVAL));
        assert_eq!(net.send_data(socket, peer, 2001, &too_large, 2), Err(-EMSGSIZE));
        if socket != sid {
            // Failed implicit promotion must not leave a phantom binding.
            net.bind(socket, ip, 2002).unwrap();
        }
    }
    net.set_static_ipv4([10, 0, 2, 16], 24, Some(peer.to_be_bytes()));
    assert_eq!(net.udp_local_addr(sid), Err(-ENODEV));
    assert_eq!(net.try_recv_datagram(sid, &mut [0; 64]), Err(-ENODEV));
}

#[test]
fn udp_bursts_report_pressure_drop_whole_datagrams_and_recover() {
    use corgos_abi::posix::{EAGAIN, EMSGSIZE, POLLIN, POLLOUT, UDP_MAX_PAYLOAD};

    let ip = u32::from_be_bytes([10, 0, 2, 15]);
    let peer = u32::from_be_bytes([10, 0, 2, 2]);
    let mut net = CorgosNetStack::new([2, 0, 0, 0, 0, 1], ip.to_be_bytes(), peer.to_be_bytes());
    let mut rx = CorgosNetStack::new([2, 0, 0, 0, 0, 2], peer.to_be_bytes(), ip.to_be_bytes());
    let mut now = 1_000_000;
    let sid = net.create_socket(SOCK_DGRAM).unwrap();
    let rid = rx.create_socket(SOCK_DGRAM).unwrap();
    net.bind(sid, ip, 0).unwrap();
    rx.bind(rid, peer, 0).unwrap();
    let (_, port) = rx.udp_local_addr(rid).unwrap();
    let (_, source) = net.udp_local_addr(sid).unwrap();
    let mut dst = [0u8; UDP_MAX_PAYLOAD];
    net.send_data(sid, peer, port, &[7; UDP_MAX_PAYLOAD], now).unwrap();
    pump_wire(&mut net, &mut rx, &mut now, 6);
    assert_eq!(rx.try_recv_datagram(rid, &mut dst), Ok(Some((UDP_MAX_PAYLOAD, ip, source))));
    assert_eq!(dst, [7; UDP_MAX_PAYLOAD]);

    // Test both metadata and byte limits before pumping the device.
    for (len, slots) in [(1, 16), (1024, 8)] {
        for seq in 0..slots {
            let packet = [seq; 1024];
            net.send_data_opt(sid, peer, port, &packet[..len], now, false).unwrap();
        }
        assert_eq!(net.poll_revents(sid) & POLLOUT, 0);
        assert_eq!(net.send_data_opt(sid, peer, port, b"x", now, false), Err(-EAGAIN));
        pump_wire(&mut net, &mut rx, &mut now, 3);
        assert_ne!(net.poll_revents(sid) & POLLOUT, 0);
        assert_ne!(rx.poll_revents(rid) & POLLIN, 0);
        // Overflow RX by four packets while the original queue remains full.
        for _ in 0..4 {
            net.send_data(sid, peer, port, b"drop", now).unwrap();
        }
        pump_wire(&mut net, &mut rx, &mut now, 3);
        for seq in 0..slots {
            assert_eq!(rx.try_recv_datagram(rid, &mut dst), Ok(Some((len, ip, source))));
            assert_eq!(&dst[..len], &[seq; 1024][..len]);
        }
        assert_eq!(rx.try_recv_datagram(rid, &mut dst), Ok(None));
        assert_eq!(rx.poll_revents(rid) & POLLIN, 0);
    }

    for packet in [&b"too long"[..], b"next", b"legacy", b""] {
        net.send_data(sid, peer, port, packet, now).unwrap();
    }
    pump_wire(&mut net, &mut rx, &mut now, 3);
    let mut tiny = [0; 4];
    assert_eq!(rx.try_recv_datagram(rid, &mut tiny), Err(-EMSGSIZE));
    assert_eq!(tiny, [0; 4]);
    assert_eq!(rx.try_recv_datagram(rid, &mut tiny), Ok(Some((4, ip, source))));
    assert_eq!(&tiny, b"next");
    assert_eq!(rx.try_recv_into(rid, &mut tiny, now), Ok(Some((4, ip, source))));
    assert_eq!(&tiny, b"lega");
    assert_eq!(rx.try_recv_datagram(rid, &mut []), Ok(Some((0, ip, source))));
    assert_eq!(rx.try_recv_datagram(rid, &mut dst), Ok(None));
    rx.close_socket(rid, now);
    let replacement = rx.create_socket(SOCK_DGRAM).unwrap();
    rx.bind(replacement, peer, port).unwrap();
    assert_eq!(rx.try_recv_datagram(replacement, &mut dst), Ok(None));
}
