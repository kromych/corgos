//! Dynamic DNS management utility (`/bin/ddns`).
//!
//! Supports:
//! - `ddns status`: display hostname, mDNS `.local` name, active IPs, and `/etc/ddns.conf`
//! - `ddns announce`: broadcast unsolicited RFC 6762 mDNS announcement on all active NICs
//! - `ddns rfc2136 <server[:port]> <zone> <fqdn> <ipv4|auto|delete> [--ttl N] [--tsig name:b64]`:
//!   send RFC 2136 DNS UPDATE (opcode 5) over UDP with optional TSIG HMAC-SHA256
//! - `ddns http <url> [--user U --pass P] [--ip <ipv4|auto>]`:
//!   perform DynDNS2 / HTTP(S) update using TLS 1.3 and optional Basic auth
//! - `ddns update`: execute configured update from `/etc/ddns.conf`

#![no_std]
#![no_main]

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;
use corgos_abi::posix::{AF_INET, IPPROTO_TCP, IPPROTO_UDP, POLLIN, PollFd, SOCK_DGRAM, SOCK_STREAM};
use corgos_net::ddns::{
    build_rfc2136_update, decode_base64, dns_rcode_name, expand_ddns_url, format_basic_auth_header,
    parse_dyndns2_outcome, parse_rfc2136_response, sign_rfc2136_tsig_sha256, DdnsConfig,
    DdnsHttpOutcome,
};
use corgos_net::http::{http_get_stream_with_options, HttpConnector, HttpError, HttpStream};
use corgos_net::mdns::canonical_mdns_fqdn;
use corgos_net::pki::{is_ca_bundle_mode_safe, TlsVerifyMode, TrustStore};
use corgos_net::stack::parse_ipv4_literal;
use libcorgo::sys;
use libposix::{self as posix, pprintln};

const DDNS_CONF_PATH: &str = "/etc/ddns.conf";

struct PosixTcpStream {
    fd: i32,
}

impl Drop for PosixTcpStream {
    fn drop(&mut self) {
        if self.fd >= 0 {
            posix::close(self.fd);
        }
    }
}

impl HttpStream for PosixTcpStream {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, HttpError> {
        let n = posix::read(self.fd, buf);
        if n < 0 {
            Err(HttpError::IoError)
        } else {
            Ok(n as usize)
        }
    }

    fn write_all(&mut self, buf: &[u8]) -> Result<(), HttpError> {
        let mut off = 0usize;
        while off < buf.len() {
            let n = posix::write(self.fd, &buf[off..]);
            if n <= 0 {
                return Err(HttpError::IoError);
            }
            off += n as usize;
        }
        Ok(())
    }
}

struct PosixConnector;

impl HttpConnector for PosixConnector {
    type Stream = PosixTcpStream;

    fn connect(&mut self, host: &str, port: u16) -> Result<Self::Stream, HttpError> {
        let ip = parse_ipv4_literal(host)
            .or_else(|| posix::dns_resolve(host).ok())
            .ok_or(HttpError::ConnectFailed)?;
        let fd = posix::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if fd < 0 {
            return Err(HttpError::ConnectFailed);
        }
        if posix::connect(fd, ip, port) < 0 {
            posix::close(fd);
            return Err(HttpError::ConnectFailed);
        }
        Ok(PosixTcpStream { fd })
    }
}

fn current_primary_ip() -> Option<[u8; 4]> {
    let (ip_be, _, _, _, hw) = posix::net_info();
    if hw && ip_be != 0 {
        return Some(ip_be.to_be_bytes());
    }
    None
}

fn parse_host_port(spec: &str, default_port: u16) -> Option<(u32, u16)> {
    let (host, port) = match spec.rsplit_once(':') {
        Some((h, p)) => (h, p.parse::<u16>().ok()?),
        None => (spec, default_port),
    };
    let ip = parse_ipv4_literal(host).or_else(|| posix::dns_resolve(host).ok())?;
    Some((ip, port))
}

fn run_rfc2136(
    server_spec: &str,
    zone: &str,
    fqdn: &str,
    ip_opt: Option<[u8; 4]>,
    ttl: u32,
    tsig: Option<(&str, &str)>,
) -> i32 {
    let Some((srv_ip, srv_port)) = parse_host_port(server_spec, 53) else {
        pprintln!("ddns: could not resolve server '{server_spec}'");
        return 1;
    };
    let tx_id = ((sys::clock_ns() >> 8) as u16).max(1);
    let mut pkt = match build_rfc2136_update(tx_id, zone, fqdn, ip_opt, ttl) {
        Ok(p) => p,
        Err(e) => {
            pprintln!("ddns: invalid RFC 2136 parameters: {e}");
            return 1;
        }
    };
    if let Some((kname, kb64)) = tsig {
        let Some(secret) = decode_base64(kb64) else {
            pprintln!("ddns: invalid base64 TSIG key");
            return 1;
        };
        let unix_secs = sys::clock_realtime_ns() / 1_000_000_000;
        if let Err(e) = sign_rfc2136_tsig_sha256(&mut pkt, kname, &secret, unix_secs, 300) {
            pprintln!("ddns: TSIG signing failed: {e}");
            return 1;
        }
    }

    let fd = posix::socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if fd < 0 {
        pprintln!("ddns: socket() failed ({fd})");
        return 1;
    }
    let _ = posix::bind(fd, 0, 0);
    let sent = posix::sendto(fd, &pkt, srv_ip, srv_port);
    if sent < 0 {
        posix::close(fd);
        pprintln!("ddns: sendto() failed ({sent})");
        return 1;
    }

    let mut pfds = [PollFd {
        fd,
        events: POLLIN,
        revents: 0,
    }];
    let ready = posix::poll_timeout(&mut pfds, 3000);
    if ready <= 0 {
        posix::close(fd);
        pprintln!("ddns: RFC 2136 timeout waiting for {server_spec}");
        return 1;
    }
    let mut resp = [0u8; 512];
    let recv_res = posix::recvfrom(fd, &mut resp);
    posix::close(fd);
    match recv_res {
        Ok((n, _, _)) => match parse_rfc2136_response(&resp[..n], tx_id) {
            Ok(0) => {
                if let Some(ip) = ip_opt {
                    pprintln!(
                        "ddns: RFC 2136 NOERROR: {} -> {}.{}.{}.{} (ttl={}s)",
                        fqdn, ip[0], ip[1], ip[2], ip[3], ttl
                    );
                } else {
                    pprintln!("ddns: RFC 2136 NOERROR: deleted A records for {fqdn}");
                }
                0
            }
            Ok(rc) => {
                pprintln!("ddns: RFC 2136 rejected: {} (rcode={rc})", dns_rcode_name(rc));
                1
            }
            Err(e) => {
                pprintln!("ddns: malformed DNS response: {e}");
                1
            }
        },
        Err(e) => {
            pprintln!("ddns: recvfrom() failed ({e})");
            1
        }
    }
}

fn load_system_trust_store() -> TrustStore {
    let mut store = TrustStore::with_mozilla_roots();
    for path in [
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/ssl/local-roots.pem",
        "/etc/pki/tls/certs/ca-bundle.crt",
    ] {
        if let Ok(st) = posix::lstat(path) {
            if is_ca_bundle_mode_safe(st.st_mode, st.st_uid) {
                if let Ok(pem) = posix::read_file_to_string(path) {
                    let _ = store.add_pem_bundle(&pem);
                }
            }
        }
    }
    for path in [
        "/etc/ssl/crl.pem",
        "/etc/ssl/crls.pem",
        "/etc/pki/tls/crl.pem",
    ] {
        if let Ok(st) = posix::lstat(path) {
            if is_ca_bundle_mode_safe(st.st_mode, st.st_uid) {
                if let Ok(pem) = posix::read_file_to_string(path) {
                    let _ = store.add_crl_pem_bundle(&pem);
                }
            }
        }
    }
    store
}

fn run_http_update(
    url_tmpl: &str,
    user: &str,
    pass: &str,
    ip: [u8; 4],
    hostname: &str,
    verify_mode: TlsVerifyMode,
) -> i32 {
    if verify_mode == TlsVerifyMode::InsecureNoVerify {
        pprintln!("ddns: warning: TLS certificate verification disabled (-k/--insecure)");
    }
    let url = expand_ddns_url(url_tmpl, hostname, ip);
    let mut headers: Vec<(&str, String)> = Vec::new();
    if !user.is_empty() || !pass.is_empty() {
        headers.push(("Authorization", format_basic_auth_header(user, pass)));
    }
    let hdr_refs: Vec<(&str, &str)> = headers.iter().map(|(k, v)| (*k, v.as_str())).collect();
    let unix_secs = sys::clock_realtime_ns() / 1_000_000_000;
    let store = load_system_trust_store();
    let mut body = Vec::new();
    let mut conn = PosixConnector;
    match http_get_stream_with_options(
        &mut conn,
        &url,
        unix_secs,
        Some(&store),
        verify_mode,
        0,
        &hdr_refs,
        |_, _, _| Ok(()),
        |chunk| {
            if body.len() < 4096 {
                let take = chunk.len().min(4096 - body.len());
                body.extend_from_slice(&chunk[..take]);
            }
            Ok(())
        },
    ) {
        Ok(meta) => {
            let text = core::str::from_utf8(&body).unwrap_or("").trim();
            match parse_dyndns2_outcome(text) {
                DdnsHttpOutcome::Good(msg) | DdnsHttpOutcome::NoChange(msg) => {
                    pprintln!("ddns: HTTP {} -> {msg}", meta.status);
                    0
                }
                DdnsHttpOutcome::AuthError => {
                    pprintln!("ddns: HTTP {} authentication rejected ({text})", meta.status);
                    1
                }
                DdnsHttpOutcome::NoHost => {
                    pprintln!("ddns: HTTP {} unknown hostname ({text})", meta.status);
                    1
                }
                DdnsHttpOutcome::Failed(msg) => {
                    pprintln!("ddns: HTTP {} response: {msg}", meta.status);
                    if (200..300).contains(&meta.status) { 0 } else { 1 }
                }
            }
        }
        Err(HttpError::TlsError(msg)) => {
            pprintln!("ddns: TLS verification failed: {msg} (pass -k / --insecure to bypass)");
            1
        }
        Err(e) => {
            pprintln!("ddns: HTTP update failed: {e:?}");
            1
        }
    }
}

fn print_status() {
    let host = posix::gethostname();
    pprintln!("Hostname:   {host}");
    pprintln!("mDNS FQDN:  {} (RFC 6762, 224.0.0.251:5353)", canonical_mdns_fqdn(&host));
    pprintln!("DHCP Opt12: enabled ({host})");
    let raw = posix::net_stat(1).unwrap_or_default();
    for line in raw.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 5 && cols[0] == "IFACE" && cols[1] != "lo" {
            pprintln!("Interface:  {} {} {}", cols[1], cols[2], cols[4]);
        }
    }
    match posix::read_file_to_string(DDNS_CONF_PATH) {
        Ok(text) => {
            let cfg = DdnsConfig::parse(&text);
            pprintln!(
                "Config:     {} (protocol={}, server={}, zone={}, hostname={})",
                DDNS_CONF_PATH, cfg.protocol, cfg.server, cfg.zone, cfg.hostname
            );
        }
        Err(_) => pprintln!("Config:     {DDNS_CONF_PATH} (not present; mDNS + DHCP Option 12 active)"),
    }
}

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(arg0: u64) -> ! {
    let args = posix::read_args(arg0);
    if args.len() <= 1 || args[1] == "status" {
        print_status();
        posix::exit(0);
    }
    match args[1].as_str() {
        "-h" | "--help" => {
            pprintln!("usage:");
            pprintln!("  ddns status");
            pprintln!("  ddns announce");
            pprintln!("  ddns rfc2136 <server[:port]> <zone> <fqdn> <ipv4|auto|delete> [--ttl N] [--tsig name:b64]");
            pprintln!("  ddns http <url> [--user U] [--pass P] [--ip <ipv4|auto>] [--host H] [-k|--insecure]");
            pprintln!("  ddns update [-k|--insecure]   (reads {DDNS_CONF_PATH})");
            posix::exit(0);
        }
        "announce" => {
            let rc = posix::net_ddns_announce();
            if rc < 0 {
                pprintln!("ddns: mDNS announce failed (errno={rc})");
                posix::exit(1);
            }
            let fqdn = canonical_mdns_fqdn(&posix::gethostname());
            pprintln!("ddns: announced {fqdn} on all active interfaces");
            posix::exit(0);
        }
        "rfc2136" => {
            if args.len() < 6 {
                pprintln!("usage: ddns rfc2136 <server[:port]> <zone> <fqdn> <ipv4|auto|delete> [--ttl N] [--tsig name:b64]");
                posix::exit(1);
            }
            let ip_opt = match args[5].as_str() {
                "delete" | "--delete" => None,
                "auto" => match current_primary_ip() {
                    Some(ip) => Some(ip),
                    None => {
                        pprintln!("ddns: no active IPv4 address available");
                        posix::exit(1);
                    }
                },
                lit => match parse_ipv4_literal(lit) {
                    Some(v) => Some(v.to_be_bytes()),
                    None => {
                        pprintln!("ddns: invalid IPv4 address '{lit}'");
                        posix::exit(1);
                    }
                },
            };
            let mut ttl = 300u32;
            let mut tsig_pair: Option<(String, String)> = None;
            let mut i = 6usize;
            while i < args.len() {
                match args[i].as_str() {
                    "--ttl" if i + 1 < args.len() => {
                        ttl = args[i + 1].parse::<u32>().unwrap_or(300).clamp(10, 86400);
                        i += 2;
                    }
                    "--tsig" if i + 1 < args.len() => {
                        if let Some((n, k)) = args[i + 1].split_once(':') {
                            tsig_pair = Some((String::from(n), String::from(k)));
                        }
                        i += 2;
                    }
                    _ => i += 1,
                }
            }
            let tsig_ref = tsig_pair.as_ref().map(|(n, k)| (n.as_str(), k.as_str()));
            let code = run_rfc2136(&args[2], &args[3], &args[4], ip_opt, ttl, tsig_ref);
            posix::exit(code);
        }
        "http" => {
            if args.len() < 3 {
                pprintln!("usage: ddns http <url> [--user U] [--pass P] [--ip <ipv4|auto>] [--host H] [-k|--insecure]");
                posix::exit(1);
            }
            let mut user = String::new();
            let mut pass = String::new();
            let mut host = posix::gethostname();
            let mut ip = current_primary_ip().unwrap_or([0, 0, 0, 0]);
            let mut verify_mode = TlsVerifyMode::Strict;
            let mut i = 3usize;
            while i < args.len() {
                match args[i].as_str() {
                    "--user" if i + 1 < args.len() => {
                        user = args[i + 1].clone();
                        i += 2;
                    }
                    "--pass" if i + 1 < args.len() => {
                        pass = args[i + 1].clone();
                        i += 2;
                    }
                    "--host" if i + 1 < args.len() => {
                        host = args[i + 1].clone();
                        i += 2;
                    }
                    "--ip" if i + 1 < args.len() => {
                        if args[i + 1] != "auto" {
                            if let Some(v) = parse_ipv4_literal(&args[i + 1]) {
                                ip = v.to_be_bytes();
                            }
                        }
                        i += 2;
                    }
                    "-k" | "--insecure" => {
                        verify_mode = TlsVerifyMode::InsecureNoVerify;
                        i += 1;
                    }
                    _ => i += 1,
                }
            }
            let code = run_http_update(&args[2], &user, &pass, ip, &host, verify_mode);
            posix::exit(code);
        }
        "update" => {
            let verify_mode = if args.iter().skip(2).any(|a| a == "-k" || a == "--insecure") {
                TlsVerifyMode::InsecureNoVerify
            } else {
                TlsVerifyMode::Strict
            };
            let Ok(text) = posix::read_file_to_string(DDNS_CONF_PATH) else {
                pprintln!("ddns: {DDNS_CONF_PATH} not found; running mDNS announce");
                let _ = posix::net_ddns_announce();
                posix::exit(0);
            };
            let cfg = DdnsConfig::parse(&text);
            let Some(ip) = current_primary_ip() else {
                pprintln!("ddns: no active IPv4 address");
                posix::exit(1);
            };
            let host = if cfg.hostname.is_empty() {
                posix::gethostname()
            } else {
                cfg.hostname.clone()
            };
            let code = match cfg.protocol.as_str() {
                "rfc2136" => {
                    let tsig = if !cfg.tsig_name.is_empty() && !cfg.tsig_secret_b64.is_empty() {
                        Some((cfg.tsig_name.as_str(), cfg.tsig_secret_b64.as_str()))
                    } else {
                        None
                    };
                    run_rfc2136(&cfg.server, &cfg.zone, &host, Some(ip), cfg.ttl, tsig)
                }
                "http" | "https" | "dyndns2" => {
                    run_http_update(&cfg.url, &cfg.user, &cfg.pass, ip, &host, verify_mode)
                }
                _ => {
                    let rc = posix::net_ddns_announce();
                    pprintln!("ddns: announced {} ({}.{}.{}.{})", canonical_mdns_fqdn(&host), ip[0], ip[1], ip[2], ip[3]);
                    if rc < 0 { 1 } else { 0 }
                }
            };
            posix::exit(code);
        }
        other => {
            pprintln!("ddns: unknown subcommand '{other}' (try 'ddns --help')");
            posix::exit(1);
        }
    }
}
