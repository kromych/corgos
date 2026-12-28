//! IP geolocation and automatic timezone discovery utility (`/bin/geoip`).
//!
//! Queries public IP geolocation over TLS 1.3 (`https://ipwho.is/`) with fallback to
//! `http://ip-api.com/json` and an offline IPv4 table when no upstream route is available.
//! Pass `--set-tz` (as root) to write the resolved IANA timezone into `/etc/timezone`.

#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use corgos_abi::tz::validate_timezone_name;
use corgos_net::geoip::{lookup_offline_ipv4, parse_geoip_json, GeoIpInfo};
use corgos_net::http::{http_get_stream_with_options, HttpError};
use corgos_apps::{load_system_trust_store, net_client::Connector};
use corgos_net::pki::{TlsVerifyMode, TrustStore};
use corgos_net::tls;
use libcorgo::sys;
use libposix::{self as posix, pprintln};

fn parse_ipv4(s: &str) -> Option<[u8; 4]> {
    let mut it = s.split('.');
    let a = it.next()?.parse::<u8>().ok()?;
    let b = it.next()?.parse::<u8>().ok()?;
    let c = it.next()?.parse::<u8>().ok()?;
    let d = it.next()?.parse::<u8>().ok()?;
    if it.next().is_some() {
        return None;
    }
    Some([a, b, c, d])
}

fn fetch_json(url: &str, store: &TrustStore, verify_mode: TlsVerifyMode) -> Result<String, HttpError> {
    let mut conn = Connector;
    let mut body = Vec::new();
    let now_secs = sys::clock_realtime_ns() / 1_000_000_000;
    http_get_stream_with_options(
        &mut conn,
        url,
        now_secs,
        Some(store),
        verify_mode,
        0,
        &[],
        |_, _, _| Ok(()),
        |chunk| {
            if chunk.len() > 32768 - body.len() {
                return Err(HttpError::BadResponse);
            }
            body.extend_from_slice(chunk);
            Ok(())
        },
    )?;
    String::from_utf8(body).map_err(|_| HttpError::BadResponse)
}

fn query_geoip(
    ip_arg: Option<&str>,
    offline_only: bool,
    verify_mode: TlsVerifyMode,
) -> Option<GeoIpInfo> {
    if !offline_only {
        tls::mix_entropy(&sys::clock_ns().to_le_bytes());
        tls::mix_entropy(&posix::getpid().to_le_bytes());
        let store = load_system_trust_store();
        let url_https = match ip_arg {
            Some(ip) => format!("https://ipwho.is/{ip}"),
            None => String::from("https://ipwho.is/"),
        };
        match fetch_json(&url_https, &store, verify_mode) {
            Ok(json) => {
                if let Some(info) = parse_geoip_json(&json, "https://ipwho.is") {
                    return Some(info);
                }
            }
            Err(HttpError::TlsError(msg)) => {
                pprintln!(
                    "geoip: TLS verification failed for {url_https}: {msg} (pass -k / --insecure to bypass)"
                );
                return None;
            }
            Err(_) => {}
        }
        let url_http = match ip_arg {
            Some(ip) => format!("http://ip-api.com/json/{ip}"),
            None => String::from("http://ip-api.com/json"),
        };
        if let Ok(json) = fetch_json(&url_http, &store, verify_mode) {
            if let Some(info) = parse_geoip_json(&json, "http://ip-api.com") {
                return Some(info);
            }
        }
    }
    ip_arg.and_then(parse_ipv4).map(lookup_offline_ipv4)
}

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(arg0: u64) -> ! {
    let args = posix::read_args(arg0);
    let mut ip_arg: Option<String> = None;
    let mut set_tz = false;
    let mut offline_only = false;
    let mut verify_mode = TlsVerifyMode::Strict;

    for a in args.iter().skip(1) {
        match a.as_str() {
            "-h" | "--help" => {
                pprintln!("usage: geoip [ipv4] [--set-tz] [--offline] [-k|--insecure]");
                posix::exit(0);
            }
            "--set-tz" => set_tz = true,
            "--offline" => offline_only = true,
            "-k" | "--insecure" => verify_mode = TlsVerifyMode::InsecureNoVerify,
            other if !other.starts_with('-') => ip_arg = Some(String::from(other)),
            other => {
                pprintln!("geoip: unknown option '{other}'");
                posix::exit(1);
            }
        }
    }

    if verify_mode == TlsVerifyMode::InsecureNoVerify {
        pprintln!("geoip: warning: TLS certificate verification disabled (-k/--insecure)");
    }

    if let Some(ref ip) = ip_arg {
        if parse_ipv4(ip).is_none() {
            pprintln!("geoip: invalid IPv4 address '{ip}'");
            posix::exit(1);
        }
    }

    let Some(info) = query_geoip(ip_arg.as_deref(), offline_only, verify_mode) else {
        pprintln!("geoip: lookup failed (no network connectivity and no offline IPv4 given)");
        posix::exit(1);
    };

    pprintln!("ip:       {}", info.ip);
    pprintln!("country:  {} ({})", info.country, info.country_code);
    if !info.region.is_empty() || !info.city.is_empty() {
        pprintln!("location: {}, {}", info.city, info.region);
    }
    if !info.latitude.is_empty() && !info.longitude.is_empty() {
        pprintln!("coords:   {}, {}", info.latitude, info.longitude);
    }
    if !info.timezone.is_empty() {
        pprintln!("timezone: {}", info.timezone);
    }
    if !info.isp.is_empty() {
        pprintln!("isp:      {}", info.isp);
    }
    pprintln!("source:   {}", info.source);

    if set_tz {
        if !validate_timezone_name(&info.timezone) {
            pprintln!("geoip: timezone '{}' is not in built-in table; skipping --set-tz", info.timezone);
            posix::exit(1);
        }
        if let Err(e) = corgos_apps::set_system_timezone(&info.timezone) {
            pprintln!("geoip: cannot update /etc/timezone ({e})");
            posix::exit(1);
        }
        pprintln!("updated /etc/timezone -> {}", info.timezone);
    }
    posix::exit(0);
}
