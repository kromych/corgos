//! `no_std + alloc` GeoIP lookup parser and offline IPv4 geolocation fallback (`#![forbid(unsafe_code)]`).
//!
//! Parses JSON responses from standard public GeoIP endpoints (`ipwho.is` and `ip-api.com`)
//! without pulling in `serde`, and provides an offline IPv4 classification/fallback table
//! for private networks and well-known public resolvers.

#![forbid(unsafe_code)]

use alloc::string::String;

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GeoIpInfo {
    pub ip: String,
    pub country: String,
    pub country_code: String,
    pub region: String,
    pub city: String,
    pub timezone: String,
    pub isp: String,
    pub latitude: String,
    pub longitude: String,
    pub source: &'static str,
}

/// Extract a JSON string value for `"key":"value"` (handling escaped characters).
fn json_extract_str(json: &str, key: &str) -> Option<String> {
    let mut needle = String::with_capacity(key.len() + 3);
    needle.push('"');
    needle.push_str(key);
    needle.push('"');
    let mut search = json;
    while let Some(pos) = search.find(&needle) {
        let after_key = &search[pos + needle.len()..];
        let trimmed = after_key.trim_start();
        if let Some(after_colon) = trimmed.strip_prefix(':') {
            let val = after_colon.trim_start();
            if let Some(rest) = val.strip_prefix('"') {
                let mut out = String::new();
                let mut esc = false;
                for ch in rest.chars() {
                    if esc {
                        match ch {
                            'n' => out.push('\n'),
                            't' => out.push('\t'),
                            '"' | '\\' | '/' => out.push(ch),
                            _ => out.push(ch),
                        }
                        esc = false;
                    } else if ch == '\\' {
                        esc = true;
                    } else if ch == '"' {
                        return Some(out);
                    } else {
                        out.push(ch);
                    }
                }
                return None;
            }
        }
        search = &search[pos + needle.len()..];
    }
    None
}

/// Extract a JSON numeric token for `"key":123.45`.
fn json_extract_num(json: &str, key: &str) -> Option<String> {
    let mut needle = String::with_capacity(key.len() + 3);
    needle.push('"');
    needle.push_str(key);
    needle.push('"');
    let pos = json.find(&needle)?;
    let after = json[pos + needle.len()..].trim_start().strip_prefix(':')?.trim_start();
    let end = after
        .find(|c: char| !(c.is_ascii_digit() || c == '-' || c == '.'))
        .unwrap_or(after.len());
    if end == 0 {
        None
    } else {
        Some(String::from(&after[..end]))
    }
}

/// Extract the nested `"id"` inside `"timezone":{"id":"America/Los_Angeles",...}` (ipwho.is format).
fn extract_nested_tz_id(json: &str) -> Option<String> {
    let pos = json.find("\"timezone\"")?;
    let after = json[pos + "\"timezone\"".len()..].trim_start().strip_prefix(':')?.trim_start();
    if after.starts_with('"') {
        return json_extract_str(&json[pos..], "timezone");
    }
    if after.starts_with('{') {
        let end = after.find('}').unwrap_or(after.len());
        return json_extract_str(&after[..end], "id");
    }
    None
}

/// Parse a GeoIP JSON payload returned by `ipwho.is` or `ip-api.com`.
pub fn parse_geoip_json(json: &str, source: &'static str) -> Option<GeoIpInfo> {
    if json.contains("\"success\":false") || json.contains("\"status\":\"fail\"") {
        return None;
    }
    let ip = json_extract_str(json, "ip")
        .or_else(|| json_extract_str(json, "query"))?;
    let country = json_extract_str(json, "country").unwrap_or_default();
    let country_code = json_extract_str(json, "country_code")
        .or_else(|| json_extract_str(json, "countryCode"))
        .unwrap_or_default();
    let region = json_extract_str(json, "region")
        .or_else(|| json_extract_str(json, "regionName"))
        .unwrap_or_default();
    let city = json_extract_str(json, "city").unwrap_or_default();
    let timezone = extract_nested_tz_id(json).unwrap_or_default();
    let isp = json_extract_str(json, "isp")
        .or_else(|| json_extract_str(json, "org"))
        .unwrap_or_default();
    let latitude = json_extract_num(json, "latitude")
        .or_else(|| json_extract_num(json, "lat"))
        .unwrap_or_default();
    let longitude = json_extract_num(json, "longitude")
        .or_else(|| json_extract_num(json, "lon"))
        .unwrap_or_default();

    Some(GeoIpInfo {
        ip,
        country,
        country_code,
        region,
        city,
        timezone,
        isp,
        latitude,
        longitude,
        source,
    })
}

/// Offline IPv4 classification and well-known public prefix fallback when network access is absent.
pub fn lookup_offline_ipv4(ip: [u8; 4]) -> GeoIpInfo {
    let ip_str = alloc::format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3]);
    let (country, cc, region, city, tz, isp) = match ip {
        [127, ..] => ("Loopback", "LO", "Local", "localhost", "UTC", "Loopback"),
        [10, ..] | [192, 168, ..] => ("Private Network", "LAN", "RFC1918", "Local", "UTC", "Private LAN"),
        [172, b, ..] if (16..=31).contains(&b) => ("Private Network", "LAN", "RFC1918", "Local", "UTC", "Private LAN"),
        [1, 1, 1, _] | [1, 0, 0, _] => ("United States", "US", "California", "San Francisco", "America/Los_Angeles", "Cloudflare"),
        [8, 8, 8, _] | [8, 8, 4, _] => ("United States", "US", "California", "Mountain View", "America/Los_Angeles", "Google LLC"),
        [9, 9, 9, _] => ("Switzerland", "CH", "Zurich", "Zurich", "Europe/Zurich", "Quad9"),
        [208, 67, 222, _] | [208, 67, 220, _] => ("United States", "US", "California", "San Francisco", "America/Los_Angeles", "Cisco OpenDNS"),
        _ => ("Unknown", "ZZ", "", "", "UTC", "Unclassified"),
    };
    GeoIpInfo {
        ip: ip_str,
        country: String::from(country),
        country_code: String::from(cc),
        region: String::from(region),
        city: String::from(city),
        timezone: String::from(tz),
        isp: String::from(isp),
        latitude: String::new(),
        longitude: String::new(),
        source: "offline-db",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_ipwhois_and_ipapi_responses() {
        let ipwhois = r#"{"ip":"203.0.113.42","success":true,"country":"United States","country_code":"US","region":"California","city":"San Jose","latitude":37.3382,"longitude":-121.8863,"connection":{"isp":"Example Fiber"},"timezone":{"id":"America/Los_Angeles","abbr":"PST"}}"#;
        let g = parse_geoip_json(ipwhois, "ipwho.is").unwrap();
        assert_eq!(g.ip, "203.0.113.42");
        assert_eq!(g.country_code, "US");
        assert_eq!(g.city, "San Jose");
        assert_eq!(g.timezone, "America/Los_Angeles");
        assert_eq!(g.isp, "Example Fiber");
        assert_eq!(g.latitude, "37.3382");

        let ipapi = r#"{"status":"success","country":"Germany","countryCode":"DE","regionName":"Berlin","city":"Berlin","lat":52.52,"lon":13.405,"timezone":"Europe/Berlin","isp":"Example DE","query":"198.51.100.7"}"#;
        let g2 = parse_geoip_json(ipapi, "ip-api.com").unwrap();
        assert_eq!(g2.ip, "198.51.100.7");
        assert_eq!(g2.country_code, "DE");
        assert_eq!(g2.timezone, "Europe/Berlin");

        assert!(parse_geoip_json(r#"{"success":false,"message":"reserved range"}"#, "ipwho.is").is_none());
        let off = lookup_offline_ipv4([1, 1, 1, 1]);
        assert_eq!(off.isp, "Cloudflare");
        assert_eq!(off.timezone, "America/Los_Angeles");
    }
}
