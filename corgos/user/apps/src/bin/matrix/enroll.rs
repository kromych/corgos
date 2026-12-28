//! Wire and credential formats for dedicated Matrix devices. Never send a
//! stored session to a different authority, even on a different port.
use crate::rtc::service::Account;
use alloc::string::String;
use core::fmt::Write;
use serde_json::{json, Value};

type Result<T> = core::result::Result<T, &'static str>;
const MAGIC: &str = "CorgOS-Matrix-Session-v1\n";
const INVALID: &str = "invalid dedicated Matrix session";
const QUERY: &str = "incomplete Matrix device query";
const UPLOAD: &str = "incomplete Matrix key upload";
const TOKEN_MAX: usize = 3072;

pub fn account(user: &str, device: &str) -> Result<Account> {
    Account::parse(&json!({"user_id":user,"device_id":device}))
}

fn valid_token(value: &str) -> bool {
    (1..=TOKEN_MAX).contains(&value.len()) && value.bytes().all(|b| b.is_ascii_graphic())
}

// Pass an empty, wipe-on-drop buffer. Reserve before writing any secret.
pub fn save(out: &mut String, host: &str, owner: &Account, token: &str) -> Result<()> {
    if !valid_token(token) {
        return Err(INVALID);
    }
    out.reserve(4096);
    write!(
        out,
        "{MAGIC}{host}\n{}\n{}\n{token}",
        owner.user, owner.device
    )
    .map_err(|_| INVALID)?;
    if out.len() > 4096 {
        return Err(INVALID);
    }
    Ok(())
}

pub fn session<'a>(host: &str, data: &'a str) -> Result<Option<(Account, &'a str)>> {
    let Some(contents) = data.strip_prefix(MAGIC) else {
        return Ok(None);
    };
    let mut fields = contents.split('\n');
    if fields.next() != Some(host) {
        return Err("dedicated Matrix session belongs to a different homeserver");
    }
    let user = fields.next().ok_or(INVALID)?;
    let device = fields.next().ok_or(INVALID)?;
    let token = fields.next().filter(|t| valid_token(t)).ok_or(INVALID)?;
    if fields.next().is_some() {
        return Err(INVALID);
    }
    Ok(Some((account(user, device)?, token)))
}

// Omit device_id so /login provisions a new session without replacing a
// previously registered device or invalidating another access token.
pub fn login(out: &mut String, user: &str, password: &str) -> Result<()> {
    if password.is_empty() || password.len() > 512 || password.chars().any(char::is_control) {
        return Err("invalid password input");
    }
    out.reserve(2048);
    write!(out, r#"{{"type":"m.login.password","identifier":{{"type":"m.id.user","user":{}}},"refresh_token":false,"initial_device_display_name":"CorgOS Snout","password":""#, json!(user))
        .map_err(|_| INVALID)?;
    for ch in password.chars() {
        if matches!(ch, '\\' | '"') {
            out.push('\\');
        }
        out.push(ch);
    }
    out.push_str("\"}");
    Ok(())
}

pub fn supports_password(doc: &Value) -> bool {
    doc["flows"]
        .as_array()
        .is_some_and(|flows| flows.iter().any(|flow| flow["type"] == "m.login.password"))
}

pub fn count(doc: &Value) -> Result<usize> {
    let map = doc["one_time_key_counts"].as_object().ok_or(UPLOAD)?;
    match map.get("signed_curve25519") {
        None => Ok(0),
        Some(value) => value
            .as_u64()
            .and_then(|n| usize::try_from(n).ok())
            .ok_or(UPLOAD),
    }
}

pub fn query<'a>(doc: &'a Value, owner: &Account) -> Result<Option<&'a Value>> {
    if doc
        .get("failures")
        .is_some_and(|failures| !failures.as_object().is_some_and(|map| map.is_empty()))
    {
        return Err(QUERY);
    }
    let users = doc["device_keys"].as_object().ok_or(QUERY)?;
    let Some(devices) = users.get(&owner.user) else {
        return Ok(None);
    };
    let Some(keys) = devices.as_object().ok_or(QUERY)?.get(&owner.device) else {
        return Ok(None);
    };
    if keys["user_id"] != owner.user || keys["device_id"] != owner.device {
        return Err(QUERY);
    }
    Ok(Some(keys))
}
