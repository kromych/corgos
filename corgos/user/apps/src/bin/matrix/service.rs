//! Select exactly one advertised transport. Room content nominates a service,
//! but can never authorize a connection or forwarding of an OpenID token.
use super::*;
use alloc::vec::Vec;
use corgos_net::matrix::{grant_fields, mapping, MAX_PEERS};

type Result<T> = core::result::Result<T, &'static str>;
const UNTRUSTED: &str = "call destination not advertised by this homeserver";
const GRANT: &str = "wrong room, participant or expired LiveKit grant";

#[derive(Debug, PartialEq, Eq)]
pub struct Account {
    pub user: String,
    pub device: String,
}
impl Account {
    pub fn parse(whoami: &Value) -> Result<Self> {
        let err = "a dedicated Matrix device is required";
        let user = user(&whoami["user_id"]).ok_or(err)?;
        text::server(user.split_once(':').ok_or(err)?.1, 443)?;
        let device = ident(&whoami["device_id"]).ok_or(err)?;
        if device.contains(':') || whoami["is_guest"] == true {
            return Err(err);
        }
        Ok(Self {
            user: user.into(),
            device: device.into(),
        })
    }
    pub fn element_id(&self) -> String {
        format!("{}:{}", self.user, self.device)
    }
}

/// The format of the membership event and the authorization protocol are
/// separate. Stock Element can use room state with the homeserver token API.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Service {
    pub signal: String,
    pub element: Option<String>,
    pub via_home: bool,
}

impl Service {
    pub fn identity(&self, user: &str, member: &str) -> Result<String> {
        if self.via_home {
            mapping(user, member).ok_or(INVALID)
        } else {
            Ok(member.into())
        }
    }
    pub fn token_request(&self, server: &str, room: &str, id: &str) -> Value {
        serde_json::json!({
            "server_name": server, "url": self.signal, "room_id": room,
            "slot_id": if self.element.is_some() {"m.call#ROOM"} else {SLOT}, "member_id": id
        })
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct Target {
    pub service: Service,
    pub server: String,
    pub peers: BTreeMap<String, String>, // LiveKit identity to Matrix user
}

pub struct Directory {
    entries: Vec<Service>,
    sticky: bool,
}

impl Directory {
    pub fn parse(doc: &Value, stable: bool, sticky: bool) -> Result<Self> {
        let mut entries = Vec::new();
        let items = doc
            .get("transports")
            .or_else(|| doc.get("rtc_transports"))
            .or_else(|| doc.get("org.matrix.msc4143.rtc_foci"))
            .and_then(Value::as_array)
            .ok_or(BAD_TRANSPORT)?;
        if items.len() > 32 {
            return Err(LIMIT);
        }
        for item in items {
            if matches!(item["type"].as_str(), Some("m.livekit" | "livekit")) {
                // Neither the room nor a bearer response may introduce a new
                // signaling endpoint. Both halves must be in the directory.
                let Some(url) = item["url"].as_str() else {
                    continue;
                };
                let signal = endpoint(url, "wss://")?.trim_end_matches('/');
                let base = item
                    .get("livekit_service_url")
                    .map(|v| {
                        endpoint(v.as_str().ok_or(BAD_TRANSPORT)?, "https://")
                            .map(|s| s.trim_end_matches('/').into())
                    })
                    .transpose()?;
                entries.push(Service {
                    signal: signal.into(),
                    element: base,
                    via_home: stable,
                });
            }
        }
        if entries.is_empty() {
            return Err(UNTRUSTED);
        }
        Ok(Self { entries, sticky })
    }

    fn service(&self, m: &room::Member) -> Result<Service> {
        let url = m.url.as_deref().ok_or(BAD_TRANSPORT)?;
        let mut selected = None;
        for entry in &self.entries {
            let mut service = entry.clone();
            if m.device.is_some() {
                if entry.element.as_deref() != Some(url)
                    || m.signal.as_ref().is_some_and(|s| s != &entry.signal)
                {
                    continue;
                }
                service.via_home &= m.signal.is_some();
            } else {
                if !self.sticky || !entry.via_home || entry.signal != url.trim_end_matches('/') {
                    continue;
                }
                service.element = None;
            }
            if selected.as_ref().is_some_and(|s| *s != service) {
                return Err(BAD_TRANSPORT);
            }
            selected = Some(service);
        }
        selected.ok_or(UNTRUSTED)
    }

    /// Ring only an idle, two-person compatibility room. An active or
    /// ambiguous service requires an explicit join instead.
    pub fn start(
        &self,
        room: &room::Room,
        account: &Account,
        now: u64,
    ) -> Result<(String, Target)> {
        let peer = room.partner(&account.user)?;
        if room.open() || !room.members(now).is_empty() {
            return Err("a call is already active, use join");
        }
        let server = account.user.split_once(':').ok_or(INVALID)?.1;
        if peer.split_once(':').map(|p| p.1) != Some(server) {
            return Err("start requires both users on this homeserver");
        }
        let mut services = self.entries.iter().filter(|s| s.element.is_some());
        let service = services.next().ok_or("no Element-compatible service")?;
        if services.any(|other| other != service) {
            return Err("multiple Element services unsupported");
        }
        Ok((
            peer.into(),
            Target {
                service: service.clone(),
                server: server.into(),
                peers: BTreeMap::new(),
            },
        ))
    }

    /// Re-evaluate after consent, on each complete sync and after a renewal.
    /// A change in the tuple requires a new explicit join.
    pub fn target(
        &self,
        room: &room::Room,
        account: &Account,
        now: u64,
        own: Option<(&str, u64)>,
    ) -> Result<(Target, u64)> {
        if !room.joined(&account.user) {
            return Err("account is not a joined room member");
        }
        let mut target: Option<Target> = None;
        let mut expiration = u64::MAX;
        let mut present = false;
        for m in room.members(now) {
            if m.sender == account.user
                && (m.device.as_ref() == Some(&account.device)
                    || own.is_some_and(|(id, _)| m.id == id))
            {
                if present
                    || !own.is_some_and(|(id, generation)| {
                        m.id == id && (m.device.is_none() || m.generation == Some(generation))
                    })
                {
                    return Err("Matrix device is already in this call");
                }
                expiration = expiration.min(m.expires);
                present = true;
                continue;
            }
            if m.url.is_none() {
                continue;
            }
            if m.device.is_some() && room.open() {
                return Err("ambiguous MatrixRTC membership profiles");
            }
            let service = self.service(&m)?;
            let server = m
                .server
                .as_deref()
                .unwrap_or_else(|| m.sender.split_once(':').unwrap().1);
            let call = target.get_or_insert_with(|| Target {
                service: service.clone(),
                server: server.into(),
                peers: BTreeMap::new(),
            });
            if service != call.service || call.server != server {
                return Err("multiple MatrixRTC services unsupported");
            }
            let id = service.identity(&m.sender, &m.id)?;
            if call.peers.len() >= MAX_PEERS || call.peers.insert(id, m.sender).is_some() {
                return Err(INCOMPLETE);
            }
            expiration = expiration.min(m.expires);
        }
        if own.is_some() && !present {
            return Err("local MatrixRTC membership not confirmed");
        }
        Ok((
            target.ok_or("no active video publisher in this call")?,
            expiration,
        ))
    }
}

pub fn grant_expiry(token: &str, room: &str, identity: &str, wall_secs: u64) -> Result<u64> {
    let (header, claims) = grant_fields(token).ok_or(GRANT)?;
    let decode = |s: &[u8]| json::parse(core::str::from_utf8(s).map_err(|_| GRANT)?);
    let header = decode(&header)?;
    let claims = decode(&claims)?;
    let video = &claims["video"];
    let exp = claims["exp"].as_u64().ok_or(GRANT)?;
    if header["alg"] != "HS256"
        || claims["sub"] != identity
        || video["roomJoin"] != true
        || video["room"] != mapping(room, SLOT).ok_or(GRANT)?
        || video.get("canSubscribe").is_some_and(|v| v != true)
        || exp <= wall_secs + 2
        || claims
            .get("nbf")
            .is_some_and(|v| v.as_u64().is_none_or(|nbf| nbf > wall_secs + 5))
    {
        return Err(GRANT);
    }
    Ok(exp)
}
