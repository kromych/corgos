//! The homeserver bearer and short-lived grant take disjoint paths. A
//! nominated URL from room state never reaches either HTTP entry point.
use super::*;
use corgos_abi::posix::{EEXIST, ESRCH, O_CREAT, O_EXCL, O_WRONLY};
use corgos_apps::{
    load_system_trust_store,
    net_client::{unix_seconds, Connector},
};
use corgos_net::http::{HttpConnector, HttpStream, TlsHttpStream};

const HTTP: &str = "Matrix request failed";
const TIMEOUT_MS: u64 = 6000;
const TOKEN: &str = "invalid Matrix authorization response";
const BUSY: &str = "Matrix device busy or local lock unavailable";

pub(super) struct Owner(String);
impl Owner {
    fn create(path: &str, pid: &str) -> core::result::Result<Self, i32> {
        let fd = posix::open(path, O_WRONLY | O_CREAT | O_EXCL, 0o600);
        if fd < 0 {
            return Err(fd);
        }
        let size = posix::write(fd, pid.as_bytes());
        if posix::close(fd) != 0 || size != pid.len() as isize {
            posix::unlink(path);
            return Err(-1);
        }
        Ok(Self(path.into()))
    }

    pub(super) fn acquire(account: &Account) -> Result<Self> {
        let hash = corgos_pkg::decompress::sha256_hex(account.element_id().as_bytes());
        let path = format!("/tmp/.matrix-{hash}");
        let pid = posix::getpid().to_string();
        match Self::create(&path, &pid) {
            Ok(lock) => return Ok(lock),
            Err(e) if e == -EEXIST => {}
            Err(_) => return Err(BUSY),
        }
        // Serialize stale PID recovery. Only an owner-private file for a
        // process that has definitely exited may be removed.
        let _recovery = Self::create(&format!("{path}.recover"), &pid).map_err(|_| BUSY)?;
        let owner = posix::read_private_text(&path)
            .map_err(|_| BUSY)?
            .parse::<u32>()
            .map_err(|_| BUSY)?;
        if owner <= 1 || posix::kill(owner, 0) != -ESRCH || posix::unlink(&path) < 0 {
            return Err(BUSY);
        }
        Self::create(&path, &pid).map_err(|_| BUSY)
    }
}

impl Drop for Owner {
    fn drop(&mut self) {
        posix::unlink(&self.0);
    }
}

pub(super) struct Client<'a> {
    pub server: &'a str,
    pub auth: &'a str,
}

pub(super) fn send(
    server: &str,
    method: &str,
    path: &str,
    auth: Option<&str>,
    body: &str,
) -> Result<Value> {
    let (host, port) = text::server(server, 443)?;
    if !path.starts_with('/') || !path.bytes().all(|b| b.is_ascii_graphic()) || path.len() > 4096 {
        return Err(HTTP);
    }
    let mut connector = request::Deadline(Connector, now() + TIMEOUT_MS);
    let tcp = connector.connect(host, port).map_err(|_| HTTP)?;
    let mut tls = TlsHttpStream::connect_strict(
        tcp,
        host,
        unix_seconds().map_err(|_| "set the system clock first")?,
        &load_system_trust_store(),
    )
    .map_err(|_| "TLS verification or handshake failed")?;
    let mut packet = Secret(String::with_capacity(
        path.len() + server.len() + auth.unwrap_or_default().len() + body.len() + 256,
    ));
    write!(packet.0, "{method} {path} HTTP/1.1\r\nHost: {server}\r\n").map_err(|_| HTTP)?;
    if let Some(value) = auth {
        write!(packet.0, "Authorization: {value}\r\n").map_err(|_| HTTP)?;
    }
    write!(
        packet.0,
        "Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .map_err(|_| HTTP)?;
    tls.write_all(packet.as_bytes())
        .map_err(|_| "Matrix send failed, delivery unknown")?;
    matrix::reply(&mut tls)
}

pub(super) fn secret(doc: &mut Value, key: &str) -> Result<Secret> {
    match doc.get_mut(key).map(Value::take) {
        Some(Value::String(s)) => Ok(Secret(s)),
        _ => Err(TOKEN),
    }
}

impl Client<'_> {
    pub(super) fn fetch(&self, path: &str, private: bool) -> Result<Value> {
        let text = Secret(request::get_until(
            &format!("https://{}{path}", self.server),
            private.then_some(self.auth),
            now() + TIMEOUT_MS,
        )?);
        json::parse(&text)
    }

    pub(super) fn post(&self, path: &str, doc: &Value) -> Result<Value> {
        send(self.server, "POST", path, Some(self.auth), &doc.to_string())
    }
    pub(super) fn put(&self, path: &str, doc: &Value) -> Result<Value> {
        send(self.server, "PUT", path, Some(self.auth), &doc.to_string())
    }

    pub(super) fn directory(&self) -> Result<Directory> {
        let versions = self.fetch("/_matrix/client/versions", false)?;
        let flags = &versions["unstable_features"];
        let modern = versions["versions"]
            .as_array()
            .ok_or(INCOMPLETE)?
            .iter()
            .filter_map(|v| v.as_str()?.strip_prefix("v1.")?.parse::<u32>().ok())
            .max()
            .ok_or(INCOMPLETE)?;
        if modern < 16 {
            return Err("Matrix v1.16 state_after required");
        }
        let stable = modern >= 20 || flags["org.matrix.msc4195.stable"] == true;
        let path = transport_path(&versions.to_string());
        let services = match path {
            Ok(p) => self.fetch(p, true),
            Err(_) => Err("not found"),
        };
        let doc = match services {
            Err("not found") => self.fetch("/.well-known/matrix/client", false)?,
            other => other?,
        };
        Directory::parse(&doc, stable, modern >= 20)
    }

    pub(super) fn sync(&self, room: &mut Room) -> Result<()> {
        self.poll(room, 1500)
    }

    pub(super) fn poll(&self, room: &mut Room, timeout: u16) -> Result<()> {
        let path = sync_path(
            &room.room,
            (!room.cursor.is_empty()).then_some(room.cursor.as_str()),
            timeout,
        )?;
        let request = now();
        let mut doc = self.fetch(&path, true)?;
        if room.cursor.is_empty() {
            complete_create(&mut doc, &room.room, |path| self.fetch(path, true))?;
        }
        room.apply(
            &doc,
            room::Time {
                request,
                now: now(),
                wall: wall(),
            },
            true,
        )
    }

    fn exchange(&self, service: &service::Service, account: &Account, room: &str) -> Result<Value> {
        let base = service.element.as_deref().ok_or(BAD_TRANSPORT)?;
        let (server, prefix) = base
            .strip_prefix("https://")
            .ok_or(BAD_TRANSPORT)?
            .split_once('/')
            .unwrap_or((&base["https://".len()..], ""));
        let path = if prefix.is_empty() {
            String::from("/sfu/get")
        } else {
            format!("/{prefix}/sfu/get")
        };
        let mut doc = self.post(
            &format!(
                "/_matrix/client/v3/user/{}/openid/request_token",
                matrix::encode(&account.user)
            ),
            &serde_json::json!({}),
        )?;
        let token = secret(&mut doc, "access_token")?;
        if token.is_empty()
            || token.len() > 4096
            || !token
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-._~+/=".contains(&b))
            || doc["token_type"] != "Bearer"
            || doc["matrix_server_name"] != account.user.split_once(':').ok_or(TOKEN)?.1
            || !doc["expires_in"]
                .as_u64()
                .is_some_and(|n| (1..=3600).contains(&n))
        {
            return Err(TOKEN);
        }
        // Re-encode only the approved OpenID fields. Never forward a server
        // response verbatim, or attach the account Authorization header.
        let mut body = Secret(String::with_capacity(token.len() + 4096));
        write!(body.0,r#"{{"room":{},"device_id":{},"openid_token":{{"access_token":"{}","token_type":"Bearer","matrix_server_name":{},"expires_in":{}}}}}"#,
               serde_json::json!(room),serde_json::json!(account.device), &*token, doc["matrix_server_name"],doc["expires_in"]).map_err(|_| TOKEN)?;
        send(server, "POST", &path, None, &body)
    }

    pub(super) fn grant(
        &self,
        call: &Target,
        account: &Account,
        room: &str,
        id: &str,
    ) -> Result<(Secret, u64)> {
        let service = &call.service;
        let mut doc = if service.via_home {
            self.post(
                "/_matrix/client/v1/rtc/livekit/get_token",
                &service.token_request(&call.server, room, id),
            )?
        } else {
            self.exchange(service, account, room)?
        };
        let grant = secret(&mut doc, "jwt")?;
        if (!service.via_home || doc.get("url").is_some())
            && !doc["url"]
                .as_str()
                .is_some_and(|url| url.trim_end_matches('/') == service.signal)
        {
            return Err("grant destination differs from selected service");
        }
        let identity = service.identity(&account.user, id)?;
        let t = now();
        let unix = wall();
        let expires = service::grant_expiry(&grant, room, &identity, unix / 1000)?;
        let deadline = t.saturating_add(expires.saturating_mul(1000).saturating_sub(unix));
        Ok((grant, deadline))
    }
}
