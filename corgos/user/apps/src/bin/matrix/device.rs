//! Explicit local enrollment. A provisioned token is never adopted or
//! revoked. Only a login created by this command can be logged out here.
use super::*;
use crate::auth;
use corgos_matrix_device::{Device, Error, Store, VerifiedDevice};

#[path = "enroll.rs"]
mod enroll;
#[path = "../snout/private.rs"]
mod private;

pub const HELP: &str = "       matrix HOST device DIR login @USER:SERVER | logout
       matrix HOST [--token FILE] device DIR init|show|renew
       matrix HOST [--token FILE] device DIR verify|forget @USER:SERVER DEVICE
       matrix HOST --token FILE join-secure|start-secure|wait-secure DIR ROOM_ID
Login creates a dedicated session in a new private directory. Use --token DIR/session
for ordinary Matrix commands. Init publishes this device's public keys.
Verify only after independently comparing the peer's fingerprints.
Join-secure requires one verified Element peer in an encrypted room.
Start-secure and wait-secure require two room members and one verified peer device.
C then Y shares MJPEG camera video for up to 60 s. C stops it.
M requests half-duplex mic for up to 60 s. Enter seriald's fresh four-digit code.
M again mutes and releases the mic.";

const LOGIN: &str = "/_matrix/client/v3/login";
const LOGOUT: &str = "/_matrix/client/v3/logout";
const WHOAMI: &str = "/_matrix/client/v3/account/whoami";
const UPLOAD: &str = "/_matrix/client/v3/keys/upload";
const QUERY: &str = "/_matrix/client/v3/keys/query";
const CHANGED_KEYS: &str = "Matrix device keys changed, refusing to continue";
const MISSING: &str = "no local Matrix identity in this directory, run device init";
const CANCELLED: &str = "device operation cancelled";
const SESSION: &str = "expected a private dedicated Matrix session";
const ACCOUNT: &str = "Matrix login identity mismatch";

pub(super) fn confirm(prompt: &str) -> Result<()> {
    control::keyboard(|| {
        control::clear_input()?;
        pprint!("{prompt} [y/N] ");
        let until = now() + 60_000;
        while now() < until {
            match control::key(100)? {
                Some(b'y') => return foreground(),
                Some(_) => break,
                None => {}
            }
        }
        Err(CANCELLED)
    })
}

struct Password([u8; 512]);

impl Drop for Password {
    fn drop(&mut self) {
        self.0.fill(0);
        core::hint::black_box(&self.0);
    }
}

fn login_body(user: &str) -> Result<Secret> {
    control::keyboard(|| {
        control::clear_input()?;
        pprint!("Password (hidden, Esc cancels): ");
        let mut input = Password([0; 512]);
        let mut used = 0;
        let mut fds = [PollFd {
            fd: 0,
            events: POLLIN,
            revents: 0,
        }];
        let until = now() + 60_000;
        while now() < until {
            foreground()?;
            match posix::poll_timeout(&mut fds, 100) {
                0 => continue,
                1 if fds[0].revents == POLLIN => (),
                _ => return Err(CONSOLE),
            }
            let mut byte = [0];
            if posix::read_private(0, &mut byte) != 1 {
                return Err(CONSOLE);
            }
            match byte[0] {
                b'\r' | b'\n' if used != 0 => {
                    let password =
                        core::str::from_utf8(&input.0[..used]).map_err(|_| "invalid UTF-8")?;
                    let mut body = Secret(String::new());
                    enroll::login(&mut body.0, user, password)?;
                    foreground()?;
                    return Ok(body);
                }
                8 | 127 => {
                    while used != 0 {
                        used -= 1;
                        if input.0[used] & 0xc0 != 0x80 {
                            break;
                        }
                    }
                }
                32..=255 if used < input.0.len() => {
                    input.0[used] = byte[0];
                    used += 1;
                }
                _ => return Err(CANCELLED),
            }
        }
        Err(CANCELLED)
    })
}

pub(super) fn identity(client: &Client<'_>) -> Result<Account> {
    Account::parse(&client.fetch(WHOAMI, true)?)
}

fn token_file(path: &str) -> Result<Secret> {
    posix::read_private_text(path)
        .map(Secret)
        .map_err(|_| "expected a private token file owned by you (mode 0400 or 0600)")
}

pub fn bearer(server: &str, path: &str) -> Result<Secret> {
    let data = token_file(path)?;
    match enroll::session(server, &data)? {
        Some((_, token)) => auth::authorization(Secret(token.into())),
        None => auth::authorization(data),
    }
}

fn revoke(client: &Client<'_>) -> Result<()> {
    let result = client.post(LOGOUT, &json!({}))?;
    if !result.is_object() || result.get("errcode").is_some() {
        return Err("Matrix logout unconfirmed");
    }
    Ok(())
}

fn login(server: &str, dir: &str, user: &str) -> Result<String> {
    enroll::account(user, "NEW")?;
    private::check_destination(dir)?;
    let public = Client { server, auth: "" };
    if !enroll::supports_password(&public.fetch(LOGIN, false)?) {
        return Err("homeserver does not support password login, use a dedicated token");
    }
    pprintln!("Create a new CorgOS Snout device for {user} on https://{server}");
    let mut doc = client::send(server, "POST", LOGIN, None, &login_body(user)?)?;
    let token = client::secret(&mut doc, "access_token")?;
    let _unused = client::secret(&mut doc, "refresh_token").ok();
    let account = Account::parse(&doc)?;
    let mut data = Secret(String::new());
    enroll::save(&mut data.0, server, &account, &token)?;
    let auth = auth::authorization(token)?;
    let client = Client {
        server,
        auth: &auth,
    };
    if user != account.user {
        return Err(ACCOUNT);
    }
    match identity(&client) {
        Ok(actual) if actual == account => (),
        Ok(_) => return Err(ACCOUNT),
        Err(error) => {
            // This bearer came from the password login just completed, never
            // from an external file. Avoid orphaning a new device on failure.
            if revoke(&client).is_err() {
                return Err("login unconfirmed, check the new device on the homeserver");
            }
            return Err(error);
        }
    }
    let path = format!("{dir}/session");
    let saved = (|| {
        let _owner = Owner::acquire(&account)?;
        if posix::mkdir(dir, 0o700) != 0 {
            return Err("cannot create dedicated session directory");
        }
        let _store = Store::open(dir, &account.user, &account.device).map_err(message)?;
        private::check_destination(&path)?;
        private::save(&path, data.as_bytes())
    })();
    if let Err(error) = saved {
        if revoke(&client).is_err() {
            return Err("session save failed, check the new device on the homeserver");
        }
        return Err(error);
    }
    Ok(format!("Signed in as {user} on device {}\nRun matrix {server} device {dir} init to publish keys.\n", account.device))
}

fn logout(client: &Client<'_>, account: &Account, dir: &str, data: &str) -> Result<String> {
    let mut store = Store::open(dir, &account.user, &account.device).map_err(message)?;
    let has_device = store.load().map_err(message)?.is_some();
    let path = format!("{dir}/session");
    pprintln!("Dedicated session on https://{}", client.server);
    pprintln!("Account  {}   Device  {}", account.user, account.device);
    confirm("Sign out and remove this session and its local identity?")?;
    if &*token_file(&path)? != data || identity(client)? != *account {
        return Err(ACCOUNT);
    }
    revoke(client)?;
    let incomplete = "signed out, local session cleanup incomplete";
    if has_device {
        store.remove().map_err(|_| incomplete)?;
    }
    if &*token_file(&path).map_err(|_| incomplete)? != data || posix::unlink(&path) != 0 {
        return Err(incomplete);
    }
    Ok(String::from("Signed out of dedicated Matrix session\n"))
}

pub fn dedicated(server: &str, dir: &str, cmd: &[&str]) -> Result<String> {
    foreground()?;
    text::server(server, 443)?;
    if let ["login", user] = cmd {
        return login(server, dir, user);
    }
    let data = token_file(&format!("{dir}/session"))?;
    let (account, token) = enroll::session(server, &data)?.ok_or(SESSION)?;
    let auth = auth::authorization(Secret(token.into()))?;
    let client = Client {
        server,
        auth: &auth,
    };
    if identity(&client)? != account {
        return Err(ACCOUNT);
    }
    let _owner = Owner::acquire(&account)?;
    if cmd == ["logout"] {
        return logout(&client, &account, dir, &data);
    }
    manage(&client, &account, dir, cmd)
}

pub fn provision(server: &str, auth: &str, dir: &str, cmd: &[&str]) -> Result<String> {
    foreground()?;
    if matches!(cmd, ["logout"] | ["login", ..]) {
        return Err("cannot log in or out with an external token");
    }
    let client = Client { server, auth };
    let account = identity(&client)?;
    let _owner = Owner::acquire(&account)?;
    manage(&client, &account, dir, cmd)
}

pub(super) fn message(error: Error) -> &'static str {
    error.message()
}

pub(super) fn query(client: &Client<'_>, peer: &Account) -> Result<Option<VerifiedDevice>> {
    let doc = client.post(
        QUERY,
        &json!({"device_keys":{&peer.user:[peer.device]},"timeout":4000}),
    )?;
    enroll::query(&doc, peer)?
        .map(|keys| VerifiedDevice::parse(&peer.user, &peer.device, keys).map_err(message))
        .transpose()
}

pub(super) fn matches_local(peer: &VerifiedDevice, local: &Device) -> bool {
    peer.ed25519() == local.ed25519() && peer.curve25519() == local.curve25519()
}

fn publish(client: &Client<'_>, store: &mut Store, device: &mut Device) -> Result<()> {
    let count = enroll::count(&client.post(UPLOAD, &json!({}))?)?;
    let body = device.prepare_upload(count).map_err(message)?;
    // Keep the private half of every one-time key through a lost response.
    store.save(device).map_err(message)?;
    foreground()?;
    enroll::count(&client.post(UPLOAD, &body)?)?;
    device.mark_uploaded();
    store.save(device).map_err(message)
}

fn verify(
    client: &Client<'_>,
    store: &mut Store,
    device: &mut Device,
    peer: &Account,
) -> Result<String> {
    let missing = "peer has no published device keys";
    let first = query(client, peer)?.ok_or(missing)?;
    if device.is_trusted(&first) {
        return Ok(String::from("Device already verified\n"));
    }
    pprintln!("Peer     {}   Device  {}", peer.user, peer.device);
    pprintln!("Ed25519     {}", first.ed25519());
    pprintln!("Curve25519  {}", first.curve25519());
    pprintln!("Compare these keys with the peer over a separate trusted channel.");
    confirm("Did both fingerprints match exactly?")?;
    let second = query(client, peer)?.ok_or(CHANGED_KEYS)?;
    if second.ed25519() != first.ed25519() || second.curve25519() != first.curve25519() {
        return Err(CHANGED_KEYS);
    }
    foreground()?;
    device.trust(&second).map_err(message)?;
    store.save(device).map_err(message)?;
    Ok(String::from("Verified Matrix device\n"))
}

fn manage(client: &Client<'_>, account: &Account, dir: &str, cmd: &[&str]) -> Result<String> {
    if !matches!(
        cmd,
        ["init" | "show" | "renew"] | ["verify" | "forget", _, _]
    ) {
        return Err(HELP);
    }
    let mut store = Store::open(dir, &account.user, &account.device).map_err(message)?;
    let local = store.load().map_err(message)?;
    pprintln!("Homeserver  https://{}", client.server);
    pprintln!("Account     {}   Device  {}", account.user, account.device);
    let published = query(client, account)?;
    let mut device = if cmd == ["init"] {
        if local.is_some() || published.is_some() {
            return Err("device already registered, use renew with the original store");
        }
        confirm("Create and publish keys for this dedicated device?")?;
        if query(client, account)?.is_some() {
            return Err(CHANGED_KEYS);
        }
        Device::new(&account.user, &account.device).map_err(message)?
    } else {
        local.ok_or(MISSING)?
    };
    if published
        .as_ref()
        .is_some_and(|p| !matches_local(p, &device))
    {
        return Err(CHANGED_KEYS);
    }
    if matches!(cmd, ["init" | "renew"]) {
        publish(client, &mut store, &mut device)?;
        if !query(client, account)?.is_some_and(|p| matches_local(&p, &device)) {
            return Err("device upload unconfirmed, retry renew");
        }
    } else if published.is_none() {
        return Err("device keys missing on server, retry renew");
    }
    if let [action @ ("verify" | "forget"), user, id] = cmd {
        let peer = enroll::account(user, id)?;
        if peer == *account {
            return Err("choose a different device to verify");
        }
        if *action == "forget" {
            pprintln!("Peer     {user}   Device  {id}");
            confirm("Forget fingerprint verification and the local Olm session?")?;
            device.revoke(user, id);
            store.save(&device).map_err(message)?;
            return Ok(String::from("Removed local trust for this Matrix device\n"));
        }
        return verify(client, &mut store, &mut device, &peer);
    }
    Ok(format!(
        "Ed25519     {}\nCurve25519  {}\n",
        device.ed25519(),
        device.curve25519()
    ))
}
