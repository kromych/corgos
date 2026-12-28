//! SSH transport key exchange shared by the client and server (RFC 4253 §§7, 9).
//! The service, authentication and channel state machines stay in place across
//! a rekey. This suite does not negotiate the OpenSSH strict KEX extension, so
//! sequence numbers continue across NEWKEYS in both directions.

use super::*;

const KEX_METHOD: &str = "ecdh-sha2-nistp256";
const SERVER_KEY: &str = "ecdsa-sha2-nistp256";
const CLIENT_KEYS: &str = "ecdsa-sha2-nistp256,rsa-sha2-256,rsa-sha2-512";
const CIPHER: &str = "chacha20-poly1305@openssh.com";
const REKEY_BYTES: u64 = 1 << 30;
const REKEY_NS: u64 = 3600 * 1_000_000_000;
const TIMEOUT_NS: u64 = 30 * 1_000_000_000;

#[derive(Clone, Copy)]
pub(crate) enum Role {
    Client,
    Server,
}

impl Role {
    fn host_keys(self) -> &'static str {
        match self {
            Self::Client => CLIENT_KEYS,
            Self::Server => SERVER_KEY,
        }
    }

    pub(crate) fn proposal(self) -> Vec<u8> {
        let mut p = Vec::with_capacity(256);
        p.push(SSH_MSG_KEXINIT);
        let mut cookie = [0u8; 16];
        fill_random(&mut cookie);
        p.extend_from_slice(&cookie);
        for names in [
            KEX_METHOD,
            self.host_keys(),
            CIPHER,
            CIPHER,
            "hmac-sha2-256",
            "hmac-sha2-256",
            "none",
            "none",
            "",
            "",
        ] {
            put_str(&mut p, names.as_bytes());
        }
        p.push(0); // first_kex_packet_follows
        put_u32(&mut p, 0);
        p
    }

    fn negotiate(self, packet: &[u8]) -> Option<(&'static str, bool)> {
        let mut r = WireReader::new(packet.get(17..)?); // message number and cookie
        let methods = r.read_str()?;
        let keys = r.read_str()?;
        let has = |list: &str, name: &str| list.split(',').any(|item| item == name);
        // The server supports one key type. For the client, apply client preference.
        let key = self.host_keys().split(',').find(|name| has(keys, name))?;
        if !has(methods, KEX_METHOD) || !has(r.read_str()?, CIPHER) || !has(r.read_str()?, CIPHER) {
            return None;
        }
        r.read_bytes()?; // both MAC lists are implicit for this AEAD
        r.read_bytes()?;
        if !has(r.read_str()?, "none") || !has(r.read_str()?, "none") {
            return None;
        }
        r.read_bytes()?; // languages
        r.read_bytes()?;
        let guessed = r.read_u8()? != 0;
        if r.read_u32()? != 0 || r.pos != r.buf.len() {
            return None;
        }
        let wrong_guess =
            methods.split(',').next()? != KEX_METHOD || keys.split(',').next()? != key;
        Some((key, guessed && wrong_guess))
    }
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Stage {
    #[default]
    AwaitInit,
    AwaitEcdh,
    AwaitNewKeys,
    Ready,
}

#[derive(Default)]
pub(crate) struct Exchange {
    stage: Stage,
    skip_guess: bool,
    host_algorithm: &'static str,
    started_ns: Option<u64>,
    keyed_ns: Option<u64>,
    bytes: u64,
    consecutive: u8,
    // Only small control replies to packets already in flight. Application
    // data and EOF stay in the existing window-limited channel queues.
    deferred: Vec<Vec<u8>>,
}

impl Exchange {
    pub(crate) fn ready(&self) -> bool {
        self.stage == Stage::Ready
    }

    pub(crate) fn host_algorithm(&self) -> &'static str {
        self.host_algorithm
    }

    pub(crate) fn account(&mut self, len: usize) {
        self.bytes = self.bytes.saturating_add(len as u64);
    }

    pub(crate) fn channel_progress(&mut self) {
        self.consecutive = 0;
    }

    /// Called from the socket loop with monotonic time. Return true to send
    /// KEXINIT. Receiving extra packets does not extend an exchange deadline.
    pub(crate) fn poll(&mut self, now: u64, active: bool) -> Result<bool, &'static str> {
        if !self.ready() {
            let started = *self.started_ns.get_or_insert(now);
            if now.saturating_sub(started) >= TIMEOUT_NS {
                return Err("SSH key exchange timed out");
            }
            return Ok(false);
        }
        let keyed = *self.keyed_ns.get_or_insert(now);
        // A quiet terminal may be rekeyed periodically by its peer.
        if now.saturating_sub(keyed) >= TIMEOUT_NS {
            self.consecutive = 0;
        }
        if !active || (self.bytes < REKEY_BYTES && now.saturating_sub(keyed) < REKEY_NS) {
            return Ok(false);
        }
        self.started_ns = Some(now);
        self.stage = Stage::AwaitInit;
        self.consecutive = 0;
        Ok(true)
    }

    /// Return true for a peer-initiated exchange requiring a fresh proposal.
    pub(crate) fn receive_init(&mut self, role: Role, packet: &[u8]) -> Result<bool, &'static str> {
        if !matches!(self.stage, Stage::Ready | Stage::AwaitInit) {
            return Err("unexpected SSH KEXINIT");
        }
        if self.consecutive >= 16 {
            return Err("too many SSH key exchanges without channel progress");
        }
        let (algorithm, skip) = role
            .negotiate(packet)
            .ok_or("invalid or unsupported SSH KEXINIT")?;
        let reply = self.ready();
        self.host_algorithm = algorithm;
        self.skip_guess = skip;
        self.stage = Stage::AwaitEcdh;
        self.consecutive += 1;
        Ok(reply)
    }

    pub(crate) fn skip_guess(&mut self) -> bool {
        core::mem::take(&mut self.skip_guess)
    }

    /// A peer can still send in-flight application packets until its own
    /// KEXINIT arrives. Check before dispatch, including the server fast path.
    pub(crate) fn permits(&self, role: Role, msg: u8, encrypted: bool) -> bool {
        match msg {
            SSH_MSG_DISCONNECT | SSH_MSG_IGNORE | SSH_MSG_DEBUG | SSH_MSG_UNIMPLEMENTED => true,
            SSH_MSG_KEXINIT => matches!(self.stage, Stage::AwaitInit | Stage::Ready),
            SSH_MSG_KEX_ECDH_INIT => matches!(role, Role::Server) && self.stage == Stage::AwaitEcdh,
            SSH_MSG_KEX_ECDH_REPLY => {
                matches!(role, Role::Client) && self.stage == Stage::AwaitEcdh
            }
            SSH_MSG_NEWKEYS => self.stage == Stage::AwaitNewKeys,
            _ => self.ready() || (encrypted && self.stage == Stage::AwaitInit),
        }
    }

    pub(crate) fn sent_newkeys(&mut self) {
        self.stage = Stage::AwaitNewKeys;
    }

    pub(crate) fn defer(&mut self, packet: &[u8]) -> bool {
        if self.deferred.len() >= MAX_SSH_EVENTS {
            return false;
        }
        self.deferred.push(packet.to_vec());
        true
    }

    pub(crate) fn received_newkeys(&mut self) -> Vec<Vec<u8>> {
        self.stage = Stage::Ready;
        self.started_ns = None;
        self.keyed_ns = None;
        self.bytes = 0;
        core::mem::take(&mut self.deferred)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn byte_and_time_limits_start_one_exchange_with_a_fixed_deadline() {
        let mut exchange = Exchange::default();
        exchange.received_newkeys();
        exchange.account(REKEY_BYTES as usize - 1);
        assert_eq!(exchange.poll(1, true), Ok(false));
        exchange.account(1);
        assert_eq!(exchange.poll(2, true), Ok(true));
        assert_eq!(exchange.poll(3, true), Ok(false));
        let init = Role::Server.proposal();
        assert_eq!(exchange.receive_init(Role::Client, &init), Ok(false));
        assert_eq!(exchange.poll(TIMEOUT_NS + 1, true), Ok(false));
        assert!(exchange.poll(TIMEOUT_NS + 2, true).is_err());

        exchange.received_newkeys();
        assert_eq!(exchange.poll(10, true), Ok(false));
        assert_eq!(exchange.poll(10 + REKEY_NS - 1, true), Ok(false));
        assert_eq!(exchange.poll(10 + REKEY_NS, true), Ok(true));
    }

    #[test]
    fn peer_proposal_must_match_and_follow_the_exchange_sequence() {
        let mut exchange = Exchange::default();
        let mut init = Role::Client.proposal();
        assert!(exchange.receive_init(Role::Server, &init[..16]).is_err());
        let cipher = init
            .windows(CIPHER.len())
            .position(|s| s == CIPHER.as_bytes())
            .unwrap();
        init[cipher] = b'x';
        assert!(exchange.receive_init(Role::Server, &init).is_err());
        init[cipher] = b'c';
        exchange.received_newkeys();
        assert_eq!(exchange.receive_init(Role::Server, &init), Ok(true));
        assert!(!exchange.permits(Role::Server, SSH_MSG_CHANNEL_DATA, true));
        assert!(!exchange.permits(Role::Server, SSH_MSG_NEWKEYS, true));
        assert!(exchange.receive_init(Role::Server, &init).is_err());
        assert!(exchange.permits(Role::Server, SSH_MSG_KEX_ECDH_INIT, true));
        exchange.sent_newkeys();
        assert!(exchange.permits(Role::Server, SSH_MSG_NEWKEYS, true));
        assert!(!exchange.permits(Role::Server, SSH_MSG_KEX_ECDH_INIT, true));
        assert!(!exchange.permits(Role::Server, SSH_MSG_USERAUTH_REQUEST, true));
    }

    #[test]
    fn bound_repeated_exchanges_without_penalizing_an_idle_terminal() {
        let mut exchange = Exchange::default();
        let init = Role::Server.proposal();
        for _ in 0..16 {
            exchange.receive_init(Role::Client, &init).unwrap();
            exchange.sent_newkeys();
            exchange.received_newkeys();
        }
        assert!(exchange.receive_init(Role::Client, &init).is_err());
        assert_eq!(exchange.poll(0, true), Ok(false));
        assert_eq!(exchange.poll(TIMEOUT_NS, true), Ok(false));
        assert_eq!(exchange.receive_init(Role::Client, &init), Ok(true));
    }

    #[test]
    fn discard_exactly_one_incorrect_first_packet_guess() {
        let mut init = Role::Client.proposal();
        let names = b"other,ecdh-sha2-nistp256";
        let mut field = Vec::new();
        put_str(&mut field, names);
        init.splice(17..21 + KEX_METHOD.len(), field);
        let guess = init.len() - 5;
        init[guess] = 1;
        let mut exchange = Exchange::default();
        assert_eq!(exchange.receive_init(Role::Server, &init), Ok(false));
        assert!(exchange.skip_guess());
        assert!(!exchange.skip_guess());
    }
}
