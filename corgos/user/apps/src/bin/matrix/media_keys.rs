//! A protected call holds media keys only in memory. Olm ratchets, including
//! the outbound ratchet after encrypting a new key, must be durable first.
use super::*;

struct MediaKey {
    index: u8,
    encoded: Secret,
}

impl MediaKey {
    fn fresh(index: u8) -> Self {
        let mut bytes = [0; 32];
        sys::random_bytes(&mut bytes);
        let encoded = Secret(corgos_net::pki::encode_base64(&bytes));
        bytes.fill(0);
        core::hint::black_box(&bytes);
        Self { index, encoded }
    }

    fn raw(&self) -> &str {
        self.encoded.trim_end_matches('=')
    }
}

#[derive(Default)]
pub(super) struct Keys {
    incoming: Option<MediaKey>,
    current: Option<MediaKey>,
    pending: Option<MediaKey>,
    activate: u64,
    rotate: u64,
}

impl Keys {
    pub(super) fn ready(&self) -> bool {
        self.incoming.is_some()
    }

    pub(super) fn receive(&mut self, index: u8, key: &str) -> Result<()> {
        if let Some(old) = &self.incoming {
            match index.wrapping_sub(old.index) {
                0 if old.raw() == key => return Ok(()),
                1 if old.raw() != key => (),
                _ => return Err("ambiguous or stale Matrix media key"),
            }
        }
        self.incoming = Some(MediaKey {
            index,
            encoded: Secret(key.into()),
        });
        Ok(())
    }
}

impl Call {
    pub(super) fn rotate(&mut self, call: &Membership<'_>) -> Result<()> {
        let clock = now();
        if clock >= self.keys.activate && self.keys.pending.is_some() {
            self.keys.current = self.keys.pending.take();
        }
        if clock < self.keys.rotate {
            return Ok(());
        }
        let index = self
            .keys
            .current
            .as_ref()
            .map_or(0, |key| key.index.wrapping_add(1));
        let fresh = MediaKey::fresh(index);
        // A verified incoming Olm message established the session. Reply on
        // that same session instead of initiating a competing one.
        if !self.channel.device.has_session(&self.channel.peer) {
            return Err(TRUST);
        }
        let mut content = json!({
            "room_id":call.room, "member_id":call.member,
            "member":{"id":call.member,"claimed_device_id":call.account.device},
            "media_key":{"index":index,"key":&*fresh.encoded},
            "keys":{"index":index,"key":&*fresh.encoded}
        });
        let encrypted = self
            .channel
            .device
            .encrypt(&self.channel.peer, KEYS, &content);
        for object in ["media_key", "keys"] {
            drop(client::secret(&mut content[object], "key")?);
        }
        let encrypted = encrypted.map_err(message)?;
        self.channel.deliver(call.client, encrypted)?;
        self.keys.pending = Some(fresh);
        // Allow the peer to install the new key before publishing with it.
        self.keys.activate = now() + 2000;
        self.keys.rotate = now() + 60_000;
        Ok(())
    }

    pub(super) fn notify(
        &mut self,
        worker: &Worker,
        call: &Membership<'_>,
        identity: &str,
        expires: u64,
    ) -> Result<()> {
        let rx = self.keys.incoming.as_ref().ok_or(TRUST)?;
        worker.key(
            [
                "rx",
                call.room,
                &self.binding.member,
                self.channel.peer.user_id(),
                self.channel.peer.device_id(),
                self.channel.peer.curve25519(),
                &self.binding.participant,
                &rx.index.to_string(),
                rx.raw(),
            ],
            expires,
        )?;
        if now() >= self.keys.activate && self.keys.pending.is_some() {
            self.keys.current = self.keys.pending.take();
        }
        if let Some(tx) = &self.keys.current {
            worker.key(
                [
                    "tx",
                    call.room,
                    &call.member,
                    self.channel.device.user_id(),
                    self.channel.device.device_id(),
                    &self.channel.device.curve25519(),
                    identity,
                    &tx.index.to_string(),
                    tx.raw(),
                ],
                expires,
            )?;
        }
        Ok(())
    }
}
