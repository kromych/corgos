//! One verified Olm event. No raw keys or trust decisions pass through the UI.
use super::*;
use vodozemac::olm::{OlmMessage, SessionConfig};
use zeroize::{Zeroize, Zeroizing};

pub struct VerifiedMessage {
    sender: Identity,
    recipient: String,
    kind: String,
    content: Value,
}

impl VerifiedMessage {
    pub(super) fn bound_to(&self, device: &Device) -> bool {
        self.recipient == device.curve25519() && device.trusted.contains(&self.sender)
    }

    pub fn user_id(&self) -> &str {
        &self.sender.user
    }
    pub fn device_id(&self) -> &str {
        &self.sender.device
    }
    pub fn curve25519(&self) -> &str {
        &self.sender.curve
    }
    pub fn event_type(&self) -> &str {
        &self.kind
    }
    pub fn content(&self) -> &Value {
        &self.content
    }
}

pub(super) fn clear(value: &mut Value) {
    match value {
        Value::String(s) => s.zeroize(),
        Value::Object(m) => m.values_mut().for_each(clear),
        Value::Array(a) => a.iter_mut().for_each(clear),
        _ => (),
    }
}

impl Drop for VerifiedMessage {
    fn drop(&mut self) {
        clear(&mut self.content);
    }
}

impl Device {
    pub fn has_session(&self, peer: &VerifiedDevice) -> bool {
        self.is_trusted(peer) && self.sessions.iter().any(|(k, _)| k == peer.curve25519())
    }

    fn save_session(&mut self, peer: &Identity, session: Session) {
        self.sessions.retain(|(curve, _)| curve != &peer.curve);
        self.sessions.push((peer.curve.clone(), session));
    }

    /// The claim must be the signed_curve25519 value for this device from /keys/claim.
    pub fn establish(&mut self, peer: &VerifiedDevice, claim: &Value) -> Result<()> {
        if !self.is_trusted(peer) {
            return Err(Error::Trust);
        }
        let session = self
            .account
            .create_outbound_session(
                SessionConfig::version_1(),
                keys::curve(peer.curve25519())?,
                peer.one_time_key(claim)?,
            )
            .map_err(|_| Error::Message)?;
        self.save_session(&peer.0, session);
        Ok(())
    }

    /// Return the m.room.encrypted content for one authenticated device.
    /// Save the resulting device state before releasing the ciphertext.
    pub fn encrypt(&mut self, peer: &VerifiedDevice, kind: &str, body: &Value) -> Result<Value> {
        if !self.is_trusted(peer) {
            return Err(Error::Trust);
        }
        if !body.is_object() || kind.is_empty() || kind.len() > 255 {
            return Err(Error::Message);
        }
        let mut payload = json!({
            "sender":self.user,"sender_device":self.device,"keys":{"ed25519":self.ed25519()},
            "recipient":peer.user_id(),"recipient_keys":{"ed25519":peer.ed25519()},
            "type":kind,"content":body,
        });
        let encoded = serde_json::to_vec(&payload);
        clear(&mut payload);
        let bytes = Zeroizing::new(encoded.map_err(|_| Error::Message)?);
        if bytes.len() > 16384 {
            return Err(Error::Limit);
        }
        let (_, session) = self
            .sessions
            .iter_mut()
            .find(|(k, _)| k == peer.curve25519())
            .ok_or(Error::Message)?;
        let message = session
            .encrypt(bytes.as_slice())
            .map_err(|_| Error::Message)?;
        Ok(
            json!({"algorithm":OLM,"sender_key":self.curve25519(),"ciphertext":{peer.curve25519():message}}),
        )
    }

    /// Accept only the pinned sender's Olm event for this local device. Stage
    /// mutations until the inner sender and recipient bindings also pass.
    pub fn decrypt(&mut self, user: &str, doc: &Value) -> Result<VerifiedMessage> {
        if doc["algorithm"] != OLM {
            return Err(Error::Message);
        }
        let peer = self
            .trusted
            .iter()
            .find(|p| p.user == user && doc["sender_key"] == p.curve)
            .cloned()
            .ok_or(Error::Trust)?;
        let raw = &doc["ciphertext"][self.curve25519()];
        if !raw["body"].as_str().is_some_and(|b| b.len() <= 32768) {
            return Err(Error::Message);
        }
        let message: OlmMessage =
            serde_json::from_value(raw.clone()).map_err(|_| Error::Message)?;
        let old = self.sessions.iter().find(|(k, _)| k == &peer.curve);
        let mut staged = None;
        let (session, plaintext) = match &message {
            OlmMessage::PreKey(pre)
                if old.is_none_or(|(_, s)| s.session_id() != pre.session_id()) =>
            {
                let mut account = Account::from_pickle(self.account.pickle());
                let result = account
                    .create_inbound_session(
                        SessionConfig::version_1(),
                        keys::curve(&peer.curve)?,
                        pre,
                    )
                    .map_err(|_| Error::Message)?;
                staged = Some(account);
                (result.session, result.plaintext)
            }
            _ => {
                let mut session = Session::from_pickle(old.ok_or(Error::Message)?.1.pickle());
                let plain = session.decrypt(&message).map_err(|_| Error::Message)?;
                (session, plain)
            }
        };
        let plaintext = Zeroizing::new(plaintext);
        let mut inner: Value = serde_json::from_slice(&plaintext).map_err(|_| Error::Message)?;
        let kind = inner["type"].as_str().unwrap_or_default();
        if inner["sender"] != peer.user
            || inner["keys"]["ed25519"] != peer.ed
            || inner
                .get("sender_device")
                .is_some_and(|d| d != &peer.device)
            || inner["recipient"] != self.user
            || inner["recipient_keys"]["ed25519"] != self.ed25519()
            || kind.is_empty()
            || kind.len() > 255
            || !inner["content"].is_object()
        {
            clear(&mut inner);
            return Err(Error::Message);
        }
        let kind = kind.into();
        let content = inner["content"].take();
        clear(&mut inner);
        if let Some(account) = staged {
            self.account = account;
        }
        self.save_session(&peer, session);
        Ok(VerifiedMessage {
            sender: peer,
            recipient: self.curve25519(),
            kind,
            content,
        })
    }
}
