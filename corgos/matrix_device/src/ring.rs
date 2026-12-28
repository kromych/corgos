//! A dedicated call device receives only authenticated call notifications and
//! declines. The timeline reducer must still check the referenced membership,
//! event age, intended recipient and the active call before presenting a ring.
use super::*;
use vodozemac::megolm::{
    GroupSession, InboundGroupSession, MegolmMessage, SessionConfig, SessionKey,
};
use zeroize::Zeroizing;

const NOTICE: &str = "org.matrix.msc4075.rtc.notification";
const DECLINE: &str = "org.matrix.msc4310.rtc.decline";
pub(super) const MAX_SESSIONS: usize = 16;

pub(super) struct Incoming {
    pub room: String,
    pub curve: String,
    pub session: InboundGroupSession,
}

pub struct VerifiedRoomEvent {
    sender: Identity,
    id: String,
    kind: String,
    content: Value,
}

impl VerifiedRoomEvent {
    pub fn user_id(&self) -> &str {
        &self.sender.user
    }
    pub fn device_id(&self) -> &str {
        &self.sender.device
    }
    pub fn event_id(&self) -> &str {
        &self.id
    }
    pub fn event_type(&self) -> &str {
        &self.kind
    }
    pub fn content(&self) -> &Value {
        &self.content
    }
}

impl Drop for VerifiedRoomEvent {
    fn drop(&mut self) {
        message::clear(&mut self.content);
    }
}

pub(super) fn room_id(room: &str) -> bool {
    room.starts_with('!')
        && (2..=255).contains(&room.len())
        && room.bytes().all(|b| b.is_ascii_graphic())
}

fn event_id(value: &Value) -> Result<&str> {
    value
        .as_str()
        .filter(|s| {
            s.starts_with('$')
                && (2..=255).contains(&s.len())
                && s.bytes().all(|b| b.is_ascii_graphic())
        })
        .ok_or(Error::Message)
}

fn relation<'a>(kind: &str, content: &'a Value) -> Result<&'a Value> {
    if !matches!(kind, NOTICE | DECLINE) {
        return Err(Error::Unsupported);
    }
    if kind == NOTICE {
        let slot = &content["slot_id"];
        let valid = matches!(
            content["notification_type"].as_str(),
            Some("ring" | "notification")
        ) && matches!(slot.as_str(), Some("m.call#ROOM" | "m.call#room"))
            && content.get("msc4354_sticky_key").is_none_or(|k| k == slot)
            && content.get("m.call.intent").is_none_or(|v| v == "video")
            && content.get("encryption").is_none()
            && content["lifetime"]
                .as_u64()
                .is_some_and(|n| (1..=120_000).contains(&n))
            && content["sender_ts"]
                .as_u64()
                .is_some_and(|n| n > 0 && n < 1 << 53);
        if !valid {
            return Err(Error::Message);
        }
    }
    // Element exposes this relation on the wire. Do not copy any private
    // extension fields out of the encrypted content.
    let rel = &content["m.relates_to"];
    if rel["rel_type"] != "m.reference" || rel.as_object().is_none_or(|o| o.len() != 2) {
        return Err(Error::Message);
    }
    event_id(&rel["event_id"])?;
    Ok(rel)
}

impl Device {
    /// Select a unique pin, then compare it to a fresh /keys/query before use.
    pub fn only_trusted(&self, user: &str) -> Result<VerifiedDevice> {
        let mut matching = self.trusted.iter().filter(|p| p.user == user);
        let peer = matching.next().ok_or(Error::Trust)?;
        if matching.next().is_some() {
            return Err(Error::Trust);
        }
        Ok(VerifiedDevice(peer.clone()))
    }

    /// Encrypt one call signal for a pinned device on an established Olm
    /// session. Save before sending the first result to-device. Send the
    /// second as m.room.encrypted only after key delivery is acknowledged.
    /// No outbound room session is retained or reused.
    pub fn prepare_ring(
        &mut self,
        peer: &VerifiedDevice,
        room: &str,
        kind: &str,
        content: &Value,
    ) -> Result<(Value, Value)> {
        if !self.is_trusted(peer) {
            return Err(Error::Trust);
        }
        if !room_id(room) || !self.has_session(peer) {
            return Err(Error::Message);
        }
        let reference = relation(kind, content)?;
        let plain = Zeroizing::new(
            serde_json::to_vec(&json!({"room_id":room,"type":kind,"content":content}))
                .map_err(|_| Error::Message)?,
        );
        if plain.len() > 16384 {
            return Err(Error::Limit);
        }
        let mut session = GroupSession::new(SessionConfig::version_1());
        let mut key = json!({"algorithm":MEGOLM,"room_id":room,"session_id":session.session_id()});
        key["session_key"] = Value::String(session.session_key().to_base64());
        let delivery = self.encrypt(peer, "m.room_key", &key);
        message::clear(&mut key);
        let delivery = delivery?;
        let ciphertext = session.encrypt(plain.as_slice()).to_base64();
        let event = json!({"algorithm":MEGOLM,"sender_key":self.curve25519(),"device_id":self.device,
            "session_id":session.session_id(),"ciphertext":ciphertext,"m.relates_to":reference});
        Ok((delivery, event))
    }

    /// A room key must come directly from the currently pinned device,
    /// authenticated on this device's Olm channel. Never import forwarded keys.
    pub fn import_room_key(&mut self, message: &VerifiedMessage, room: &str) -> Result<()> {
        if !message.bound_to(self) {
            return Err(Error::Trust);
        }
        let doc = message.content();
        if message.event_type() != "m.room_key" || doc["algorithm"] != MEGOLM {
            return Err(Error::Unsupported);
        }
        if !room_id(room)
            || doc["room_id"] != room
            || doc.get("forwarding_curve25519_key_chain").is_some()
            || doc
                .get("sender_key")
                .is_some_and(|s| s != message.curve25519())
        {
            return Err(Error::Message);
        }
        let raw = doc["session_key"]
            .as_str()
            .filter(|s| s.len() <= 512)
            .ok_or(Error::Message)?;
        let key = SessionKey::from_base64(raw).map_err(|_| Error::Message)?;
        let session = InboundGroupSession::new(&key, SessionConfig::version_1());
        let id = session.session_id();
        if doc["session_id"] != id {
            return Err(Error::Message);
        }
        if let Some(old) = self.rooms.iter().find(|s| s.session.session_id() == id) {
            // A repeated delivery must never rewind an advanced ratchet.
            if old.room != room || old.curve != message.curve25519() {
                return Err(Error::Trust);
            }
            return Ok(());
        }
        if self.rooms.len() >= MAX_SESSIONS {
            self.rooms.remove(0);
        }
        self.rooms.push(Incoming {
            room: room.into(),
            curve: message.curve25519().into(),
            session,
        });
        Ok(())
    }

    /// Process the timeline oldest first. Commit the device with next_batch
    /// before acting on a returned notice. The event ID comes from the server.
    /// The reference must also be authenticated inside the encrypted payload.
    pub fn decrypt_ring(
        &mut self,
        peer: &VerifiedDevice,
        room: &str,
        event: &Value,
    ) -> Result<VerifiedRoomEvent> {
        if !self.is_trusted(peer) || event["sender"] != peer.user_id() {
            return Err(Error::Trust);
        }
        let wire = &event["content"];
        if event["type"] != "m.room.encrypted" || wire["algorithm"] != MEGOLM {
            return Err(Error::Unsupported);
        }
        if !room_id(room)
            || event.get("room_id").is_some_and(|id| id != room)
            || event.get("state_key").is_some()
            || event["unsigned"].get("redacted_because").is_some()
            || wire["sender_key"] != peer.curve25519()
            || wire["device_id"] != peer.device_id()
        {
            return Err(Error::Message);
        }
        let id = event_id(&event["event_id"])?;
        let sid = wire["session_id"]
            .as_str()
            .filter(|s| s.len() == 43)
            .ok_or(Error::Message)?;
        let raw = wire["ciphertext"]
            .as_str()
            .filter(|s| !s.is_empty() && s.len() <= 32768)
            .ok_or(Error::Message)?;
        let entry = self
            .rooms
            .iter_mut()
            .find(|s| s.session.session_id() == sid)
            .ok_or(Error::MissingSession)?;
        if entry.room != room || entry.curve != peer.curve25519() {
            return Err(Error::Trust);
        }
        let msg = MegolmMessage::from_base64(raw).map_err(|_| Error::Message)?;
        if msg.message_index() < entry.session.first_known_index() {
            return Err(Error::Replay);
        }
        let decrypted = entry.session.decrypt(&msg).map_err(|_| Error::Message)?;
        let bytes = Zeroizing::new(decrypted.plaintext);
        let mut inner: Value = serde_json::from_slice(&bytes).map_err(|_| Error::Message)?;
        let result = (|| {
            if inner["room_id"] != room
                || inner.get("sender").is_some_and(|s| s != peer.user_id())
                || inner
                    .get("sender_device")
                    .is_some_and(|d| d != peer.device_id())
                || inner.get("state_key").is_some()
            {
                return Err(Error::Message);
            }
            let kind = inner["type"].as_str().ok_or(Error::Message)?;
            if &wire["m.relates_to"] != relation(kind, &inner["content"])? {
                return Err(Error::Message);
            }
            let next = decrypted.message_index.checked_add(1).ok_or(Error::Limit)?;
            if !entry.session.advance_to(next) {
                return Err(Error::Replay);
            }
            Ok(VerifiedRoomEvent {
                sender: peer.0.clone(),
                id: id.into(),
                kind: kind.into(),
                content: inner["content"].take(),
            })
        })();
        message::clear(&mut inner);
        result
    }
}
