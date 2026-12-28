//! Matrix device self-signatures and signed one-time keys.
use super::*;
use vodozemac::{Curve25519PublicKey, Ed25519PublicKey, Ed25519Signature};

fn key(algorithm: &str, device: &str) -> String {
    format!("{algorithm}:{device}")
}

fn canonical(value: &Value) -> Result<Vec<u8>> {
    fn valid(value: &Value, depth: u8) -> bool {
        if depth == 0 {
            return false;
        }
        match value {
            Value::Number(n) => n.as_i64().is_some_and(|v| v.unsigned_abs() < 1 << 53),
            Value::Array(a) => a.iter().all(|item| valid(item, depth - 1)),
            Value::Object(o) => o.values().all(|item| valid(item, depth - 1)),
            _ => true,
        }
    }
    if !value.is_object() || !valid(value, 16) {
        return Err(Error::Signature);
    }
    // serde_json's alloc-only Map orders keys lexicographically. Signing
    // excludes both unsigned server metadata and the signature collection.
    let mut content = value.clone();
    let object = content.as_object_mut().ok_or(Error::Signature)?;
    object.remove("unsigned");
    object.remove("signatures");
    let bytes = serde_json::to_vec(&content).map_err(|_| Error::Signature)?;
    if bytes.len() > 16384 {
        return Err(Error::Limit);
    }
    Ok(bytes)
}

fn verify(doc: &Value, user: &str, key_id: &str, public: &Ed25519PublicKey) -> Result<()> {
    let raw = doc["signatures"][user][key_id]
        .as_str()
        .ok_or(Error::Signature)?;
    let signature = Ed25519Signature::from_base64(raw).map_err(|_| Error::Signature)?;
    public
        .verify(&canonical(doc)?, &signature)
        .map_err(|_| Error::Signature)
}

pub(super) fn curve(key: &str) -> Result<Curve25519PublicKey> {
    let public = Curve25519PublicKey::from_base64(key).map_err(|_| Error::Identity)?;
    if public.to_base64() != key {
        return Err(Error::Identity);
    }
    Ok(public)
}

/// A correctly self-signed device. A separate local trust decision is required.
pub struct VerifiedDevice(pub(super) Identity);

impl VerifiedDevice {
    pub fn parse(user: &str, device: &str, doc: &Value) -> Result<Self> {
        validate(user, device)?;
        if doc["device_id"] != device
            || doc["user_id"] != user
            || !doc["algorithms"]
                .as_array()
                .is_some_and(|a| a.iter().any(|s| s == OLM))
        {
            return Err(Error::Identity);
        }
        let id = key("ed25519", device);
        let ed = doc["keys"][&id].as_str().ok_or(Error::Identity)?;
        let signer = Ed25519PublicKey::from_base64(ed).map_err(|_| Error::Identity)?;
        if signer.to_base64() != ed {
            return Err(Error::Identity);
        }
        verify(doc, user, &id, &signer)?;
        let point = doc["keys"][key("curve25519", device)]
            .as_str()
            .ok_or(Error::Identity)?;
        curve(point)?;
        Ok(Self(Identity {
            user: user.into(),
            device: device.into(),
            ed: ed.into(),
            curve: point.into(),
        }))
    }

    pub fn user_id(&self) -> &str {
        &self.0.user
    }
    pub fn device_id(&self) -> &str {
        &self.0.device
    }
    pub fn ed25519(&self) -> &str {
        &self.0.ed
    }
    pub fn curve25519(&self) -> &str {
        &self.0.curve
    }

    pub(super) fn one_time_key(&self, claim: &Value) -> Result<Curve25519PublicKey> {
        let signer = Ed25519PublicKey::from_base64(self.ed25519()).map_err(|_| Error::Identity)?;
        verify(
            claim,
            self.user_id(),
            &key("ed25519", self.device_id()),
            &signer,
        )?;
        curve(claim["key"].as_str().ok_or(Error::Identity)?)
    }
}

impl Device {
    fn sign(&self, mut doc: Value) -> Result<Value> {
        let signature = self.account.sign(canonical(&doc)?);
        doc["signatures"] =
            json!({&self.user: {key("ed25519",&self.device):signature.to_base64()}});
        Ok(doc)
    }

    /// Prepare a retryable /keys/upload. Persist before sending. Pending
    /// one-time keys retain their IDs across a lost or unconfirmed response.
    pub fn prepare_upload(&mut self, server_count: usize) -> Result<Value> {
        let maximum = self.account.max_number_of_one_time_keys();
        let pending = self.account.one_time_keys().len();
        let add = maximum.saturating_sub(server_count).saturating_sub(pending);
        if self.account.stored_one_time_key_count() + add > 256 {
            return Err(Error::Limit);
        }
        self.account.generate_one_time_keys(add);
        let mut keys = json!({});
        for (id, public) in self.account.one_time_keys() {
            keys[key("signed_curve25519", &id.to_base64())] =
                self.sign(json!({"key":public.to_base64()}))?;
        }
        let identity=self.sign(json!({
            "user_id":self.user,"device_id":self.device, "algorithms":[OLM,MEGOLM],
            "keys":{key("ed25519",&self.device):self.ed25519(),key("curve25519",&self.device):self.curve25519()}
        }))?;
        Ok(json!({"device_keys":identity,"one_time_keys":keys}))
    }

    pub fn mark_uploaded(&mut self) {
        self.account.mark_keys_as_published();
    }
}
