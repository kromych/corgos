//! `no_std + alloc` `rustls 0.23` TLS 1.3 `CryptoProvider` built on RustCrypto
//! (`sha2 0.11`, `hmac 0.13`, `chacha20 0.10`, `p256 0.14`, `p384`, `rsa`, `rustls-webpki`, `webpki-roots`).
//!
//! Provides TLS 1.3 `TLS_CHACHA20_POLY1305_SHA256`, `secp256r1` (P-256) key exchange, ECDSA P-256
//! signing, and certificate verification for ECDSA (P-256/P-384) and RSA (`PKCS#1 v1.5` and `PSS`).
//!
//! Limitations:
//! - The ChaCha20 CSPRNG starts from a compile-time seed; callers must invoke [`mix_entropy`]
//!   with hardware/platform entropy before opening TLS or SSH connections.
//! - AES-GCM cipher suites and X25519 key exchange are not enabled.

use crate::poly1305;
use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use chacha20::cipher::{KeyIvInit, StreamCipher};
use chacha20::ChaCha20;
use hmac::{Hmac, KeyInit as HmacKeyInit, Mac};
use p256::ecdh::diffie_hellman;
use p256::elliptic_curve::ff::{Field, PrimeField};
use p256::elliptic_curve::ops::Reduce;
use p256::elliptic_curve::point::AffineCoordinates;
use p256::elliptic_curve::sec1::ToSec1Point;
use p256::{AffinePoint, NonZeroScalar, ProjectivePoint, PublicKey, Scalar, SecretKey, U256};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::WebPkiServerVerifier;
use rustls::crypto::cipher::{
    make_tls13_aad, AeadKey, InboundOpaqueMessage, InboundPlainMessage, Iv, MessageDecrypter,
    MessageEncrypter, Nonce, OutboundOpaqueMessage, OutboundPlainMessage, PrefixedPayload,
    Tls13AeadAlgorithm, UnsupportedOperationError,
};
use rustls::crypto::hash::{Context as HashCtx, Hash, HashAlgorithm, Output as HashOutput};
use rustls::crypto::hmac::{Hmac as RustlsHmac, Key as RustlsHmacKey, Tag as RustlsHmacTag};
use rustls::crypto::tls13::HkdfUsingHmac;
use rustls::crypto::{
    verify_tls12_signature, verify_tls13_signature, ActiveKeyExchange, CryptoProvider,
    GetRandomFailed, KeyProvider, SecureRandom, SharedSecret, SupportedKxGroup,
    WebPkiSupportedAlgorithms,
};
use rustls::pki_types::{
    AlgorithmIdentifier, CertificateDer, InvalidSignature, PrivateKeyDer, ServerName,
    SignatureVerificationAlgorithm, UnixTime,
};
use rustls::sign::{Signer, SigningKey};
use rustls::time_provider::TimeProvider;
use rustls::{
    CipherSuite, CipherSuiteCommon, ClientConfig, ConnectionTrafficSecrets, ContentType,
    DigitallySignedStruct, Error, NamedGroup, ProtocolVersion, SignatureAlgorithm,
    SignatureScheme, SupportedCipherSuite, Tls13CipherSuite,
};
use rsa::pkcs1::DecodeRsaPublicKey;
use rsa::PublicKey as RsaPublicKey;
use sha2::{Digest, Sha256, Sha384, Sha512};
use spin::Mutex;

// --- 1. CSPRNG (ChaCha20 generator seeded from hardware cycle counter / external entropy) ---

struct DrbgState {
    key: [u8; 32],
    counter: u64,
}

static DRBG: Mutex<DrbgState> = Mutex::new(DrbgState {
    key: [
        0xC0, 0x76, 0x05, 0x5E, 0xED, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA,
        0xBB, 0x13, 0x37, 0xCA, 0xFE, 0xBA, 0xBE, 0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x23, 0x45, 0x67,
        0x89, 0xAB,
    ],
    counter: 1,
});

/// Mix additional hardware/platform entropy into the TLS CSPRNG.
pub fn mix_entropy(seed: &[u8]) {
    let mut g = DRBG.lock();
    let mut h = Sha256::new();
    h.update(g.key);
    h.update(g.counter.to_le_bytes());
    h.update(seed);
    let out = h.finalize();
    g.key.copy_from_slice(&out);
    g.counter = g.counter.wrapping_add(1);
}

/// Fill `buf` with pseudorandom bytes from the ChaCha20 CSPRNG.
pub fn fill_random(buf: &mut [u8]) {
    fill_random_bytes(buf);
}

#[derive(Debug)]
struct CorgosRandom;

fn fill_random_bytes(buf: &mut [u8]) {
    let mut g = DRBG.lock();
    let mut nonce = [0u8; 12];
    nonce[0..8].copy_from_slice(&g.counter.to_le_bytes());
    g.counter = g.counter.wrapping_add(1);
    let mut c = ChaCha20::new((&g.key).into(), (&nonce).into());
    buf.fill(0);
    c.apply_keystream(buf);
    // Rekey forward for backtracking resistance.
    let mut next_key = [0u8; 32];
    c.apply_keystream(&mut next_key);
    g.key = next_key;
}

impl SecureRandom for CorgosRandom {
    fn fill(&self, buf: &mut [u8]) -> Result<(), GetRandomFailed> {
        fill_random_bytes(buf);
        Ok(())
    }
}

static CORGOS_RANDOM: CorgosRandom = CorgosRandom;

// --- 2. SHA-256 Hash & HMAC-SHA256 ---

struct Sha256Provider;
struct Sha256Ctx(Sha256);

impl Hash for Sha256Provider {
    fn start(&self) -> Box<dyn HashCtx> {
        Box::new(Sha256Ctx(Sha256::new()))
    }
    fn hash(&self, data: &[u8]) -> HashOutput {
        HashOutput::new(&Sha256::digest(data))
    }
    fn output_len(&self) -> usize {
        32
    }
    fn algorithm(&self) -> HashAlgorithm {
        HashAlgorithm::SHA256
    }
}

impl HashCtx for Sha256Ctx {
    fn fork_finish(&self) -> HashOutput {
        HashOutput::new(&self.0.clone().finalize())
    }
    fn fork(&self) -> Box<dyn HashCtx> {
        Box::new(Sha256Ctx(self.0.clone()))
    }
    fn finish(self: Box<Self>) -> HashOutput {
        HashOutput::new(&self.0.finalize())
    }
    fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }
}

struct HmacSha256Provider;
struct HmacSha256Key(Vec<u8>);

impl RustlsHmac for HmacSha256Provider {
    fn with_key(&self, key: &[u8]) -> Box<dyn RustlsHmacKey> {
        Box::new(HmacSha256Key(key.to_vec()))
    }
    fn hash_output_len(&self) -> usize {
        32
    }
}

impl RustlsHmacKey for HmacSha256Key {
    fn sign_concat(&self, first: &[u8], middle: &[&[u8]], last: &[u8]) -> RustlsHmacTag {
        let mut mac = <Hmac<Sha256> as HmacKeyInit>::new_from_slice(&self.0).expect("hmac key");
        mac.update(first);
        for m in middle {
            mac.update(m);
        }
        mac.update(last);
        RustlsHmacTag::new(&mac.finalize().into_bytes())
    }
    fn tag_len(&self) -> usize {
        32
    }
}

static SHA256: Sha256Provider = Sha256Provider;
static HMAC_SHA256: HmacSha256Provider = HmacSha256Provider;
static HKDF_SHA256: HkdfUsingHmac<'static> = HkdfUsingHmac(&HMAC_SHA256);

// --- 3. TLS 1.3 ChaCha20-Poly1305 AEAD ---

struct ChaChaAead;
struct ChaChaEncrypter {
    key: [u8; 32],
    iv: Iv,
}
struct ChaChaDecrypter {
    key: [u8; 32],
    iv: Iv,
}

impl Tls13AeadAlgorithm for ChaChaAead {
    fn encrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageEncrypter> {
        let mut k = [0u8; 32];
        k.copy_from_slice(key.as_ref());
        Box::new(ChaChaEncrypter { key: k, iv })
    }
    fn decrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageDecrypter> {
        let mut k = [0u8; 32];
        k.copy_from_slice(key.as_ref());
        Box::new(ChaChaDecrypter { key: k, iv })
    }
    fn key_len(&self) -> usize {
        32
    }
    fn extract_keys(
        &self,
        key: AeadKey,
        iv: Iv,
    ) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
        Ok(ConnectionTrafficSecrets::Chacha20Poly1305 { key, iv })
    }
}

impl MessageEncrypter for ChaChaEncrypter {
    fn encrypt(
        &mut self,
        msg: OutboundPlainMessage<'_>,
        seq: u64,
    ) -> Result<OutboundOpaqueMessage, Error> {
        let total_len = self.encrypted_payload_len(msg.payload.len());
        let mut payload = PrefixedPayload::with_capacity(total_len);
        payload.extend_from_chunks(&msg.payload);
        payload.extend_from_slice(&msg.typ.to_array());

        let nonce = Nonce::new(&self.iv, seq).0;
        let aad = make_tls13_aad(total_len);
        let tag = poly1305::seal_in_place(&self.key, &nonce, &aad, payload.as_mut());
        payload.extend_from_slice(&tag);

        Ok(OutboundOpaqueMessage::new(
            ContentType::ApplicationData,
            ProtocolVersion::TLSv1_2,
            payload,
        ))
    }

    fn encrypted_payload_len(&self, payload_len: usize) -> usize {
        payload_len + 1 + 16
    }
}

impl MessageDecrypter for ChaChaDecrypter {
    fn decrypt<'a>(
        &mut self,
        mut msg: InboundOpaqueMessage<'a>,
        seq: u64,
    ) -> Result<InboundPlainMessage<'a>, Error> {
        if msg.payload.len() < 17 {
            return Err(Error::DecryptError);
        }
        let total_len = msg.payload.len();
        let data_len = total_len - 16;
        let mut tag = [0u8; 16];
        tag.copy_from_slice(&msg.payload[data_len..total_len]);

        let nonce = Nonce::new(&self.iv, seq).0;
        let aad = make_tls13_aad(total_len);
        if !poly1305::open_in_place(&self.key, &nonce, &aad, &mut msg.payload[..data_len], &tag) {
            return Err(Error::DecryptError);
        }
        msg.payload.truncate(data_len);
        msg.into_tls13_unpadded_message()
    }
}

static CHACHA_AEAD: ChaChaAead = ChaChaAead;

pub static TLS13_CHACHA20_POLY1305_SHA256: SupportedCipherSuite =
    SupportedCipherSuite::Tls13(&Tls13CipherSuite {
        common: CipherSuiteCommon {
            suite: CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
            hash_provider: &SHA256,
            confidentiality_limit: u64::MAX,
        },
        hkdf_provider: &HKDF_SHA256,
        aead_alg: &CHACHA_AEAD,
        quic: None,
    });

// --- 4. `secp256r1` (P-256) Ephemeral ECDH Key Exchange ---

#[derive(Debug)]
struct Secp256r1Kx;

struct ActiveP256Kx {
    secret: SecretKey,
    pub_bytes: Vec<u8>,
}

impl SupportedKxGroup for Secp256r1Kx {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let mut raw = [0u8; 32];
        for _ in 0..16 {
            fill_random_bytes(&mut raw);
            if let Ok(secret) = SecretKey::from_bytes((&raw).into()) {
                let pub_pt = secret.public_key().to_sec1_point(false);
                return Ok(Box::new(ActiveP256Kx {
                    secret,
                    pub_bytes: pub_pt.as_bytes().to_vec(),
                }));
            }
        }
        Err(Error::General(alloc::string::String::from("P-256 keygen failed")))
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::secp256r1
    }
}

impl ActiveKeyExchange for ActiveP256Kx {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, Error> {
        let peer = PublicKey::from_sec1_bytes(peer_pub_key)
            .map_err(|_| Error::PeerMisbehaved(rustls::PeerMisbehaved::InvalidKeyShare))?;
        let shared = diffie_hellman(self.secret.to_nonzero_scalar(), peer.as_affine());
        Ok(SharedSecret::from(shared.raw_secret_bytes().as_slice()))
    }

    fn pub_key(&self) -> &[u8] {
        &self.pub_bytes
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::secp256r1
    }
}

static SECP256R1: Secp256r1Kx = Secp256r1Kx;

// --- 5. FIPS 186-4 ECDSA P-256 SHA-256 Sign & Verify built on `p256` group arithmetic ---

fn encode_der_uint(be32: &[u8; 32], out: &mut Vec<u8>) {
    let mut start = 0;
    while start < 31 && be32[start] == 0 {
        start += 1;
    }
    let slice = &be32[start..];
    let need_pad = (slice[0] & 0x80) != 0;
    out.push(0x02);
    out.push((slice.len() + if need_pad { 1 } else { 0 }) as u8);
    if need_pad {
        out.push(0x00);
    }
    out.extend_from_slice(slice);
}

fn encode_der_ecdsa_sig(r: &Scalar, s: &Scalar) -> Vec<u8> {
    let mut inner = Vec::with_capacity(70);
    let rb: [u8; 32] = r.to_bytes().into();
    let sb: [u8; 32] = s.to_bytes().into();
    encode_der_uint(&rb, &mut inner);
    encode_der_uint(&sb, &mut inner);
    let mut der = Vec::with_capacity(2 + inner.len());
    der.push(0x30);
    der.push(inner.len() as u8);
    der.extend_from_slice(&inner);
    der
}

fn decode_der_uint(data: &[u8]) -> Option<([u8; 32], &[u8])> {
    if data.len() < 3 || data[0] != 0x02 {
        return None;
    }
    let len = data[1] as usize;
    if len == 0 || data.len() < 2 + len {
        return None;
    }
    let mut slice = &data[2..2 + len];
    if slice[0] == 0x00 && slice.len() > 1 {
        slice = &slice[1..];
    }
    if slice.len() > 32 {
        return None;
    }
    let mut out = [0u8; 32];
    out[32 - slice.len()..].copy_from_slice(slice);
    Some((out, &data[2 + len..]))
}

fn decode_der_ecdsa_sig(der: &[u8]) -> Option<(Scalar, Scalar)> {
    if der.len() < 6 || der[0] != 0x30 {
        return None;
    }
    let seq_len = der[1] as usize;
    if der.len() != 2 + seq_len {
        return None;
    }
    let (rb, rest) = decode_der_uint(&der[2..])?;
    let (sb, tail) = decode_der_uint(rest)?;
    if !tail.is_empty() {
        return None;
    }
    let r = Scalar::from_repr(rb.into()).into_option()?;
    let s = Scalar::from_repr(sb.into()).into_option()?;
    if bool::from(r.is_zero()) || bool::from(s.is_zero()) {
        return None;
    }
    Some((r, s))
}

/// Verify a DER-encoded ECDSA P-256 SHA-256 signature against an uncompressed SEC1 public key.
pub fn verify_ecdsa_p256_sha256(pub_sec1: &[u8], message: &[u8], der_sig: &[u8]) -> bool {
    let Ok(pk) = PublicKey::from_sec1_bytes(pub_sec1) else {
        return false;
    };
    let Some((r, s)) = decode_der_ecdsa_sig(der_sig) else {
        return false;
    };
    let Some(s_inv) = s.invert().into_option() else {
        return false;
    };
    let hash = Sha256::digest(message);
    let z = <Scalar as Reduce<U256>>::reduce(&U256::from_be_slice(&hash));
    let u1 = z * s_inv;
    let u2 = r * s_inv;
    let q = ProjectivePoint::from(pk.as_affine());
    let pt = ProjectivePoint::GENERATOR * u1 + q * u2;
    let aff = AffinePoint::from(pt);
    let x = aff.x();
    let rx = <Scalar as Reduce<U256>>::reduce(&U256::from_be_slice(&x));
    rx == r
}

#[derive(Debug)]
struct EcdsaP256Sha256Verify;

impl SignatureVerificationAlgorithm for EcdsaP256Sha256Verify {
    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        rustls::pki_types::alg_id::ECDSA_P256
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        rustls::pki_types::alg_id::ECDSA_SHA256
    }

    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        if verify_ecdsa_p256_sha256(public_key, message, signature) {
            Ok(())
        } else {
            Err(InvalidSignature)
        }
    }
}

static ECDSA_P256_SHA256: EcdsaP256Sha256Verify = EcdsaP256Sha256Verify;

// --- 5b. ECDSA P-384 (SHA-384 / SHA-256) & RSA (`PKCS#1 v1.5` + `PSS` SHA-256/384/512) Verify ---

fn decode_der_uint_48(data: &[u8]) -> Option<([u8; 48], &[u8])> {
    if data.len() < 3 || data[0] != 0x02 {
        return None;
    }
    let len = data[1] as usize;
    if len == 0 || data.len() < 2 + len {
        return None;
    }
    let mut slice = &data[2..2 + len];
    if slice[0] == 0x00 && slice.len() > 1 {
        slice = &slice[1..];
    }
    if slice.len() > 48 {
        return None;
    }
    let mut out = [0u8; 48];
    out[48 - slice.len()..].copy_from_slice(slice);
    Some((out, &data[2 + len..]))
}

fn decode_der_ecdsa_p384_sig(der: &[u8]) -> Option<(p384::Scalar, p384::Scalar)> {
    if der.len() < 6 || der[0] != 0x30 {
        return None;
    }
    // DER sequence length can be 1-byte (< 128) or 2-byte (`0x81, len`) for 96+ byte P-384 sigs.
    let (seq_len, body_off) = if (der[1] & 0x80) == 0 {
        (der[1] as usize, 2usize)
    } else if der[1] == 0x81 && der.len() >= 3 {
        (der[2] as usize, 3usize)
    } else {
        return None;
    };
    if der.len() != body_off + seq_len {
        return None;
    }
    let (rb, rest) = decode_der_uint_48(&der[body_off..])?;
    let (sb, tail) = decode_der_uint_48(rest)?;
    if !tail.is_empty() {
        return None;
    }
    let r = p384::Scalar::from_repr(rb.into()).into_option()?;
    let s = p384::Scalar::from_repr(sb.into()).into_option()?;
    if bool::from(r.is_zero()) || bool::from(s.is_zero()) {
        return None;
    }
    Some((r, s))
}

fn verify_ecdsa_p384(pub_sec1: &[u8], hash_be48: &[u8; 48], der_sig: &[u8]) -> bool {
    let Ok(pk) = p384::PublicKey::from_sec1_bytes(pub_sec1) else {
        return false;
    };
    let Some((r, s)) = decode_der_ecdsa_p384_sig(der_sig) else {
        return false;
    };
    let Some(s_inv) = s.invert().into_option() else {
        return false;
    };
    let z = <p384::Scalar as Reduce<p384::U384>>::reduce(&p384::U384::from_be_slice(hash_be48));
    let u1 = z * s_inv;
    let u2 = r * s_inv;
    let q = p384::ProjectivePoint::from(pk.as_affine());
    let pt = p384::ProjectivePoint::GENERATOR * u1 + q * u2;
    let aff = p384::AffinePoint::from(pt);
    let x = aff.x();
    let rx = <p384::Scalar as Reduce<p384::U384>>::reduce(&p384::U384::from_be_slice(&x));
    rx == r
}

#[derive(Debug)]
struct EcdsaP384Sha384Verify;
impl SignatureVerificationAlgorithm for EcdsaP384Sha384Verify {
    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        rustls::pki_types::alg_id::ECDSA_P384
    }
    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        rustls::pki_types::alg_id::ECDSA_SHA384
    }
    fn verify_signature(&self, pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<(), InvalidSignature> {
        let h: [u8; 48] = Sha384::digest(msg).into();
        if verify_ecdsa_p384(pk, &h, sig) { Ok(()) } else { Err(InvalidSignature) }
    }
}

#[derive(Debug)]
struct EcdsaP384Sha256Verify;
impl SignatureVerificationAlgorithm for EcdsaP384Sha256Verify {
    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        rustls::pki_types::alg_id::ECDSA_P384
    }
    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        rustls::pki_types::alg_id::ECDSA_SHA256
    }
    fn verify_signature(&self, pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<(), InvalidSignature> {
        let mut h = [0u8; 48];
        h[16..].copy_from_slice(&Sha256::digest(msg));
        if verify_ecdsa_p384(pk, &h, sig) { Ok(()) } else { Err(InvalidSignature) }
    }
}

#[derive(Debug)]
struct EcdsaP256Sha384Verify;
impl SignatureVerificationAlgorithm for EcdsaP256Sha384Verify {
    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        rustls::pki_types::alg_id::ECDSA_P256
    }
    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        rustls::pki_types::alg_id::ECDSA_SHA384
    }
    fn verify_signature(&self, pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<(), InvalidSignature> {
        let Ok(key) = PublicKey::from_sec1_bytes(pk) else { return Err(InvalidSignature) };
        let Some((r, s)) = decode_der_ecdsa_sig(sig) else { return Err(InvalidSignature) };
        let Some(s_inv) = s.invert().into_option() else { return Err(InvalidSignature) };
        let h = Sha384::digest(msg);
        // FIPS 186-4 §6.4: leftmost 256 bits of SHA-384 digest when hash > curve order.
        let z = <Scalar as Reduce<U256>>::reduce(&U256::from_be_slice(&h[..32]));
        let u1 = z * s_inv;
        let u2 = r * s_inv;
        let q = ProjectivePoint::from(key.as_affine());
        let aff = AffinePoint::from(ProjectivePoint::GENERATOR * u1 + q * u2);
        let x = aff.x();
        let rx = <Scalar as Reduce<U256>>::reduce(&U256::from_be_slice(&x));
        if rx == r { Ok(()) } else { Err(InvalidSignature) }
    }
}

macro_rules! rsa_verifier {
    ($name:ident, $sig_alg:path, $method:ident, $hash:ty) => {
        #[derive(Debug)]
        struct $name;
        impl SignatureVerificationAlgorithm for $name {
            fn public_key_alg_id(&self) -> AlgorithmIdentifier {
                rustls::pki_types::alg_id::RSA_ENCRYPTION
            }
            fn signature_alg_id(&self) -> AlgorithmIdentifier {
                $sig_alg
            }
            fn verify_signature(
                &self,
                public_key: &[u8],
                message: &[u8],
                signature: &[u8],
            ) -> Result<(), InvalidSignature> {
                let pk = RsaPublicKey::from_pkcs1_der(public_key).map_err(|_| InvalidSignature)?;
                pk.$method::<$hash>(message, signature).map_err(|_| InvalidSignature)
            }
        }
    };
}

rsa_verifier!(RsaPkcs1Sha256Verify, rustls::pki_types::alg_id::RSA_PKCS1_SHA256, pkcs1v15_verify, Sha256);
rsa_verifier!(RsaPkcs1Sha384Verify, rustls::pki_types::alg_id::RSA_PKCS1_SHA384, pkcs1v15_verify, Sha384);
rsa_verifier!(RsaPkcs1Sha512Verify, rustls::pki_types::alg_id::RSA_PKCS1_SHA512, pkcs1v15_verify, Sha512);
rsa_verifier!(RsaPssSha256Verify, rustls::pki_types::alg_id::RSA_PSS_SHA256, pss_verify, Sha256);
rsa_verifier!(RsaPssSha384Verify, rustls::pki_types::alg_id::RSA_PSS_SHA384, pss_verify, Sha384);
rsa_verifier!(RsaPssSha512Verify, rustls::pki_types::alg_id::RSA_PSS_SHA512, pss_verify, Sha512);

static ECDSA_P384_SHA384: EcdsaP384Sha384Verify = EcdsaP384Sha384Verify;
static ECDSA_P384_SHA256: EcdsaP384Sha256Verify = EcdsaP384Sha256Verify;
static ECDSA_P256_SHA384: EcdsaP256Sha384Verify = EcdsaP256Sha384Verify;
static RSA_PKCS1_SHA256: RsaPkcs1Sha256Verify = RsaPkcs1Sha256Verify;
static RSA_PKCS1_SHA384: RsaPkcs1Sha384Verify = RsaPkcs1Sha384Verify;
static RSA_PKCS1_SHA512: RsaPkcs1Sha512Verify = RsaPkcs1Sha512Verify;
static RSA_PSS_SHA256: RsaPssSha256Verify = RsaPssSha256Verify;
static RSA_PSS_SHA384: RsaPssSha384Verify = RsaPssSha384Verify;
static RSA_PSS_SHA512: RsaPssSha512Verify = RsaPssSha512Verify;

#[derive(Debug, Clone)]
pub struct P256TlsSigningKey {
    secret: SecretKey,
}

impl P256TlsSigningKey {
    pub fn from_raw_bytes(bytes: &[u8; 32]) -> Result<Self, Error> {
        let secret = SecretKey::from_bytes(bytes.into())
            .map_err(|_| Error::General(alloc::string::String::from("Invalid P-256 signing key")))?;
        Ok(Self { secret })
    }

    pub fn verifying_key_sec1(&self) -> Vec<u8> {
        self.secret.public_key().to_sec1_point(false).as_bytes().to_vec()
    }

    pub fn sign_sha256_rs(&self, message: &[u8]) -> Result<([u8; 32], [u8; 32]), Error> {
        let hash = Sha256::digest(message);
        let z = <Scalar as Reduce<U256>>::reduce(&U256::from_be_slice(&hash));
        let d = *self.secret.to_nonzero_scalar();
        for _ in 0..32 {
            let mut k_bytes = [0u8; 32];
            fill_random_bytes(&mut k_bytes);
            let Some(k_nz) = NonZeroScalar::from_repr(k_bytes.into()).into_option() else {
                continue;
            };
            let k = *k_nz;
            let pt = AffinePoint::from(ProjectivePoint::GENERATOR * k);
            let x = pt.x();
            let r = <Scalar as Reduce<U256>>::reduce(&U256::from_be_slice(&x));
            if bool::from(r.is_zero()) {
                continue;
            }
            let Some(k_inv) = k.invert().into_option() else {
                continue;
            };
            let s = k_inv * (z + r * d);
            if bool::from(s.is_zero()) {
                continue;
            }
            let mut r_be = [0u8; 32];
            let mut s_be = [0u8; 32];
            r_be.copy_from_slice(&r.to_bytes());
            s_be.copy_from_slice(&s.to_bytes());
            return Ok((r_be, s_be));
        }
        Err(Error::General(alloc::string::String::from("ECDSA sign retry exhausted")))
    }

    pub fn sign_sha256_der(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        let (r_be, s_be) = self.sign_sha256_rs(message)?;
        let r = <Scalar as Reduce<U256>>::reduce(&U256::from_be_slice(&r_be));
        let s = <Scalar as Reduce<U256>>::reduce(&U256::from_be_slice(&s_be));
        Ok(encode_der_ecdsa_sig(&r, &s))
    }
}

impl SigningKey for P256TlsSigningKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        if offered.contains(&SignatureScheme::ECDSA_NISTP256_SHA256) {
            Some(Box::new(P256TlsSigner(self.clone())))
        } else {
            None
        }
    }
    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::ECDSA
    }
}

#[derive(Debug)]
struct P256TlsSigner(P256TlsSigningKey);

impl Signer for P256TlsSigner {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        self.0.sign_sha256_der(message)
    }
    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::ECDSA_NISTP256_SHA256
    }
}

#[derive(Debug)]
struct CorgosKeyProvider;

impl KeyProvider for CorgosKeyProvider {
    fn load_private_key(
        &self,
        key_der: PrivateKeyDer<'static>,
    ) -> Result<Arc<dyn SigningKey>, Error> {
        let raw = key_der.secret_der();
        if raw.len() == 32 {
            let mut b = [0u8; 32];
            b.copy_from_slice(raw);
            return Ok(Arc::new(P256TlsSigningKey::from_raw_bytes(&b)?));
        }
        Err(Error::General(alloc::string::String::from(
            "Provide raw 32-byte P-256 scalar or P256TlsSigningKey",
        )))
    }
}

static CORGOS_KEY_PROVIDER: CorgosKeyProvider = CorgosKeyProvider;

static VERIFY_ALL: &[&dyn SignatureVerificationAlgorithm] = &[
    &ECDSA_P256_SHA256,
    &ECDSA_P256_SHA384,
    &ECDSA_P384_SHA384,
    &ECDSA_P384_SHA256,
    &RSA_PKCS1_SHA256,
    &RSA_PKCS1_SHA384,
    &RSA_PKCS1_SHA512,
    &RSA_PSS_SHA256,
    &RSA_PSS_SHA384,
    &RSA_PSS_SHA512,
];
static VERIFY_MAPPING: &[(SignatureScheme, &[&dyn SignatureVerificationAlgorithm])] = &[
    (SignatureScheme::ECDSA_NISTP256_SHA256, &[&ECDSA_P256_SHA256]),
    (SignatureScheme::ECDSA_NISTP384_SHA384, &[&ECDSA_P384_SHA384]),
    (SignatureScheme::RSA_PKCS1_SHA256, &[&RSA_PKCS1_SHA256]),
    (SignatureScheme::RSA_PKCS1_SHA384, &[&RSA_PKCS1_SHA384]),
    (SignatureScheme::RSA_PKCS1_SHA512, &[&RSA_PKCS1_SHA512]),
    (SignatureScheme::RSA_PSS_SHA256, &[&RSA_PSS_SHA256]),
    (SignatureScheme::RSA_PSS_SHA384, &[&RSA_PSS_SHA384]),
    (SignatureScheme::RSA_PSS_SHA512, &[&RSA_PSS_SHA512]),
];

/// Build the `no_std` CorgOS TLS 1.3 `CryptoProvider`.
pub fn crypto_provider() -> CryptoProvider {
    CryptoProvider {
        cipher_suites: vec![TLS13_CHACHA20_POLY1305_SHA256],
        kx_groups: vec![&SECP256R1],
        signature_verification_algorithms: WebPkiSupportedAlgorithms {
            all: VERIFY_ALL,
            mapping: VERIFY_MAPPING,
        },
        secure_random: &CORGOS_RANDOM,
        key_provider: &CORGOS_KEY_PROVIDER,
    }
}

/// Static `no_std` wall-clock provider for X.509 certificate validity checks.
#[derive(Debug)]
pub struct CorgosTimeProvider(pub u64);

impl TimeProvider for CorgosTimeProvider {
    fn current_time(&self) -> Option<UnixTime> {
        Some(UnixTime::since_unix_epoch(core::time::Duration::from_secs(self.0)))
    }
}

#[derive(Debug)]
struct InsecureSkipCertVerifier {
    algs: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for InsecureSkipCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls12_signature(message, cert, dss, &self.algs)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(message, cert, dss, &self.algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algs.supported_schemes()
    }
}

/// Build a `rustls::ClientConfig` from a [`crate::pki::TrustStore`] using `unix_secs` as current
/// time and explicit [`crate::pki::TlsVerifyMode`].
///
/// In [`crate::pki::TlsVerifyMode::Strict`], enforces X.509 trust chain, SAN hostname match,
/// `NotBefore`/`NotAfter` validity timestamps, and any CRLs registered in `store`.
pub fn build_tls_client_config_with_mode(
    store: &crate::pki::TrustStore,
    unix_secs: u64,
    mode: crate::pki::TlsVerifyMode,
) -> Result<Arc<ClientConfig>, Error> {
    let provider = Arc::new(crypto_provider());
    let builder = ClientConfig::builder_with_details(
        provider.clone(),
        Arc::new(CorgosTimeProvider(unix_secs)),
    )
    .with_safe_default_protocol_versions()?;

    let cfg = match mode {
        crate::pki::TlsVerifyMode::Strict => {
            let roots = Arc::new(store.to_rustls_root_store());
            let mut vb = WebPkiServerVerifier::builder_with_provider(roots, provider);
            if !store.crls().is_empty() {
                vb = vb.with_crls(store.crls().to_vec());
                if !store.strict_revocation() {
                    vb = vb.allow_unknown_revocation_status();
                }
            }
            let verifier = vb
                .build()
                .map_err(|e| Error::General(alloc::format!("TLS verifier build failed: {e}")))?;
            builder.with_webpki_verifier(verifier).with_no_client_auth()
        }
        crate::pki::TlsVerifyMode::InsecureNoVerify => {
            let algs = provider.signature_verification_algorithms;
            builder
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(InsecureSkipCertVerifier { algs }))
                .with_no_client_auth()
        }
    };
    Ok(Arc::new(cfg))
}

/// Build a strict `rustls::ClientConfig` from a [`crate::pki::TrustStore`] using `unix_secs` as
/// current time (enforcing CA trust, SAN hostname, certificate validity dates, and loaded CRLs).
pub fn build_tls_client_config_with_store(
    store: &crate::pki::TrustStore,
    unix_secs: u64,
) -> Result<Arc<ClientConfig>, Error> {
    build_tls_client_config_with_mode(store, unix_secs, crate::pki::TlsVerifyMode::Strict)
}

/// Build a `rustls::ClientConfig` pre-loaded with the Mozilla `webpki-roots` CA bundle.
pub fn build_default_tls_client_config(unix_secs: u64) -> Result<Arc<ClientConfig>, Error> {
    build_tls_client_config_with_store(&crate::pki::TrustStore::with_mozilla_roots(), unix_secs)
}

/// Verify raw `(r, s)` ECDSA P-256 SHA-256 signature (used by RFC 5656 SSH `publickey` auth).
pub fn verify_ecdsa_p256_sha256_rs(
    pub_sec1: &[u8],
    message: &[u8],
    r_be: &[u8; 32],
    s_be: &[u8; 32],
) -> bool {
    let Some(r_nz) = NonZeroScalar::from_repr((*r_be).into()).into_option() else {
        return false;
    };
    let Some(s_nz) = NonZeroScalar::from_repr((*s_be).into()).into_option() else {
        return false;
    };
    let der = encode_der_ecdsa_sig(&r_nz, &s_nz);
    verify_ecdsa_p256_sha256(pub_sec1, message, &der)
}
