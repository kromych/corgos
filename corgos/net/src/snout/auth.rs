//! RFC 7250 raw public keys. Both peers require a pinned SPKI and the
//! corresponding TLS 1.3 CertificateVerify signature. There is no TOFU mode.
use crate::tls::{crypto_provider, CorgosTimeProvider, P256TlsSigningKey};
use alloc::{sync::Arc, vec, vec::Vec};
use rustls::{
    client::{
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
        AlwaysResolvesClientRawPublicKeys, UnbufferedClientConnection,
    },
    crypto::verify_tls13_signature_with_raw_key,
    pki_types::{alg_id, CertificateDer, ServerName, SubjectPublicKeyInfoDer, UnixTime},
    server::{
        danger::{ClientCertVerified, ClientCertVerifier},
        AlwaysResolvesServerRawPublicKeys, UnbufferedServerConnection,
    },
    sign::{public_key_to_spki, CertifiedKey},
    CertificateError, ClientConfig, DigitallySignedStruct, DistinguishedName, Error, ServerConfig,
    SignatureScheme,
};
use sha2::{Digest, Sha256};

pub(super) const PROTOCOL: &[u8] = b"snout/1";
pub(super) const DUPLEX: &[u8] = b"snout/2";
pub(super) const VOICE: &[u8] = b"snout-voice/1";
pub(super) const BENCHMARK: &[u8] = b"snout-test/1";
const SCHEME: SignatureScheme = SignatureScheme::ECDSA_NISTP256_SHA256;

pub struct Identity(Arc<CertifiedKey>);

impl Identity {
    pub fn from_secret(secret: &[u8; 32]) -> Result<Self, &'static str> {
        let key = P256TlsSigningKey::from_raw_bytes(secret).map_err(|_| "invalid Snout key")?;
        let spki = public_key_to_spki(&alg_id::ECDSA_P256, key.verifying_key_sec1());
        Ok(Self(Arc::new(CertifiedKey::new(
            vec![CertificateDer::from(spki.as_ref().to_vec())],
            Arc::new(key),
        ))))
    }

    pub fn fingerprint(&self) -> [u8; 32] {
        Sha256::digest(self.0.cert[0].as_ref()).into()
    }
}

#[derive(Debug)]
struct Pin([u8; 32]);

impl Pin {
    fn check(&self, key: &CertificateDer<'_>, others: &[CertificateDer<'_>]) -> Result<(), Error> {
        if !others.is_empty() || Sha256::digest(key.as_ref())[..] != self.0 {
            return Err(Error::InvalidCertificate(CertificateError::UnknownIssuer));
        }
        Ok(())
    }
}

macro_rules! signatures {
    () => {
        fn requires_raw_public_keys(&self) -> bool {
            true
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            vec![SCHEME]
        }

        fn verify_tls12_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            Err(Error::InvalidCertificate(CertificateError::BadSignature))
        }

        fn verify_tls13_signature(
            &self,
            message: &[u8],
            key: &CertificateDer<'_>,
            signature: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            if signature.scheme != SCHEME {
                return Err(Error::InvalidCertificate(CertificateError::BadSignature));
            }
            verify_tls13_signature_with_raw_key(
                message,
                &SubjectPublicKeyInfoDer::from(key.as_ref()),
                signature,
                &crypto_provider().signature_verification_algorithms,
            )
        }
    };
}

impl ServerCertVerifier for Pin {
    signatures!();

    fn verify_server_cert(
        &self,
        key: &CertificateDer<'_>,
        others: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        self.check(key, others)?;
        Ok(ServerCertVerified::assertion())
    }
}

impl ClientCertVerifier for Pin {
    signatures!();

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        key: &CertificateDer<'_>,
        others: &[CertificateDer<'_>],
        _: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        self.check(key, others)?;
        Ok(ClientCertVerified::assertion())
    }
}

pub(super) enum Tls {
    Sender(UnbufferedClientConnection),
    Viewer(UnbufferedServerConnection),
}

impl Tls {
    pub(super) fn new(
        viewer: bool,
        id: Identity,
        pin: [u8; 32],
        protocol: &[u8],
    ) -> Result<Self, Error> {
        let provider = Arc::new(crypto_provider());
        // Raw public keys have no wall-clock validity interval.
        let clock = Arc::new(CorgosTimeProvider(0));
        let versions = &[&rustls::version::TLS13];
        let verifier = Arc::new(Pin(pin));
        let protocols = vec![protocol.to_vec()];
        if viewer {
            let mut config = ServerConfig::builder_with_details(provider, clock)
                .with_protocol_versions(versions)?
                .with_client_cert_verifier(verifier)
                .with_cert_resolver(Arc::new(AlwaysResolvesServerRawPublicKeys::new(id.0)));
            config.alpn_protocols = protocols;
            config.send_tls13_tickets = 0;
            Ok(Self::Viewer(UnbufferedServerConnection::new(Arc::new(
                config,
            ))?))
        } else {
            let mut config = ClientConfig::builder_with_details(provider, clock)
                .with_protocol_versions(versions)?
                .dangerous()
                .with_custom_certificate_verifier(verifier)
                .with_client_cert_resolver(Arc::new(AlwaysResolvesClientRawPublicKeys::new(id.0)));
            config.alpn_protocols = protocols;
            config.enable_sni = false;
            // rustls requires a name even for raw keys. Never send a DNS hint.
            let name = ServerName::try_from("snout.invalid").unwrap();
            Ok(Self::Sender(UnbufferedClientConnection::new(
                Arc::new(config),
                name,
            )?))
        }
    }
}
