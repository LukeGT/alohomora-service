//! TLS 1.3 with a phone, inside the relay's tunnel (9.3). Each side knows the other by its key.
//!
//! The host's certificate carries the host key, and is signed by a key that is made here and thrown
//! away, because the host key signs nothing but the texts of 5.7. **That signature means nothing**,
//! and phones must not look at it: they compare the key with their pin, and check the handshake's own
//! signature, which the core makes with the host key.

use std::{fmt, sync::Arc};

use p256::ecdsa::Signature;
use rcgen::{CertificateParams, DnType, Issuer, KeyPair, PublicKeyData, PKCS_ECDSA_P256_SHA256};
use rustls::{
    client::danger::HandshakeSignatureValid,
    crypto::{ring, verify_tls13_signature, CryptoProvider, WebPkiSupportedAlgorithms},
    pki_types::{CertificateDer, UnixTime},
    server::{
        danger::{ClientCertVerified, ClientCertVerifier},
        NoServerSessionStorage, ParsedCertificate, ResolvesServerCert,
    },
    sign::{CertifiedKey, Signer, SigningKey, SingleCertAndKey},
    version::TLS13,
    CertificateError, DigitallySignedStruct, DistinguishedName, Error, PeerMisbehaved,
    ServerConfig, SignatureAlgorithm, SignatureScheme,
};
use sha2::{Digest, Sha256};
use tokio::sync::watch;
use tokio_rustls::{server::TlsStream, TlsAcceptor};

use super::socket::AnyStream;
use crate::{
    boundary::{Admission, PhonePin, TranscriptHash, HOST_PUBLIC_KEY_BYTES},
    network::{Core, Host},
};

pub const ALPN: &[u8] = b"alohomora";
/// The only one on either side: both keys are on P-256.
const SCHEME: SignatureScheme = SignatureScheme::ECDSA_NISTP256_SHA256;

/// Who may connect. `None`: nobody, and there is to be no connection at all.
pub type Admitted = watch::Receiver<Option<Admission>>;

/// Waits until `is_so` holds for who may connect.
pub async fn admission_is(admitted: &mut Admitted, is_so: impl Fn(Option<&Admission>) -> bool) {
    // Cannot fail: the sender lives as long as everything that waits for it.
    let _ = admitted.wait_for(|now| is_so(now.as_ref())).await;
}

pub fn provider() -> Arc<CryptoProvider> {
    Arc::new(ring::default_provider())
}

#[derive(Debug, thiserror::Error)]
pub enum TlsError {
    #[error(transparent)]
    Tls(#[from] Error),
    #[error("the host's certificate: {0}")]
    Certificate(#[from] rcgen::Error),
}

/// Whether a phone with this key may be connected now.
pub fn admits(admission: Option<&Admission>, pin: &PhonePin) -> bool {
    admission.is_some_and(|admission| {
        admission.pairing().is_some() || admission.phones().iter().any(|phone| phone.pin == *pin)
    })
}

/// `H(SPKI(T))` of the key in a certificate.
fn pin_of(certificate: &CertificateDer) -> Result<PhonePin, Error> {
    let key = ParsedCertificate::try_from(certificate)?.subject_public_key_info();
    Ok(PhonePin(Sha256::digest(&key).into()))
}

pub fn acceptor(host: &Host, core: Core, admitted: Admitted) -> Result<TlsAcceptor, TlsError> {
    let certificate = certificate_for(&host.public_key)?;
    let key = CertifiedKey::new(vec![certificate], Arc::new(CoreKey(core)));
    let provider = provider();
    let pins = Pins {
        admitted,
        algorithms: provider.signature_verification_algorithms,
    };
    let resolver: Arc<dyn ResolvesServerCert> = Arc::new(SingleCertAndKey::from(key));
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&TLS13])?
        .with_client_cert_verifier(Arc::new(pins))
        .with_cert_resolver(resolver);
    config.alpn_protocols = vec![ALPN.to_vec()];
    // Nothing is resumed, and so there is no early data either: each connection proves both keys.
    config.send_tls13_tickets = 0;
    config.session_storage = Arc::new(NoServerSessionStorage {});
    config.max_early_data_size = 0;
    Ok(TlsAcceptor::from(Arc::new(config)))
}

/// The pin of the key with which the phone completed the handshake. `None` if it did not ask for
/// this protocol, which `rustls` lets through if the phone names none at all.
pub fn phone_of(stream: &TlsStream<AnyStream>) -> Option<PhonePin> {
    let (_, connection) = stream.get_ref();
    if connection.alpn_protocol() != Some(ALPN) {
        return None;
    }
    pin_of(connection.peer_certificates()?.first()?).ok()
}

/// The last part of a SubjectPublicKeyInfo: the point itself.
struct Point<'a>(&'a [u8]);

impl PublicKeyData for Point<'_> {
    fn der_bytes(&self) -> &[u8] {
        self.0
    }

    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        &PKCS_ECDSA_P256_SHA256
    }
}

const POINT: usize = 65;

pub fn certificate_for(
    public_key: &[u8; HOST_PUBLIC_KEY_BYTES],
) -> Result<CertificateDer<'static>, TlsError> {
    let throwaway = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
    let mut params = CertificateParams::default();
    params
        .distinguished_name
        .push(DnType::CommonName, "Alohomora");
    let point = Point(&public_key[HOST_PUBLIC_KEY_BYTES - POINT..]);
    let certificate = params.signed_by(&point, &Issuer::from_params(&params, throwaway))?;
    let certificate = certificate.der().clone();
    let holds_the_key =
        ParsedCertificate::try_from(&certificate)?.subject_public_key_info()[..] == public_key[..];
    holds_the_key
        .then_some(certificate)
        .ok_or(TlsError::Tls(CertificateError::BadEncoding.into()))
}

/// The host key, which only the core has.
struct CoreKey(Core);

impl fmt::Debug for CoreKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CoreKey")
    }
}

impl SigningKey for CoreKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        offered
            .contains(&SCHEME)
            .then(|| Box::new(Self(self.0.clone())) as Box<dyn Signer>)
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::ECDSA
    }
}

impl Signer for CoreKey {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        let hash = TranscriptHash::from_server_text(message)
            .ok_or_else(|| Error::General("not a TLS 1.3 server handshake".into()))?;
        let signature = self
            .0
            .sign_tls_blocking(hash)
            .map_err(|error| Error::General(error.to_string()))?;
        let signature = Signature::from_slice(&signature)
            .map_err(|_| Error::General("the core's signature is malformed".into()))?;
        Ok(signature.to_der().as_bytes().to_vec())
    }

    fn scheme(&self) -> SignatureScheme {
        SCHEME
    }
}

/// Takes exactly the phones that the core admits, whatever else their certificates say.
#[derive(Debug)]
struct Pins {
    admitted: Admitted,
    algorithms: WebPkiSupportedAlgorithms,
}

impl ClientCertVerifier for Pins {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        certificate: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        let pin = pin_of(certificate)?;
        admits(self.admitted.borrow().as_ref(), &pin)
            .then(ClientCertVerified::assertion)
            .ok_or_else(|| CertificateError::ApplicationVerificationFailure.into())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _certificate: &CertificateDer<'_>,
        _signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        // Only TLS 1.3 is offered.
        Err(PeerMisbehaved::SignedHandshakeWithUnadvertisedSigScheme.into())
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        if signature.scheme != SCHEME {
            return Err(PeerMisbehaved::SignedHandshakeWithUnadvertisedSigScheme.into());
        }
        verify_tls13_signature(message, certificate, signature, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SCHEME]
    }
}
