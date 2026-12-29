//! Whether a phone's keys are in real secure hardware, made by the app, with a fingerprint required
//! (7.4). **It only warns.** The code and the approval decide who is paired.
//!
//! Nothing is looked up. So certificates that Google has revoked, and dates, are not noticed.

mod der;
#[cfg(test)]
pub(crate) mod tests;

use std::sync::LazyLock;

use rustls::crypto::ring;

use self::der::{
    context, only, Reader, BOOLEAN, ENUMERATED, INTEGER, OBJECT_ID, OCTET_STRING, SEQUENCE, SET,
};
use crate::root_core::{
    crypto,
    ids::parse_hex,
    store::{Attestation, SecurityLevel},
};

/// 1.3.6.1.4.1.11129.2.1.17, Android's key description.
const KEY_DESCRIPTION: &[u8] = &[0x2b, 6, 1, 4, 1, 0xd6, 0x79, 2, 1, 0x11];
/// `H(SPKI)` of the keys at the end of every genuine chain, from
/// <https://android.googleapis.com/attestation/root>. Google has a third one, for ML-DSA. No
/// signature of that kind can be checked here yet.
const GOOGLE_ROOTS: [[u8; 32]; 2] = [
    // RSA, 4096 bits
    [
        0xfe, 0xb2, 0xea, 0x75, 0x51, 0xee, 0x31, 0x6e, 0xd4, 0xbb, 0x44, 0x3c, 0x82, 0x93, 0xb8,
        0x84, 0xdb, 0xfd, 0xea, 0x40, 0xb6, 0x03, 0xee, 0x3e, 0x4f, 0x4a, 0x89, 0x7e, 0x45, 0x80,
        0xfb, 0xae,
    ],
    // P-384, "Key Attestation CA1"
    [
        0x3e, 0xe4, 0x45, 0x12, 0xa1, 0xaf, 0x2b, 0xeb, 0x39, 0xc8, 0x89, 0x49, 0x0c, 0x60, 0xea,
        0x3f, 0x82, 0xe4, 0x3f, 0x5d, 0x5a, 0x55, 0x32, 0xf5, 0xab, 0x94, 0x19, 0xf6, 0x76, 0xcd,
        0x07, 0xec,
    ],
];
/// Real ones have at most five.
const MAX_CERTIFICATES: usize = 10;

/// Which app may have made the keys, and in whose hardware.
#[derive(Clone, Debug)]
pub struct App {
    pub package: String,
    /// `H(SPKI)` of the keys that genuine chains end with.
    pub roots: Vec<[u8; 32]>,
    /// SHA-256 of its signing certificate. Not compared if it is not configured.
    pub certificate: Option<[u8; 32]>,
}

impl App {
    const PACKAGE: &str = "com.lukegt.alohomora";

    pub fn new(certificate: Option<[u8; 32]>) -> Self {
        Self {
            package: Self::PACKAGE.to_owned(),
            roots: GOOGLE_ROOTS.to_vec(),
            certificate,
        }
    }

    /// 64 digits in lower-case hexadecimal.
    pub fn parse_certificate(text: &str) -> Option<[u8; 32]> {
        parse_hex(text)
    }
}

/// What a certificate says that matters here.
struct Certificate<'a> {
    /// What is signed.
    signed: &'a [u8],
    algorithm: &'a [u8],
    signature: &'a [u8],
    spki: &'a [u8],
    key_description: Option<&'a [u8]>,
}

impl<'a> Certificate<'a> {
    fn read(bytes: &'a [u8]) -> Option<Self> {
        let mut certificate = only(bytes, SEQUENCE)?;
        let signed = certificate.take(SEQUENCE)?;
        let algorithm = certificate.take(SEQUENCE)?.content;
        let signature = certificate.bits()?;
        if !certificate.is_empty() {
            return None;
        }

        let mut inside = Reader(signed.content);
        inside.take(context(0))?; // version
        inside.take(INTEGER)?; // serial number
        for _ in 0..4 {
            inside.take(SEQUENCE)?; // algorithm, issuer, validity, subject
        }
        let spki = inside.take(SEQUENCE)?.whole;
        let mut key_description = None;
        while !inside.is_empty() {
            let element = inside.any()?;
            if element.tag == context(3) {
                key_description = find_description(element.content)?;
            }
        }
        Some(Self {
            signed: signed.whole,
            algorithm,
            signature,
            spki,
            key_description,
        })
    }

    fn is_signed_by(&self, issuer: &Self) -> bool {
        static ALGORITHMS: LazyLock<rustls::crypto::WebPkiSupportedAlgorithms> =
            LazyLock::new(|| ring::default_provider().signature_verification_algorithms);
        let mut algorithms = ALGORITHMS.all.iter();
        let Some((key_algorithm, key)) = split_spki(issuer.spki) else {
            return false;
        };
        algorithms.any(|algorithm| {
            *algorithm.signature_alg_id() == *self.algorithm
                && *algorithm.public_key_alg_id() == *key_algorithm
                && algorithm
                    .verify_signature(key, self.signed, self.signature)
                    .is_ok()
        })
    }
}

/// The outer `None` if the list of extensions is malformed, or has two of these.
fn find_description(extensions: &[u8]) -> Option<Option<&[u8]>> {
    let mut extensions = only(extensions, SEQUENCE)?;
    let mut found = None;
    while !extensions.is_empty() {
        let mut extension = extensions.enter(SEQUENCE)?;
        let id = extension.take(OBJECT_ID)?.content;
        let mut value = extension.any()?;
        if value.tag == BOOLEAN {
            value = extension.any()?; // The first was "critical".
        }
        if value.tag != OCTET_STRING || !extension.is_empty() {
            return None;
        }
        if id == KEY_DESCRIPTION && found.replace(value.content).is_some() {
            return None;
        }
    }
    Some(found)
}

fn split_spki(spki: &[u8]) -> Option<(&[u8], &[u8])> {
    let mut spki = only(spki, SEQUENCE)?;
    let algorithm = spki.take(SEQUENCE)?.content;
    let key = spki.bits()?;
    spki.is_empty().then_some((algorithm, key))
}

/// DER SubjectPublicKeyInfo of the first certificate, which holds the phone's own key. The caller
/// checks the key itself.
pub fn leaf_key(chain: &[Vec<u8>]) -> Option<&[u8]> {
    Some(Certificate::read(chain.first()?)?.spki)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Use {
    /// T: signs the TLS handshake, also while the phone is locked.
    Transport,
    /// U: only decrypts, and needs a fingerprint every time.
    Fingerprint,
}

/// The parts of a list of authorisations that are looked at. Its own tags are in [`Self::read`].
#[derive(Default)]
struct Authorisations<'a> {
    purposes: Vec<u32>,
    algorithm: Option<u32>,
    needs_no_user: bool,
    user_types: Option<u32>,
    lasts_seconds: Option<u32>,
    origin: Option<u32>,
    root_of_trust: Option<&'a [u8]>,
    patch_level: Option<u32>,
    application: Option<&'a [u8]>,
}

const DECRYPT: u32 = 1;
const SIGN: u32 = 2;
const VERIFY: u32 = 3;
const RSA: u32 = 1;
const EC: u32 = 3;
const FINGERPRINT: u32 = 2;
const GENERATED: u32 = 0;
const VERIFIED_BOOT: u32 = 0;

impl<'a> Authorisations<'a> {
    fn read(mut list: Reader<'a>) -> Option<Self> {
        const PURPOSE: u32 = context(1);
        const ALGORITHM: u32 = context(2);
        const NO_AUTH_REQUIRED: u32 = context(503);
        const USER_AUTH_TYPE: u32 = context(504);
        const AUTH_TIMEOUT: u32 = context(505);
        const ORIGIN: u32 = context(702);
        const ROOT_OF_TRUST: u32 = context(704);
        const OS_PATCH_LEVEL: u32 = context(706);
        const APPLICATION_ID: u32 = context(709);

        let mut found = Self::default();
        while !list.is_empty() {
            let element = list.any()?;
            let mut value = Reader(element.content);
            match element.tag {
                PURPOSE => {
                    let mut purposes = value.enter(SET)?;
                    while !purposes.is_empty() {
                        found.purposes.push(purposes.number(INTEGER)?);
                    }
                }
                ALGORITHM => found.algorithm = Some(value.number(INTEGER)?),
                NO_AUTH_REQUIRED => found.needs_no_user = true,
                USER_AUTH_TYPE => found.user_types = Some(value.number(INTEGER)?),
                AUTH_TIMEOUT => found.lasts_seconds = Some(value.number(INTEGER)?),
                ORIGIN => found.origin = Some(value.number(INTEGER)?),
                ROOT_OF_TRUST => found.root_of_trust = Some(value.take(SEQUENCE)?.content),
                OS_PATCH_LEVEL => found.patch_level = Some(value.number(INTEGER)?),
                APPLICATION_ID => found.application = Some(value.take(OCTET_STRING)?.content),
                _ => {}
            }
        }
        Some(found)
    }
}

struct Description<'a> {
    /// Of the certificate and of the key. 0 is software, 1 the TEE, 2 StrongBox.
    levels: [u32; 2],
    challenge: &'a [u8],
    by_software: Authorisations<'a>,
    by_hardware: Authorisations<'a>,
}

impl<'a> Description<'a> {
    fn read(bytes: &'a [u8]) -> Option<Self> {
        let mut description = only(bytes, SEQUENCE)?;
        description.number(INTEGER)?;
        let certificate_level = description.number(ENUMERATED)?;
        description.number(INTEGER)?;
        let key_level = description.number(ENUMERATED)?;
        let challenge = description.take(OCTET_STRING)?.content;
        description.take(OCTET_STRING)?; // a unique id
        Some(Self {
            levels: [certificate_level, key_level],
            challenge,
            by_software: Authorisations::read(description.enter(SEQUENCE)?)?,
            by_hardware: Authorisations::read(description.enter(SEQUENCE)?)?,
        })
    }

    fn level(&self) -> Option<SecurityLevel> {
        match self.levels {
            [1, 1] => Some(SecurityLevel::TrustedEnvironment),
            [2, 2] => Some(SecurityLevel::StrongBox),
            _ => None,
        }
    }

    fn check(&self, key: Use, challenge: &[u8; 32], app: &App) -> Vec<&'static str> {
        let hardware = &self.by_hardware;
        let is_locked = hardware.root_of_trust.and_then(is_locked_and_verified);
        let is_right_kind = match key {
            Use::Transport => {
                hardware.algorithm == Some(EC)
                    && hardware.purposes.contains(&SIGN)
                    && hardware
                        .purposes
                        .iter()
                        .all(|use_| [SIGN, VERIFY].contains(use_))
            }
            Use::Fingerprint => hardware.algorithm == Some(RSA) && hardware.purposes == [DECRYPT],
        };
        let needs_fingerprint = !hardware.needs_no_user
            && hardware.user_types == Some(FINGERPRINT)
            && hardware.lasts_seconds.is_none();
        let is_from_app = self
            .by_software
            .application
            .is_some_and(|application| is_app(application, app) == Some(true));
        let checks = [
            (self.challenge == challenge, "was not made for this pairing"),
            (self.level().is_some(), "is not held in secure hardware"),
            (
                is_right_kind && hardware.origin == Some(GENERATED),
                "is of another kind than it should be",
            ),
            (
                key == Use::Transport || needs_fingerprint,
                "does not need a fingerprint every time",
            ),
            (is_from_app, "was not made by the Alohomora app"),
            (
                is_locked == Some(true),
                "is on a phone with a changed or unlocked system",
            ),
        ];
        let failed = checks.into_iter().filter(|(holds, _)| !holds);
        failed.map(|(_, warning)| warning).collect()
    }
}

fn is_locked_and_verified(root_of_trust: &[u8]) -> Option<bool> {
    let mut root = Reader(root_of_trust);
    root.take(OCTET_STRING)?;
    let is_locked = root.take(BOOLEAN)?.content == [0xff];
    Some(is_locked && root.number(ENUMERATED)? == VERIFIED_BOOT)
}

/// Whether this app, and no other, is named.
fn is_app(application: &[u8], app: &App) -> Option<bool> {
    let mut application = only(application, SEQUENCE)?;
    let mut packages = application.enter(SET)?;
    let mut package = packages.enter(SEQUENCE)?;
    let is_named = package.take(OCTET_STRING)?.content == app.package.as_bytes();
    let mut certificates = application.enter(SET)?;
    let certificate = certificates.take(OCTET_STRING)?.content;
    let is_signed = app
        .certificate
        .is_none_or(|expected| certificate == expected);
    Some(is_named && is_signed && packages.is_empty() && certificates.is_empty())
}

/// One key's level and patch level, or what is wrong with it.
fn check_key(
    chain: &[Vec<u8>],
    key: Use,
    challenge: &[u8; 32],
    app: &App,
) -> Result<(SecurityLevel, u32), Vec<&'static str>> {
    let unreadable = || vec!["comes with a certificate that cannot be read"];
    if chain.len() > MAX_CERTIFICATES {
        return Err(unreadable());
    }
    let certificates: Option<Vec<_>> = chain.iter().map(|one| Certificate::read(one)).collect();
    let certificates = certificates.ok_or_else(unreadable)?;
    let root = certificates.last().ok_or_else(unreadable)?;
    let is_genuine = app.roots.contains(&crypto::hash(root.spki))
        && certificates
            .windows(2)
            .all(|pair| pair[0].is_signed_by(&pair[1]));
    // Whoever has a key in genuine hardware can sign more certificates with it, and write anything in
    // them. So only the one nearest to the root counts, and it has to be the key's own.
    let described = certificates
        .iter()
        .rposition(|certificate| certificate.key_description.is_some());
    let description = match described {
        Some(0) => certificates[0].key_description.and_then(Description::read),
        _ => None,
    };
    let Some(description) = description else {
        return Err(vec!["comes without a description of its hardware"]);
    };
    let mut warnings = description.check(key, challenge, app);
    if !is_genuine {
        warnings.insert(0, "is not vouched for by Google");
    }
    match (description.level(), description.by_hardware.patch_level) {
        (Some(level), Some(patch_level)) if warnings.is_empty() => Ok((level, patch_level)),
        (Some(_), None) => {
            warnings.push("does not say how old the phone's system is");
            Err(warnings)
        }
        _ => Err(warnings),
    }
}

/// Checks both chains. `challenge` is `att_challenge` of the pairing (7.1).
pub fn check(
    transport_chain: &[Vec<u8>],
    fingerprint_chain: &[Vec<u8>],
    challenge: &[u8; 32],
    app: &App,
) -> Attestation {
    let connection = check_key(transport_chain, Use::Transport, challenge, app);
    let approval = check_key(fingerprint_chain, Use::Fingerprint, challenge, app);
    match (connection, approval) {
        (Ok(_), Ok((level, patch_level))) => Attestation::Verified { level, patch_level },
        (connection, approval) => {
            let say = |key: &str, failed: Result<_, Vec<&'static str>>| {
                let warnings = failed.err().unwrap_or_default().into_iter();
                let sentences = warnings.map(|warning| format!("The key for {key} {warning}."));
                sentences.collect::<Vec<_>>()
            };
            let warnings = [
                say("approvals", approval),
                say("the connection", connection),
            ];
            Attestation::Failed {
                warnings: warnings.concat(),
            }
        }
    }
}
