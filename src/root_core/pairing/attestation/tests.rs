use base64::{engine::general_purpose::STANDARD, Engine};
use rand::{rngs::StdRng, Rng, SeedableRng};
use rcgen::{
    CertificateParams, CustomExtension, Issuer, KeyPair, PublicKeyData, SignatureAlgorithm,
    PKCS_ECDSA_P256_SHA256, PKCS_RSA_SHA256,
};

use super::*;

fn chain_of(pem: &str) -> Vec<Vec<u8>> {
    let mut chain = Vec::new();
    for part in pem.split("-----BEGIN CERTIFICATE-----").skip(1) {
        let text = part.split("-----END").next().unwrap();
        let text: String = text.split_whitespace().collect();
        chain.push(STANDARD.decode(text).unwrap());
    }
    chain
}

macro_rules! real {
    ($name:literal) => {
        chain_of(include_str!(concat!("testdata/", $name, ".pem")))
    };
}

// ---- Keys that a test makes, vouched for by a root of its own ----

fn element(tag: &[u8], content: &[u8]) -> Vec<u8> {
    let length = content.len();
    let length = match length {
        0..0x80 => vec![u8::try_from(length).unwrap()],
        0x80..0x100 => vec![0x81, u8::try_from(length).unwrap()],
        _ => [&[0x82], &u16::try_from(length).unwrap().to_be_bytes()[..]].concat(),
    };
    [tag, &length, content].concat()
}

fn number(tag: u8, value: u32) -> Vec<u8> {
    let bytes = value.to_be_bytes();
    let used = bytes.iter().position(|byte| *byte != 0).unwrap_or(3);
    let zero: &[u8] = if bytes[used] >= 0x80 { &[0] } else { &[] };
    element(&[tag], &[zero, &bytes[used..]].concat())
}

fn authorisation(number: u32, value: &[u8]) -> Vec<u8> {
    let tag = match number {
        0..31 => vec![0xa0 | u8::try_from(number).unwrap()],
        31..128 => vec![0xbf, u8::try_from(number).unwrap()],
        _ => vec![
            0xbf,
            0x80 | u8::try_from(number >> 7).unwrap(),
            u8::try_from(number & 0x7f).unwrap(),
        ],
    };
    element(&tag, value)
}

/// What a key description says. The default is what the app's keys say.
#[derive(Clone)]
pub struct Claims {
    pub level: u32,
    pub challenge: [u8; 32],
    pub purposes: Vec<u32>,
    pub user_types: Option<u32>,
    pub lasts_seconds: Option<u32>,
    pub origin: u32,
    pub is_locked: bool,
    pub boot_state: u32,
    pub package: String,
    pub certificate: [u8; 32],
}

impl Claims {
    fn for_app(challenge: [u8; 32], purposes: Vec<u32>, user_types: Option<u32>) -> Self {
        Self {
            level: 2,
            challenge,
            purposes,
            user_types,
            lasts_seconds: None,
            origin: 0,
            is_locked: true,
            boot_state: 0,
            package: App::PACKAGE.to_owned(),
            certificate: [5; 32],
        }
    }

    pub fn transport(challenge: [u8; 32]) -> Self {
        Self::for_app(challenge, vec![2], None)
    }

    pub fn fingerprint(challenge: [u8; 32]) -> Self {
        Self::for_app(challenge, vec![1], Some(2))
    }

    fn to_der(&self, algorithm: u32) -> Vec<u8> {
        let purposes: Vec<_> = self.purposes.iter().map(|one| number(2, *one)).collect();
        let boolean = if self.is_locked { 0xff } else { 0 };
        let root = [
            element(&[4], &[1; 32]),
            element(&[1], &[boolean]),
            number(10, self.boot_state),
            element(&[4], &[2; 32]),
        ];
        let authentication = match self.user_types {
            None => authorisation(503, &[5, 0]),
            Some(types) => authorisation(504, &number(2, types)),
        };
        let lasts = self.lasts_seconds;
        let hardware = [
            authorisation(1, &element(&[0x31], &purposes.concat())),
            authorisation(2, &number(2, algorithm)),
            authentication,
            lasts.map_or_else(Vec::new, |lasts| authorisation(505, &number(2, lasts))),
            authorisation(702, &number(2, self.origin)),
            authorisation(704, &element(&[0x30], &root.concat())),
            authorisation(706, &number(2, 202_611)),
        ];
        let package = [element(&[4], self.package.as_bytes()), number(2, 1)].concat();
        let application = [
            element(&[0x31], &element(&[0x30], &package)),
            element(&[0x31], &element(&[4], &self.certificate)),
        ];
        let application = element(&[4], &element(&[0x30], &application.concat()));
        let description = [
            number(2, 300),
            number(10, self.level),
            number(2, 300),
            number(10, self.level),
            element(&[4], &self.challenge),
            element(&[4], &[]),
            element(&[0x30], &authorisation(709, &application)),
            element(&[0x30], &hardware.concat()),
        ];
        element(&[0x30], &description.concat())
    }
}

/// A public key as it is, whose private half need not be known.
struct Key<'a> {
    bits: &'a [u8],
    algorithm: &'static SignatureAlgorithm,
}

impl PublicKeyData for Key<'_> {
    fn der_bytes(&self) -> &[u8] {
        self.bits
    }

    fn algorithm(&self) -> &'static SignatureAlgorithm {
        self.algorithm
    }
}

/// Makes chains as secure hardware does.
pub struct Maker {
    root: KeyPair,
    batch: KeyPair,
}

impl Maker {
    pub fn new() -> Self {
        let key = || KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        Self {
            root: key(),
            batch: key(),
        }
    }

    /// The app, on this hardware.
    pub fn app(&self) -> App {
        App {
            roots: vec![crypto::hash(&self.root.subject_public_key_info())],
            ..app()
        }
    }

    pub fn chain(&self, spki: &[u8], claims: &Claims) -> Vec<Vec<u8>> {
        let (_, bits) = split_spki(spki).unwrap();
        let (algorithm, number) = if bits.len() == 65 {
            (&PKCS_ECDSA_P256_SHA256, EC)
        } else {
            (&PKCS_RSA_SHA256, RSA)
        };
        let params = CertificateParams::default();
        let mut own = params.clone();
        let id = &[1, 3, 6, 1, 4, 1, 11129, 2, 1, 17];
        own.custom_extensions = vec![CustomExtension::from_oid_content(id, claims.to_der(number))];
        let batch = Issuer::from_params(&params, &self.batch);
        let root = Issuer::from_params(&params, &self.root);
        let leaf = own.signed_by(&Key { bits, algorithm }, &batch).unwrap();
        let chain = [
            leaf,
            params.signed_by(&self.batch, &root).unwrap(),
            params.self_signed(&self.root).unwrap(),
        ];
        chain.map(|one| one.der().to_vec()).to_vec()
    }
}

fn app() -> App {
    App::new(Some([5; 32]))
}

const CHALLENGE: [u8; 32] = [7; 32];

fn check_claims(maker: &Maker, app: &App, change: impl Fn(&mut Claims)) -> Attestation {
    use crate::root_core::tests::support::PHONE;
    let mut fingerprint = Claims::fingerprint(CHALLENGE);
    change(&mut fingerprint);
    let phone = &PHONE.phone;
    let transport = maker.chain(phone.transport_key.spki(), &Claims::transport(CHALLENGE));
    let fingerprint = maker.chain(phone.fingerprint_key.spki(), &fingerprint);
    check(&transport, &fingerprint, &CHALLENGE, app)
}

#[test]
fn keys_as_the_app_makes_them_are_verified() {
    let maker = Maker::new();
    for (level, expected) in [
        (1, SecurityLevel::TrustedEnvironment),
        (2, SecurityLevel::StrongBox),
    ] {
        let found = check_claims(&maker, &maker.app(), |claims| claims.level = level);
        let verified = Attestation::Verified {
            level: expected,
            patch_level: 202_611,
        };
        assert_eq!(found, verified);
    }
}

#[test]
fn everything_that_is_wrong_is_said() {
    type Change = fn(&mut Claims);
    let cases: [(Change, &str); 11] = [
        (
            |claims| claims.challenge = [8; 32],
            "not made for this pairing",
        ),
        (|claims| claims.level = 0, "not held in secure hardware"),
        (|claims| claims.purposes = vec![1, 2], "another kind"),
        (|claims| claims.origin = 2, "another kind"),
        (
            |claims| claims.user_types = None,
            "a fingerprint every time",
        ),
        (
            |claims| claims.user_types = Some(3),
            "a fingerprint every time",
        ),
        (
            |claims| claims.lasts_seconds = Some(5),
            "a fingerprint every time",
        ),
        (
            |claims| claims.package = "com.example".into(),
            "not made by the Alohomora app",
        ),
        (
            |claims| claims.certificate = [6; 32],
            "not made by the Alohomora app",
        ),
        (|claims| claims.is_locked = false, "changed or unlocked"),
        (|claims| claims.boot_state = 2, "changed or unlocked"),
    ];
    let maker = Maker::new();
    for (change, expected) in cases {
        let Attestation::Failed { warnings } = check_claims(&maker, &maker.app(), change) else {
            panic!("no warning: {expected}");
        };
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(
            warnings[0].starts_with("The key for approvals ") && warnings[0].contains(expected)
        );
    }
    // Made by hardware that nobody knows: it is said of both keys.
    let Attestation::Failed { warnings } = check_claims(&maker, &app(), |_| {}) else {
        panic!("no warning");
    };
    assert_eq!(warnings.len(), 2);
    assert!(warnings.iter().all(|warning| warning.contains("Google")));
}

/// Somebody has a genuine key and signs another certificate with it, which says what they like.
#[test]
fn a_certificate_below_a_genuine_key_does_not_count() {
    let maker = Maker::new();
    let own = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let spki = own.subject_public_key_info();
    let genuine = maker.chain(&spki, &Claims::transport(CHALLENGE));
    let forger = Maker {
        root: KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap(),
        batch: own,
    };
    let forged = forger.chain(&spki, &Claims::transport(CHALLENGE));
    let chain = [&forged[..1], &genuine].concat();
    let result = check_key(&chain, Use::Transport, &CHALLENGE, &maker.app());
    assert_eq!(
        result,
        Err(vec!["comes without a description of its hardware"])
    );
}

/// Signatures of every kind that phones use, and what each version of Android writes.
#[test]
fn chains_of_real_phones_are_read() {
    let chains = [
        (real!("akita_sdk34_TEE_RSA_NONE_USERAUTH"), 1, 202_408),
        (real!("blueline_sdk28_SB_RSA_NONE_USERAUTH"), 2, 201_908),
        (real!("caiman_sdk36_SB_EC_RKP"), 2, 202_511),
        (real!("frankel_sdk37_TEE_EC_2026"), 1, 202_611),
    ];
    for (chain, level, patch_level) in chains {
        let certificates: Vec<_> = chain
            .iter()
            .map(|one| Certificate::read(one).unwrap())
            .collect();
        for pair in certificates.windows(2) {
            assert!(pair[0].is_signed_by(&pair[1]) && !pair[1].is_signed_by(&pair[0]));
        }
        assert!(GOOGLE_ROOTS.contains(&crypto::hash(certificates.last().unwrap().spki)));
        let description = certificates[0].key_description.unwrap();
        let description = Description::read(description).unwrap();
        assert_eq!(description.levels, [level; 2]);
        assert_eq!(description.by_hardware.patch_level, Some(patch_level));
    }
    // These are the app's in everything but name, certificate and challenge.
    let chain = real!("caiman_sdk36_SB_EC_RKP");
    let result = check_key(&chain, Use::Transport, &CHALLENGE, &app());
    let expected = [
        "was not made for this pairing",
        "was not made by the Alohomora app",
    ];
    assert_eq!(result, Err(expected.to_vec()));
}

/// A stand-in for a fuzzer that every run of the tests can afford.
#[test]
fn no_change_to_a_chain_stops_the_check() {
    let mut random = StdRng::seed_from_u64(1);
    let chains = [
        real!("akita_sdk34_TEE_RSA_NONE_USERAUTH"),
        real!("caiman_sdk36_SB_EC_RKP"),
    ];
    for round in 0..3000 {
        let mut chain = chains[round % 2].clone();
        let one = random.gen_range(0..chain.len());
        for _ in 0..random.gen_range(1..4) {
            let length = chain[one].len();
            let at = random.gen_range(0..length.max(1));
            match random.gen_range(0..4) {
                0 => chain[one].truncate(at),
                1 => chain[one].insert(at.min(length), random.gen()),
                _ => {
                    if let Some(byte) = chain[one].get_mut(at) {
                        *byte = random.gen();
                    }
                }
            }
        }
        if chain == chains[round % 2] {
            continue;
        }
        let result = check_key(&chain, Use::Fingerprint, &CHALLENGE, &app());
        assert!(result.is_err());
        let _ = leaf_key(&chain);
        // The part that is the hardest to read, by itself.
        let bytes = &chain[0];
        let start = random.gen_range(0..=bytes.len());
        let _ = Description::read(&bytes[start..]);
        let _ = Authorisations::read(Reader(&bytes[start..]));
    }
}

#[test]
fn fuzz_attestation_arbitrary_and_oversized_inputs_never_panic() {
    let mut rng = StdRng::seed_from_u64(0xde00_0005);
    let app = app();

    // Empty chains, over-limit chain counts, and oversized certificate blobs.
    assert!(matches!(
        check(&[], &[], &CHALLENGE, &app),
        Attestation::Failed { .. }
    ));
    let too_many = vec![vec![0x30, 0x00]; MAX_CERTIFICATES + 5];
    assert!(matches!(
        check(&too_many, &too_many, &CHALLENGE, &app),
        Attestation::Failed { .. }
    ));
    let oversized_cert = vec![vec![0x30; 128 * 1024]];
    assert!(matches!(
        check(&oversized_cert, &oversized_cert, &CHALLENGE, &app),
        Attestation::Failed { .. }
    ));
    assert!(leaf_key(&oversized_cert).is_none());

    for _ in 0..1000 {
        let make_chain = |rng: &mut StdRng| -> Vec<Vec<u8>> {
            let count = rng.gen_range(0..=4);
            (0..count)
                .map(|_| {
                    let len = rng.gen_range(0..=512);
                    (0..len).map(|_| rng.gen::<u8>()).collect()
                })
                .collect()
        };
        let transport = make_chain(&mut rng);
        let fingerprint = make_chain(&mut rng);
        assert!(matches!(
            check(&transport, &fingerprint, &CHALLENGE, &app),
            Attestation::Failed { .. }
        ));
        let _ = leaf_key(&transport);
        let _ = leaf_key(&fingerprint);
    }
}
