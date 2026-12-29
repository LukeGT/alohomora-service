//! Who the two sides take each other for, without a relay between them (9.3).

use std::{io, sync::Arc};

use p256::pkcs8::EncodePrivateKey;
use rustls::{
    pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName},
    sign::{CertifiedKey, SingleCertAndKey},
    version::TLS13,
    ClientConfig, HandshakeKind, ServerConfig,
};
use tokio::{
    io::{duplex, AsyncReadExt},
    sync::{mpsc, watch},
};
use tokio_rustls::{TlsAcceptor, TlsConnector};

use super::{
    super::{
        socket::AnyStream,
        tls::{acceptor, certificate_for, phone_of, provider, Admitted, ALPN},
    },
    phone::client,
};
use crate::{
    boundary::{Admission, AdmittedPhone, FromNetwork, PhonePin, RelayToken},
    network::{Core, Host},
    root_core::{keys::HostKey, tests::support::PHONE},
};

/// A core that signs. Whatever else it is told comes out of the second value.
pub fn core(key: Arc<HostKey>) -> (Core, mpsc::UnboundedReceiver<FromNetwork>) {
    let (core, mut messages) = Core::unconnected();
    let (tell, told) = mpsc::unbounded_channel();
    let signer = core.clone();
    tokio::spawn(async move {
        let relay = "relay.example".to_owned().try_into().unwrap();
        while let Some(message) = messages.recv().await {
            let (call, signature) = match message {
                FromNetwork::SignTls { call, hash } => (call, key.sign_tls(&hash)),
                FromNetwork::SignRelayProof { call, nonce } => {
                    (call, key.sign_relay_proof(&relay, &nonce))
                }
                event => {
                    let _ = tell.send(event);
                    continue;
                }
            };
            signer.answered(call, signature.unwrap());
        }
    });
    (core, told)
}

pub fn admission(pairing: bool) -> Option<Admission> {
    let phone = AdmittedPhone {
        pin: PhonePin(PHONE.phone.transport_key.pin()),
        relay_token: RelayToken::new([1; 16]),
    };
    let pairing = pairing.then(|| RelayToken::new([2; 16]));
    Some(Admission::new(vec![phone], pairing).unwrap())
}

struct TestHost {
    key: Arc<HostKey>,
    acceptor: TlsAcceptor,
}

impl TestHost {
    fn new(admission: Option<Admission>) -> Self {
        let key = Arc::new(HostKey::generate().unwrap());
        let host = Host {
            public_key: key.public_key().unwrap().try_into().unwrap(),
            relay: "relay.example".to_owned().try_into().unwrap(),
        };
        let (_, admitted): (_, Admitted) = watch::channel(admission);
        let acceptor = acceptor(&host, core(key.clone()).0, admitted).unwrap();
        Self { key, acceptor }
    }

    fn pin(&self) -> [u8; 32] {
        *self.key.pin().as_bytes()
    }
}

/// What the host makes of the phone, and whether the phone is content.
async fn shake(acceptor: &TlsAcceptor, client: ClientConfig) -> (Option<PhonePin>, io::Result<()>) {
    let (phone, host) = duplex(64 * 1024);
    let host: AnyStream = Box::new(host);
    let connector = TlsConnector::from(Arc::new(client));
    let name = ServerName::try_from("relayed.invalid").unwrap();
    let phone = async {
        let mut stream = connector.connect(name, phone).await?;
        // The host's refusal comes after the phone's part of the handshake is done.
        stream.read_to_end(&mut Vec::new()).await.map(drop)
    };
    let host = async {
        let stream = acceptor.accept(host).await.ok()?;
        phone_of(&stream)
    };
    let (pin, end) = tokio::join!(host, phone);
    // Without a goodbye, the end of the stream is an error of its own.
    let end = end.or_else(|error| match error.kind() {
        io::ErrorKind::UnexpectedEof => Ok(()),
        _ => Err(error),
    });
    (pin, end)
}

fn another_key() -> Vec<u8> {
    let key = p256::SecretKey::random(&mut rand::rngs::OsRng);
    key.to_pkcs8_der().unwrap().as_bytes().to_vec()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_host_takes_only_the_phones_that_are_admitted() {
    let own = PhonePin(PHONE.phone.transport_key.pin());
    let host = TestHost::new(admission(false));
    let (pin, end) = shake(&host.acceptor, client(host.pin(), &PHONE.transport_pkcs8)).await;
    assert_eq!(pin, Some(own));
    end.unwrap();
    let (pin, end) = shake(&host.acceptor, client(host.pin(), &another_key())).await;
    assert_eq!(pin, None);
    assert!(end.is_err());

    // During pairing any key will do, and the core is told which.
    let host = TestHost::new(admission(true));
    let (pin, _) = shake(&host.acceptor, client(host.pin(), &another_key())).await;
    assert!(pin.is_some_and(|pin| pin != own));

    // Nobody is admitted.
    let host = TestHost::new(None);
    let (pin, _) = shake(&host.acceptor, client(host.pin(), &PHONE.transport_pkcs8)).await;
    assert_eq!(pin, None);
}

/// Each connection has to prove both keys anew.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nothing_is_resumed() {
    let host = TestHost::new(admission(false));
    // Either of the first two alone would do, so the behaviour cannot show that one is missing.
    let config = host.acceptor.config();
    assert_eq!(config.send_tls13_tickets, 0);
    assert!(!config.session_storage.can_cache() && !config.ticketer.enabled());
    assert_eq!(config.max_early_data_size, 0);

    // One client, which keeps every ticket that it gets.
    let client = client(host.pin(), &PHONE.transport_pkcs8);
    let connector = TlsConnector::from(Arc::new(client));
    for _ in 0..2 {
        let (phone, stream) = duplex(64 * 1024);
        let name = ServerName::try_from("relayed.invalid").unwrap();
        let stream: AnyStream = Box::new(stream);
        let phone = async {
            let mut phone = connector.connect(name, phone).await.unwrap();
            let _ = phone.read_to_end(&mut Vec::new()).await;
            phone.get_ref().1.handshake_kind()
        };
        let accept = async { host.acceptor.accept(stream).await.is_ok() };
        let (kind, is_accepted) = tokio::join!(phone, accept);
        assert!(is_accepted);
        assert_eq!(kind, Some(HandshakeKind::Full));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_host_speaks_only_its_own_protocol() {
    let host = TestHost::new(admission(false));
    for protocols in [vec![], vec![b"http/1.1".to_vec()]] {
        let mut client = client(host.pin(), &PHONE.transport_pkcs8);
        client.alpn_protocols = protocols;
        assert_eq!(shake(&host.acceptor, client).await.0, None);
    }
}

/// Anybody who has seen the phone's certificate can show it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_phone_has_to_prove_that_it_holds_its_key() {
    let host = TestHost::new(admission(false));
    let certificate =
        certificate_for(&PHONE.phone.transport_key.spki().try_into().unwrap()).unwrap();
    let load = |key: &[u8]| {
        let key = PrivatePkcs8KeyDer::from(key.to_vec());
        provider()
            .key_provider
            .load_private_key(key.into())
            .unwrap()
    };
    let shown = |key: &[u8]| {
        Some(Arc::new(CertifiedKey::new(
            vec![certificate.clone()],
            load(key),
        )))
    };
    for (shown, is_taken) in [
        (shown(&PHONE.transport_pkcs8), true),
        (shown(&another_key()), false),
        (None, false),
    ] {
        let mut client = client(host.pin(), &PHONE.transport_pkcs8);
        client.client_auth_cert_resolver = Arc::new(Shows(shown));
        assert_eq!(shake(&host.acceptor, client).await.0.is_some(), is_taken);
    }
}

#[derive(Debug)]
struct Shows(Option<Arc<CertifiedKey>>);

impl rustls::client::ResolvesClientCert for Shows {
    fn resolve(
        &self,
        _hints: &[&[u8]],
        _schemes: &[rustls::SignatureScheme],
    ) -> Option<Arc<CertifiedKey>> {
        self.0.clone()
    }

    fn has_certs(&self) -> bool {
        self.0.is_some()
    }
}

/// A `ClientHello` written by hand, as `rustls` can only make those of TLS 1.3 here.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_host_refuses_tls_1_2() {
    use tokio::io::AsyncWriteExt;

    let host = TestHost::new(admission(false));
    let hello = [
        &[3, 3][..],                      // TLS 1.2
        &[7; 32],                         // random
        &[0],                             // no session
        &[0, 2, 0xc0, 0x2b],              // ECDHE-ECDSA-AES128-GCM-SHA256
        &[1, 0],                          // no compression
        &[0, 18],                         // extensions
        &[0, 10, 0, 4, 0, 2, 0, 23],      // P-256
        &[0, 13, 0, 6, 0, 4, 4, 3, 8, 4], // ECDSA with SHA-256
    ]
    .concat();
    let length = u8::try_from(hello.len()).unwrap();
    let record = [&[22, 3, 1, 0, length + 4, 1, 0, 0, length][..], &hello].concat();
    let (mut phone, stream) = duplex(4096);
    phone.write_all(&record).await.unwrap();
    let stream: AnyStream = Box::new(stream);
    let error = host.acceptor.accept(stream).await.err().unwrap();
    assert!(error.to_string().contains("SupportedVersions"), "{error}");
}

/// The phone's side. `chain` and `key` are what the host shows and signs with.
async fn phone_accepts(pin: [u8; 32], chain: CertificateDer<'static>, key: &[u8]) -> bool {
    let provider = provider();
    let key = PrivatePkcs8KeyDer::from(key.to_vec());
    let key = provider.key_provider.load_private_key(key.into()).unwrap();
    let shown = SingleCertAndKey::from(CertifiedKey::new(vec![chain], key));
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(shown));
    config.alpn_protocols = vec![ALPN.to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let client = client(pin, &PHONE.transport_pkcs8);
    shake(&acceptor, client).await.1.is_ok()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_phone_checks_the_key_and_the_handshake_but_not_the_certificates_signature() {
    let key = HostKey::generate().unwrap();
    let other = HostKey::generate().unwrap();
    let pin = *key.pin().as_bytes();
    let secret = |key: &HostKey| {
        let key = p256::SecretKey::from_slice(&key.secret_bytes()).unwrap();
        key.to_pkcs8_der().unwrap().as_bytes().to_vec()
    };
    let certificate =
        |key: &HostKey| certificate_for(&key.public_key().unwrap().try_into().unwrap()).unwrap();

    assert!(phone_accepts(pin, certificate(&key), &secret(&key)).await);
    // The right key is shown, but another signs the handshake.
    assert!(!phone_accepts(pin, certificate(&key), &secret(&other)).await);
    // All of it fits together, but it is another host.
    assert!(!phone_accepts(pin, certificate(&other), &secret(&other)).await);
    // The last byte belongs to the certificate's own signature.
    let mut changed = certificate(&key).to_vec();
    *changed.last_mut().unwrap() ^= 1;
    assert!(phone_accepts(pin, changed.into(), &secret(&key)).await);
}
