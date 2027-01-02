//! A phone, simulated: it knows the relay, the host's pin and its own keys, and trusts nothing else.

use std::{net::SocketAddr, sync::Arc, time::Duration};

use alohomora_protocol::{
    host_message::Body, load, Answer, HostMessage, Outcome, Pending, PhoneHello, Settled, Shown,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use rcgen::{CertificateParams, KeyPair};
use rustls::{
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::verify_tls13_signature,
    pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName, UnixTime},
    server::ParsedCertificate,
    version::TLS13,
    ClientConfig, DigitallySignedStruct, Error, SignatureScheme,
};
use sha2::{Digest, Sha256};
use tokio::{
    net::TcpStream,
    time::{timeout_at, Instant},
};
use tokio_rustls::TlsConnector;
use tokio_tungstenite::{
    client_async,
    tungstenite::{client::IntoClientRequest, http::HeaderValue},
};

use super::super::{
    frame::{pad, unpad},
    phone::carried_by,
    socket::{AnyStream, Socket},
    tls::{provider, ALPN},
    wire::{load as load_frame, Said as RelaySaid},
};
use crate::root_core::{
    requests::tests::phone::{check, Said, Shows},
    tests::support::TestPhone,
};

/// The checks that a phone has to make of the host (9.3): the key, and the handshake's signature.
/// Not the certificate's own signature.
#[derive(Debug)]
pub struct PinnedHost(pub [u8; 32]);

impl ServerCertVerifier for PinnedHost {
    fn verify_server_cert(
        &self,
        certificate: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let key = ParsedCertificate::try_from(certificate)?.subject_public_key_info();
        (Sha256::digest(&key)[..] == self.0)
            .then(ServerCertVerified::assertion)
            .ok_or_else(|| Error::General("another host".into()))
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _certificate: &CertificateDer<'_>,
        _signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(Error::General("TLS 1.2".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        let algorithms = provider().signature_verification_algorithms;
        verify_tls13_signature(message, certificate, signature, &algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ECDSA_NISTP256_SHA256]
    }
}

/// The phone's side of TLS. `key` is the PKCS #8 of its transport key.
pub fn client(host_pin: [u8; 32], key: &[u8]) -> ClientConfig {
    let key = PrivatePkcs8KeyDer::from(key.to_vec());
    let pair = KeyPair::try_from(&key).unwrap();
    let certificate = CertificateParams::default().self_signed(&pair).unwrap();
    let mut config = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&TLS13])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PinnedHost(host_pin)))
        .with_client_auth_cert(vec![certificate.der().clone()], key.into())
        .unwrap();
    config.alpn_protocols = vec![ALPN.to_vec()];
    config
}

/// The way to a host: the public key that the phone knows, and the relay.
#[derive(Clone)]
pub struct Way {
    pub host: Vec<u8>,
    pub relay: SocketAddr,
}

#[derive(Debug)]
pub enum NoWay {
    /// With the relay's code, if it gave one.
    Relay(#[allow(dead_code)] String),
    Tls(#[allow(dead_code)] std::io::Error),
    Host(#[allow(dead_code)] String),
}

pub struct Session<'a> {
    pub phone: &'a TestPhone,
    pub socket: Socket,
    host: Vec<u8>,
}

impl Way {
    fn pin(&self) -> [u8; 32] {
        Sha256::digest(&self.host).into()
    }

    /// Through the relay, but no further.
    async fn tunnel(&self, token: &[u8]) -> Result<AnyStream, NoWay> {
        let relay = |error: &dyn std::fmt::Display| NoWay::Relay(error.to_string());
        let stream = TcpStream::connect(self.relay).await;
        let stream: AnyStream = Box::new(stream.map_err(|error| relay(&error))?);
        let url = format!(
            "ws://{}/relay/phone/{}",
            self.relay,
            hex::encode(self.pin())
        );
        let mut request = url.into_client_request().unwrap();
        let bearer = format!("Bearer {}", URL_SAFE_NO_PAD.encode(token));
        let bearer = HeaderValue::from_str(&bearer).unwrap();
        request.headers_mut().insert("authorization", bearer);
        let socket = client_async(request, stream).await;
        let mut socket = Socket::new(socket.map_err(|error| relay(&error))?.0);
        let matched = socket.receive().await.map_err(|error| relay(&error))?;
        assert_eq!(load_frame(&matched), Some(RelaySaid::Matched));
        Ok(carried_by(socket))
    }

    pub async fn connect<'a>(&self, phone: &'a TestPhone) -> Result<Session<'a>, NoWay> {
        self.connect_as(phone, &phone.transport_pkcs8).await
    }

    /// With this key for TLS.
    pub async fn connect_as<'a>(
        &self,
        phone: &'a TestPhone,
        key: &[u8],
    ) -> Result<Session<'a>, NoWay> {
        self.connect_by(phone, &phone.phone.relay_token, key).await
    }

    /// With the token that the host gave it at pairing.
    pub async fn connect_with<'a>(
        &self,
        phone: &'a TestPhone,
        token: &[u8],
    ) -> Result<Session<'a>, NoWay> {
        self.connect_by(phone, token, &phone.transport_pkcs8).await
    }

    async fn connect_by<'a>(
        &self,
        phone: &'a TestPhone,
        token: &[u8],
        key: &[u8],
    ) -> Result<Session<'a>, NoWay> {
        let socket = self.open(token, key).await?;
        let mut session = Session {
            phone,
            socket,
            host: self.host.clone(),
        };
        let firebase_id = phone.firebase_id.as_str().to_owned();
        session.say(PhoneHello { firebase_id }).await;
        Ok(session)
    }

    /// A phone that is not paired yet. It says nothing by itself.
    pub async fn connect_to_pair<'a>(
        &self,
        phone: &'a TestPhone,
        pair_token: &[u8],
    ) -> Result<Session<'a>, NoWay> {
        Ok(Session {
            phone,
            socket: self.open(pair_token, &phone.transport_pkcs8).await?,
            host: self.host.clone(),
        })
    }

    /// Through the relay to the host itself.
    async fn open(&self, token: &[u8], key: &[u8]) -> Result<Socket, NoWay> {
        let stream = self.tunnel(token).await?;
        let connector = TlsConnector::from(Arc::new(client(self.pin(), key)));
        let name = ServerName::try_from("relayed.invalid").unwrap();
        let stream = connector.connect(name, stream).await.map_err(NoWay::Tls)?;
        let stream: AnyStream = Box::new(stream);
        // What OkHttp sends. The host must not agree to it.
        let mut request = "wss://relayed.invalid/".into_client_request().unwrap();
        let offer = HeaderValue::from_static("permessage-deflate");
        request
            .headers_mut()
            .insert("sec-websocket-extensions", offer);
        let (socket, response) = client_async(request, stream)
            .await
            .map_err(|error| NoWay::Host(error.to_string()))?;
        assert!(!response.headers().contains_key("sec-websocket-extensions"));
        Ok(Socket::new(socket))
    }
}

impl Session<'_> {
    pub async fn say(&mut self, message: impl Into<Said>) {
        let message = message.into().0.try_into().unwrap();
        // The connection may just have ended, which the next message to read tells.
        let _ = self.socket.send(pad(&message)).await;
    }

    /// `None` once the host has closed the connection.
    pub async fn next(&mut self) -> Option<Body> {
        let frame = self.socket.receive().await.ok()?;
        assert_eq!(frame.len() % 1024, 0);
        let message: HostMessage = load(unpad(&frame).unwrap().as_bytes()).unwrap();
        message.body
    }

    /// Connected, as long as nobody says anything. Unlike one that sleeps, this answers the host's pings.
    pub async fn stays_for(&mut self, time: Duration) {
        let end = Instant::now() + time;
        while let Ok(next) = timeout_at(end, self.next()).await {
            assert!(matches!(next, Some(Body::AllPendingSent(_))), "{next:?}");
        }
    }

    /// What the phone shows of it, if it holds.
    pub fn check(&self, pending: Pending) -> Shows {
        check(self.phone, &self.host, pending).unwrap()
    }

    /// Everything that waits for this phone.
    pub async fn list(&mut self) -> Vec<Shows> {
        let mut list = Vec::new();
        loop {
            match self.next().await.expect("the connection ended") {
                Body::Pending(pending) => {
                    list.push(self.check(pending));
                }
                Body::AllPendingSent(_) => return list,
                other => panic!("{other:?}"),
            }
        }
    }

    /// The one request that waits. The phone posts a notification for it.
    pub async fn fetch(&mut self) -> Shows {
        let list = self.list().await;
        let [shows] = &list[..] else {
            panic!("{list:?}");
        };
        self.say(shows.received(Shown::Notified)).await;
        shows.clone()
    }

    pub async fn settled(&mut self) -> Settled {
        match self.next().await {
            Some(Body::Settled(settled)) => settled,
            other => panic!("{other:?}"),
        }
    }

    pub async fn answer(&mut self, answer: Answer) -> Outcome {
        let hash = answer.request_hash.clone();
        self.say(answer).await;
        let settled = self.settled().await;
        assert_eq!(settled.request_hash, hash);
        settled.outcome()
    }

    pub async fn leave(self) {
        self.socket.close().await;
    }
}
