//! Connecting to the relay. Its certificate is checked against the public authorities. That keeps
//! others from seeing who talks to whom; the phones' own TLS inside does not depend on it (3.1).

#[cfg(test)]
use std::net::SocketAddr;
use std::{fmt::Write, io, sync::Arc, time::Duration};

use rustls::{pki_types::ServerName, version::TLS13, ClientConfig, RootCertStore};
use sha2::{Digest, Sha256};
use tokio::{
    net::{lookup_host, TcpStream},
    time::timeout,
};
use tokio_rustls::TlsConnector;
use tokio_tungstenite::client_async_with_config;

use super::{
    socket::{config, AnyStream, Ended, Socket},
    tls::provider,
};
use crate::network::Host;

/// As much as the relay takes at once.
const MAX_MESSAGE_BYTES: usize = 1024 * 1024;
/// For one address. One that does not answer must not use up the time of the others.
const ADDRESS_TIMEOUT: Duration = Duration::from_secs(3);

/// Which of the host's two paths.
#[derive(Clone, Copy, Debug)]
pub enum End {
    Control,
    Data,
}

enum Way {
    Https(TlsConnector),
    /// To a relay in the same test, without TLS.
    #[cfg(test)]
    Local(SocketAddr),
    /// The other end of each connection goes to the test.
    #[cfg(test)]
    Piped(Pipes),
}

#[cfg(test)]
pub type Pipes = tokio::sync::mpsc::UnboundedSender<tokio::io::DuplexStream>;

pub struct Dial {
    relay: String,
    /// In hexadecimal, as in the path.
    pin: String,
    way: Way,
}

impl Dial {
    fn new(host: &Host, way: Way) -> Self {
        let pin = Sha256::digest(host.public_key)
            .iter()
            .fold(String::new(), |mut pin, byte| {
                write!(pin, "{byte:02x}").expect("a String takes everything");
                pin
            });
        Self {
            relay: host.relay.as_str().to_owned(),
            pin,
            way,
        }
    }

    pub fn https(host: &Host) -> Result<Self, rustls::Error> {
        Ok(Self::new(host, Way::Https(public_tls()?)))
    }

    #[cfg(test)]
    pub fn local(host: &Host, address: SocketAddr) -> Self {
        Self::new(host, Way::Local(address))
    }

    #[cfg(test)]
    pub fn piped(host: &Host, pipes: Pipes) -> Self {
        Self::new(host, Way::Piped(pipes))
    }

    /// The caller has to limit the time.
    pub async fn connect(&self, end: End) -> Result<Socket, Ended> {
        let path = match end {
            End::Control => "host",
            End::Data => "data",
        };
        let url = format!("wss://{}/relay/{path}/{}", self.relay, self.pin);
        let stream = self.stream().await.map_err(io_error)?;
        let (socket, _) =
            client_async_with_config(url, stream, Some(config(MAX_MESSAGE_BYTES))).await?;
        Ok(Socket::new(socket))
    }

    async fn stream(&self) -> io::Result<AnyStream> {
        Ok(match &self.way {
            Way::Https(connector) => {
                let stream = connect_to_any(&self.relay).await?;
                let name = ServerName::try_from(self.relay.clone()).map_err(io::Error::other)?;
                Box::new(connector.connect(name, stream).await?)
            }
            #[cfg(test)]
            Way::Local(address) => Box::new(TcpStream::connect(address).await?),
            #[cfg(test)]
            Way::Piped(pipes) => {
                let (ours, theirs) = tokio::io::duplex(64 * 1024);
                pipes.send(theirs).map_err(io::Error::other)?;
                Box::new(ours)
            }
        })
    }
}

/// Trusts the public authorities, and nothing that this machine adds to them.
fn public_tls() -> Result<TlsConnector, rustls::Error> {
    let roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let config = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&TLS13])?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(TlsConnector::from(Arc::new(config)))
}

fn io_error(error: io::Error) -> Ended {
    tokio_tungstenite::tungstenite::Error::Io(error).into()
}

async fn connect_to_any(relay: &str) -> io::Result<TcpStream> {
    let mut last = io::Error::other("the relay's name has no address");
    for address in lookup_host((relay, 443)).await? {
        match timeout(ADDRESS_TIMEOUT, TcpStream::connect(address)).await {
            Ok(Ok(stream)) => {
                stream.set_nodelay(true)?;
                return Ok(stream);
            }
            Ok(Err(error)) => last = error,
            Err(_) => last = io::ErrorKind::TimedOut.into(),
        }
    }
    Err(last)
}

#[cfg(test)]
mod tests {
    use rcgen::{generate_simple_self_signed, CertifiedKey};
    use rustls::{pki_types::PrivatePkcs8KeyDer, ServerConfig};
    use tokio::io::duplex;
    use tokio_rustls::TlsAcceptor;

    use super::*;

    #[tokio::test]
    async fn a_relay_without_a_public_certificate_is_refused() {
        let name = "relay.example";
        let CertifiedKey { cert, signing_key } =
            generate_simple_self_signed([name.to_owned()]).unwrap();
        let key = PrivatePkcs8KeyDer::from(signing_key.serialize_der());
        let server = ServerConfig::builder_with_provider(provider())
            .with_protocol_versions(&[&TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert.der().clone()], key.into())
            .unwrap();
        let (ours, theirs) = duplex(16 * 1024);
        let acceptor = TlsAcceptor::from(Arc::new(server));
        let connector = public_tls().unwrap();
        let connect = connector.connect(ServerName::try_from(name).unwrap(), ours);
        let (end, _) = tokio::join!(connect, acceptor.accept(theirs));
        let error = end.err().unwrap().to_string();
        assert!(error.contains("UnknownIssuer"), "{error}");
    }
}
