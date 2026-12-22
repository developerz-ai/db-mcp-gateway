//! TLS in front of the dev databases, for the tests of what the gateway's own
//! connections verify: a CA minted per test, and a front that upgrades a
//! connection the way the server would, terminates TLS with a certificate of
//! that CA, and hands the rest to the real server.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, IsCa, KeyPair, PKCS_ECDSA_P256_SHA256, PKCS_ECDSA_P384_SHA384,
    PKCS_ECDSA_P521_SHA512, PKCS_ED25519, PKCS_RSA_SHA256, SignatureAlgorithm, date_time_ymd,
};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, aws_lc_rs};
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::server::WebPkiClientVerifier;
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, RootCertStore, ServerConfig,
    SignatureScheme, SupportedProtocolVersion,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};

/// The name the gateway dials the front by.
pub const HOST: &str = "localhost";

/// The certificate the front presents.
#[derive(Debug, Clone, Copy)]
pub enum Leaf {
    Valid,
    OtherHost,
    Expired,
}

/// Whose certificate is in the CA file the client is given.
#[derive(Debug, Clone, Copy)]
pub enum Trusted {
    /// The CA that signed the front's certificate.
    Signer,
    /// Another CA.
    Stranger,
    /// Another CA under the signer's name: only its key tells them apart.
    Namesake,
}

/// Why a client refused the front's certificate.
#[derive(Debug, PartialEq, Eq)]
pub enum Refusal {
    UnknownIssuer,
    BadSignature,
    OtherHost,
    Expired,
}

/// What must be refused, and the reason the client gives.
pub const REFUSED: [(Leaf, Trusted, Refusal); 4] = [
    (Leaf::Valid, Trusted::Stranger, Refusal::UnknownIssuer),
    (Leaf::Valid, Trusted::Namesake, Refusal::BadSignature),
    (Leaf::OtherHost, Trusted::Signer, Refusal::OtherHost),
    (Leaf::Expired, Trusted::Signer, Refusal::Expired),
];

/// Every kind of key a database's certificate may hold.
pub const KEY_KINDS: [&SignatureAlgorithm; 5] = [
    &PKCS_ECDSA_P256_SHA256,
    &PKCS_ECDSA_P384_SHA384,
    &PKCS_ECDSA_P521_SHA512,
    &PKCS_ED25519,
    &PKCS_RSA_SHA256,
];

/// The reason in `err`, if it is a refused certificate.
pub fn refusal(err: &sqlx::Error) -> Option<Refusal> {
    let sqlx::Error::Io(io) = err else {
        return None;
    };
    let rustls::Error::InvalidCertificate(reason) = io.get_ref()?.downcast_ref()? else {
        return None;
    };
    match reason {
        CertificateError::UnknownIssuer => Some(Refusal::UnknownIssuer),
        CertificateError::BadSignature => Some(Refusal::BadSignature),
        CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. } => {
            Some(Refusal::OtherHost)
        }
        CertificateError::Expired | CertificateError::ExpiredContext { .. } => {
            Some(Refusal::Expired)
        }
        _ => None,
    }
}

/// Everything `err` can print, its sources included.
pub fn rendered(err: &(dyn std::error::Error + 'static)) -> String {
    let mut text = format!("{err:?}");
    let mut next = Some(err);
    while let Some(err) = next {
        text.push_str(&format!("\n{err}"));
        next = err.source();
    }
    text
}

/// Whether `text` holds the password of `url`, as the URL writes it or as the
/// server gets it.
pub fn holds_password_of(text: &str, url: &str) -> bool {
    let url = url::Url::parse(url).expect("database url");
    let written = url.password().expect("the dev database has a password");
    let pair = format!("p={}", written.replace('+', "%2B").replace('&', "%26"));
    let (_, sent) = url::form_urlencoded::parse(pair.as_bytes())
        .next()
        .expect("one pair");
    text.contains(written) || text.contains(sent.as_ref())
}

#[test]
#[serial_test::parallel(world)]
fn a_password_is_found_in_both_its_forms() {
    let url = "postgres://u:p%40s+s%26@db.test/app";
    for text in ["said p%40s+s%26 aloud", "said p@s+s& aloud"] {
        assert!(holds_password_of(text, url), "{text}");
    }
    assert!(!holds_password_of("said p@s s& aloud", url));
}

/// A certificate authority of the test's own.
pub struct Ca {
    name: String,
    issuer: CertifiedIssuer<'static, KeyPair>,
    kind: &'static SignatureAlgorithm,
}

impl Ca {
    pub fn new() -> Self {
        Self::of_kind(&PKCS_ECDSA_P256_SHA256)
    }

    /// The CA and every certificate it signs hold a key of `kind`.
    pub fn of_kind(kind: &'static SignatureAlgorithm) -> Self {
        Self::named(format!("test CA {}", uuid::Uuid::new_v4()), kind)
    }

    fn named(name: String, kind: &'static SignatureAlgorithm) -> Self {
        let mut params = CertificateParams::new(Vec::<String>::new()).expect("CA params");
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.distinguished_name = DistinguishedName::new();
        params
            .distinguished_name
            .push(DnType::CommonName, name.as_str());
        let key = KeyPair::generate_for(kind).expect("CA key");
        let issuer = CertifiedIssuer::self_signed(params, key).expect("CA certificate");
        Self { name, issuer, kind }
    }

    /// The CA file of a client that trusts `trusted`.
    pub fn write_ca_file(&self, trusted: Trusted, dir: &Path) -> PathBuf {
        let pem = match trusted {
            Trusted::Signer => self.issuer.pem(),
            Trusted::Stranger => Self::of_kind(self.kind).issuer.pem(),
            Trusted::Namesake => Self::named(self.name.clone(), self.kind).issuer.pem(),
        };
        let path = dir.join(format!("{}.pem", uuid::Uuid::new_v4().simple()));
        std::fs::write(&path, pem).expect("write the CA file");
        path
    }

    /// A client certificate and its key, as `sslcert` and `sslkey` take them.
    pub fn write_client(&self, dir: &Path) -> (PathBuf, PathBuf) {
        let mut params = CertificateParams::new(Vec::<String>::new()).expect("client params");
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        let key = KeyPair::generate_for(self.kind).expect("client key");
        let cert = params.signed_by(&key, &self.issuer).expect("client cert");
        let (cert_path, key_path) = (dir.join("client.pem"), dir.join("client.key"));
        std::fs::write(&cert_path, cert.pem()).expect("write the client certificate");
        std::fs::write(&key_path, key.serialize_pem()).expect("write the client key");
        (cert_path, key_path)
    }

    /// The server's side of a handshake.
    pub fn acceptor(&self, leaf: Leaf) -> TlsAcceptor {
        self.build(leaf, rustls::ALL_VERSIONS, false)
    }

    /// [`Self::acceptor`] that speaks `version` alone.
    pub fn acceptor_for(&self, version: &'static SupportedProtocolVersion) -> TlsAcceptor {
        self.build(Leaf::Valid, &[version], false)
    }

    /// [`Self::acceptor`] that takes only clients with a certificate of this
    /// CA.
    pub fn mutual_acceptor(&self) -> TlsAcceptor {
        self.build(Leaf::Valid, rustls::ALL_VERSIONS, true)
    }

    fn build(
        &self,
        leaf: Leaf,
        versions: &[&'static SupportedProtocolVersion],
        mutual: bool,
    ) -> TlsAcceptor {
        let host = match leaf {
            Leaf::OtherHost => "db.elsewhere.test",
            Leaf::Valid | Leaf::Expired => HOST,
        };
        let mut params = CertificateParams::new(vec![host.to_owned()]).expect("leaf params");
        if matches!(leaf, Leaf::Expired) {
            params.not_before = date_time_ymd(2020, 1, 1);
            params.not_after = date_time_ymd(2021, 1, 1);
        }
        let key = KeyPair::generate_for(self.kind).expect("leaf key");
        let cert = params.signed_by(&key, &self.issuer).expect("leaf cert");
        let config = ServerConfig::builder_with_provider(provider())
            .with_protocol_versions(versions)
            .expect("protocol versions");
        let config = if mutual {
            let mut roots = RootCertStore::empty();
            roots.add(self.issuer.der().clone()).expect("client root");
            let verifier = WebPkiClientVerifier::builder_with_provider(roots.into(), provider())
                .build()
                .expect("client verifier");
            config.with_client_cert_verifier(verifier)
        } else {
            config.with_no_client_auth()
        };
        let config = config
            .with_single_cert(
                vec![cert.der().clone()],
                PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
            )
            .expect("server config");
        TlsAcceptor::from(Arc::new(config))
    }
}

fn provider() -> Arc<CryptoProvider> {
    Arc::new(aws_lc_rs::default_provider())
}

/// A running front: its port and what came in on it.
pub struct Front {
    pub port: u16,
    seen: Arc<Seen>,
}

#[derive(Default)]
struct Seen {
    completed: AtomicUsize,
    in_the_clear: AtomicUsize,
}

impl Front {
    /// How many handshakes a client completed: it sends its login only after
    /// one.
    pub fn completed(&self) -> usize {
        self.seen.completed.load(Ordering::SeqCst)
    }

    /// Neither over TLS nor, refused that, without it.
    pub fn got_no_login(&self) -> bool {
        self.completed() == 0 && self.seen.in_the_clear.load(Ordering::SeqCst) == 0
    }
}

/// TLS in front of the Postgres at `upstream`, which speaks none.
pub async fn postgres_front(acceptor: TlsAcceptor, upstream: (String, u16)) -> Front {
    front(move |client, seen| {
        let (acceptor, upstream) = (acceptor.clone(), upstream.clone());
        async move { serve_postgres(client, acceptor, upstream, &seen).await }
    })
    .await
}

/// TLS in front of the MySQL at `upstream`. That one speaks TLS too, and the
/// front has to with it: what a client sends as its login depends on whether
/// the server is encrypted.
pub async fn mysql_front(acceptor: TlsAcceptor, upstream: (String, u16)) -> Front {
    front(move |client, seen| {
        let (acceptor, upstream) = (acceptor.clone(), upstream.clone());
        async move { serve_mysql(client, acceptor, upstream, &seen).await }
    })
    .await
}

async fn front<F>(serve: impl Fn(TcpStream, Arc<Seen>) -> F + Send + 'static) -> Front
where
    F: Future<Output = std::io::Result<()>> + Send + 'static,
{
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let seen = Arc::<Seen>::default();
    let counts = seen.clone();
    tokio::spawn(async move {
        while let Ok((client, _)) = listener.accept().await {
            // Ends with an error whenever the client refuses the certificate.
            tokio::spawn(serve(client, counts.clone()));
        }
    });
    Front { port, seen }
}

async fn serve_postgres(
    mut client: TcpStream,
    acceptor: TlsAcceptor,
    upstream: (String, u16),
    seen: &Seen,
) -> std::io::Result<()> {
    const SSL_REQUEST: [u8; 8] = [0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f];
    let mut request = [0; 8];
    client.read_exact(&mut request).await?;
    if request != SSL_REQUEST {
        seen.in_the_clear.fetch_add(1, Ordering::SeqCst);
        return Ok(());
    }
    client.write_all(b"S").await?;
    let mut client = acceptor.accept(client).await?;
    seen.completed.fetch_add(1, Ordering::SeqCst);
    let mut server = TcpStream::connect(upstream).await?;
    tokio::io::copy_bidirectional(&mut client, &mut server).await?;
    Ok(())
}

async fn serve_mysql(
    mut client: TcpStream,
    acceptor: TlsAcceptor,
    upstream: (String, u16),
    seen: &Seen,
) -> std::io::Result<()> {
    // Its capabilities, a 4-byte packet limit, a charset and 23 zeros: the
    // login packet up to where the user name would start.
    const SSL_REQUEST_LEN: usize = 32;
    let mut server = TcpStream::connect(upstream).await?;
    client.write_all(&read_packet(&mut server).await?).await?;
    let request = read_packet(&mut client).await?;
    if request.len() != 4 + SSL_REQUEST_LEN {
        seen.in_the_clear.fetch_add(1, Ordering::SeqCst);
        return Ok(());
    }
    server.write_all(&request).await?;
    let mut client = acceptor.accept(client).await?;
    seen.completed.fetch_add(1, Ordering::SeqCst);
    let config = ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .expect("protocol versions")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(DevServer))
        .with_no_client_auth();
    let name = ServerName::try_from(HOST).expect("host name");
    let mut server = TlsConnector::from(Arc::new(config))
        .connect(name, server)
        .await?;
    tokio::io::copy_bidirectional(&mut client, &mut server).await?;
    Ok(())
}

/// One MySQL packet, its header (three bytes of length, one of sequence)
/// included.
async fn read_packet(stream: &mut TcpStream) -> std::io::Result<Vec<u8>> {
    let mut packet = vec![0; 4];
    stream.read_exact(&mut packet).await?;
    let len = u32::from_le_bytes([packet[0], packet[1], packet[2], 0]) as usize;
    packet.resize(4 + len, 0);
    stream.read_exact(&mut packet[4..]).await?;
    Ok(packet)
}

/// Accepts the certificate the dev MySQL made for itself, which names no host.
#[derive(Debug)]
struct DevServer;

impl ServerCertVerifier for DevServer {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}
