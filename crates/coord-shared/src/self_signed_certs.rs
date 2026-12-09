//! TLS utilities for mutual TLS (mTLS) connections.
//!
//! Both directions can pin the cohort's CA root. [`CohortTrust`] selects, for one side of a
//! connection, whether the peer's certificate must chain to a pinned root or whether any
//! (typically self-signed) certificate is accepted:
//!
//! - A client passes it to [`setup_client_with_mode`] to authenticate the server: chain, server
//!   usage and the dialed name are checked.
//! - A server passes it to [`server_tls_config_with_mode`] to authenticate clients: chain and
//!   client usage are checked. Either way the client is identified by its certificate's public
//!   key and enrollment is checked at the JSON-RPC method layer.

use crate::CoordinatorError;
use jsonrpsee::async_client::Client;
use jsonrpsee::client_transport::ws::WsTransportClientBuilder;
use jsonrpsee::core::client::ClientBuilder;
use rustls::client::danger::{ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::CertificateDer;
use rustls::pki_types::PrivateKeyDer;
use rustls::pki_types::PrivatePkcs8KeyDer;
use rustls::pki_types::ServerName;
use rustls::pki_types::UnixTime;
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::ClientConfig;
use rustls::DistinguishedName;
use std::sync::Arc;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use url::Url;

/// Server-side verifier that accepts any self-signed client certificate.
///
/// Skips chain validation entirely; used when clients authenticate with
/// self-signed certs that have no CA anchor.
#[derive(Debug)]
pub struct SelfSignedClientVerifier;

/// Client-side verifier that accepts any self-signed server certificate.
///
/// Skips chain validation entirely; used when the server presents a self-signed
/// cert that has no CA anchor.
#[derive(Debug)]
pub struct SelfSignedServerVerifier;

impl ClientCertVerifier for SelfSignedClientVerifier {
    /// Returns no CA hint subjects — chain validation is not performed.
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    /// Accepts any client certificate unconditionally.
    fn verify_client_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        Ok(ClientCertVerified::assertion())
    }

    /// Verifies the TLS 1.2 handshake signature using the ring crypto provider.
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }

    /// Verifies the TLS 1.3 handshake signature using the ring crypto provider.
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }

    /// Returns the signature schemes supported by the ring crypto provider.
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

impl ServerCertVerifier for SelfSignedServerVerifier {
    /// Accepts any server certificate unconditionally.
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

    /// Verifies the TLS 1.2 handshake signature using the ring crypto provider.
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }

    /// Verifies the TLS 1.3 handshake signature using the ring crypto provider.
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }

    /// Returns the signature schemes supported by the ring crypto provider.
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Generates a self-signed certificate for the server, valid for `localhost` and `127.0.0.1`.
pub fn server_cert() -> Arc<rcgen::CertifiedKey<rcgen::KeyPair>> {
    let subject_alt_names = vec!["localhost".to_string(), "127.0.0.1".to_string()];

    Arc::new(
        rcgen::generate_simple_self_signed(subject_alt_names)
            .expect("cert generation with fixed subject alt names never fails"),
    )
}

/// Generates a self-signed certificate for a client.
pub fn client_cert() -> Arc<rcgen::CertifiedKey<rcgen::KeyPair>> {
    let subject_alt_names = vec!["client".to_string()];

    Arc::new(
        rcgen::generate_simple_self_signed(subject_alt_names)
            .expect("cert generation with fixed subject alt names never fails"),
    )
}

/// Parses a CA root certificate given as PEM (`-----BEGIN CERTIFICATE-----`) or raw DER.
pub fn parse_ca_root(bytes: &[u8]) -> Result<CertificateDer<'static>, CoordinatorError> {
    use rustls::pki_types::pem::PemObject;
    if bytes.is_empty() {
        return Err(CoordinatorError::TlsConfigError(
            "CA root certificate is empty".to_owned(),
        ));
    }
    if bytes.trim_ascii_start().starts_with(b"-----BEGIN") {
        CertificateDer::from_pem_slice(bytes).map_err(|e| {
            CoordinatorError::TlsConfigError(format!("invalid PEM CA root certificate: {e}"))
        })
    } else {
        Ok(CertificateDer::from(bytes.to_vec()))
    }
}

/// Which peer certificates one side of an mTLS connection accepts.
///
/// The same value works in both directions; each side applies the checks that fit its role:
///
/// - **Client** (authenticating the server, [`setup_client_with_mode`]): the server certificate
///   must chain to the root, allow server authentication, and carry a SAN matching the dialed
///   address. Rotating the server's leaf under the same root needs no client config change.
/// - **Server** (authenticating clients, [`server_tls_config_with_mode`]): the client
///   certificate must chain to the root and allow client authentication. There is no name check,
///   since client certificates do not name network endpoints. Either way the client must prove
///   possession of its key, and the server identifies it by its certificate's public key
///   (enrollment and admission are checked at the JSON-RPC method layer).
#[derive(Clone, Debug)]
pub enum CohortTrust {
    /// Production: the peer certificate must chain to this pinned private root (the cohort's
    /// CA), via standard rustls WebPKI validation.
    PinnedRoot(CertificateDer<'static>),
    /// Local development ONLY: accepts any (typically self-signed) peer certificate and verifies
    /// NOTHING about the peer's identity beyond key possession. Must be an explicit opt-in at
    /// the configuration layer above this crate; never a silent default for non-local
    /// deployments.
    DevSelfSigned,
}

/// Builds a `rustls::ServerConfig` for mTLS, authenticating clients according to `mode`.
pub fn server_tls_config_with_mode(
    cert_der: Vec<u8>,
    key_der: Vec<u8>,
    mode: CohortTrust,
) -> Result<rustls::ServerConfig, CoordinatorError> {
    let certs = vec![CertificateDer::from(cert_der)];
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der));
    let verifier: Arc<dyn ClientCertVerifier> = match mode {
        CohortTrust::PinnedRoot(root) => {
            let mut roots = rustls::RootCertStore::empty();
            roots
                .add(root)
                .map_err(|e| CoordinatorError::TlsConfigError(e.to_string()))?;
            rustls::server::WebPkiClientVerifier::builder(Arc::new(roots))
                .build()
                .map_err(|e| CoordinatorError::TlsConfigError(e.to_string()))?
        }
        CohortTrust::DevSelfSigned => Arc::new(SelfSignedClientVerifier {}),
    };

    rustls::ServerConfig::builder()
        .with_client_cert_verifier(verifier)
        .with_single_cert(certs, key)
        .map_err(|e| CoordinatorError::TlsConfigError(e.to_string()))
}

/// Builds a `rustls::ServerConfig` for mTLS using `SelfSignedClientVerifier`.
///
/// Clients must present a certificate, but chain validation is skipped. Backward-compatible
/// wrapper for [`server_tls_config_with_mode`] with [`CohortTrust::DevSelfSigned`].
pub fn server_tls_config(
    cert_der: Vec<u8>,
    key_der: Vec<u8>,
) -> Result<rustls::ServerConfig, CoordinatorError> {
    server_tls_config_with_mode(cert_der, key_der, CohortTrust::DevSelfSigned)
}

/// Builds a `rustls::ClientConfig` for mTLS, presenting the given client certificate.
fn client_tls_config(
    cert_der: Vec<u8>,
    key_der: Vec<u8>,
) -> Result<ClientConfig, CoordinatorError> {
    let certs = vec![CertificateDer::from(cert_der)];
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der));

    ClientConfig::builder()
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_client_auth_cert(certs, key)
        .map_err(|e| CoordinatorError::TlsConfigError(e.to_string()))
}

/// Builds the client-side TLS config, authenticating the server according to `mode`.
fn client_tls_config_for_mode(
    cert_der: Vec<u8>,
    key_der: Vec<u8>,
    mode: CohortTrust,
) -> Result<ClientConfig, CoordinatorError> {
    match mode {
        CohortTrust::PinnedRoot(root) => {
            let mut roots = rustls::RootCertStore::empty();
            roots
                .add(root)
                .map_err(|e| CoordinatorError::TlsConfigError(e.to_string()))?;
            let certs = vec![CertificateDer::from(cert_der)];
            let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der));
            ClientConfig::builder()
                .with_root_certificates(roots)
                .with_client_auth_cert(certs, key)
                .map_err(|e| CoordinatorError::TlsConfigError(e.to_string()))
        }
        CohortTrust::DevSelfSigned => {
            let mut tls_config = client_tls_config(cert_der, key_der)?;
            tls_config
                .dangerous()
                .set_certificate_verifier(Arc::new(SelfSignedServerVerifier {}));
            Ok(tls_config)
        }
    }
}

/// Maps a failed client TLS handshake to a typed error.
///
/// Only a rejected server certificate means "the server was reached but is not the cohort"
/// (`ServerIdentityError`). Transport faults during the handshake (reset, EOF, timeout) and
/// other protocol failures (alerts, a non-TLS peer) are reported as `ConnectError`, so flaky
/// networks never masquerade as identity failures.
fn classify_handshake_error(error: std::io::Error) -> CoordinatorError {
    let rustls_error = error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<rustls::Error>());
    match rustls_error {
        Some(
            rustls::Error::InvalidCertificate(_)
            | rustls::Error::NoCertificatesPresented
            | rustls::Error::UnsupportedNameType,
        ) => CoordinatorError::ServerIdentityError(error.to_string()),
        _ => CoordinatorError::ConnectError(error.to_string()),
    }
}

/// Connects to a remote WebSocket server over mTLS and returns a `Client`, authenticating the
/// server according to `mode`.
///
/// Errors: `ConnectError` if the server is unreachable or the connection fails for transport
/// reasons; `ServerIdentityError` if the server was reached but its certificate was rejected.
pub async fn setup_client_with_mode(
    addr: &str,
    port: u16,
    cert_der: Vec<u8>,
    key_der: Vec<u8>,
    mode: CohortTrust,
) -> Result<Client, CoordinatorError> {
    let full_addr = format!("{}:{}", addr, port);
    let url = format!("wss://{}/", full_addr);
    let tls_config = client_tls_config_for_mode(cert_der, key_der, mode)?;

    let tls_connector = TlsConnector::from(Arc::new(tls_config));
    let tcp_stream = TcpStream::connect(&full_addr)
        .await
        .map_err(|e| CoordinatorError::ConnectError(e.to_string()))?;
    let domain = ServerName::try_from(addr)
        .map_err(|e| CoordinatorError::ConnectError(e.to_string()))?
        .to_owned();
    let tls_stream = tls_connector
        .connect(domain, tcp_stream)
        .await
        .map_err(classify_handshake_error)?;

    let (sender, receiver) = WsTransportClientBuilder::default()
        .build_with_stream(
            Url::parse(&url).map_err(|e| CoordinatorError::ConnectError(e.to_string()))?,
            tls_stream,
        )
        .await
        .map_err(|e| CoordinatorError::ConnectError(e.to_string()))?;

    Ok(ClientBuilder::default().build_with_tokio(sender, receiver))
}

/// Connects to a remote WebSocket server over mTLS and returns a `Client`.
///
/// Backward-compatible wrapper for [`setup_client_with_mode`] with
/// [`CohortTrust::DevSelfSigned`]: server certificate chain validation is skipped via
/// `SelfSignedServerVerifier`.
pub async fn setup_client(
    addr: &str,
    port: u16,
    cert_der: Vec<u8>,
    key_der: Vec<u8>,
) -> Result<Client, CoordinatorError> {
    setup_client_with_mode(addr, port, cert_der, key_der, CohortTrust::DevSelfSigned).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use hyper_util::rt::TokioIo;
    use hyper_util::service::TowerToHyperService;
    use jsonrpsee::server::{RpcModule, Server};
    use rcgen::{
        BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    };
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    fn install_provider() {
        let _ = rustls::crypto::ring::default_provider().install_default();
    }

    /// A private CA: its root certificate plus an issuer for signing leaves.
    struct TestCa {
        root_der: CertificateDer<'static>,
        issuer: Issuer<'static, KeyPair>,
    }

    impl TestCa {
        fn new() -> Self {
            let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
            params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            let key = KeyPair::generate().unwrap();
            let root_der = params.self_signed(&key).unwrap().der().clone();
            let issuer = Issuer::new(params, key);
            Self { root_der, issuer }
        }

        /// Issues a server leaf with SAN `IP 127.0.0.1`; returns (cert DER, PKCS#8 key DER).
        fn issue_leaf(&self) -> (Vec<u8>, Vec<u8>) {
            self.issue(&["127.0.0.1"], &[])
        }

        /// Issues a leaf with the given SANs and extended key usages (none: unrestricted).
        fn issue(&self, sans: &[&str], ekus: &[ExtendedKeyUsagePurpose]) -> (Vec<u8>, Vec<u8>) {
            let mut params =
                CertificateParams::new(sans.iter().map(|san| san.to_string()).collect::<Vec<_>>())
                    .unwrap();
            params.extended_key_usages = ekus.to_vec();
            let key = KeyPair::generate().unwrap();
            let cert = params.signed_by(&key, &self.issuer).unwrap();
            (cert.der().to_vec(), key.serialize_der())
        }

        /// Issues a client leaf (clientAuth only, no network name), like a native client cert.
        fn issue_client(&self) -> (Vec<u8>, Vec<u8>) {
            self.issue(&["client"], &[ExtendedKeyUsagePurpose::ClientAuth])
        }
    }

    /// Serves an empty JSON-RPC module over mTLS (via `server_tls_config`) on 127.0.0.1 and
    /// returns the bound port.
    async fn spawn_server(cert_der: Vec<u8>, key_der: Vec<u8>) -> u16 {
        spawn_server_with_mode(cert_der, key_der, CohortTrust::DevSelfSigned).await
    }

    /// Like [`spawn_server`], authenticating clients according to `mode`.
    async fn spawn_server_with_mode(cert_der: Vec<u8>, key_der: Vec<u8>, mode: CohortTrust) -> u16 {
        let tls_config = server_tls_config_with_mode(cert_der, key_der, mode).unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(tls_config));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    return;
                };
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let Ok(tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let (stop_handle, server_handle) = jsonrpsee::server::stop_channel();
                    let service = Server::builder()
                        .to_service_builder()
                        .build(RpcModule::new(()), stop_handle);
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(tls), TowerToHyperService::new(service))
                        .with_upgrades()
                        .await;
                    server_handle.stopped().await;
                });
            }
        });
        port
    }

    async fn connect(port: u16, mode: CohortTrust) -> Result<Client, CoordinatorError> {
        let client = client_cert();
        setup_client_with_mode(
            "127.0.0.1",
            port,
            client.cert.der().to_vec(),
            client.signing_key.serialize_der(),
            mode,
        )
        .await
    }

    /// Connects as the given client identity, dialing `host`.
    async fn connect_as(
        host: &str,
        port: u16,
        (cert_der, key_der): (Vec<u8>, Vec<u8>),
        mode: CohortTrust,
    ) -> Result<Client, CoordinatorError> {
        setup_client_with_mode(host, port, cert_der, key_der, mode).await
    }

    fn self_signed_client() -> (Vec<u8>, Vec<u8>) {
        let client = client_cert();
        (
            client.cert.der().to_vec(),
            client.signing_key.serialize_der(),
        )
    }

    /// `Result::expect_err` needs `T: Debug`, which jsonrpsee's `Client` is not.
    fn expect_failure(result: Result<Client, CoordinatorError>, msg: &str) -> CoordinatorError {
        match result {
            Ok(_) => panic!("{msg}"),
            Err(error) => error,
        }
    }

    fn self_signed_server() -> (Vec<u8>, Vec<u8>) {
        let server = server_cert();
        (
            server.cert.der().to_vec(),
            server.signing_key.serialize_der(),
        )
    }

    #[tokio::test]
    async fn pinned_root_accepts_ca_issued_leaf() {
        install_provider();
        let ca = TestCa::new();
        let (cert, key) = ca.issue_leaf();
        let port = spawn_server(cert, key).await;

        connect(port, CohortTrust::PinnedRoot(ca.root_der.clone()))
            .await
            .expect("CA-issued leaf must validate against the pinned root");
    }

    #[tokio::test]
    async fn pinned_root_accepts_rotated_leaf_under_same_root() {
        install_provider();
        let ca = TestCa::new();
        let mode = CohortTrust::PinnedRoot(ca.root_der.clone());

        let (cert, key) = ca.issue_leaf();
        let port = spawn_server(cert, key).await;
        connect(port, mode.clone()).await.expect("original leaf");

        let (rotated_cert, rotated_key) = ca.issue_leaf();
        let rotated_port = spawn_server(rotated_cert, rotated_key).await;
        connect(rotated_port, mode)
            .await
            .expect("rotated leaf must validate with the same client config");
    }

    #[tokio::test]
    async fn pinned_root_refuses_foreign_self_signed_cert() {
        install_provider();
        let ca = TestCa::new();
        let (cert, key) = self_signed_server();
        let port = spawn_server(cert, key).await;

        let error = expect_failure(
            connect(port, CohortTrust::PinnedRoot(ca.root_der.clone())).await,
            "foreign self-signed cert must be refused",
        );
        assert!(
            matches!(error, CoordinatorError::ServerIdentityError(_)),
            "expected ServerIdentityError, got {error:?}"
        );
    }

    #[tokio::test]
    async fn pinned_root_refuses_leaf_from_different_ca() {
        install_provider();
        let pinned_ca = TestCa::new();
        let other_ca = TestCa::new();
        let (cert, key) = other_ca.issue_leaf();
        let port = spawn_server(cert, key).await;

        let error = expect_failure(
            connect(port, CohortTrust::PinnedRoot(pinned_ca.root_der.clone())).await,
            "leaf from a different CA must be refused",
        );
        assert!(
            matches!(error, CoordinatorError::ServerIdentityError(_)),
            "expected ServerIdentityError, got {error:?}"
        );
    }

    #[tokio::test]
    async fn dev_self_signed_accepts_any_self_signed_cert() {
        install_provider();
        let (cert, key) = self_signed_server();
        let port = spawn_server(cert, key).await;

        connect(port, CohortTrust::DevSelfSigned)
            .await
            .expect("DevSelfSigned must keep accepting self-signed server certs");
    }

    #[tokio::test]
    async fn closed_port_is_connect_error() {
        install_provider();
        // Bind then drop to obtain a port nothing is listening on.
        let port = {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            listener.local_addr().unwrap().port()
        };
        let ca = TestCa::new();

        let error = expect_failure(
            connect(port, CohortTrust::PinnedRoot(ca.root_der.clone())).await,
            "closed port must fail",
        );
        assert!(
            matches!(error, CoordinatorError::ConnectError(_)),
            "expected ConnectError, got {error:?}"
        );
    }

    #[tokio::test]
    async fn connection_dropped_mid_handshake_is_connect_error() {
        install_provider();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            // Accept the TCP connection, then close it before any TLS response.
            if let Ok((tcp, _)) = listener.accept().await {
                drop(tcp);
            }
        });
        let ca = TestCa::new();

        let error = expect_failure(
            connect(port, CohortTrust::PinnedRoot(ca.root_der.clone())).await,
            "dropped connection must fail",
        );
        assert!(
            matches!(error, CoordinatorError::ConnectError(_)),
            "a transport fault mid-handshake must not be an identity failure, got {error:?}"
        );
    }

    #[tokio::test]
    async fn pinned_client_root_accepts_ca_issued_client_cert() {
        install_provider();
        let ca = TestCa::new();
        let (cert, key) = self_signed_server();
        let port =
            spawn_server_with_mode(cert, key, CohortTrust::PinnedRoot(ca.root_der.clone())).await;

        connect_as(
            "127.0.0.1",
            port,
            ca.issue_client(),
            CohortTrust::DevSelfSigned,
        )
        .await
        .expect("CA-issued client cert must be accepted by a server pinning the same root");
    }

    #[tokio::test]
    async fn pinned_client_root_refuses_self_signed_and_foreign_client_certs() {
        install_provider();
        let pinned_ca = TestCa::new();
        let other_ca = TestCa::new();
        let (cert, key) = self_signed_server();
        let port = spawn_server_with_mode(
            cert,
            key,
            CohortTrust::PinnedRoot(pinned_ca.root_der.clone()),
        )
        .await;

        for (label, identity) in [
            ("self-signed", self_signed_client()),
            ("foreign-CA", other_ca.issue_client()),
            // A server-only certificate under the pinned root must not authenticate a client.
            (
                "serverAuth-only",
                pinned_ca.issue(&["client"], &[ExtendedKeyUsagePurpose::ServerAuth]),
            ),
        ] {
            let error = expect_failure(
                connect_as("127.0.0.1", port, identity, CohortTrust::DevSelfSigned).await,
                &format!("{label} client cert must be refused"),
            );
            // The server rejects the client after the client's side of the handshake, so the
            // client sees a failed connection rather than a server identity failure.
            assert!(
                matches!(error, CoordinatorError::ConnectError(_)),
                "{label}: expected ConnectError, got {error:?}"
            );
        }
    }

    #[tokio::test]
    async fn dev_client_mode_accepts_self_signed_client_cert() {
        install_provider();
        let (cert, key) = self_signed_server();
        let port = spawn_server_with_mode(cert, key, CohortTrust::DevSelfSigned).await;

        connect_as(
            "127.0.0.1",
            port,
            self_signed_client(),
            CohortTrust::DevSelfSigned,
        )
        .await
        .expect("DevSelfSigned servers must keep accepting self-signed client certs");
    }

    #[tokio::test]
    async fn pinned_both_directions_with_dns_named_node_cert() {
        install_provider();
        let ca = TestCa::new();
        // A node certificate as stoffel-ca's node profile issues it: a DNS name, used both to
        // serve (serverAuth) and to connect onward as a client (clientAuth).
        let (cert, key) = ca.issue(
            &["localhost"],
            &[
                ExtendedKeyUsagePurpose::ServerAuth,
                ExtendedKeyUsagePurpose::ClientAuth,
            ],
        );
        let port =
            spawn_server_with_mode(cert, key, CohortTrust::PinnedRoot(ca.root_der.clone())).await;
        let pinned = CohortTrust::PinnedRoot(ca.root_der.clone());

        connect_as("localhost", port, ca.issue_client(), pinned.clone())
            .await
            .expect("dialing the DNS name the certificate carries must validate");

        let error = expect_failure(
            connect_as("127.0.0.1", port, ca.issue_client(), pinned).await,
            "dialing by IP must not match a DNS-only certificate",
        );
        assert!(
            matches!(error, CoordinatorError::ServerIdentityError(_)),
            "expected ServerIdentityError, got {error:?}"
        );
    }
}
