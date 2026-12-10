//! Native `tokio-rustls` TLS acceptor loading PEM certificate chains and private keys.

use std::fmt;
use std::fs::File;
use std::io::{self, BufReader};
use std::path::Path;
use std::sync::Arc;

use tokio_rustls::TlsAcceptor;

/// Errors raised while loading PEM certificates or constructing a `rustls::ServerConfig`.
#[derive(Debug)]
pub enum TlsError {
    /// Failed to open or read a PEM file.
    Io(io::Error),
    /// No X.509 certificates found in the certificate PEM file.
    NoCertificates,
    /// No PKCS#8 / PKCS#1 / SEC1 private key found in the key PEM file.
    NoPrivateKey,
    /// `rustls` rejected the certificate chain or key material.
    Rustls(rustls::Error),
}

impl fmt::Display for TlsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "tls file I/O error: {e}"),
            Self::NoCertificates => write!(f, "no X.509 certificates found in PEM input"),
            Self::NoPrivateKey => write!(f, "no private key found in PEM input"),
            Self::Rustls(e) => write!(f, "rustls configuration error: {e}"),
        }
    }
}

impl std::error::Error for TlsError {}

impl From<io::Error> for TlsError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}

impl From<rustls::Error> for TlsError {
    fn from(value: rustls::Error) -> Self {
        Self::Rustls(value)
    }
}

/// Load a [`TlsAcceptor`] from PEM certificate chain and private key files on disk.
pub fn load_tls_acceptor(cert_path: &Path, key_path: &Path) -> Result<TlsAcceptor, TlsError> {
    let cert_file = File::open(cert_path)?;
    let key_file = File::open(key_path)?;
    let mut cert_reader = BufReader::new(cert_file);
    let mut key_reader = BufReader::new(key_file);
    load_tls_acceptor_from_readers(&mut cert_reader, &mut key_reader)
}

/// Load a [`TlsAcceptor`] directly from in-memory PEM slices.
pub fn load_tls_acceptor_from_pem_bytes(
    cert_pem: &[u8],
    key_pem: &[u8],
) -> Result<TlsAcceptor, TlsError> {
    let mut cert_reader = BufReader::new(cert_pem);
    let mut key_reader = BufReader::new(key_pem);
    load_tls_acceptor_from_readers(&mut cert_reader, &mut key_reader)
}

fn load_tls_acceptor_from_readers(
    cert_reader: &mut dyn io::BufRead,
    key_reader: &mut dyn io::BufRead,
) -> Result<TlsAcceptor, TlsError> {
    let certs = rustls_pemfile::certs(cert_reader).collect::<Result<Vec<_>, _>>()?;
    if certs.is_empty() {
        return Err(TlsError::NoCertificates);
    }

    let key = rustls_pemfile::private_key(key_reader)?.ok_or(TlsError::NoPrivateKey)?;

    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(certs, key)?;

    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(TlsAcceptor::from(Arc::new(config)))
}
