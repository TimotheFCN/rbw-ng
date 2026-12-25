// Whom rbw's TLS connections trust, and who they say they are: those to the
// server, for requests and for the websocket of its notifications, to the
// hosts it names, such as an attachment's storage, and to https proxies.
//
// The operating system decides which certificates are good. macOS checks
// them itself: it takes the ones the Keychain trusts, unless it knows that
// they were revoked. Elsewhere, webpki checks them against the system's
// certificates, or those that SSL_CERT_FILE and SSL_CERT_DIR name. Neither
// uses the network for it.

#[cfg(target_os = "macos")]
mod macos;

use crate::prelude::*;

use rustls::{
    client::danger::{
        HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier,
    },
    crypto::CryptoProvider,
    pki_types::{pem::PemObject as _, CertificateDer, PrivateKeyDer},
};
use std::sync::Arc;

#[cfg(target_os = "macos")]
use macos::Verifier;
#[cfg(not(target_os = "macos"))]
use rustls_platform_verifier::Verifier;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Tls {
    // The certificate, with its key, for servers that ask for one. It says
    // who its owner is, so it is only for the server and for the proxy on
    // the way there.
    pub client_cert_path: Option<std::path::PathBuf>,
    // certificates to trust besides those of the system
    pub ca_cert_path: Option<std::path::PathBuf>,
}

impl Tls {
    // The same trust, for hosts that the client certificate isn't for.
    #[must_use]
    pub fn without_client_cert(&self) -> Self {
        Self {
            client_cert_path: None,
            ca_cert_path: self.ca_cert_path.clone(),
        }
    }

    // Reads the certificates anew, the system's too.
    pub fn client_config(&self) -> Result<rustls::ClientConfig> {
        let provider =
            Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let builder =
            rustls::ClientConfig::builder_with_provider(provider.clone())
                .with_safe_default_protocol_versions()
                // unwrap is safe here because the provider has cipher suites
                // for these
                .unwrap()
                // what rustls calls any verifier but its own
                .dangerous()
                .with_custom_certificate_verifier(self.verifier(provider)?);
        let Some(file) = &self.client_cert_path else {
            return Ok(builder.with_no_client_auth());
        };
        let load = || {
            let pem = std::fs::read(file)?;
            let key = PrivateKeyDer::from_pem_slice(&pem).map_err(|_| {
                invalid("it holds no unencrypted private key in PEM format")
            })?;
            builder
                .with_client_auth_cert(certificates(&pem)?, key)
                .map_err(invalid)
        };
        load().map_err(|source| Error::LoadClientCert {
            source,
            file: file.clone(),
        })
    }

    fn verifier(
        &self,
        provider: Arc<CryptoProvider>,
    ) -> Result<Arc<dyn ServerCertVerifier>> {
        let Some(file) = &self.ca_cert_path else {
            // it fails only when the system has no certificates
            let verifier =
                Verifier::new_with_extra_roots([], provider.clone());
            return Ok(match verifier {
                Ok(verifier) => Arc::new(verifier),
                Err(_) => Arc::new(NoCertificates(provider)),
            });
        };
        let load = || {
            let certificates = certificates(&std::fs::read(file)?)?;
            Verifier::new_with_extra_roots(certificates, provider)
                .map_err(invalid)
        };
        let verifier = load().map_err(|source| Error::LoadCaCert {
            source,
            file: file.clone(),
        })?;
        Ok(Arc::new(verifier))
    }
}

fn certificates(pem: &[u8]) -> std::io::Result<Vec<CertificateDer<'static>>> {
    let certificates = CertificateDer::pem_slice_iter(pem)
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(invalid)?;
    if certificates.is_empty() {
        return Err(invalid("it holds no certificate in PEM format"));
    }
    Ok(certificates)
}

fn invalid(
    reason: impl Into<Box<dyn std::error::Error + Send + Sync>>,
) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, reason)
}

// Trusts no one, for a system without certificates, such as a small
// container. Failing at the connection rather than before leaves http
// servers, which need none, in reach.
#[derive(Debug)]
struct NoCertificates(Arc<CryptoProvider>);

impl NoCertificates {
    fn error() -> rustls::Error {
        rustls::Error::General(
            "this system has no certificates to check servers with: install \
             them (the package is often called ca-certificates), or give the \
             server's with `rbw config set ca_cert_path`; if SSL_CERT_FILE or \
             SSL_CERT_DIR is set, check what it names"
                .to_string(),
        )
    }
}

impl ServerCertVerifier for NoCertificates {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &rustls::pki_types::ServerName<'_>,
        _: &[u8],
        _: rustls::pki_types::UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        Err(Self::error())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        Err(Self::error())
    }

    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        Err(Self::error())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::NamedGroup;

    // What an eavesdropper records today can't be read later with a quantum
    // computer, and servers that want this group only can be reached. Others
    // take one of the rest.
    #[test]
    fn a_post_quantum_key_exchange_is_offered_first() {
        let config = Tls::default().client_config().unwrap();
        let offered: Vec<_> = config
            .crypto_provider()
            .kx_groups
            .iter()
            .map(|group| group.name())
            .collect();
        assert_eq!(
            offered,
            [
                NamedGroup::X25519MLKEM768,
                NamedGroup::X25519,
                NamedGroup::secp256r1,
                NamedGroup::secp384r1,
            ]
        );
    }

    #[test]
    fn the_client_certificate_can_be_left_out() {
        let key = rcgen::KeyPair::generate().unwrap();
        let certificate = rcgen::CertificateParams::new(vec![])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let file = tempfile::NamedTempFile::new().unwrap();
        let pem = format!("{}{}", certificate.pem(), key.serialize_pem());
        std::fs::write(&file, pem).unwrap();
        let tls = Tls {
            client_cert_path: Some(file.path().to_path_buf()),
            ca_cert_path: None,
        };
        let shows_one = |tls: &Tls| {
            let config = tls.client_config().unwrap();
            config.client_auth_cert_resolver.has_certs()
        };
        assert!(shows_one(&tls));
        assert!(!shows_one(&tls.without_client_cert()));
    }
}
