// Asks macOS whether a server's certificate is good, as the verifier of
// rustls-platform-verifier does, but without letting macOS use the network
// for it. macOS would fetch a certificate that the chain lacks, or ask
// whether one was revoked, at addresses that the server's certificate names,
// before it trusts that certificate, and past the proxy: whoever answers in
// the server's place would learn the user's address. So the server has to
// send its whole chain, as it does for webpki. The list of revoked
// certificates that macOS keeps still counts.
//
// This can go once rustls-platform-verifier has a setting for it.

use rustls::{
    client::danger::{
        HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier,
    },
    crypto::{
        verify_tls12_signature, verify_tls13_signature, CryptoProvider,
    },
    pki_types::{CertificateDer, ServerName, UnixTime},
    CertificateError, DigitallySignedStruct, Error, OtherError,
    SignatureScheme,
};
use security_framework::{
    certificate::SecCertificate, policy::SecPolicy,
    secure_transport::SslProtocolSide, trust::SecTrust,
};
use std::sync::Arc;

#[derive(Debug)]
pub struct Verifier {
    extra_roots: Vec<SecCertificate>,
    provider: Arc<CryptoProvider>,
}

impl Verifier {
    // Trusts these certificates besides those that macOS does.
    pub fn new_with_extra_roots(
        roots: impl IntoIterator<Item = CertificateDer<'static>>,
        provider: Arc<CryptoProvider>,
    ) -> Result<Self, Error> {
        let extra_roots = roots
            .into_iter()
            .map(|root| certificate(&root))
            .collect::<Result<_, _>>()?;
        Ok(Self {
            extra_roots,
            provider,
        })
    }

    // The question for macOS: may this server, now, show these certificates?
    fn trust(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
    ) -> Result<SecTrust, Error> {
        // the server's own certificate has to come first
        let chain = std::iter::once(end_entity)
            .chain(intermediates)
            .map(certificate)
            .collect::<Result<Vec<_>, _>>()?;
        let name = server_name.to_str();
        let policy = SecPolicy::create_ssl(
            SslProtocolSide::SERVER,
            Some(name.strip_suffix('.').unwrap_or(&name)),
        );
        let mut trust = SecTrust::create_with_certificates(&chain, &[policy])
            .map_err(refused)?;
        trust.set_network_fetch_allowed(false).map_err(refused)?;
        if !ocsp_response.is_empty() {
            trust
                .set_trust_ocsp_response(std::iter::once(ocsp_response))
                .map_err(refused)?;
        }
        if !self.extra_roots.is_empty() {
            trust
                .set_anchor_certificates(&self.extra_roots)
                .map_err(refused)?;
            // or macOS would trust no others
            trust
                .set_trust_anchor_certificates_only(false)
                .map_err(refused)?;
        }
        Ok(trust)
    }
}

impl ServerCertVerifier for Verifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        // macOS takes the current time, as rustls does
        _: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        self.trust(end_entity, intermediates, server_name, ocsp_response)?
            .evaluate_with_error()
            .map_err(refused)?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        let algorithms = &self.provider.signature_verification_algorithms;
        verify_tls12_signature(message, cert, dss, algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        let algorithms = &self.provider.signature_verification_algorithms;
        verify_tls13_signature(message, cert, dss, algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn certificate(der: &CertificateDer<'_>) -> Result<SecCertificate, Error> {
    SecCertificate::from_der(der)
        .map_err(|_| Error::InvalidCertificate(CertificateError::BadEncoding))
}

// In the words of macOS. rustls escapes them, as they can quote the
// certificate.
fn refused(why: impl std::fmt::Display) -> Error {
    Error::InvalidCertificate(CertificateError::Other(OtherError(Arc::from(
        Box::<dyn std::error::Error + Send + Sync>::from(why.to_string()),
    ))))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checking_a_certificate_uses_no_network() {
        let key = rcgen::KeyPair::generate().unwrap();
        let certificate =
            rcgen::CertificateParams::new(vec!["localhost".to_string()])
                .unwrap()
                .self_signed(&key)
                .unwrap();
        let name = ServerName::try_from("localhost").unwrap();
        let provider =
            Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        for roots in [vec![], vec![certificate.der().clone()]] {
            let mut trust =
                Verifier::new_with_extra_roots(roots, provider.clone())
                    .unwrap()
                    .trust(certificate.der(), &[], &name, &[])
                    .unwrap();
            assert!(!trust.get_network_fetch_allowed().unwrap());
        }
    }
}
