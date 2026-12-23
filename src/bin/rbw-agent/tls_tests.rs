// Whom every kind of request that rbw and the agent make trusts (see
// proxy_tests.rs, which makes them).

use crate::proxy_tests::{
    assert_all_failed, assert_all_succeeded, run_requests_trusting,
    tls_config, tls_with_groups, Certificate, ClientCert, Server, CA,
};
use rustls::crypto::aws_lc_rs::kx_group::{
    SECP256R1, SECP384R1, X25519, X25519MLKEM768,
};

// A server that has this certificate, and its address.
async fn server(certificate: &Certificate) -> (Server, String) {
    let tls = tls_config(
        rustls::ServerConfig::builder(),
        certificate,
        ClientCert::Ignored,
    );
    let server = Server::with_tls(Some(tls)).await;
    let url = format!("https://localhost:{}", server.port);
    (server, url)
}

#[tokio::test]
async fn a_private_ca_is_trusted_only_as_ca_cert_path() {
    let (_server, url) =
        server(&Certificate::new(&["localhost"], Some(&CA))).await;
    let output = run_requests_trusting(Some(&CA.pem()), &url, &[]).await;
    assert_all_succeeded(&output);
    let output = run_requests_trusting(None, &url, &[]).await;
    assert_all_failed(&output, "invalid peer certificate");
    let another = Certificate::new(&["localhost"], None);
    let output = run_requests_trusting(Some(&another.pem), &url, &[]).await;
    assert_all_failed(&output, "invalid peer certificate");
    // one of several
    let both = format!("{}{}", another.pem, CA.pem());
    let output = run_requests_trusting(Some(&both), &url, &[]).await;
    assert_all_succeeded(&output);
}

#[tokio::test]
async fn a_servers_own_certificate_can_be_trusted() {
    let certificate = Certificate::new(&["localhost"], None);
    let (_server, url) = server(&certificate).await;
    let output =
        run_requests_trusting(Some(&certificate.pem), &url, &[]).await;
    assert_all_succeeded(&output);
}

#[tokio::test]
async fn a_trusted_certificate_still_has_to_name_the_server() {
    let own = Certificate::new(&["other.invalid"], None);
    let from_ca = Certificate::new(&["other.invalid"], Some(&CA));
    for (certificate, trusted) in [(&own, &own.pem), (&from_ca, &CA.pem())] {
        let (_server, url) = server(certificate).await;
        let output = run_requests_trusting(Some(trusted), &url, &[]).await;
        assert_all_failed(&output, "invalid peer certificate");
    }
}

// A server can take the post-quantum key exchange alone, or not know it.
#[tokio::test]
async fn servers_take_the_key_exchange_that_they_know() {
    let certificate = Certificate::new(&["localhost"], Some(&CA));
    for group in [X25519MLKEM768, X25519, SECP256R1, SECP384R1] {
        let tls = tls_config(
            tls_with_groups(&[group]),
            &certificate,
            ClientCert::Required,
        );
        let server = Server::with_tls(Some(tls)).await;
        let url = format!("https://localhost:{}", server.port);
        let output = run_requests_trusting(Some(&CA.pem()), &url, &[]).await;
        assert_all_succeeded(&output);
    }
}

#[tokio::test]
async fn servers_can_still_speak_tls_1_2() {
    let tls = tls_config(
        rustls::ServerConfig::builder_with_protocol_versions(&[
            &rustls::version::TLS12,
        ]),
        &Certificate::new(&["localhost"], Some(&CA)),
        ClientCert::Required,
    );
    let server = Server::with_tls(Some(tls)).await;
    let url = format!("https://localhost:{}", server.port);
    let output = run_requests_trusting(Some(&CA.pem()), &url, &[]).await;
    assert_all_succeeded(&output);
}

// even for a server that needs no certificate: whoever set it expects it to
// be used
#[tokio::test]
async fn a_ca_cert_path_without_a_certificate_is_an_error() {
    let server = Server::with_tls(None).await;
    let url = format!("http://localhost:{}", server.port);
    for (contents, why) in [
        ("", "it holds no certificate"),
        ("not PEM", "it holds no certificate"),
        (
            "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
            "invalid peer certificate",
        ),
    ] {
        let output = run_requests_trusting(Some(contents), &url, &[]).await;
        assert_all_failed(&output, "failed to load ca_cert_path from /");
        assert_all_failed(&output, why);
    }
}

// Apple's checker doesn't read these variables, and always has certificates.
#[cfg(not(target_os = "macos"))]
#[tokio::test]
async fn the_systems_certificates_count_besides_ca_cert_path() {
    let (_server, url) =
        server(&Certificate::new(&["localhost"], Some(&CA))).await;
    let system = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(&system, CA.pem()).unwrap();
    let system = [("SSL_CERT_FILE", system.path().to_str().unwrap())];
    let another = Certificate::new(&["localhost"], None).pem;
    for ca_cert in [None, Some(another.as_str())] {
        let output = run_requests_trusting(ca_cert, &url, &system).await;
        assert_all_succeeded(&output);
    }
}

#[cfg(not(target_os = "macos"))]
#[tokio::test]
async fn a_system_without_certificates_reaches_http_servers_only() {
    let none = [("SSL_CERT_FILE", "/dev/null")];
    let plain = Server::with_tls(None).await;
    let url = format!("http://localhost:{}", plain.port);
    let output = run_requests_trusting(None, &url, &none).await;
    assert_all_succeeded(&output);

    let (_server, url) =
        server(&Certificate::new(&["localhost"], Some(&CA))).await;
    let output = run_requests_trusting(None, &url, &none).await;
    assert_all_failed(&output, "this system has no certificates");
    let output = run_requests_trusting(Some(&CA.pem()), &url, &none).await;
    assert_all_succeeded(&output);
}
