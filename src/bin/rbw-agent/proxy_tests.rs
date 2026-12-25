// Every kind of request that rbw and the agent make, through proxies.
//
// The proxy comes from the environment, which the tests of a process share,
// so each test runs `requests` below in a process of its own.

use futures_util::{SinkExt as _, StreamExt as _};
use rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio_tungstenite::tungstenite;

const BASE_URL: &str = "RBW_TEST_BASE_URL";
// PEM files, for the settings of the same names
const CA_CERT: &str = "RBW_TEST_CA_CERT";
const CLIENT_CERT: &str = "RBW_TEST_CLIENT_CERT";
const USER: &str = "proxy-user";
// p@ss:word, as it goes into a URL
const PASSWORD: &str = "p%40ss%3Aword";

trait Stream:
    tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send
{
}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send> Stream
    for T
{
}

type Log = std::sync::Arc<std::sync::Mutex<Vec<String>>>;

async fn read_head(stream: &mut impl Stream) -> String {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(stream.read_u8().await.unwrap());
    }
    String::from_utf8(head).unwrap()
}

// A Bitwarden server, as far as `requests` goes. Over TLS, it wants the
// client certificate, and would rather speak HTTP/2, which has no such
// websockets.
pub struct Server {
    pub port: u16,
    heads: Log,
    // for each TLS connection, the name that the client asked for, and
    // whether it showed a certificate
    greeted: Greeted,
}

type Greeted = std::sync::Arc<std::sync::Mutex<Vec<(String, bool)>>>;

// What a server over TLS does about the certificates of clients.
#[derive(Clone, Copy)]
pub enum ClientCert {
    Ignored,
    Asked,
    Required,
}

impl Server {
    async fn start(tls: bool) -> Self {
        Self::with_tls(tls.then(|| {
            tls_config(
                rustls::ServerConfig::builder(),
                &VAULT,
                ClientCert::Required,
            )
        }))
        .await
    }

    pub async fn with_tls(tls: Option<rustls::ServerConfig>) -> Self {
        let listener =
            tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let heads = Log::default();
        let greeted = Greeted::default();
        let tls = tls.map(|tls| {
            tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(tls))
        });
        let (log, greeted_log) = (heads.clone(), greeted.clone());
        tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                let tls = tls.clone();
                let log = log.clone();
                let greeted = greeted_log.clone();
                tokio::spawn(async move {
                    if let Some(tls) = tls {
                        // unless the client refuses the certificate
                        let Ok(stream) = tls.accept(stream).await else {
                            return;
                        };
                        let (_, tls) = stream.get_ref();
                        assert_eq!(
                            tls.alpn_protocol(),
                            Some(&b"http/1.1"[..])
                        );
                        greeted.lock().unwrap().push((
                            tls.server_name().unwrap_or_default().to_string(),
                            tls.peer_certificates().is_some(),
                        ));
                        answer(stream, &log).await;
                    } else {
                        answer(stream, &log).await;
                    }
                });
            }
        });
        Self {
            port,
            heads,
            greeted,
        }
    }
}

// The certificates that the tests make for themselves: Apple's checks want a
// server's to say that it is for one, and to last for 825 days at most.
pub struct Certificate {
    pub pem: String,
    // with its key
    pub identity: String,
}

pub static CA: std::sync::LazyLock<
    rcgen::CertifiedIssuer<'_, rcgen::KeyPair>,
> = std::sync::LazyLock::new(|| {
    let mut ca = certificate_params(&[]);
    ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign];
    ca.distinguished_name
        .push(rcgen::DnType::CommonName, "rbw test authority");
    let key = rcgen::KeyPair::generate().unwrap();
    rcgen::CertifiedIssuer::self_signed(ca, key).unwrap()
});
// of the test server at these names, of other hosts that it sends rbw to, and
// of rbw as its client
static VAULT: std::sync::LazyLock<Certificate> =
    std::sync::LazyLock::new(|| {
        Certificate::new(
            &[
                "vault.invalid",
                "localhost",
                "storage.invalid",
                "icons.invalid",
            ],
            Some(&CA),
        )
    });

impl Certificate {
    // signed by itself without a CA
    pub fn new(
        names: &[&str],
        ca: Option<&rcgen::Issuer<'_, rcgen::KeyPair>>,
    ) -> Self {
        let mut params = certificate_params(names);
        params.is_ca = rcgen::IsCa::ExplicitNoCa;
        params.extended_key_usages = vec![
            rcgen::ExtendedKeyUsagePurpose::ServerAuth,
            rcgen::ExtendedKeyUsagePurpose::ClientAuth,
        ];
        let key = rcgen::KeyPair::generate().unwrap();
        let pem = ca
            .map_or_else(
                || params.self_signed(&key),
                |ca| params.signed_by(&key, ca),
            )
            .unwrap()
            .pem();
        let identity = format!("{pem}{}", key.serialize_pem());
        Self { pem, identity }
    }
}

fn certificate_params(names: &[&str]) -> rcgen::CertificateParams {
    let names: Vec<_> = names.iter().map(ToString::to_string).collect();
    let mut params = rcgen::CertificateParams::new(names).unwrap();
    let day = std::time::Duration::from_secs(24 * 60 * 60);
    let now = std::time::SystemTime::now();
    params.not_before = (now - day).into();
    params.not_after = (now + 30 * day).into();
    params
}

// The start of the configuration of a server that takes only these groups for
// the key exchange.
pub fn tls_with_groups(
    groups: &[&'static dyn rustls::crypto::SupportedKxGroup],
) -> rustls::ConfigBuilder<rustls::ServerConfig, rustls::WantsVerifier> {
    let provider = rustls::crypto::CryptoProvider {
        kx_groups: groups.to_vec(),
        ..rustls::crypto::aws_lc_rs::default_provider()
    };
    rustls::ServerConfig::builder_with_provider(provider.into())
        .with_safe_default_protocol_versions()
        .unwrap()
}

pub fn tls_config(
    builder: rustls::ConfigBuilder<
        rustls::ServerConfig,
        rustls::WantsVerifier,
    >,
    certificate: &Certificate,
    client_cert: ClientCert,
) -> rustls::ServerConfig {
    use rustls::{
        pki_types::{pem::PemObject as _, CertificateDer, PrivateKeyDer},
        server::WebPkiClientVerifier,
    };

    let verifier = || {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(CA.der().clone()).unwrap();
        WebPkiClientVerifier::builder(roots.into())
    };
    let client_certs = match client_cert {
        ClientCert::Ignored => WebPkiClientVerifier::no_client_auth(),
        ClientCert::Asked => {
            verifier().allow_unauthenticated().build().unwrap()
        }
        ClientCert::Required => verifier().build().unwrap(),
    };
    let identity = certificate.identity.as_bytes();
    let mut config = builder
        .with_client_cert_verifier(client_certs)
        .with_single_cert(
            vec![CertificateDer::from_pem_slice(identity).unwrap()],
            PrivateKeyDer::from_pem_slice(identity).unwrap(),
        )
        .unwrap();
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    config
}

async fn answer(mut stream: impl Stream, heads: &Log) {
    let head = read_head(&mut stream).await;
    heads.lock().unwrap().push(head.clone());
    let header = |name: &str| {
        head.lines().find_map(|line| {
            line.split_once(": ").and_then(|(found, value)| {
                found.eq_ignore_ascii_case(name).then_some(value)
            })
        })
    };
    if let Some(key) = header("sec-websocket-key") {
        let accept =
            tungstenite::handshake::derive_accept_key(key.as_bytes());
        let answer = format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\
             Connection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
        );
        stream.write_all(answer.as_bytes()).await.unwrap();
        if head.starts_with("GET /slow/") {
            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        }
        notify(stream).await;
        return;
    }
    if let Some(length) = header("content-length") {
        let length = length.parse().unwrap();
        stream.read_exact(&mut vec![0; length]).await.unwrap();
    }
    let (status, body): (_, &[u8]) = if head.contains("/accounts/prelogin ") {
        ("200 OK", br#"{"kdf":0,"kdfIterations":600000}"#)
    } else if head.starts_with("GET /icons/elsewhere.example/") {
        ("302 Found\r\nLocation: https://icons.invalid/icon.png", b"")
    } else if head.starts_with("GET /ciphers/") {
        ("200 OK", br#"{"url":"https://storage.invalid/file"}"#)
    } else if head.starts_with("PUT ") {
        ("201 Created", b"")
    } else {
        ("200 OK", b"\x89PNG")
    };
    let answer = format!(
        "HTTP/1.1 {status}\r\nContent-Length: {}\r\n\
         Connection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(answer.as_bytes()).await.unwrap();
    stream.write_all(body).await.unwrap();
    let _ = stream.shutdown().await;
}

// The hub: takes the client's greeting, pings it, and once it answered,
// tells it of a change.
async fn notify(stream: impl Stream) {
    let mut websocket = tokio_tungstenite::WebSocketStream::from_raw_socket(
        stream,
        tungstenite::protocol::Role::Server,
        None,
    )
    .await;
    let hello = websocket.next().await.unwrap().unwrap();
    assert!(hello.to_text().unwrap().contains("messagepack"));
    websocket
        .send(tungstenite::Message::Ping("still there?".into()))
        .await
        .unwrap();
    assert!(websocket.next().await.unwrap().unwrap().is_pong());

    let change = rmpv::Value::Array(vec![
        1.into(),
        rmpv::Value::Map(vec![]),
        rmpv::Value::Nil,
        "ReceiveMessage".into(),
        rmpv::Value::Array(vec![rmpv::Value::Map(vec![(
            "Type".into(),
            0.into(),
        )])]),
    ]);
    let mut message = vec![];
    rmpv::encode::write_value(&mut message, &change).unwrap();
    message.insert(0, u8::try_from(message.len()).unwrap());
    websocket
        .send(tungstenite::Message::Binary(message.into()))
        .await
        .unwrap();
    while let Some(Ok(_)) = websocket.next().await {}
}

// An HTTP, SOCKS4 and SOCKS5 proxy that asks for USER and PASSWORD if
// `login`, and leads to the server whatever the address asked for, which it
// logs. As an HTTP proxy, it also speaks TLS, and then wants the client
// certificate and the post-quantum key exchange.
struct Proxy {
    port: u16,
    asked: Log,
}

impl Proxy {
    async fn start(server: &Server, login: bool) -> Self {
        let listener =
            tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let asked = Log::default();
        let log = asked.clone();
        let server = server.port;
        tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                let log = log.clone();
                tokio::spawn(async move {
                    let mut first = [0];
                    stream.peek(&mut first).await.unwrap();
                    match first[0] {
                        4 => socks4(stream, server, &log).await,
                        5 => socks5(stream, server, login, &log).await,
                        // the start of a TLS handshake
                        0x16 => {
                            let tls = tls_config(
                                tls_with_groups(&[X25519MLKEM768]),
                                &VAULT,
                                ClientCert::Required,
                            );
                            let tls = tokio_rustls::TlsAcceptor::from(
                                std::sync::Arc::new(tls),
                            );
                            let stream = tls.accept(stream).await.unwrap();
                            http(stream, server, login, &log).await;
                        }
                        _ => http(stream, server, login, &log).await,
                    }
                });
            }
        });
        Self { port, asked }
    }

    fn asked(&self) -> Vec<String> {
        self.asked.lock().unwrap().clone()
    }
}

async fn relay(mut client: impl Stream, server: u16, request: &str) {
    let mut server = tokio::net::TcpStream::connect(("127.0.0.1", server))
        .await
        .unwrap();
    server.write_all(request.as_bytes()).await.unwrap();
    let _ = tokio::io::copy_bidirectional(&mut client, &mut server).await;
}

async fn http(
    mut client: impl Stream,
    server: u16,
    login: bool,
    asked: &Log,
) {
    let head = read_head(&mut client).await;
    let (request, headers) = head.split_once("\r\n").unwrap();
    asked
        .lock()
        .unwrap()
        .push(request.trim_end_matches(" HTTP/1.1").to_string());
    let given = headers.lines().find_map(|line| {
        line.split_once(": ").and_then(|(name, value)| {
            name.eq_ignore_ascii_case("proxy-authorization")
                .then_some(value)
        })
    });
    let wanted =
        format!("Basic {}", rbw::base64::encode(format!("{USER}:p@ss:word")));
    if login && given != Some(wanted.as_str()) {
        client
            .write_all(
                b"HTTP/1.1 407 Proxy Authentication Required\r\n\
                  Content-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
        return;
    }
    if request.starts_with("CONNECT ") {
        client.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
        relay(client, server, "").await;
    } else {
        relay(client, server, &head).await;
    }
}

// Which has no password.
async fn socks4(mut client: tokio::net::TcpStream, server: u16, asked: &Log) {
    // version, connect, port, address, user
    assert_eq!(client.read_u16().await.unwrap(), 0x0401);
    let port = client.read_u16().await.unwrap();
    let address = client.read_u32().await.unwrap();
    assert_eq!(read_to_zero(&mut client).await, "");
    // 0.0.0.x: a name follows, as SOCKS4A has it
    let host = if address < 256 {
        format!("name {}", read_to_zero(&mut client).await)
    } else {
        std::net::Ipv4Addr::from(address).to_string()
    };
    asked.lock().unwrap().push(format!("{host} {port}"));
    client.write_all(&[0, 90, 0, 0, 0, 0, 0, 0]).await.unwrap();
    relay(client, server, "").await;
}

async fn read_to_zero(stream: &mut tokio::net::TcpStream) -> String {
    let mut bytes = vec![];
    loop {
        match stream.read_u8().await.unwrap() {
            0 => return String::from_utf8(bytes).unwrap(),
            byte => bytes.push(byte),
        }
    }
}

async fn socks5(
    mut client: tokio::net::TcpStream,
    server: u16,
    login: bool,
    asked: &Log,
) {
    // version, then the methods the client offers
    client.read_u8().await.unwrap();
    let offered = client.read_u8().await.unwrap();
    let mut methods = vec![0; offered.into()];
    client.read_exact(&mut methods).await.unwrap();
    let method = if login { 2 } else { 0 };
    if !methods.contains(&method) {
        client.write_all(&[5, 0xff]).await.unwrap();
        return;
    }
    client.write_all(&[5, method]).await.unwrap();
    if login {
        client.read_u8().await.unwrap();
        let user = read_short(&mut client).await;
        let password = read_short(&mut client).await;
        let accepted = user == USER.as_bytes() && password == b"p@ss:word";
        client.write_all(&[1, u8::from(!accepted)]).await.unwrap();
        if !accepted {
            asked.lock().unwrap().push("refused".to_string());
            return;
        }
    }
    // version, connect, reserved, then the address
    let mut request = [0; 4];
    client.read_exact(&mut request).await.unwrap();
    assert_eq!(request[..3], [5, 1, 0]);
    let host = match request[3] {
        1 => std::net::Ipv4Addr::from(client.read_u32().await.unwrap())
            .to_string(),
        3 => format!(
            "name {}",
            String::from_utf8(read_short(&mut client).await).unwrap()
        ),
        4 => std::net::Ipv6Addr::from(client.read_u128().await.unwrap())
            .to_string(),
        kind => panic!("address of type {kind}"),
    };
    let port = client.read_u16().await.unwrap();
    asked.lock().unwrap().push(format!("{host} {port}"));
    client
        .write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])
        .await
        .unwrap();
    relay(client, server, "").await;
}

// A length in one byte, then as many bytes.
async fn read_short(stream: &mut tokio::net::TcpStream) -> Vec<u8> {
    let length = stream.read_u8().await.unwrap();
    let mut bytes = vec![0; length.into()];
    stream.read_exact(&mut bytes).await.unwrap();
    bytes
}

// What came of one request of each kind to the server at BASE_URL: from the
// agent's HTTP client, the one of the rbw command, and the websocket.
#[test]
#[ignore = "the other tests run it, with a proxy in the environment"]
fn requests() {
    let Some((base_url, client)) = client_from_env() else {
        return;
    };
    let runtime = tokio::runtime::Runtime::new().unwrap();
    // the websocket first: the others show that it leaves them alone
    print_result(
        "websocket",
        runtime.block_on(first_notification(&client, &base_url)),
    );
    print_result(
        "prelogin",
        runtime
            .block_on(client.prelogin("me@example.com"))
            .map_err(anyhow::Error::new),
    );
    print_result(
        "icon",
        client
            .icon(&format!("{base_url}/icons"), "a.example")
            .map_err(anyhow::Error::new),
    );
}

// The same for the requests that go on to other hosts: the server at BASE_URL
// sends them to icons.invalid and storage.invalid.
#[test]
#[ignore = "a test below runs it, with a proxy in the environment"]
fn requests_to_other_hosts() {
    let Some((base_url, client)) = client_from_env() else {
        return;
    };
    print_result(
        "icon",
        client
            .icon(&format!("{base_url}/icons"), "elsewhere.example")
            .map_err(anyhow::Error::new),
    );
    let link = client.attachment_link("token", "cipher", "file").unwrap();
    print_result(
        "download",
        match client.attachment_file(&link, 4, &mut vec![]) {
            Ok(rbw::api::AttachmentFile::Written) => Ok(()),
            Ok(rbw::api::AttachmentFile::LinkRefused(e)) | Err(e) => {
                Err(e.into())
            }
        },
    );
    let upload = serde_json::from_value(serde_json::json!({
        "attachmentId": "file",
        "url": "https://storage.invalid/file",
        "fileUploadType": 1,
    }))
    .unwrap();
    let file = tempfile::tempfile().unwrap();
    file.set_len(4).unwrap();
    print_result(
        "upload",
        client
            .upload_attachment(
                "token",
                "cipher",
                &upload,
                "2.x",
                &file,
                4,
                &|| false,
            )
            .map_err(anyhow::Error::new),
    );
}

fn client_from_env() -> Option<(String, rbw::api::Client)> {
    let base_url = std::env::var(BASE_URL).ok()?;
    let mut headers = axum::http::HeaderMap::new();
    headers
        .insert("X-Proxy-Token", axum::http::HeaderValue::from_static("abc"));
    let client = rbw::api::Client::new(
        &base_url,
        &base_url,
        &base_url,
        rbw::tls::Tls {
            client_cert_path: std::env::var_os(CLIENT_CERT).map(Into::into),
            ca_cert_path: std::env::var_os(CA_CERT).map(Into::into),
        },
        headers,
    );
    Some((base_url, client))
}

fn print_result<T: std::fmt::Debug>(kind: &str, result: anyhow::Result<T>) {
    match result {
        Ok(_) => println!("{kind}: ok"),
        Err(e) => println!("{kind}: {e:#}"),
    }
}

async fn first_notification(
    client: &rbw::api::Client,
    base_url: &str,
) -> anyhow::Result<crate::notifications::Message> {
    use anyhow::Context as _;

    let url = crate::notifications::hub_url(
        &format!("{base_url}/notifications"),
        "secret.jwt",
    )?;
    let websocket = crate::notifications::Connector::new(client)?
        .subscribe(url)
        .await?;
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        let channels =
            std::sync::Arc::new(tokio::sync::RwLock::new(vec![tx]));
        crate::notifications::listen(websocket, &channels).await;
    });
    tokio::time::timeout(std::time::Duration::from_secs(20), rx.recv())
        .await?
        .context("the websocket ended")
}

// Runs `requests` with these variables, and returns its output, which must
// hold no credentials.
async fn run_requests(base_url: &str, proxies: &[(&str, &str)]) -> String {
    run_requests_trusting(Some(&CA.pem()), base_url, proxies).await
}

// The same, with the certificates in ca_cert_path.
pub async fn run_requests_trusting(
    ca_cert: Option<&str>,
    base_url: &str,
    env: &[(&str, &str)],
) -> String {
    run_test("requests", ca_cert, base_url, env).await
}

async fn run_test(
    name: &str,
    ca_cert: Option<&str>,
    base_url: &str,
    env: &[(&str, &str)],
) -> String {
    let dir = tempfile::tempdir().unwrap();
    let mut command =
        tokio::process::Command::new(std::env::current_exe().unwrap());
    command
        .args(["--exact", &format!("proxy_tests::{name}")])
        .args(["--ignored", "--nocapture"]);
    for name in ["ALL_PROXY", "HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY"] {
        command.env_remove(name).env_remove(name.to_lowercase());
    }
    // cargo sets these for what it runs
    command
        .env_remove("SSL_CERT_FILE")
        .env_remove("SSL_CERT_DIR");
    for (name, pem) in [
        (CA_CERT, ca_cert),
        (CLIENT_CERT, Some(VAULT.identity.as_str())),
    ] {
        if let Some(pem) = pem {
            let file = dir.path().join(name);
            std::fs::write(&file, pem).unwrap();
            command.env(name, file);
        }
    }
    command
        .env(BASE_URL, base_url)
        .env("RUST_BACKTRACE", "0")
        .envs(env.iter().copied())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    let child = {
        let _guard = crate::SPAWN_LOCK.lock().await;
        command.spawn().unwrap()
    };
    let output = child.wait_with_output().await.unwrap();
    let output = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    for secret in [USER, PASSWORD, "p@ss", "secret.jwt"] {
        assert!(!output.contains(secret), "{output}");
    }
    output
}

#[track_caller]
pub fn assert_all_succeeded(output: &str) {
    for kind in ["websocket", "prelogin", "icon"] {
        assert!(output.contains(&format!("{kind}: ok\n")), "{output}");
    }
}

// Each kind of request failed, for this reason.
#[track_caller]
pub fn assert_all_failed(output: &str, why: &str) {
    for kind in ["websocket: ", "prelogin: ", "icon: "] {
        assert!(
            output
                .lines()
                .any(|line| line.starts_with(kind) && line.contains(why)),
            "{output}"
        );
    }
}

#[tokio::test]
async fn https_goes_through_a_tunnel_of_an_http_proxy() {
    let server = Server::start(true).await;
    let proxy = Proxy::start(&server, true).await;
    let output = run_requests(
        "https://vault.invalid",
        &[(
            "HTTPS_PROXY",
            &format!("http://{USER}:{PASSWORD}@127.0.0.1:{}", proxy.port),
        )],
    )
    .await;
    assert_all_succeeded(&output);
    assert_eq!(proxy.asked(), ["CONNECT vault.invalid:443"; 3]);
    assert_websocket_like_other_requests(&server, "vault.invalid");
}

// The proxy sees the address of each request to an http server, but the
// websocket's, which holds the access token, goes through a tunnel.
#[tokio::test]
async fn http_goes_through_an_http_proxy() {
    for (host, port) in [("vault.invalid", 80), ("vault.invalid:81", 81)] {
        let server = Server::start(false).await;
        let proxy = Proxy::start(&server, true).await;
        let output = run_requests(
            &format!("http://{host}"),
            &[(
                "http_proxy",
                &format!("http://{USER}:{PASSWORD}@127.0.0.1:{}", proxy.port),
            )],
        )
        .await;
        assert_all_succeeded(&output);
        assert_eq!(
            proxy.asked(),
            [
                format!("CONNECT vault.invalid:{port}"),
                format!("POST http://{host}/accounts/prelogin"),
                format!("GET http://{host}/icons/a.example/icon.png"),
            ]
        );
        assert_websocket_like_other_requests(&server, host);
    }
}

// The websocket's handshake, which came first, has the headers of the
// others, and nothing for the proxy.
#[track_caller]
fn assert_websocket_like_other_requests(server: &Server, host: &str) {
    let websocket = server.heads.lock().unwrap()[0].clone();
    assert!(
        websocket.starts_with(
            "GET /notifications/hub?access_token=secret.jwt HTTP/1.1\r\n"
        ),
        "{websocket}"
    );
    for header in [
        format!("Host: {host}"),
        "Upgrade: websocket".to_string(),
        "Connection: Upgrade".to_string(),
        "X-Proxy-Token: abc".to_string(),
        "Bitwarden-Client-Name: cli".to_string(),
        format!("User-Agent: rbw-ng/{}", env!("CARGO_PKG_VERSION")),
    ] {
        assert_eq!(
            websocket.lines().filter(|line| **line == header).count(),
            1,
            "{header} in {websocket}"
        );
    }
    assert!(!websocket.to_lowercase().contains("proxy-auth"));
}

#[tokio::test]
async fn an_http_proxy_can_speak_tls() {
    for (scheme, port) in [("https", 443), ("http", 80)] {
        let server = Server::start(scheme == "https").await;
        let proxy = Proxy::start(&server, true).await;
        let output = run_requests(
            &format!("{scheme}://vault.invalid"),
            &[(
                "ALL_PROXY",
                &format!(
                    "https://{USER}:{PASSWORD}@localhost:{}",
                    proxy.port
                ),
            )],
        )
        .await;
        assert_all_succeeded(&output);
        assert_eq!(proxy.asked()[0], format!("CONNECT vault.invalid:{port}"));
    }
}

// The client certificate says who its owner is: only the server gets it, and
// a proxy on the way there, not the hosts that the server sends rbw to.
#[tokio::test]
async fn other_hosts_get_no_client_certificate() {
    let server = Server::with_tls(Some(tls_config(
        rustls::ServerConfig::builder(),
        &VAULT,
        ClientCert::Asked,
    )))
    .await;
    let greeted = || std::mem::take(&mut *server.greeted.lock().unwrap());
    let run = |proxy: String| async move {
        run_test(
            "requests_to_other_hosts",
            Some(&CA.pem()),
            "https://vault.invalid",
            &[("HTTPS_PROXY", &proxy)],
        )
        .await
    };
    let proxy = Proxy::start(&server, false).await;
    let output = run(format!("http://127.0.0.1:{}", proxy.port)).await;
    for kind in ["icon", "download", "upload"] {
        assert!(output.contains(&format!("{kind}: ok\n")), "{output}");
    }
    assert_eq!(
        greeted(),
        [
            // the icon's redirect, the link and the file, and the upload
            ("vault.invalid".to_string(), true),
            ("icons.invalid".to_string(), false),
            ("vault.invalid".to_string(), true),
            ("storage.invalid".to_string(), false),
            ("storage.invalid".to_string(), false),
        ]
    );

    // so a proxy that requires one lets nothing through to them
    let output = run(format!("https://localhost:{}", proxy.port)).await;
    for kind in ["icon", "download", "upload"] {
        assert!(!output.contains(&format!("{kind}: ok\n")), "{output}");
        assert!(output.contains(&format!("{kind}: ")), "{output}");
    }
    assert_eq!(greeted(), vec![("vault.invalid".to_string(), true); 2]);
}

#[tokio::test]
async fn a_socks5h_proxy_looks_up_the_name() {
    for (scheme, port) in [("https", 443), ("http", 80)] {
        let server = Server::start(scheme == "https").await;
        let proxy = Proxy::start(&server, true).await;
        let output = run_requests(
            &format!("{scheme}://vault.invalid"),
            &[(
                "ALL_PROXY",
                &format!(
                    "socks5h://{USER}:{PASSWORD}@127.0.0.1:{}",
                    proxy.port
                ),
            )],
        )
        .await;
        assert_all_succeeded(&output);
        assert_eq!(
            proxy.asked(),
            vec![format!("name vault.invalid {port}"); 3]
        );
    }
}

#[tokio::test]
async fn a_socks5_proxy_gets_the_address() {
    let server = Server::start(true).await;
    let proxy = Proxy::start(&server, false).await;
    let proxies = format!("socks5://127.0.0.1:{}", proxy.port);
    let output = run_requests(
        &format!("https://localhost:{}", server.port),
        &[("ALL_PROXY", &proxies)],
    )
    .await;
    assert_all_succeeded(&output);
    let asked = proxy.asked();
    assert_eq!(asked.len(), 3);
    for asked in asked {
        let address = asked.split(' ').next().unwrap();
        let address: std::net::IpAddr = address.parse().unwrap();
        assert!(address.is_loopback());
    }

    // a name that only the proxy could look up fails before it is asked
    let output =
        run_requests("https://vault.invalid", &[("ALL_PROXY", &proxies)])
            .await;
    assert!(!output.contains(": ok\n"), "{output}");
    assert_eq!(proxy.asked().len(), 3);
}

#[tokio::test]
async fn socks4a_and_socks4_proxies_work_too() {
    for (scheme, host, asked) in [
        ("socks4a", "vault.invalid", "name vault.invalid 80"),
        ("socks4", "127.0.0.1", "127.0.0.1 80"),
        // as GNOME writes it; it can only be given an IPv4 address
        ("socks", "localhost", "127.0.0.1 80"),
        ("  SOCKS4A", "vault.invalid", "name vault.invalid 80"),
    ] {
        let server = Server::start(false).await;
        let proxy = Proxy::start(&server, false).await;
        let output =
            run_requests(
                &format!("http://{host}"),
                &[(
                    "ALL_PROXY",
                    &format!("{scheme}://127.0.0.1:{}", proxy.port),
                )],
            )
            .await;
        assert_all_succeeded(&output);
        assert_eq!(proxy.asked(), [asked; 3]);
    }
}

#[tokio::test]
async fn nothing_goes_around_a_proxy_that_cant_be_used() {
    let server = Server::start(false).await;
    let base_url = format!("http://localhost:{}", server.port);
    let value = format!("socks6://{USER}:{PASSWORD}@127.0.0.1:1080");
    let output = run_requests(&base_url, &[("ALL_PROXY", &value)]).await;
    assert_all_failed(&output, ": ALL_PROXY doesn't");
    assert!(server.heads.lock().unwrap().is_empty());

    // for a server that it is for
    let output = run_requests(
        &base_url,
        &[("ALL_PROXY", &value), ("NO_PROXY", "localhost")],
    )
    .await;
    assert_all_succeeded(&output);
    assert_eq!(server.heads.lock().unwrap().len(), 3);
}

#[tokio::test]
async fn no_proxy_names_the_servers_to_reach_directly() {
    for scheme in ["https", "http"] {
        let server = Server::start(scheme == "https").await;
        let proxy = Proxy::start(&server, false).await;
        for proxy_scheme in ["http", "socks5h"] {
            let output = run_requests(
                &format!("{scheme}://localhost:{}", server.port),
                &[
                    (
                        "ALL_PROXY",
                        &format!("{proxy_scheme}://127.0.0.1:{}", proxy.port),
                    ),
                    ("NO_PROXY", "example.com, localhost"),
                ],
            )
            .await;
            assert_all_succeeded(&output);
        }
        assert_eq!(proxy.asked().len(), 0);
        assert_eq!(server.heads.lock().unwrap().len(), 6);
    }
}

#[tokio::test]
async fn a_proxy_that_refuses_fails_each_request_without_its_password() {
    let server = Server::start(true).await;
    let proxy = Proxy::start(&server, true).await;
    for (scheme, why) in [
        ("http", "proxy authorization required"),
        ("socks5", "credentials not accepted"),
        ("socks5h", "credentials not accepted"),
    ] {
        let output = run_requests(
            &format!("https://localhost:{}", server.port),
            &[(
                "ALL_PROXY",
                // not its password
                &format!(
                    "{scheme}://{USER}:x{PASSWORD}@127.0.0.1:{}",
                    proxy.port
                ),
            )],
        )
        .await;
        assert_all_failed(&output, why);
    }
    assert!(server.heads.lock().unwrap().is_empty());

    // the websocket to an http server asks for its tunnel itself
    let output = run_requests(
        "http://vault.invalid",
        &[(
            "ALL_PROXY",
            &format!("http://{USER}:x{PASSWORD}@127.0.0.1:{}", proxy.port),
        )],
    )
    .await;
    assert!(
        output.lines().any(|line| line.starts_with("websocket: ")
            && line.contains("proxy authorization required")),
        "{output}"
    );
    assert!(!output.contains(": ok\n"), "{output}");
}

#[tokio::test]
async fn a_websocket_outlives_the_timeouts_of_its_client() {
    let server = Server::start(false).await;
    // the slow hub's first message comes later than this
    let timeout = std::time::Duration::from_secs(1);
    let http = reqwest::Client::builder()
        .no_proxy()
        .timeout(timeout)
        .read_timeout(timeout)
        .build()
        .unwrap();
    let url = crate::notifications::hub_url(
        &format!("http://127.0.0.1:{}/slow", server.port),
        "secret.jwt",
    )
    .unwrap();
    let mut websocket = crate::notifications::Connector::without_proxy(http)
        .subscribe(url)
        .await
        .unwrap();
    assert!(websocket.next().await.unwrap().unwrap().is_ping());
    assert!(websocket.next().await.unwrap().unwrap().is_binary());
}
