use anyhow::Context as _;
use futures_util::{SinkExt as _, StreamExt as _};
use hyper_util::client::{legacy, proxy::matcher};
use tokio_tungstenite::tungstenite;

// How long opening the websocket may take, from the connection to the first
// message sent.
const SUBSCRIBE_TIMEOUT: std::time::Duration =
    std::time::Duration::from_secs(30);

#[derive(Clone, Copy, Debug)]
pub enum Message {
    Sync,
    Logout,
}

type Channels = std::sync::Arc<
    tokio::sync::RwLock<Vec<tokio::sync::mpsc::UnboundedSender<Message>>>,
>;

type Websocket = tokio_tungstenite::WebSocketStream<reqwest::Upgraded>;

pub struct Handler {
    // connects to the hub, then listens until the connection ends
    listener: Option<tokio::task::JoinHandle<()>>,
    sending_channels: Channels,
}

impl Handler {
    pub fn new() -> Self {
        Self {
            listener: None,
            sending_channels: Channels::default(),
        }
    }

    // Listens to the server's notifications, unless it already does. The
    // connection is made in the background: a server or proxy that doesn't
    // answer must hold up neither the sync that asks for it nor the agent's
    // state.
    pub fn subscribe(&mut self, access_token: String) {
        if self
            .listener
            .as_ref()
            .is_some_and(|listener| !listener.is_finished())
        {
            return;
        }
        let sending_channels = self.sending_channels.clone();
        self.listener = Some(tokio::spawn(async move {
            match open_hub(&access_token).await {
                Ok(websocket) => listen(websocket, &sending_channels).await,
                Err(e) => eprintln!(
                    "failed to subscribe to notifications: {}",
                    redact(&format!("{e:#}"), &access_token)
                ),
            }
        }));
    }

    pub async fn get_channel(
        &self,
    ) -> tokio::sync::mpsc::UnboundedReceiver<Message> {
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        self.sending_channels.write().await.push(tx);
        rx
    }
}

async fn open_hub(access_token: &str) -> anyhow::Result<Websocket> {
    let (client, config) = rbw::actions::api_client_async().await?;
    let url = hub_url(&config.notifications_url(), access_token)?;
    let connector = Connector::new(&client)?;
    tokio::time::timeout(SUBSCRIBE_TIMEOUT, connector.subscribe(url))
        .await
        .context("timed out")?
}

// Opens websockets the way rbw makes its other requests: through the same
// proxy, with the same headers and certificates.
pub struct Connector {
    http: reqwest::Client,
    // for the request that `http` can't make, as it has them (see
    // tunnel_for)
    headers: axum::http::HeaderMap,
    tls: rbw::tls::Tls,
    proxies: rbw::proxy::Proxies,
}

impl Connector {
    pub fn new(client: &rbw::api::Client) -> anyhow::Result<Self> {
        Ok(Self {
            http: client.notifications_client()?,
            headers: client.notifications_headers(),
            tls: client.notifications_tls(),
            proxies: rbw::proxy::Proxies::from_env(),
        })
    }

    #[cfg(test)]
    pub fn without_proxy(http: reqwest::Client) -> Self {
        Self {
            http,
            headers: axum::http::HeaderMap::new(),
            tls: rbw::tls::Tls::default(),
            proxies: rbw::proxy::Proxies::none(),
        }
    }

    pub async fn subscribe(
        &self,
        url: url::Url,
    ) -> anyhow::Result<Websocket> {
        let mut websocket = self.connect(url).await?;
        websocket
            .send(tungstenite::Message::Text(
                "{\"protocol\":\"messagepack\",\"version\":1}\x1e".into(),
            ))
            .await?;
        Ok(websocket)
    }

    // The timeouts of the HTTP client end with the handshake.
    async fn connect(&self, url: url::Url) -> anyhow::Result<Websocket> {
        use reqwest::header;

        let key = tungstenite::handshake::client::generate_key();
        let request = self
            .http
            .get(url)
            .headers(self.headers.clone())
            .header(header::CONNECTION, "Upgrade")
            .header(header::UPGRADE, "websocket")
            .header(header::SEC_WEBSOCKET_VERSION, "13")
            .header(header::SEC_WEBSOCKET_KEY, &key)
            .build()
            // the address holds the access token
            .map_err(reqwest::Error::without_url)?;
        let response = if let Some(proxy) = self.tunnel_for(request.url())? {
            // loads the system's certificates, so not before it is needed
            send_through_tunnel(&proxy, self.tls.client_config()?, request)
                .await?
        } else {
            self.http
                .execute(request)
                .await
                .map_err(reqwest::Error::without_url)?
        };
        check_handshake(&response, &key)?;
        let stream = response
            .upgrade()
            .await
            .map_err(reqwest::Error::without_url)?;
        Ok(Websocket::from_raw_socket(
            stream,
            tungstenite::protocol::Role::Client,
            None,
        )
        .await)
    }

    // The HTTP proxy for an http server, if there is one. reqwest would
    // send it the request itself, as is usual for http, rather than ask for
    // a tunnel, as a websocket should (RFC 6455, section 4.1): the proxy
    // would see the access token in the address, which proxies log, and
    // many don't pass the upgrade on. It does tunnel to https servers and
    // through SOCKS proxies.
    // Fails for a proxy that rbw can't use, whatever the server.
    fn tunnel_for(
        &self,
        url: &url::Url,
    ) -> rbw::error::Result<Option<matcher::Intercept>> {
        Ok(self.proxies.to(url)?.filter(|proxy| {
            url.scheme() == "http"
                && matches!(proxy.uri().scheme_str(), Some("http" | "https"))
        }))
    }
}

async fn send_through_tunnel(
    proxy: &matcher::Intercept,
    tls: rustls::ClientConfig,
    request: reqwest::Request,
) -> anyhow::Result<reqwest::Response> {
    // with its port, as the tunnel's would be 443 otherwise
    let authority = format!(
        "{}:{}",
        request.url().host_str().context("no host")?,
        request.url().port_or_known_default().context("no port")?
    );
    let mut request = axum::http::Request::<reqwest::Body>::try_from(request)
        .map_err(reqwest::Error::without_url)?;
    let mut address = request.uri().clone().into_parts();
    address.authority = Some(authority.parse()?);
    *request.uri_mut() = axum::http::Uri::from_parts(address)?;

    let mut tcp = legacy::connect::HttpConnector::new();
    // the proxy's address may be https
    tcp.enforce_http(false);
    tcp.set_nodelay(true);
    // as reqwest does, to notice a connection that died
    let keepalive = std::time::Duration::from_secs(15);
    tcp.set_keepalive(Some(keepalive));
    tcp.set_keepalive_interval(Some(keepalive));
    tcp.set_keepalive_retries(Some(3));
    #[cfg(target_os = "linux")]
    tcp.set_tcp_user_timeout(Some(keepalive * 2));
    let connector = hyper_rustls::HttpsConnectorBuilder::new()
        .with_tls_config(tls)
        .https_or_http()
        .enable_http1()
        .wrap_connector(tcp);
    let mut tunnel =
        legacy::connect::proxy::Tunnel::new(proxy.uri().clone(), connector);
    if let Some(auth) = proxy.basic_auth() {
        tunnel = tunnel.with_auth(auth.clone());
    }
    let response =
        legacy::Client::builder(hyper_util::rt::TokioExecutor::new())
            .http1_title_case_headers(true)
            .build(tunnel)
            .request(request)
            .await?;
    Ok(response.map(reqwest::Body::wrap).into())
}

// What a client must check of the answer (RFC 6455, section 4.1).
fn check_handshake(
    response: &reqwest::Response,
    key: &str,
) -> anyhow::Result<()> {
    use reqwest::header;

    let has = |name: header::HeaderName, value: &str| {
        response
            .headers()
            .get(name)
            .and_then(|header| header.to_str().ok())
            .is_some_and(|header| {
                header
                    .split(',')
                    .any(|token| token.trim().eq_ignore_ascii_case(value))
            })
    };
    anyhow::ensure!(
        response.status() == reqwest::StatusCode::SWITCHING_PROTOCOLS,
        "no websocket at the server's notifications address: the answer was \
         {}",
        response.status()
    );
    anyhow::ensure!(
        response.version() == reqwest::Version::HTTP_11
            && has(header::UPGRADE, "websocket")
            && has(header::CONNECTION, "upgrade"),
        "the server's answer doesn't open a websocket"
    );
    // base64, so its case counts
    let accept = tungstenite::handshake::derive_accept_key(key.as_bytes());
    anyhow::ensure!(
        response
            .headers()
            .get(header::SEC_WEBSOCKET_ACCEPT)
            .is_some_and(|header| header.as_bytes() == accept.as_bytes()),
        "the server's answer is to another websocket"
    );
    anyhow::ensure!(
        !response
            .headers()
            .contains_key(header::SEC_WEBSOCKET_PROTOCOL),
        "the server chose a websocket protocol that wasn't asked for"
    );
    Ok(())
}

// Passes the notifications on until the connection ends. Reading also
// answers the server's pings.
pub async fn listen(mut websocket: Websocket, sending_channels: &Channels) {
    while let Some(message) = websocket.next().await {
        match message {
            Ok(message) => {
                if let Some(message) = parse_message(message) {
                    for channel in sending_channels.read().await.iter() {
                        // the receiver is gone only when the agent stops
                        // listening, which is no reason to panic
                        let _ = channel.send(message);
                    }
                }
            }
            Err(e) => eprintln!("websocket error: {e:?}"),
        }
    }
}

// The address of the notifications hub for the server's notifications URL.
// A websocket's handshake is an HTTP request, so a URL that names the
// websocket scheme gets the HTTP one it stands for.
pub fn hub_url(
    notifications_url: &str,
    access_token: &str,
) -> anyhow::Result<url::Url> {
    let url = format!("{notifications_url}/hub?access_token={access_token}");
    let url = match url.split_once("://") {
        Some(("wss", rest)) => format!("https://{rest}"),
        Some(("ws", rest)) => format!("http://{rest}"),
        _ => url,
    };
    url::Url::parse(&url).context("invalid notifications address")
}

// An error to log, without the access token that the hub's address carries:
// agent.err is no place for credentials.
pub fn redact(error: &str, access_token: &str) -> String {
    if access_token.is_empty() {
        error.to_string()
    } else {
        error.replace(access_token, "[redacted]")
    }
}

fn parse_message(
    message: tokio_tungstenite::tungstenite::Message,
) -> Option<Message> {
    let tokio_tungstenite::tungstenite::Message::Binary(data) = message
    else {
        return None;
    };

    // the first few bytes with the 0x80 bit set, plus one byte terminating the length contain the length of the message
    let len_buffer_length = data.iter().position(|&x| (x & 0x80) == 0)? + 1;

    let unpacked_messagepack =
        rmpv::decode::read_value(&mut &data[len_buffer_length..]).ok()?;

    let unpacked_message = unpacked_messagepack.as_array()?;
    let message_type = unpacked_message.first()?.as_u64()?;
    // invocation
    if message_type != 1 {
        return None;
    }
    let target = unpacked_message.get(3)?.as_str()?;
    if target != "ReceiveMessage" {
        return None;
    }

    let args = unpacked_message.get(4)?.as_array()?;
    let map = args.first()?.as_map()?;
    for (k, v) in map {
        if k.as_str()? == "Type" {
            let ty = v.as_i64()?;
            return match ty {
                11 => Some(Message::Logout),
                _ => Some(Message::Sync),
            };
        }
    }

    None
}

#[cfg(test)]
mod tests {
    #[test]
    fn hub_urls_use_http_for_both_schemes() {
        for (notifications_url, hub) in [
            (
                "https://notifications.bitwarden.com",
                "https://notifications.bitwarden.com/hub?access_token=t",
            ),
            (
                "http://localhost:8080/notifications",
                "http://localhost:8080/notifications/hub?access_token=t",
            ),
            (
                "wss://example.com/https://x",
                "https://example.com/https://x/hub?access_token=t",
            ),
            (
                "ws://example.com:81",
                "http://example.com:81/hub?access_token=t",
            ),
        ] {
            assert_eq!(
                super::hub_url(notifications_url, "t").unwrap().as_str(),
                hub
            );
        }
    }

    // Sends the answer to one handshake, and returns what came of it.
    async fn answered(
        answer: impl Fn(&str) -> String + Send + 'static,
    ) -> anyhow::Result<super::Websocket> {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let listener =
            tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                head.push(stream.read_u8().await.unwrap());
            }
            let head = String::from_utf8(head).unwrap();
            let key = head
                .lines()
                .find_map(|line| {
                    line.split_once(": ").and_then(|(name, key)| {
                        name.eq_ignore_ascii_case("sec-websocket-key")
                            .then_some(key)
                    })
                })
                .unwrap();
            let accept =
                tokio_tungstenite::tungstenite::handshake::derive_accept_key(
                    key.as_bytes(),
                );
            stream.write_all(answer(&accept).as_bytes()).await.unwrap();
        });
        let http = reqwest::Client::builder().no_proxy().build().unwrap();
        super::Connector::without_proxy(http)
            .connect(super::hub_url(&url, "secret.jwt").unwrap())
            .await
    }

    #[tokio::test]
    async fn only_a_websockets_handshake_is_taken_for_one() {
        const OK: &str = "HTTP/1.1 101 Switching Protocols\r\n\
            Upgrade: WebSocket\r\nConnection: keep-alive, Upgrade\r\n\
            Sec-WebSocket-Accept: ACCEPT\r\n\r\n";
        let answer = |from: &'static str, to: &'static str| {
            assert!(OK.contains(from));
            answered(move |accept| {
                OK.replace(from, to).replace("ACCEPT", accept)
            })
        };
        answer("", "").await.unwrap();
        for (from, to, error) in [
            ("101 Switching Protocols", "403 Forbidden", "403 Forbidden"),
            ("Upgrade: WebSocket", "Upgrade: h2c", "doesn't open"),
            ("Connection: keep-alive, Upgrade\r\n", "", "doesn't open"),
            ("ACCEPT", "bm90IHRoZSBrZXk=", "another websocket"),
            (
                "\r\n\r\n",
                "\r\nSec-WebSocket-Protocol: x\r\n\r\n",
                "protocol",
            ),
        ] {
            let e = format!("{:#}", answer(from, to).await.unwrap_err());
            assert!(e.contains(error), "{to}: {e}");
        }
    }

    #[tokio::test]
    async fn a_server_that_hangs_up_is_an_error_without_the_token() {
        let e = answered(|_| String::new()).await.unwrap_err();
        assert!(!format!("{e:#} {e:?}").contains("secret.jwt"), "{e:?}");
    }

    #[test]
    fn logged_errors_leave_out_the_access_token() {
        let logged = super::redact(
            "failed to reach /hub?access_token=secret.jwt",
            "secret.jwt",
        );
        assert_eq!(logged, "failed to reach /hub?access_token=[redacted]");
        assert_eq!(super::redact("no token", ""), "no token");
    }
}
