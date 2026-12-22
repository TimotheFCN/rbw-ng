// The proxies that HTTPS_PROXY, HTTP_PROXY, ALL_PROXY and NO_PROXY name.
//
// reqwest finds them by itself, but takes a value it can't use for none, and
// connects directly: whoever set a proxy wants no such connection. So rbw
// reads the variables itself, for every request and for the websocket of the
// notifications, and gives reqwest only values that it can use.

use crate::prelude::*;
use hyper_util::client::proxy::matcher::{Intercept, Matcher};

// The variables for each kind of server, then those for both. The first name
// of a pair that is set counts, unless rbw can't use its value.
const HTTP: [&str; 2] = ["HTTP_PROXY", "http_proxy"];
const HTTPS: [&str; 2] = ["HTTPS_PROXY", "https_proxy"];
const ALL: [&str; 2] = ["ALL_PROXY", "all_proxy"];
const NO: [&str; 2] = ["NO_PROXY", "no_proxy"];

const SOCKS_PORT: u16 = 1080;

#[derive(Clone)]
pub struct Proxies {
    http: Proxy,
    https: Proxy,
}

// The proxy for the servers of one scheme.
#[derive(Clone)]
struct Proxy {
    setting: Setting,
    // tells which servers it is for, by NO_PROXY
    matcher: std::sync::Arc<Matcher>,
}

#[derive(Clone)]
enum Setting {
    None,
    Use(url::Url),
    // the variable whose value can't be used, when no other has one that can
    Unusable(&'static str),
}

impl Proxies {
    pub fn from_env() -> Self {
        Self::read(|name| std::env::var_os(name))
    }

    pub fn none() -> Self {
        Self::read(|_| None)
    }

    pub(crate) fn read(
        env: impl Fn(&str) -> Option<std::ffi::OsString>,
    ) -> Self {
        // a CGI script gets HTTP_PROXY from a request's Proxy header
        if env("REQUEST_METHOD").is_some() {
            return Self {
                http: Proxy::new(Setting::None, ""),
                https: Proxy::new(Setting::None, ""),
            };
        }
        let no: String = NO
            .iter()
            .find_map(|name| env(name)?.into_string().ok())
            .unwrap_or_default();
        let proxy = |own| Proxy::new(setting(&env, [own, ALL]), &no);
        Self {
            http: proxy(HTTP),
            https: proxy(HTTPS),
        }
    }

    // The proxy that requests to this address go through, if any.
    pub fn to(&self, url: &url::Url) -> Result<Option<Intercept>> {
        let proxy = match url.scheme() {
            "http" => &self.http,
            "https" => &self.https,
            _ => return Ok(None),
        };
        proxy.to(url).map(|found| found.map(|(_, to)| to))
    }

    // What reqwest is to use instead of the variables.
    fn for_reqwest(&self) -> reqwest::Proxy {
        let proxies = self.clone();
        reqwest::Proxy::custom(move |url| {
            let proxy = match url.scheme() {
                "http" => &proxies.http,
                "https" => &proxies.https,
                _ => return None,
            };
            // Requests are checked before, for an error that says why. One
            // that wasn't doesn't go out directly: nothing listens at this
            // port.
            proxy.to(url).map_or_else(
                |_| url::Url::parse("http://127.0.0.1:0").ok(),
                |found| found.map(|(proxy, _)| proxy),
            )
        })
    }

    // Whether requests go through a SOCKS4 proxy that takes addresses, which
    // can only be IPv4 ones.
    pub(crate) fn want_ipv4(&self) -> bool {
        [&self.http, &self.https].iter().any(|proxy| {
            matches!(&proxy.setting, Setting::Use(url)
                if url.scheme() == "socks4")
        })
    }
}

impl Proxy {
    fn new(setting: Setting, no: &str) -> Self {
        let value = match &setting {
            Setting::None => "",
            Setting::Use(url) => url.as_str(),
            // only to find out which servers it would be for
            Setting::Unusable(_) => "http://proxy.invalid",
        };
        let matcher = Matcher::builder().all(value).no(no).build().into();
        Self { setting, matcher }
    }

    fn to(&self, url: &url::Url) -> Result<Option<(url::Url, Intercept)>> {
        let Some(intercept) = url
            .as_str()
            .parse()
            .ok()
            .and_then(|uri| self.matcher.intercept(&uri))
        else {
            return Ok(None);
        };
        match &self.setting {
            Setting::None => Ok(None),
            Setting::Use(proxy) => Ok(Some((proxy.clone(), intercept))),
            Setting::Unusable(variable) => {
                Err(Error::UnusableProxy { variable })
            }
        }
    }
}

fn setting(
    env: impl Fn(&str) -> Option<std::ffi::OsString>,
    pairs: [[&'static str; 2]; 2],
) -> Setting {
    let mut unusable = None;
    for names in pairs {
        for name in names {
            let Some(value) = env(name) else {
                continue;
            };
            let value = value.to_str().map(str::trim);
            if value == Some("") {
                // set to none, whatever the other name of the pair says
                break;
            }
            if let Some(proxy) = value.and_then(usable) {
                return Setting::Use(proxy);
            }
            unusable = unusable.or(Some(name));
        }
    }
    unusable.map_or(Setting::None, Setting::Unusable)
}

// The address of a proxy, as reqwest takes it, if it is one that can be used.
fn usable(value: &str) -> Option<url::Url> {
    let (scheme, rest) = value.split_once("://").map_or_else(
        || ("http".to_string(), value),
        |(scheme, rest)| (scheme.to_ascii_lowercase(), rest),
    );
    let scheme = match scheme.as_str() {
        // what GNOME sets, and SOCKS4 for curl
        "socks" => "socks4",
        "http" | "https" | "socks4" | "socks4a" | "socks5" | "socks5h" => {
            &scheme
        }
        _ => return None,
    };
    // With more than a host and a port, part of a password can be taken for
    // the host, such as `user:1/2@host`, or a scheme can, such as
    // `http//host`.
    let authority = rest.strip_suffix('/').unwrap_or(rest);
    if authority.contains(['/', '?', '#', '\\']) {
        return None;
    }
    let value = format!("{scheme}://{authority}");
    // what doesn't count as an address there, such as one with a space,
    // url::Url would mend
    let taken = |value: &str| {
        let taken = Matcher::builder().all(value).build();
        taken
            .intercept(&axum::http::Uri::from_static("http://server.invalid"))
            .is_some()
    };
    if !taken(&value) {
        return None;
    }
    let mut url = url::Url::parse(&value).ok()?;
    if url.host_str().is_none_or(str::is_empty) {
        return None;
    }
    if scheme.starts_with("socks") && url.port().is_none() {
        url.set_port(Some(SOCKS_PORT)).ok()?;
    }
    taken(url.as_str()).then_some(url)
}

// Makes a client of reqwest use these proxies rather than find its own.
pub trait UseProxies: Sized {
    #[must_use]
    fn proxies(self, proxies: &Proxies) -> Self;
}

macro_rules! use_proxies {
    ($builder:ty) => {
        impl UseProxies for $builder {
            fn proxies(self, proxies: &Proxies) -> Self {
                let builder = self.proxy(proxies.for_reqwest());
                if proxies.want_ipv4() {
                    builder.dns_resolver(std::sync::Arc::new(Ipv4First))
                } else {
                    builder
                }
            }
        }
    };
}
use_proxies!(reqwest::ClientBuilder);
use_proxies!(reqwest::blocking::ClientBuilder);

// Looks names up as reqwest does by itself, but with the IPv4 addresses
// first: through a SOCKS4 proxy, it connects to the first one.
struct Ipv4First;

impl reqwest::dns::Resolve for Ipv4First {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        Box::pin(async move {
            let addresses: reqwest::dns::Addrs =
                Box::new(look_up(name.as_str(), true).await?.into_iter());
            Ok(addresses)
        })
    }
}

pub(crate) async fn look_up(
    name: &str,
    ipv4_first: bool,
) -> std::io::Result<Vec<std::net::SocketAddr>> {
    let mut addresses: Vec<_> =
        tokio::net::lookup_host((name, 0)).await?.collect();
    if ipv4_first {
        addresses.sort_by_key(std::net::SocketAddr::is_ipv6);
    }
    Ok(addresses)
}

#[cfg(test)]
mod test {
    use super::*;

    fn proxies(env: &[(&str, &str)]) -> Proxies {
        Proxies::read(|name| {
            env.iter()
                .find(|(known, _)| *known == name)
                .map(|(_, value)| value.into())
        })
    }

    // the proxy to this server, or the variable that keeps rbw from it
    fn to(proxies: &Proxies, url: &str) -> String {
        match proxies.to(&url::Url::parse(url).unwrap()) {
            Ok(None) => "none".to_string(),
            Ok(Some(to)) => to.uri().to_string(),
            Err(Error::UnusableProxy { variable }) => variable.to_string(),
            Err(error) => panic!("{error:?}"),
        }
    }

    const VAULT: &str = "https://vault.example/api";

    #[test]
    fn a_proxys_address_can_be_written_in_several_ways() {
        for (value, proxy) in [
            ("http://p.example:3128", "http://p.example:3128/"),
            ("http://p.example:3128/", "http://p.example:3128/"),
            ("https://p.example", "https://p.example/"),
            ("p.example:3128", "http://p.example:3128/"),
            ("127.0.0.1:3128/", "http://127.0.0.1:3128/"),
            ("user:pass@p.example:3128", "http://p.example:3128/"),
            ("HTTP://p.example:3128", "http://p.example:3128/"),
            ("  http://p.example:3128\t\n", "http://p.example:3128/"),
            ("socks5h://p.example", "socks5h://p.example:1080/"),
            ("SOCKS5H://p.example:9050", "socks5h://p.example:9050/"),
            ("Socks5://[::1]:9050", "socks5://[::1]:9050/"),
            ("socks4a://p.example", "socks4a://p.example:1080/"),
            // as GNOME sets it, and curl takes it
            ("socks://p.example:1080/", "socks4://p.example:1080/"),
            ("SOCKS://p.example", "socks4://p.example:1080/"),
        ] {
            let proxies = proxies(&[("ALL_PROXY", value)]);
            assert_eq!(to(&proxies, VAULT), proxy, "{value:?}");
        }
    }

    #[test]
    fn a_user_and_password_reach_the_proxy() {
        let url = url::Url::parse(VAULT).unwrap();
        let both = " SOCKS5H://user:p%40ss%3Aword@p.example ";
        let to = proxies(&[("ALL_PROXY", both)]).to(&url).unwrap().unwrap();
        assert_eq!(to.raw_auth(), Some(("user", "p@ss:word")));
        let to = proxies(&[("ALL_PROXY", "a:b%20c@p.example:1")])
            .to(&url)
            .unwrap()
            .unwrap();
        // a:b c
        assert_eq!(to.basic_auth().unwrap(), "Basic YTpiIGM=");
    }

    #[test]
    fn a_proxy_that_cant_be_used_is_an_error_without_its_value() {
        for value in [
            "socks6://user:hunter2@p.example",
            "ftp://user:hunter2@p.example",
            "://user:hunter2@p.example",
            "http//user:hunter2@p.example",
            "http:/user:hunter2@p.example",
            "socks5h:p.example:1080",
            "http://user:hunter 2@p.example",
            "http://user:12/hunter2@p.example",
            "http://user:12#hunter2@p.example",
            "http://user:12?hunter2@p.example",
            "http://user:hunter2@p.example:port",
            "http://user:hunter2@p.example:99999",
            "http://user:hunter2@",
            "socks5://user:hunter2@:1080",
            "http://",
        ] {
            let proxies = proxies(&[("HTTPS_PROXY", value)]);
            let error = proxies
                .to(&url::Url::parse(VAULT).unwrap())
                .expect_err(value);
            let text = format!("{error} {error:?}");
            assert_eq!(
                crate::error::code(&error.into()),
                crate::protocol::ErrorCode::Network
            );
            assert!(text.contains("HTTPS_PROXY"), "{text}");
            assert!(
                !text.contains("hunter") && !text.contains("p.example"),
                "{text}"
            );
            // no variable applies to an http server
            assert_eq!(to(&proxies, "http://vault.example"), "none");
        }
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt as _;
            let proxies = Proxies::read(|name| {
                (name == "ALL_PROXY").then(|| {
                    std::ffi::OsString::from_vec(b"http://p\xff".into())
                })
            });
            assert_eq!(to(&proxies, VAULT), "ALL_PROXY");
        }
    }

    #[test]
    fn only_the_variable_that_applies_has_to_be_usable() {
        let bad = "nonsense://p";
        for (env, http, https) in [
            (vec![], "none", "none"),
            (vec![("ALL_PROXY", bad)], "ALL_PROXY", "ALL_PROXY"),
            (vec![("HTTP_PROXY", bad)], "HTTP_PROXY", "none"),
            // another one that applies
            (
                vec![("HTTPS_PROXY", bad), ("ALL_PROXY", "a.example")],
                "http://a.example/",
                "http://a.example/",
            ),
            (
                vec![("HTTPS_PROXY", bad), ("https_proxy", "b.example")],
                "none",
                "http://b.example/",
            ),
            (
                vec![("https_proxy", bad), ("all_proxy", bad)],
                "all_proxy",
                "https_proxy",
            ),
            (
                vec![("http_proxy", "c.example"), ("ALL_PROXY", bad)],
                "http://c.example/",
                "ALL_PROXY",
            ),
            // set to nothing
            (
                vec![("HTTPS_PROXY", " "), ("https_proxy", "b.example")],
                "none",
                "none",
            ),
            (
                vec![("HTTPS_PROXY", ""), ("ALL_PROXY", "a.example")],
                "http://a.example/",
                "http://a.example/",
            ),
            // servers that it isn't for
            (
                vec![("ALL_PROXY", bad), ("NO_PROXY", "x, vault.example")],
                "none",
                "none",
            ),
            (
                vec![("ALL_PROXY", bad), ("NO_PROXY", "other.example")],
                "ALL_PROXY",
                "ALL_PROXY",
            ),
            (vec![("ALL_PROXY", bad), ("no_proxy", "*")], "none", "none"),
            // a request to a CGI script sets HTTP_PROXY
            (
                vec![("REQUEST_METHOD", "GET"), ("HTTP_PROXY", "evil")],
                "none",
                "none",
            ),
        ] {
            let proxies = proxies(&env);
            assert_eq!(to(&proxies, "http://vault.example"), http, "{env:?}");
            assert_eq!(to(&proxies, VAULT), https, "{env:?}");
        }
    }

    // even if nothing checked before that it can be used
    #[test]
    fn a_request_never_goes_around_a_proxy_that_cant_be_used() {
        let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        server.set_nonblocking(true).unwrap();
        let url = format!("http://{}", server.local_addr().unwrap());
        let proxies = proxies(&[("ALL_PROXY", "nonsense://p")]);
        let client = reqwest::blocking::Client::builder()
            .proxies(&proxies)
            .build()
            .unwrap();
        assert!(client.get(url).send().unwrap_err().is_connect());
        assert!(server.accept().is_err());
    }
}
