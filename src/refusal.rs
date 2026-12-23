// Why a server refused a request, from the body of its response.
//
// The body is whatever answered wrote, which may be a proxy or a server that
// isn't to be trusted. So little of it is read, and not for long, and
// whatever goes wrong with it leaves the error of the status, with its code:
// a body that didn't arrive whole says nothing for sure, so it can't make the
// error another one (see Body). What is shown of it is made safe here rather than where it is
// printed, as it goes to many places: rbw's errors, the agent's log, prompts,
// and the local copy of the vault, which keeps why a sync failed.

use std::io::Read as _;

use crate::prelude::*;

// The most read of the body of a refused request. Bitwarden's and
// Vaultwarden's are below 1 KiB, or a few for a login that needs a security
// key.
const MAX_BODY: usize = 256 * 1024;
// How long the body may take when it only adds the server's message.
const MESSAGE_TIMEOUT: std::time::Duration =
    std::time::Duration::from_secs(5);
// How long it may take when it also decides which error it is.
const BODY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

// The most characters shown of it, with the "…" of one that was cut.
const MAX_SHOWN: usize = 500;

// What servers say when only the validation errors, if anything, tell more.
const FILLERS: [&str; 4] = [
    "the model state is invalid",
    "an error has occurred",
    "errors have occurred",
    "one or more validation errors occurred",
];

// What was read of the body of a refused request.
pub struct Body {
    // for the server's message only, which may be there although the rest
    // isn't
    pub text: String,
    whole: bool,
}

impl Body {
    // The body to tell which error it is, unless it was cut off, stalled or
    // was too large. Some errors have consequences, such as a refused refresh
    // token, which is then forgotten.
    pub fn whole(&self) -> Option<&str> {
        self.whole.then_some(self.text.as_str())
    }

    #[cfg(test)]
    pub fn from_whole(text: &str) -> Self {
        Self::new(text.into(), true)
    }

    #[cfg(test)]
    pub fn from_part(text: &str) -> Self {
        Self::new(text.into(), false)
    }

    fn new(mut body: Vec<u8>, ended: bool) -> Self {
        let whole = ended && body.len() <= MAX_BODY;
        body.truncate(MAX_BODY);
        Self {
            text: String::from_utf8_lossy(&body).into_owned(),
            whole,
        }
    }
}

pub trait Refused {
    // The error for a request that the server refused, with its message.
    // Handle the statuses that mean something else first, such as 401.
    fn refused(self) -> Error;
    // The body, for a caller that has to look at it: Error::request_failed
    // makes the error when Body::whole() doesn't tell which one it is.
    fn refusal_body(self) -> Body;
}

impl Refused for reqwest::blocking::Response {
    fn refused(self) -> Error {
        let status = self.status().as_u16();
        Error::request_failed(status, &read(self, MESSAGE_TIMEOUT).text)
    }

    fn refusal_body(self) -> Body {
        read(self, BODY_TIMEOUT)
    }
}

pub trait RefusedAsync {
    #[allow(async_fn_in_trait)]
    async fn refused(self) -> Error;
    #[allow(async_fn_in_trait)]
    async fn refusal_body(self) -> Body;
}

impl RefusedAsync for reqwest::Response {
    async fn refused(self) -> Error {
        let status = self.status().as_u16();
        Error::request_failed(
            status,
            &read_async(self, MESSAGE_TIMEOUT).await.text,
        )
    }

    async fn refusal_body(self) -> Body {
        read_async(self, BODY_TIMEOUT).await
    }
}

// In a thread, as reading a blocking response can only be given up on after
// the client's own timeout, and that one starts again with each read. A
// thread that is left behind ends with that timeout.
fn read(
    mut res: reqwest::blocking::Response,
    limit: std::time::Duration,
) -> Body {
    #[cfg(test)]
    tests::LAST_LIMIT.set(Some(limit));
    let deadline = std::time::Instant::now() + limit;
    // each chunk, then an empty one for the end of the body
    let (sender, chunks) = std::sync::mpsc::sync_channel(1);
    // without a thread, there is no body
    let _ = std::thread::Builder::new().spawn(move || {
        let mut chunk = [0; 8192];
        while let Ok(n) = res.read(&mut chunk) {
            if sender.send(chunk[..n].to_vec()).is_err() || n == 0 {
                break;
            }
        }
    });
    let mut body = vec![];
    let mut ended = false;
    while !ended && body.len() <= MAX_BODY {
        let left =
            deadline.saturating_duration_since(std::time::Instant::now());
        let Ok(chunk) = chunks.recv_timeout(left) else {
            break;
        };
        ended = chunk.is_empty();
        body.extend_from_slice(&chunk);
    }
    Body::new(body, ended)
}

async fn read_async(
    mut res: reqwest::Response,
    limit: std::time::Duration,
) -> Body {
    #[cfg(test)]
    tests::LAST_LIMIT.set(Some(limit));
    let mut body = vec![];
    let all = async {
        while body.len() <= MAX_BODY {
            match res.chunk().await {
                Ok(Some(chunk)) => body.extend_from_slice(&chunk),
                Ok(None) => return true,
                Err(_) => break,
            }
        }
        false
    };
    let ended = tokio::time::timeout(limit, all).await.unwrap_or(false);
    Body::new(body, ended)
}

// The server's message in the body of a refused request, as one line that is
// safe to show (see one_line), or None when it has none, as a proxy's web
// page. Bitwarden and Vaultwarden write
//
//   {"message": "...", "validationErrors": {"Field": ["...", ...]}, ...}
//
// where Vaultwarden puts the same sentence in both and in an errorModel, and
// Bitwarden's message can be a filler for the validation errors. Bitwarden's
// login endpoint has only an ErrorModel, or OAuth's error and
// error_description.
// The names are in camel or Pascal case, depending on the server's version.
pub fn message(body: &str) -> Option<String> {
    let body: serde_json::Value = serde_json::from_str(body).ok()?;
    let places = [Some(&body), field(&body, "errorModel")];
    let places = || places.into_iter().flatten();
    let messages = places().filter_map(|place| field(place, "message"));
    let validation_errors = places()
        .filter_map(|place| field(place, "validationErrors")?.as_object())
        .flat_map(serde_json::Map::values)
        .flat_map(|errors| match errors {
            serde_json::Value::Array(errors) => errors.as_slice(),
            error => std::slice::from_ref(error),
        });

    let mut said = String::new();
    let mut filler = None;
    for text in messages.chain(validation_errors) {
        let Some(text) = shown(text) else {
            continue;
        };
        let bare = bare(&text);
        if FILLERS.contains(&bare.as_str()) {
            filler.get_or_insert(text);
        } else if !said.to_lowercase().contains(&bare) {
            if !said.is_empty() {
                said.push_str(if said.ends_with(['.', '!', '?']) {
                    " "
                } else {
                    "; "
                });
            }
            said.push_str(&text);
        }
        if said.chars().count() > MAX_SHOWN {
            break;
        }
    }
    let said = (!said.is_empty()).then(|| cut(&said));
    let other = |name| field(&body, name).and_then(shown);
    said.or_else(|| other("error_description"))
        .or(filler)
        .or_else(|| other("error"))
}

fn field<'a>(
    json: &'a serde_json::Value,
    name: &str,
) -> Option<&'a serde_json::Value> {
    json.as_object()?
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value)
}

fn shown(text: &serde_json::Value) -> Option<String> {
    Some(one_line(text.as_str()?)).filter(|text| !text.is_empty())
}

// A sentence to compare with others.
fn bare(text: &str) -> String {
    text.trim_end_matches('.').to_lowercase()
}

// Text from a server's response as one line, for an error, the log or a
// prompt: with spaces for line breaks and tabs, '?' for the other characters
// that a terminal acts on, without what could be a secret of the request, and
// cut if it is long.
pub fn one_line(text: &str) -> String {
    let mut line = String::new();
    for word in text.split_whitespace() {
        // no need to go through all of a long text; a character takes up to
        // 4 bytes
        if line.len() > MAX_SHOWN * 4 {
            break;
        }
        if !line.is_empty() {
            line.push(' ');
        }
        let word: String = crate::text::marked(word)
            .map(|(c, acted_on)| if acted_on { '?' } else { c })
            .collect();
        line.push_str(&without_secrets(&word));
    }
    cut(&line)
}

fn cut(text: &str) -> String {
    if text.chars().count() <= MAX_SHOWN {
        return text.to_string();
    }
    text.chars().take(MAX_SHOWN - 1).chain(['…']).collect()
}

// A server can quote the value it refuses, such as "The value '2.kD8...' is
// not valid". Tokens, keys, password hashes and encrypted values are all long
// runs of the characters of base64, base64url or hex, the shortest an API
// key's secret, of 30 characters. Unlike long words, nearly all have a digit
// among them, and the others (1 in 200 of those API keys) have capitals side
// by side among small letters, as words written together only do for an
// abbreviation. The / of base64 is that of paths too, so what is long only
// with it counts when it has a digit and both cases. The id of an entry or
// the like looks the same but isn't secret.
fn without_secrets(word: &str) -> String {
    const SHORTEST: usize = 30;
    // % as in %2B, for a + in an address
    let encodes = |c: char| {
        c.is_ascii_alphanumeric()
            || matches!(c, '+' | '/' | '=' | '-' | '_' | '|' | '%')
    };
    let is_id =
        |part: &str| part.len() == 36 && uuid::Uuid::parse_str(part).is_ok();
    let has_digit = |text: &str| text.contains(|c: char| c.is_ascii_digit());
    let random = |text: &str| {
        has_digit(text)
            || text.contains(|c: char| c.is_ascii_lowercase())
                && text
                    .as_bytes()
                    .windows(2)
                    .any(|pair| pair.iter().all(u8::is_ascii_uppercase))
    };
    let secret = |run: &str| {
        let parts: Vec<&str> =
            run.split(['/', '=']).filter(|part| !is_id(part)).collect();
        let all = parts.concat();
        parts
            .iter()
            .any(|part| part.len() >= SHORTEST && random(part))
            || all.len() >= SHORTEST
                && has_digit(&all)
                && all.contains(|c: char| c.is_ascii_uppercase())
                && all.contains(|c: char| c.is_ascii_lowercase())
    };
    let mut kept = String::with_capacity(word.len());
    let mut rest = word;
    while !rest.is_empty() {
        let (run, after) =
            rest.split_at(rest.find(|c| !encodes(c)).unwrap_or(rest.len()));
        if secret(run) {
            kept.push_str("[redacted]");
        } else {
            kept.push_str(run);
        }
        let other = after.chars().next().map_or(0, char::len_utf8);
        kept.push_str(&after[..other]);
        rest = &after[other..];
    }
    kept
}

#[cfg(test)]
mod tests {
    use super::*;

    thread_local! {
        // the limit that this thread last read a body with
        pub static LAST_LIMIT: std::cell::Cell<Option<std::time::Duration>> =
            const { std::cell::Cell::new(None) };
    }

    fn said(body: &str) -> String {
        message(body).unwrap()
    }

    #[test]
    fn vaultwardens_sentence_is_said_once() {
        // Vaultwarden 1.37.5
        assert_eq!(
            said(
                r#"{"message":"The field Notes exceeds the maximum encrypted value length of 10000 characters.","validationErrors":{"":["The field Notes exceeds the maximum encrypted value length of 10000 characters."]},"errorModel":{"message":"The field Notes exceeds the maximum encrypted value length of 10000 characters.","object":"error"},"error":"","error_description":"","exceptionMessage":null,"exceptionStackTrace":null,"innerExceptionMessage":null,"object":"error"}"#
            ),
            "The field Notes exceeds the maximum encrypted value length of \
             10000 characters."
        );
    }

    #[test]
    fn a_field_error_replaces_bitwardens_filler() {
        // api.bitwarden.com
        assert_eq!(
            said(
                r#"{"object":"error","message":"The model state is invalid.","validationErrors":{"Email":["The Email field is required."]},"exceptionMessage":null,"exceptionStackTrace":null,"innerExceptionMessage":null}"#
            ),
            "The Email field is required."
        );
        for validation_errors in ["null", "{}", r#"{"Name":[]}"#, "7"] {
            assert_eq!(
                said(&format!(
                    r#"{{"message":"The model state is invalid.","validationErrors":{validation_errors}}}"#
                )),
                "The model state is invalid."
            );
        }
    }

    #[test]
    fn the_message_is_found_wherever_it_is() {
        for body in [
            r#"{"message":"No."}"#,
            r#"{"Message":"No.","ValidationErrors":null}"#,
            r#"{"ErrorModel":{"Message":"No.","Object":"error"}}"#,
            r#"{"errorModel":{"message":"No."},"message":"","error":""}"#,
            r#"{"ValidationErrors":{"Name":["No."]}}"#,
            r#"{"validationErrors":{"name":"No."},"message":null}"#,
            r#"{"errorModel":{"validationErrors":{"a":[7,"No."]}}}"#,
            r#"{"error":"invalid_request","error_description":"No."}"#,
            r#"{"error":"No."}"#,
        ] {
            assert_eq!(said(body), "No.", "{body}");
        }
    }

    #[test]
    fn different_messages_are_all_said() {
        assert_eq!(
            said(
                r#"{"message":"Can't save","validationErrors":{"A":["The name is too long.","can't save."],"B":["The key is missing."]}}"#
            ),
            "Can't save; The name is too long. The key is missing."
        );
    }

    #[test]
    fn a_body_without_a_message_has_none() {
        for body in [
            "",
            "Bad Gateway",
            "<html><body><h1>502 Bad Gateway</h1></body></html>",
            r#"{"message":"cut o"#,
            "null",
            "[]",
            r#""text""#,
            "{}",
            r#"{"message":{"message":"nested"}}"#,
            r#"{"message":" \n "}"#,
            // Rocket's own, for a path that Vaultwarden doesn't have
            r#"{"error":{"code":404,"description":"The requested resource could not be found.","reason":"Not Found"}}"#,
        ] {
            assert_eq!(message(body), None, "{body}");
        }
        // deeper than serde_json goes
        assert_eq!(message(&"[".repeat(MAX_BODY)), None);
    }

    #[test]
    fn a_message_is_one_safe_line() {
        assert_eq!(
            said(
                r#"{"message":"one\r\n\ttwo\u2028three \u001b]52;c;x\u0007 \u202etxt\u200b"}"#
            ),
            "one two three ?]52;c;x? ?txt?"
        );
    }

    #[test]
    fn a_long_message_is_cut() {
        let long = "é ".repeat(MAX_BODY);
        let line = said(&format!(r#"{{"message":"{long}"}}"#));
        assert_eq!(line.chars().count(), 500);
        assert!(line.ends_with("é …") || line.ends_with(" é…"), "{line}");

        let many: Vec<String> =
            (0..10_000).map(|i| format!("Error {i}.")).collect();
        let many = serde_json::json!({ "validationErrors": { "a": many } });
        let line = said(&many.to_string());
        assert!(line.starts_with("Error 0. Error 1. "), "{line}");
        assert_eq!(line.chars().count(), 500);
    }

    #[test]
    fn what_looks_like_a_secret_is_left_out() {
        for secret in [
            // an encrypted value, a password hash, an API key's secret, a
            // refresh token
            "2.kD8zXm3v1mKb0Z0k0w9uGg==|dGVzdA==|q83vASNFZ4mrze8BI0VniavN7wEjRWeJq83vASNFZ4k=",
            "6mPzHkHj3qA5yG8nq5bJ0S1nI4M8d7Zf1nJb0m2dY3E=",
            "Qm4XJkdTrLwYbHcNfPzVgSaKeRuDtM",
            // one without a digit
            "QmhXJkdTrLwYbHcNfPzVgSaKeRuDtM",
            // a key of base64 with a / in it
            "q83vASNFZ4mr/e8BI0VniavN7wEj/WeJq83vASNFZ4k=",
            // a password hash as in an address
            "6mPzHkHj3qA5yG8nq5bJ0S1nI4M%2Bd7Zf1nJb0m2dY3E%3D",
            // a JWT
            "eyJ0eXAiOiJKV1QiLCJhbGciOiJSUzI1NiJ9.eyJuYmYiOjE3NjYzODMyMDcsImV4cCI6MTc2NjM5MDQwN30.Zk3vN0m2dY3Eq83vASNFZ4mrze8BI0VniavN7wEjRWe",
            "3F2A8B0C9D1E4F5A6B7C8D9E0F1A2B3C4D5E6F708192A3B4C5D6E7F8091A2B3C-1",
        ] {
            let line = said(
                &serde_json::json!({
                    "message": format!("The value '{secret}' is not valid."),
                })
                .to_string(),
            );
            assert!(line.contains("[redacted]"), "{line}");
            for part in secret.split(['.', '|']).filter(|p| p.len() > 1) {
                assert!(!line.contains(part), "{line}");
            }
        }
        for message in [
            "Cipher 3fa85f64-5717-4562-b3fc-2c963f66afa6 doesn't exist",
            "Invalid TOTP code! Server time: 2026-12-22 05:53:27 UTC IP: \
             2001:0db8:0000:0000:0000:0000:0000:0001",
            "See https://bitwarden.com/help/article/account-encryption-key/",
            "See https://github.com/dani-garcia/vaultwarden/wiki/Enabling-HTTPS",
            "See https://github.com/dani-garcia/vaultwarden/issues/12345",
            "The MasterPasswordAuthenticationHash field is required.",
            "ORGANIZATION_USER_RESET_PASSWORD_ENROLLMENT isn't allowed",
            "OrganizationUserResetPasswordEnrollmentRequest isn't valid",
            "See /help/article/About-Organizations/Reset-Password-Enrollment",
            "/api/ciphers/3fa85f64-5717-4562-b3fc-2c963f66afa6 is gone",
            "No cipher with id=3fa85f64-5717-4562-b3fc-2c963f66afa6",
        ] {
            assert_eq!(one_line(message), message);
        }
    }

    // A server that answers one request with these bytes, one write each
    // `pause`, then holds the connection open for as long as the client.
    fn serve(
        writes: Vec<Vec<u8>>,
        pause: std::time::Duration,
        hold: bool,
    ) -> String {
        use std::io::Write as _;

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = [0; 4096];
            let _ = stream.read(&mut request).unwrap();
            for write in writes {
                if stream.write_all(&write).is_err() {
                    return;
                }
                std::thread::sleep(pause);
            }
            if hold {
                let _ = stream.read(&mut request);
            }
        });
        format!("http://{addr}")
    }

    fn answer(length: usize, body: &str) -> Vec<u8> {
        format!("HTTP/1.1 403 X\r\nContent-Length: {length}\r\n\r\n{body}")
            .into_bytes()
    }

    // The body as the blocking and the async requests read it, each from a
    // server of its own, with how long it took.
    fn read_both(
        limit: std::time::Duration,
        serve: impl Fn() -> String,
    ) -> [(Body, std::time::Duration); 2] {
        let res = reqwest::blocking::get(serve()).unwrap();
        let start = std::time::Instant::now();
        let blocking = (read(res, limit), start.elapsed());
        let url = serve();
        let read_async = async {
            let res = reqwest::get(url).await.unwrap();
            let start = std::time::Instant::now();
            (read_async(res, limit).await, start.elapsed())
        };
        let runtime = tokio::runtime::Runtime::new().unwrap();
        [blocking, runtime.block_on(read_async)]
    }

    const NO_PAUSE: std::time::Duration = std::time::Duration::ZERO;
    const SHORT: std::time::Duration = std::time::Duration::from_millis(300);
    const LONG: std::time::Duration = std::time::Duration::from_secs(20);

    #[test]
    fn a_body_that_stalls_is_given_up_on() {
        // nothing after the headers, half of the message, and one byte at a
        // time, which never goes long without a read
        for (writes, pause) in [
            (vec![answer(100, "")], NO_PAUSE),
            (vec![answer(100, r#"{"message":"#)], NO_PAUSE),
            (
                std::iter::once(answer(1000, ""))
                    .chain(std::iter::repeat_n(b" ".to_vec(), 1000))
                    .collect(),
                std::time::Duration::from_millis(50),
            ),
        ] {
            for (body, took) in
                read_both(SHORT, || serve(writes.clone(), pause, true))
            {
                assert!(took >= SHORT && took < LONG / 2, "{took:?}");
                assert_eq!(message(&body.text), None);
                assert_eq!(body.whole(), None);
            }
        }
        // the message is there, only the end of the body isn't
        for (body, _) in read_both(SHORT, || {
            serve(vec![answer(100, r#"{"message":"No."}"#)], NO_PAUSE, true)
        }) {
            assert_eq!(message(&body.text).as_deref(), Some("No."));
            assert_eq!(body.whole(), None);
        }
    }

    #[test]
    fn a_body_that_fails_is_no_message() {
        for (body, took) in read_both(LONG, || {
            serve(vec![answer(100, r#"{"mess"#)], NO_PAUSE, false)
        }) {
            assert!(took < LONG / 2, "{took:?}");
            assert_eq!(message(&body.text), None);
            assert_eq!(body.whole(), None);
        }
    }

    #[test]
    fn a_body_is_whole_up_to_the_limit() {
        for (length, whole) in [
            (0, true),
            (10, true),
            (MAX_BODY, true),
            (MAX_BODY + 1, false),
        ] {
            let sent = " ".repeat(length);
            for (body, _) in read_both(LONG, || {
                serve(vec![answer(length, &sent)], NO_PAUSE, true)
            }) {
                assert_eq!(body.whole().is_some(), whole, "{length}");
                assert_eq!(body.text.len(), length.min(MAX_BODY));
            }
        }
    }

    #[test]
    fn a_body_that_only_adds_a_message_is_waited_for_less() {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let url = || serve(vec![answer(0, "")], NO_PAUSE, false);
        let get = || reqwest::blocking::get(url()).unwrap();
        let get_async = || async { reqwest::get(url()).await.unwrap() };
        let limit = || LAST_LIMIT.take().unwrap().as_secs();

        let _ = get().refused();
        assert_eq!(limit(), 5);
        let _ = runtime.block_on(async { get_async().await.refused().await });
        assert_eq!(limit(), 5);
        let _ = get().refusal_body();
        assert_eq!(limit(), 60);
        let _ = runtime
            .block_on(async { get_async().await.refusal_body().await });
        assert_eq!(limit(), 60);
    }

    #[test]
    fn little_is_read_of_a_large_body() {
        let large = " ".repeat(MAX_BODY * 4);
        for (body, took) in read_both(LONG, || {
            serve(vec![answer(usize::MAX / 4, &large)], NO_PAUSE, true)
        }) {
            assert!(took < LONG / 2, "{took:?}");
            assert_eq!(body.text.len(), MAX_BODY);
            assert_eq!(body.whole(), None);
        }
    }

    #[test]
    fn a_refused_request_keeps_its_status() {
        for (body, message) in [
            (r#"{"message":"No."}"#, ": No."),
            ("<html></html>", ""),
            ("", ""),
        ] {
            let url =
                || serve(vec![answer(body.len(), body)], NO_PAUSE, false);
            let runtime = tokio::runtime::Runtime::new().unwrap();
            let refused_async =
                async { reqwest::get(url()).await.unwrap().refused().await };
            for error in [
                reqwest::blocking::get(url()).unwrap().refused(),
                runtime.block_on(refused_async),
            ] {
                assert_eq!(
                    error.to_string(),
                    format!("api request returned error: 403{message}")
                );
                assert_eq!(
                    crate::error::code(&anyhow::Error::new(error)),
                    crate::protocol::ErrorCode::Forbidden
                );
            }
        }
    }
}
