// Security keys (FIDO2, or U2F for older keys) as the second step of a
// login: the WebAuthn assertion that Bitwarden's web vault would get from the
// browser, made here with the key over USB.
//
// The server chooses the challenge, the relying party id, the credentials
// and the U2F AppID. A browser makes sure that these belong to the page that
// asks; here the web vault's address in the config stands for that page. The
// origin in the client data is always the web vault's, and the relying party
// id and the AppID must be the web vault's host and origin, or the key isn't
// asked at all, so that neither the server nor someone in between can have
// the key sign for another site. A browser would also accept a parent domain
// of the host as the relying party id; Bitwarden and Vaultwarden both use the
// web vault's host, so nothing more is allowed here.

use crate::security_key::Pin;
use anyhow::{ensure, Context as _};
use authenticator::{
    authenticatorservice::{AuthenticatorService, SignArgs},
    ctap2::{
        commands::{CommandError, StatusCode},
        server::{
            AuthenticationExtensionsClientInputs,
            PublicKeyCredentialDescriptor, UserVerificationRequirement,
        },
    },
    errors::{
        AuthenticatorError, HIDError, U2FTokenError, UnsupportedOption,
    },
    statecallback::StateCallback,
    PinError, StatusPinUv, StatusUpdate,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use rbw::error::coded;
use rbw::protocol::ErrorCode;
use sha2::Digest as _;

// How long a key may take: what the server asks for, within these bounds.
// Neither Bitwarden nor Vaultwarden holds a client to its timeout.
const MIN_TIMEOUT_MS: u64 = 30_000;
const DEFAULT_TIMEOUT_MS: u64 = 60_000;
const MAX_TIMEOUT_MS: u64 = 120_000;

// The longest credential id WebAuthn allows.
const MAX_CREDENTIAL_ID_LEN: usize = 1023;
// The most credentials a challenge may name. Bitwarden allows five keys per
// account; the key is asked about each one before it is touched, which
// nothing can cancel.
const MAX_CREDENTIALS: usize = 64;

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct Request {
    challenge: String,
    rp_id: Option<String>,
    allow_credentials: Vec<Credential>,
    timeout: Option<u64>,
    user_verification: Option<String>,
    #[serde(default)]
    extensions: Extensions,
}

#[derive(serde::Deserialize)]
struct Credential {
    id: String,
    #[serde(rename = "type")]
    kind: String,
}

#[derive(Default, serde::Deserialize)]
struct Extensions {
    appid: Option<String>,
}

struct Authentication {
    args: SignArgs,
    client_data: Vec<u8>,
    timeout: std::time::Duration,
}

impl Pin<'_> {
    // The PIN to try, also after a wrong one, with how many tries the key
    // has left if it said.
    async fn next(
        &mut self,
        wrong: bool,
        retries: Option<u8>,
    ) -> anyhow::Result<authenticator::Pin> {
        match self {
            Self::Ask {
                pinentry,
                environment,
            } => {
                let error = wrong.then(|| {
                    retries.map_or_else(
                        || "Wrong PIN".to_string(),
                        |retries| format!("Wrong PIN ({retries} tries left)"),
                    )
                });
                let pin = rbw::pinentry::getpin(
                    pinentry,
                    "Security Key PIN",
                    "Enter the PIN of your security key.",
                    error.as_deref(),
                    environment,
                    true,
                )
                .await
                .map_err(|e| match e {
                    rbw::error::Error::PinentryCancelled => coded(
                        ErrorCode::SecurityKeyCanceled,
                        "the security key's PIN prompt was canceled",
                    ),
                    e => anyhow::Error::new(e)
                        .context("failed to read the security key's PIN"),
                })?;
                let pin = std::str::from_utf8(pin.password())
                    .context("the security key's PIN is not UTF-8")?;
                Ok(authenticator::Pin::new(pin))
            }
            Self::Given(pin) => {
                if wrong {
                    return Err(coded(
                        ErrorCode::SecurityKeyPinIncorrect { retries },
                        "the security key's PIN is incorrect",
                    ));
                }
                pin.take().map(authenticator::Pin::new).ok_or_else(|| {
                    coded(
                        ErrorCode::SecurityKeyPinRequired,
                        "the security key asks for its PIN",
                    )
                })
            }
        }
    }

    const fn interactive(&self) -> bool {
        matches!(self, Self::Ask { .. })
    }
}

fn decode(value: &str) -> anyhow::Result<Vec<u8>> {
    use base64::engine::{
        DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig,
    };
    GeneralPurpose::new(
        &base64::alphabet::URL_SAFE,
        GeneralPurposeConfig::new()
            .with_decode_padding_mode(DecodePaddingMode::Indifferent),
    )
    .decode(value)
    .context("invalid base64url in WebAuthn challenge")
}

fn prepare(
    ui_url: &str,
    challenge: &serde_json::Value,
) -> anyhow::Result<Authentication> {
    let request = <Request as serde::Deserialize>::deserialize(challenge)
        .context("invalid WebAuthn request from server")?;
    let url = url::Url::parse(ui_url).context("invalid web vault URL")?;
    let host = url.domain().context("WebAuthn requires a domain name")?;
    ensure!(
        url.scheme() == "https"
            || (url.scheme() == "http" && host == "localhost"),
        "WebAuthn requires HTTPS (except on localhost)"
    );
    let origin = url.origin().ascii_serialization();
    let rp_id = request.rp_id.unwrap_or_else(|| host.to_owned());
    ensure!(
        rp_id == host,
        "the server asks the security key to sign for {rp_id:?}, not for \
         the web vault's host {host:?}, as a server that stands in for \
         another site would"
    );
    if let Some(appid) = &request.extensions.appid {
        let appid =
            url::Url::parse(appid).context("invalid WebAuthn AppID")?;
        ensure!(
            appid.origin() == url.origin(),
            "the server asks for a U2F AppID outside the web vault's origin \
             {origin}"
        );
    }
    let challenge = decode(&request.challenge)?;
    ensure!(!challenge.is_empty(), "empty WebAuthn challenge");
    // Hash and submit exactly the same client data bytes.
    let client_data = serde_json::to_vec(&serde_json::json!({
        "type": "webauthn.get",
        "challenge": URL_SAFE_NO_PAD.encode(challenge),
        "origin": origin,
        "crossOrigin": false,
    }))?;
    ensure!(
        !request.allow_credentials.is_empty(),
        "WebAuthn 2FA requires registered credential IDs"
    );
    ensure!(
        request.allow_credentials.len() <= MAX_CREDENTIALS,
        "too many WebAuthn credential IDs"
    );
    let allow_list = request
        .allow_credentials
        .into_iter()
        .map(|credential| {
            ensure!(
                credential.kind == "public-key",
                "unsupported WebAuthn credential type"
            );
            let id = decode(&credential.id)?;
            ensure!(
                !id.is_empty() && id.len() <= MAX_CREDENTIAL_ID_LEN,
                "invalid WebAuthn credential ID"
            );
            Ok(PublicKeyCredentialDescriptor {
                id,
                transports: vec![],
            })
        })
        .collect::<anyhow::Result<Vec<_>>>()?;
    let user_verification_req = match request.user_verification.as_deref() {
        Some("discouraged") => UserVerificationRequirement::Discouraged,
        Some("required") => UserVerificationRequirement::Required,
        Some("preferred") | None => UserVerificationRequirement::Preferred,
        Some(_) => {
            anyhow::bail!("invalid WebAuthn user verification requirement")
        }
    };
    Ok(Authentication {
        args: SignArgs {
            client_data_hash: sha2::Sha256::digest(&client_data).into(),
            origin,
            relying_party_id: rp_id,
            allow_list,
            user_verification_req,
            user_presence_req: true,
            extensions: AuthenticationExtensionsClientInputs {
                app_id: request.extensions.appid,
                ..Default::default()
            },
            pin: None,
            // true would talk U2F to every key, without PIN or user
            // verification; keys that only know U2F get it anyway
            use_ctap1_fallback: false,
        },
        client_data,
        timeout: std::time::Duration::from_millis(
            request
                .timeout
                .unwrap_or(DEFAULT_TIMEOUT_MS)
                .clamp(MIN_TIMEOUT_MS, MAX_TIMEOUT_MS),
        ),
    })
}

fn assertion_token(
    result: authenticator::SignResult,
    authentication: &Authentication,
) -> anyhow::Result<String> {
    let assertion = result.assertion;
    let credential = assertion
        .credentials
        .as_ref()
        .or_else(|| {
            (authentication.args.allow_list.len() == 1)
                .then(|| &authentication.args.allow_list[0])
        })
        .context("security key did not identify the credential")?;
    ensure!(
        authentication
            .args
            .allow_list
            .iter()
            .any(|allowed| allowed.id == credential.id),
        "security key returned an unrequested credential"
    );
    let id = URL_SAFE_NO_PAD.encode(&credential.id);
    let mut extensions = serde_json::Map::new();
    if let Some(appid) = result.extensions.app_id {
        extensions.insert("appid".into(), appid.into());
    }
    Ok(serde_json::json!({
        "id": id,
        "rawId": id,
        "type": "public-key",
        "response": {
            "authenticatorData": URL_SAFE_NO_PAD.encode(assertion.auth_data.to_vec()),
            "clientDataJson": URL_SAFE_NO_PAD.encode(&authentication.client_data),
            "signature": URL_SAFE_NO_PAD.encode(assertion.signature),
            "userHandle": assertion.user.map(|user| URL_SAFE_NO_PAD.encode(user.id)),
        },
        "extensions": extensions,
    }).to_string())
}

// What a failure of the key means for the person or program that logs in.
fn failure(error: AuthenticatorError) -> anyhow::Error {
    let status = match &error {
        AuthenticatorError::HIDError(HIDError::Command(
            CommandError::StatusCode(status, _),
        )) => Some(status),
        _ => None,
    };
    match (&error, status) {
        // the transaction's own timeout
        (AuthenticatorError::U2FToken(U2FTokenError::NotAllowed), _)
        | (_, Some(StatusCode::UserActionTimeout)) => timed_out(),
        (_, Some(StatusCode::NoCredentials)) => coded(
            ErrorCode::SecurityKeyNotRegistered,
            "this security key isn't registered with the account; touch \
             another one",
        ),
        (_, Some(StatusCode::OperationDenied)) => {
            coded(ErrorCode::SecurityKeyCanceled, "the security key declined")
        }
        (AuthenticatorError::PinError(PinError::PinAuthBlocked), _) => coded(
            ErrorCode::SecurityKeyBlocked,
            "the security key takes no more PINs until it is unplugged and \
             plugged in again",
        ),
        (AuthenticatorError::PinError(PinError::PinBlocked), _) => coded(
            ErrorCode::SecurityKeyBlocked,
            "the security key's PIN is blocked after too many wrong tries",
        ),
        (AuthenticatorError::PinError(PinError::InvalidPin(retries)), _) => {
            coded(
                ErrorCode::SecurityKeyPinIncorrect { retries: *retries },
                "the security key's PIN is incorrect",
            )
        }
        (AuthenticatorError::PinError(PinError::PinNotSet), _) => {
            anyhow::anyhow!(
                "the server asks the security key to verify its user, and \
                 the key has no PIN set"
            )
        }
        (
            AuthenticatorError::UnsupportedOption(
                UnsupportedOption::UserVerification,
            ),
            _,
        ) => anyhow::anyhow!(
            "the server asks the security key to verify its user, which \
             this key can't do"
        ),
        _ => anyhow::Error::new(error).context("the security key failed"),
    }
}

fn timed_out() -> anyhow::Error {
    coded(
        ErrorCode::SecurityKeyTimeout,
        "no security key was touched in time, or none that rbw-agent can \
         open is plugged in",
    )
}

pub async fn login(
    sock: &mut crate::sock::Sock,
    email: &str,
    password: rbw::locked::Password,
    challenge: Option<&serde_json::Value>,
    pin: Pin<'_>,
) -> anyhow::Result<rbw::actions::LoginTokens> {
    let challenge = challenge.ok_or_else(|| {
        coded(
            ErrorCode::Unsupported,
            "the server offered a security key without a WebAuthn challenge",
        )
    })?;
    let ui_url = rbw::config::Config::load_async().await?.ui_url();
    let assertion = sign(sock, &ui_url, challenge, pin).await?;
    rbw::actions::login(
        email,
        password,
        Some(rbw::api::LoginCode::TwoFactor {
            provider: rbw::api::TwoFactorProviderType::WebAuthn,
            token: &assertion,
        }),
    )
    .await
    .map_err(|e| match e {
        rbw::error::Error::IncorrectPassword { message } => coded(
            ErrorCode::IncorrectCode,
            format!(
                "the server refused the security key's answer: {message}"
            ),
        ),
        rbw::error::Error::TwoFactorRequired { .. } => coded(
            ErrorCode::IncorrectCode,
            "the server refused the security key's answer",
        ),
        e => anyhow::Error::new(e)
            .context("failed to log in to bitwarden instance"),
    })
}

// Stops asking the key, also when the request goes away. Cancelling waits
// for the key's threads, so it happens off the async workers.
struct Service(Option<AuthenticatorService>);

impl Service {
    fn new() -> anyhow::Result<Self> {
        let service = AuthenticatorService::new()
            .context("failed to look for security keys")?;
        Ok(Self(Some(service)))
    }

    fn get(&mut self) -> &mut AuthenticatorService {
        self.0.as_mut().expect("only dropping takes the service")
    }
}

impl Drop for Service {
    fn drop(&mut self) {
        if let Some(mut service) = self.0.take() {
            tokio::task::spawn_blocking(move || {
                let _ = service.cancel();
            });
        }
    }
}

async fn progress(
    sock: &mut crate::sock::Sock,
    message: &str,
) -> anyhow::Result<()> {
    sock.send(&rbw::protocol::Response::Progress {
        message: message.to_owned(),
    })
    .await
}

// Has a security key sign the server's WebAuthn challenge, and returns the
// assertion as the server takes it for two-step login.
async fn sign(
    sock: &mut crate::sock::Sock,
    ui_url: &str,
    challenge: &serde_json::Value,
    pin: Pin<'_>,
) -> anyhow::Result<String> {
    let authentication = prepare(ui_url, challenge)?;
    // wrapped before it opens any key, so that every way out cancels
    let mut service = Service::new()?;
    service.get().add_detected_transports();
    let result = ask(sock, service, &authentication, pin).await?;
    assertion_token(result, &authentication)
}

// Asks the keys of the service, answering what they ask on the way, until
// one signs, fails, the time runs out or the client hangs up.
async fn ask(
    sock: &mut crate::sock::Sock,
    mut service: Service,
    authentication: &Authentication,
    mut pin: Pin<'_>,
) -> anyhow::Result<authenticator::SignResult> {
    let (status_tx, status_rx) = std::sync::mpsc::channel();
    let (updates_tx, mut updates_rx) = tokio::sync::mpsc::unbounded_channel();
    // Forward the synchronous status channel without blocking the executor.
    tokio::task::spawn_blocking(move || {
        while let Ok(status) = status_rx.recv() {
            if updates_tx.send(status).is_err() {
                break;
            }
        }
    });
    let (result_tx, mut result_rx) = tokio::sync::oneshot::channel();
    let mut touch = Touch::default();
    touch.ask(sock, &pin).await?;
    service
        .get()
        .sign(
            u64::try_from(authentication.timeout.as_millis())?,
            authentication.args.clone(),
            status_tx,
            StateCallback::new(Box::new(move |result| {
                let _ = result_tx.send(result);
            })),
        )
        .context("failed to ask the security key")?;
    tokio::time::timeout(authentication.timeout, async {
        loop {
            tokio::select! {
                result = &mut result_rx => {
                    return result
                        .context("the security key gave no answer")?
                        .map_err(failure);
                }
                Some(status) = updates_rx.recv() => {
                    handle_status(status, sock, &mut pin, &mut touch).await?;
                }
                () = sock.closed() => {
                    anyhow::bail!("the client stopped waiting for the key")
                }
            }
        }
    })
    .await
    .map_err(|_| timed_out())?
}

// Asks the person at the terminal to touch the key: once, and once more
// after they typed its PIN, however many times the keys say they wait.
#[derive(Default)]
struct Touch {
    asked: bool,
}

impl Touch {
    async fn ask(
        &mut self,
        sock: &mut crate::sock::Sock,
        pin: &Pin<'_>,
    ) -> anyhow::Result<()> {
        if pin.interactive() && !self.asked {
            self.asked = true;
            progress(sock, "Touch your security key.").await?;
        }
        Ok(())
    }
}

async fn handle_status(
    status: StatusUpdate,
    sock: &mut crate::sock::Sock,
    pin: &mut Pin<'_>,
    touch: &mut Touch,
) -> anyhow::Result<()> {
    match status {
        StatusUpdate::PresenceRequired | StatusUpdate::SelectDeviceNotice => {
            touch.ask(sock, pin).await?;
        }
        StatusUpdate::PinUvError(StatusPinUv::PinRequired(sender)) => {
            sender
                .send(pin.next(false, None).await?)
                .context("the security key stopped waiting for its PIN")?;
            touch.asked = false;
        }
        StatusUpdate::PinUvError(StatusPinUv::InvalidPin(
            sender,
            retries,
        )) => {
            sender
                .send(pin.next(true, retries).await?)
                .context("the security key stopped waiting for its PIN")?;
            touch.asked = false;
        }
        StatusUpdate::PinUvError(StatusPinUv::InvalidUv(_)) => {
            if pin.interactive() {
                progress(
                    sock,
                    "The security key didn't recognize you; try again.",
                )
                .await?;
            }
        }
        // the result that follows says what went wrong
        StatusUpdate::PinUvError(_) => {}
        StatusUpdate::SelectResultNotice(sender, _) => {
            // All allowed credentials belong to this login account.
            sender
                .send(Some(0))
                .context("failed to select security key credential")?;
        }
        StatusUpdate::InteractiveManagement(_) => {
            anyhow::bail!("unexpected FIDO management request")
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn challenge() -> serde_json::Value {
        json!({
            "challenge": "AQIDBA", "rpId": "vault.example.com",
            "allowCredentials": [{"type": "public-key", "id": "BQYH"}],
            "userVerification": "discouraged",
            "extensions": {"appid": "https://vault.example.com/app-id.json"},
            "timeout": 60000,
        })
    }

    #[test]
    fn prepares_vaultwarden_request_and_hashes_exact_client_data() {
        let authentication =
            prepare("https://vault.example.com/path/", &challenge()).unwrap();
        assert_eq!(authentication.args.relying_party_id, "vault.example.com");
        assert_eq!(authentication.args.allow_list[0].id, [5, 6, 7]);
        assert_eq!(
            authentication.args.user_verification_req,
            UserVerificationRequirement::Discouraged
        );
        assert!(authentication.args.user_presence_req);
        let data: serde_json::Value =
            serde_json::from_slice(&authentication.client_data).unwrap();
        assert_eq!(
            data,
            json!({
                "type": "webauthn.get", "challenge": "AQIDBA",
                "origin": "https://vault.example.com", "crossOrigin": false,
            })
        );
        let hash: [u8; 32] =
            sha2::Sha256::digest(&authentication.client_data).into();
        assert_eq!(authentication.args.client_data_hash, hash);
    }

    #[test]
    fn rejects_untrusted_origins_and_appids_before_accessing_token() {
        for url in [
            "http://vault.example.com",
            "https://evil.example",
            "file:///tmp/vault",
            "https://127.0.0.1",
        ] {
            assert!(prepare(url, &challenge()).is_err(), "{url}");
        }
        for rp_id in [
            "example.com",
            "com",
            "evil.example",
            "vault.example.com.evil.example",
        ] {
            let mut request = challenge();
            request["rpId"] = rp_id.into();
            assert!(
                prepare("https://vault.example.com", &request).is_err(),
                "{rp_id}"
            );
        }
        let mut request = challenge();
        request["extensions"]["appid"] =
            "https://evil.example/app-id.json".into();
        assert!(prepare("https://vault.example.com", &request).is_err());
    }

    #[test]
    fn preserves_required_verification_and_bounds_timeout() {
        let mut request = challenge();
        request["userVerification"] = "required".into();
        request["timeout"] = u64::MAX.into();
        let authentication =
            prepare("https://vault.example.com", &request).unwrap();
        assert_eq!(
            authentication.args.user_verification_req,
            UserVerificationRequirement::Required
        );
        assert_eq!(authentication.timeout.as_secs(), 120);
        request["timeout"] = 1000.into();
        let authentication =
            prepare("https://vault.example.com", &request).unwrap();
        assert_eq!(authentication.timeout.as_secs(), 30);
        request.as_object_mut().unwrap().remove("timeout");
        let authentication =
            prepare("https://vault.example.com", &request).unwrap();
        assert_eq!(authentication.timeout.as_secs(), 60);
    }

    #[test]
    fn speaks_ctap2_to_keys_that_know_it() {
        let authentication =
            prepare("https://vault.example.com", &challenge()).unwrap();
        assert!(!authentication.args.use_ctap1_fallback);
        assert!(authentication.args.pin.is_none());
    }

    #[test]
    fn accepts_what_bitwarden_and_vaultwarden_send() {
        // Bitwarden's cloud, as its server builds the request: the relying
        // party is the web vault's host
        for vault in ["vault.bitwarden.com", "vault.bitwarden.eu"] {
            let request = json!({
                "challenge": "c2lnbiBtZQ", "timeout": 60000, "rpId": vault,
                "allowCredentials": [
                    {"type": "public-key", "id": "AQID", "transports": ["usb"]},
                ],
                "userVerification": "discouraged",
                "extensions": {
                    "appid": format!("https://{vault}/app-id.json"),
                    "uvm": true,
                },
                "status": "ok", "errorMessage": "", "hints": [],
            });
            let authentication =
                prepare(&format!("https://{vault}"), &request).unwrap();
            let data: serde_json::Value =
                serde_json::from_slice(&authentication.client_data).unwrap();
            assert_eq!(data["origin"], format!("https://{vault}"));
        }
        // Vaultwarden 1.37.5 with DOMAIN=http://localhost:8081
        let request = json!({
            "allowCredentials": [{"id": "3da-np0cbrIrrbi3tSN7IJtrURkwbf--rsWWGU372Y836YfKhDBc60Z1VGhO6Z5DmxmWkXEHPYSq6m2lWsqO6w", "type": "public-key"}],
            "challenge": "Pf_UKhLrSTdIlWvFUIcATXd_p2d5CuZKYa2jJzE8M4c",
            "extensions": {"appid": "http://localhost:8081/app-id.json"},
            "rpId": "localhost", "timeout": 60000,
            "userVerification": "discouraged",
        });
        let authentication =
            prepare("http://localhost:8081", &request).unwrap();
        assert_eq!(authentication.args.relying_party_id, "localhost");
        assert_eq!(authentication.args.origin, "http://localhost:8081");
        assert_eq!(authentication.args.allow_list[0].id.len(), 64);
        assert_eq!(
            authentication.args.extensions.app_id.as_deref(),
            Some("http://localhost:8081/app-id.json")
        );
    }

    #[test]
    fn signs_only_for_the_web_vault() {
        // whatever the server says, the origin is the web vault's
        let authentication =
            prepare("https://vault.example.com/", &challenge()).unwrap();
        assert_eq!(authentication.args.origin, "https://vault.example.com");
        for url in [
            "http://vault.example.com",
            "http://localhost.example.com",
            "https://[::1]",
            "ftp://vault.example.com",
            "not a url",
        ] {
            assert!(prepare(url, &challenge()).is_err(), "{url}");
        }
        // a browser would take a parent domain; rbw takes the host only
        for rp_id in [
            "",
            "localhost",
            "bank.example",
            "VAULT.EXAMPLE.COM",
            "vault.example.com.",
            "sub.vault.example.com",
        ] {
            let mut request = challenge();
            request["rpId"] = rp_id.into();
            assert!(
                prepare("https://vault.example.com", &request).is_err(),
                "{rp_id}"
            );
        }
        for appid in [
            "http://vault.example.com/app-id.json",
            "https://vault.example.com:8443/app-id.json",
            "https://example.com/app-id.json",
            "https://other.vault.example.com/app-id.json",
            "vault.example.com/app-id.json",
        ] {
            let mut request = challenge();
            request["extensions"]["appid"] = appid.into();
            assert!(
                prepare("https://vault.example.com", &request).is_err(),
                "{appid}"
            );
        }
        let mut request = challenge();
        request["extensions"]["appid"] =
            "https://vault.example.com/elsewhere/app-id.json".into();
        assert!(prepare("https://vault.example.com", &request).is_ok());
    }

    #[test]
    fn rejects_requests_of_the_wrong_shape() {
        for request in [
            json!("a string"),
            json!(null),
            json!([]),
            json!({"challenge": "AQID"}),
        ] {
            assert!(
                prepare("https://vault.example.com", &request).is_err(),
                "{request}"
            );
        }
        for (key, value) in [
            ("challenge", json!(12)),
            ("rpId", json!(["vault.example.com"])),
            ("allowCredentials", json!("AQID")),
            ("allowCredentials", json!([{"type": "public-key"}])),
            (
                "allowCredentials",
                json!([{"type": "public-key", "id": URL_SAFE_NO_PAD.encode([0; 1024])}]),
            ),
            ("timeout", json!(-1)),
            ("timeout", json!(1.5)),
            ("userVerification", json!(true)),
            ("extensions", json!({"appid": "not a url"})),
        ] {
            let mut request = challenge();
            request[key] = value;
            assert!(
                prepare("https://vault.example.com", &request).is_err(),
                "{key}"
            );
        }
        let mut request = challenge();
        request["allowCredentials"] = json!([
            {"type": "public-key", "id": URL_SAFE_NO_PAD.encode([7; 1023])},
        ]);
        assert!(prepare("https://vault.example.com", &request).is_ok());
        let credential = json!({"type": "public-key", "id": "AQID"});
        request["allowCredentials"] =
            json!(vec![credential.clone(); MAX_CREDENTIALS]);
        assert!(prepare("https://vault.example.com", &request).is_ok());
        request["allowCredentials"] =
            json!(vec![credential; MAX_CREDENTIALS + 1]);
        assert!(prepare("https://vault.example.com", &request).is_err());
    }

    fn code(error: &anyhow::Error) -> ErrorCode {
        rbw::error::code(error)
    }

    #[test]
    fn failures_of_the_key_have_codes() {
        let status = |status| {
            AuthenticatorError::HIDError(HIDError::Command(
                CommandError::StatusCode(status, None),
            ))
        };
        for (error, expected) in [
            (
                AuthenticatorError::U2FToken(U2FTokenError::NotAllowed),
                ErrorCode::SecurityKeyTimeout,
            ),
            (
                status(StatusCode::UserActionTimeout),
                ErrorCode::SecurityKeyTimeout,
            ),
            (
                status(StatusCode::NoCredentials),
                ErrorCode::SecurityKeyNotRegistered,
            ),
            (
                status(StatusCode::OperationDenied),
                ErrorCode::SecurityKeyCanceled,
            ),
            (
                AuthenticatorError::PinError(PinError::PinBlocked),
                ErrorCode::SecurityKeyBlocked,
            ),
            (
                AuthenticatorError::PinError(PinError::PinAuthBlocked),
                ErrorCode::SecurityKeyBlocked,
            ),
            (
                AuthenticatorError::PinError(PinError::InvalidPin(Some(3))),
                ErrorCode::SecurityKeyPinIncorrect { retries: Some(3) },
            ),
            (AuthenticatorError::Platform, ErrorCode::Other),
            (status(StatusCode::InvalidCredential), ErrorCode::Other),
        ] {
            assert_eq!(code(&failure(error)), expected);
        }
    }

    #[tokio::test]
    async fn a_given_pin_is_tried_once() {
        let mut pin = Pin::Given(Some("123456"));
        assert!(!pin.interactive());
        assert!(pin.next(false, None).await.is_ok());
        assert_eq!(
            code(&pin.next(true, Some(5)).await.unwrap_err()),
            ErrorCode::SecurityKeyPinIncorrect { retries: Some(5) }
        );
        assert_eq!(
            code(&pin.next(false, None).await.unwrap_err()),
            ErrorCode::SecurityKeyPinRequired
        );
        let mut pin = Pin::Given(None);
        assert_eq!(
            code(&pin.next(false, None).await.unwrap_err()),
            ErrorCode::SecurityKeyPinRequired
        );
    }

    #[test]
    fn rejects_malformed_or_discoverable_requests() {
        for (key, value) in [
            ("challenge", json!("!invalid!")),
            ("challenge", json!("")),
            ("allowCredentials", json!([])),
            (
                "allowCredentials",
                json!([{"type": "public-key", "id": ""}]),
            ),
            (
                "allowCredentials",
                json!([{"type": "password", "id": "AQID"}]),
            ),
            ("userVerification", json!("ignore")),
        ] {
            let mut request = challenge();
            request[key] = value;
            assert!(
                prepare("https://vault.example.com", &request).is_err(),
                "{key}"
            );
        }
    }

    #[test]
    fn supports_padded_base64_and_default_rp_id() {
        let mut request = challenge();
        request["challenge"] = "AQIDBA==".into();
        request.as_object_mut().unwrap().remove("rpId");
        request["extensions"] = json!({});
        let authentication =
            prepare("https://vault.example.com:8443/path", &request).unwrap();
        let data: serde_json::Value =
            serde_json::from_slice(&authentication.client_data).unwrap();
        assert_eq!(data["challenge"], "AQIDBA");
        assert_eq!(data["origin"], "https://vault.example.com:8443");
    }

    fn result() -> authenticator::SignResult {
        use authenticator::ctap2::{
            attestation::{
                AuthenticatorData, AuthenticatorDataFlags, Extension,
            },
            commands::get_assertion::{Assertion, GetAssertionResult},
            server::{
                AuthenticationExtensionsClientOutputs,
                AuthenticatorAttachment, RpIdHash,
            },
        };
        GetAssertionResult {
            assertion: Assertion {
                credentials: None,
                auth_data: AuthenticatorData {
                    rp_id_hash: RpIdHash::from(&[0; 32][..]).unwrap(),
                    flags: AuthenticatorDataFlags::USER_PRESENT,
                    counter: 1,
                    credential_data: None,
                    extensions: Extension::default(),
                },
                signature: vec![8, 9, 10],
                user: None,
            },
            attachment: AuthenticatorAttachment::CrossPlatform,
            extensions: AuthenticationExtensionsClientOutputs {
                app_id: Some(true),
                ..Default::default()
            },
        }
    }

    #[test]
    fn serializes_assertion_in_vaultwarden_wire_format() {
        let authentication =
            prepare("https://vault.example.com", &challenge()).unwrap();
        let token: serde_json::Value = serde_json::from_str(
            &assertion_token(result(), &authentication).unwrap(),
        )
        .unwrap();
        assert_eq!(token["id"], "BQYH");
        assert_eq!(token["rawId"], token["id"]);
        assert_eq!(token["type"], "public-key");
        assert_eq!(token["response"]["signature"], "CAkK");
        assert_eq!(token["extensions"], json!({"appid": true}));
        assert!(token["response"]["userHandle"].is_null());
        assert_eq!(
            decode(token["response"]["clientDataJson"].as_str().unwrap())
                .unwrap(),
            authentication.client_data
        );
        let auth_data =
            decode(token["response"]["authenticatorData"].as_str().unwrap())
                .unwrap();
        assert_eq!(auth_data.len(), 37);
        assert_eq!(&auth_data[32..], &[1, 0, 0, 0, 1]);
    }

    #[test]
    fn rejects_unknown_or_ambiguous_credentials() {
        let mut authentication =
            prepare("https://vault.example.com", &challenge()).unwrap();
        let mut unknown = result();
        unknown.assertion.credentials = Some(PublicKeyCredentialDescriptor {
            id: vec![99],
            transports: vec![],
        });
        assert!(assertion_token(unknown, &authentication).is_err());
        authentication
            .args
            .allow_list
            .push(PublicKeyCredentialDescriptor {
                id: vec![99],
                transports: vec![],
            });
        assert!(assertion_token(result(), &authentication).is_err());
    }

    // What a key does when asked: the statuses it sends and its answer. It
    // gets a receiver that says when the request is cancelled.
    type Script = Box<
        dyn FnOnce(
                std::sync::mpsc::Sender<StatusUpdate>,
                StateCallback<
                    authenticator::Result<authenticator::SignResult>,
                >,
                std::sync::mpsc::Receiver<()>,
            ) + Send,
    >;

    // A security key that follows a script, in place of the USB keys.
    struct FakeKey {
        script: Option<Script>,
        cancel: Option<std::sync::mpsc::Sender<()>>,
    }

    impl authenticator::authenticatorservice::AuthenticatorTransport for FakeKey {
        fn sign(
            &mut self,
            _timeout: u64,
            _args: SignArgs,
            status: std::sync::mpsc::Sender<StatusUpdate>,
            callback: StateCallback<
                authenticator::Result<authenticator::SignResult>,
            >,
        ) -> authenticator::Result<()> {
            let script = self.script.take().unwrap();
            let (cancel, cancelled) = std::sync::mpsc::channel();
            self.cancel = Some(cancel);
            std::thread::spawn(move || script(status, callback, cancelled));
            Ok(())
        }

        fn cancel(&mut self) -> authenticator::Result<()> {
            if let Some(cancel) = self.cancel.take() {
                let _ = cancel.send(());
            }
            Ok(())
        }

        fn register(
            &mut self,
            _: u64,
            _: authenticator::authenticatorservice::RegisterArgs,
            _: std::sync::mpsc::Sender<StatusUpdate>,
            _: StateCallback<
                authenticator::Result<authenticator::RegisterResult>,
            >,
        ) -> authenticator::Result<()> {
            unimplemented!()
        }

        fn reset(
            &mut self,
            _: u64,
            _: std::sync::mpsc::Sender<StatusUpdate>,
            _: StateCallback<
                authenticator::Result<authenticator::ResetResult>,
            >,
        ) -> authenticator::Result<()> {
            unimplemented!()
        }

        fn set_pin(
            &mut self,
            _: u64,
            _: authenticator::Pin,
            _: std::sync::mpsc::Sender<StatusUpdate>,
            _: StateCallback<
                authenticator::Result<authenticator::ResetResult>,
            >,
        ) -> authenticator::Result<()> {
            unimplemented!()
        }

        fn manage(
            &mut self,
            _: u64,
            _: std::sync::mpsc::Sender<StatusUpdate>,
            _: StateCallback<
                authenticator::Result<authenticator::ManageResult>,
            >,
        ) -> authenticator::Result<()> {
            unimplemented!()
        }
    }

    // Asks a fake key, as the agent asks the USB keys, with a short
    // timeout. Returns the result and the lines the client got.
    async fn ask_fake(
        script: Script,
        pin: Pin<'_>,
        hang_up: bool,
    ) -> (anyhow::Result<authenticator::SignResult>, Vec<String>) {
        use tokio::io::AsyncBufReadExt as _;

        let (agent, client) = tokio::net::UnixStream::pair().unwrap();
        let mut sock = crate::sock::Sock::new(agent);
        let mut client = Some(client);
        if hang_up {
            client = None;
        }
        let mut service = Service::new().unwrap();
        service.get().add_transport(Box::new(FakeKey {
            script: Some(script),
            cancel: None,
        }));
        let mut authentication =
            prepare("https://vault.example.com", &challenge()).unwrap();
        authentication.timeout = std::time::Duration::from_millis(500);
        let result = ask(&mut sock, service, &authentication, pin).await;
        drop(sock);
        let mut lines = vec![];
        if let Some(client) = client {
            let mut reader = tokio::io::BufReader::new(client).lines();
            while let Some(line) = reader.next_line().await.unwrap() {
                lines.push(line);
            }
        }
        (result, lines)
    }

    // A key that asks for its PIN until it gets the right one, with two
    // tries left after a wrong one, then signs.
    fn key_with_pin(right: &'static str) -> Script {
        Box::new(move |status, callback, _| {
            let (pin_tx, mut pin_rx) = std::sync::mpsc::channel();
            status
                .send(StatusUpdate::PinUvError(StatusPinUv::PinRequired(
                    pin_tx,
                )))
                .unwrap();
            loop {
                let Ok(pin) = pin_rx.recv() else { return };
                if pin.as_bytes() == right.as_bytes() {
                    status.send(StatusUpdate::PresenceRequired).unwrap();
                    callback.call(Ok(result()));
                    return;
                }
                let (pin_tx, next) = std::sync::mpsc::channel();
                status
                    .send(StatusUpdate::PinUvError(StatusPinUv::InvalidPin(
                        pin_tx,
                        Some(2),
                    )))
                    .unwrap();
                pin_rx = next;
            }
        })
    }

    #[tokio::test]
    async fn a_key_gets_the_pin_it_asks_for() {
        let (result, lines) =
            ask_fake(key_with_pin("1234"), Pin::Given(Some("1234")), false)
                .await;
        result.unwrap();
        // a program gets no progress lines
        assert!(lines.is_empty(), "{lines:?}");
    }

    #[tokio::test]
    async fn a_given_pin_that_the_key_refuses_is_not_tried_again() {
        let (result, _) =
            ask_fake(key_with_pin("1234"), Pin::Given(Some("0000")), false)
                .await;
        assert_eq!(
            code(&result.unwrap_err()),
            ErrorCode::SecurityKeyPinIncorrect { retries: Some(2) }
        );
    }

    #[tokio::test]
    async fn a_key_that_asks_for_a_pin_needs_one() {
        let (result, _) =
            ask_fake(key_with_pin("1234"), Pin::Given(None), false).await;
        assert_eq!(
            code(&result.unwrap_err()),
            ErrorCode::SecurityKeyPinRequired
        );
    }

    #[tokio::test]
    async fn a_key_that_fails_says_why() {
        let (result, _) = ask_fake(
            Box::new(|_, callback, _| {
                callback.call(Err(AuthenticatorError::HIDError(
                    HIDError::Command(CommandError::StatusCode(
                        StatusCode::NoCredentials,
                        None,
                    )),
                )));
            }),
            Pin::Given(None),
            false,
        )
        .await;
        assert_eq!(
            code(&result.unwrap_err()),
            ErrorCode::SecurityKeyNotRegistered
        );
    }

    // A key that nobody touches, which stops when the request is cancelled.
    fn untouched() -> Script {
        Box::new(|status, _, cancelled| {
            status.send(StatusUpdate::PresenceRequired).unwrap();
            let _ = cancelled.recv();
        })
    }

    #[tokio::test]
    async fn a_key_that_nobody_touches_times_out() {
        let started = std::time::Instant::now();
        let (result, _) =
            ask_fake(untouched(), Pin::Given(None), false).await;
        assert_eq!(code(&result.unwrap_err()), ErrorCode::SecurityKeyTimeout);
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
    }

    #[tokio::test]
    async fn the_agent_stops_waiting_when_the_client_hangs_up() {
        let (result, _) = ask_fake(untouched(), Pin::Given(None), true).await;
        let error = result.unwrap_err();
        assert!(error.to_string().contains("stopped waiting"), "{error:#}");
    }

    #[tokio::test]
    async fn the_person_is_asked_to_touch_the_key_once() {
        let environment = rbw::protocol::Environment::default();
        let (result, lines) = ask_fake(
            Box::new(|status, callback, _| {
                status.send(StatusUpdate::SelectDeviceNotice).unwrap();
                status.send(StatusUpdate::SelectDeviceNotice).unwrap();
                status.send(StatusUpdate::PresenceRequired).unwrap();
                // let the agent handle them before the answer
                std::thread::sleep(std::time::Duration::from_millis(50));
                callback.call(Ok(result()));
            }),
            Pin::Ask {
                // never run: the key asks for no PIN
                pinentry: rbw::pinentry::Pinentry {
                    program: "false".to_string(),
                    timeout: 1,
                },
                environment: &environment,
            },
            false,
        )
        .await;
        result.unwrap();
        assert_eq!(
            lines,
            [r#"{"type":"Progress","message":"Touch your security key."}"#]
        );
    }
}
