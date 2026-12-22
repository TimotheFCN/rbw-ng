// Logging in and unlocking with secrets that the caller passes, instead of
// asking through pinentry: for programs that drive rbw, such as a desktop
// app. See docs/scripting.md.

use anyhow::Context as _;
use rbw::error::coded;
use rbw::protocol::ErrorCode;

// The ways rbw can finish a two-step login, with Bitwarden's ids.
const TWO_STEP_METHODS: &[(rbw::api::TwoFactorProviderType, u8)] = &[
    (rbw::api::TwoFactorProviderType::Authenticator, 0),
    (rbw::api::TwoFactorProviderType::Email, 1),
    (rbw::api::TwoFactorProviderType::Yubikey, 3),
    #[cfg(feature = "fido2")]
    (rbw::api::TwoFactorProviderType::WebAuthn, SECURITY_KEY),
];

// Bitwarden's id of security keys (WebAuthn), which need the fido2 feature.
const SECURITY_KEY: u8 = 7;

// Why the account's security keys don't count, for a message that says that
// none of its methods are supported.
pub fn security_key_hint(
    providers: &[rbw::api::TwoFactorProviderType],
) -> &'static str {
    if !cfg!(feature = "fido2")
        && providers.contains(&rbw::api::TwoFactorProviderType::WebAuthn)
    {
        "; security keys need rbw built with the fido2 feature"
    } else {
        ""
    }
}

fn password(text: &str) -> rbw::locked::Password {
    let mut bytes = rbw::locked::Vec::new();
    bytes.extend(text.as_bytes().iter().copied());
    rbw::locked::Password::new(bytes)
}

async fn respond(
    sock: &mut crate::sock::Sock,
    session: Option<rbw::protocol::Secret>,
) -> anyhow::Result<()> {
    match session {
        Some(session) => {
            sock.send(&rbw::protocol::Response::Session { session })
                .await
        }
        None => sock.send(&rbw::protocol::Response::Ack).await,
    }
}

fn method_ids(methods: &[(rbw::api::TwoFactorProviderType, u8)]) -> String {
    methods
        .iter()
        .map(|(_, id)| id.to_string())
        .collect::<Vec<_>>()
        .join(", ")
}

pub async fn login_with(
    sock: &mut crate::sock::Sock,
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    typed_password: &str,
    code: Option<&rbw::protocol::LoginCode>,
    session: bool,
) -> anyhow::Result<()> {
    let db = crate::actions::load_db()
        .await
        .unwrap_or_else(|_| rbw::db::Db::new());
    if !db.needs_login() {
        // like rbw login, logging in again only unlocks
        crate::actions::finish_login(&db, state.clone()).await?;
        return unlock_with(sock, state, typed_password, session).await;
    }
    let email = crate::actions::config_email().await?;

    let method = match code.and_then(|code| code.method) {
        None => None,
        Some(id) => Some(
            TWO_STEP_METHODS
                .iter()
                .copied()
                .find(|(_, method_id)| *method_id == id)
                .map(|(method, _)| method)
                .ok_or_else(|| {
                    if id == SECURITY_KEY {
                        return coded(
                            ErrorCode::Unsupported,
                            "security keys need rbw built with the fido2 \
                             feature",
                        );
                    }
                    coded(
                        ErrorCode::InvalidInput,
                        format!(
                            "two-step login method {id} isn't supported; \
                             use one of {}",
                            method_ids(TWO_STEP_METHODS)
                        ),
                    )
                })?,
        ),
    };
    // a security key's code is its PIN, which the key takes as it is
    let security_key =
        method == Some(rbw::api::TwoFactorProviderType::WebAuthn);
    let given = code.map(|code| code.code.as_str());
    let token = given
        .map(str::trim)
        .filter(|c| !security_key && !c.is_empty());
    let login_code = match (method, token) {
        (Some(provider), Some(token)) => {
            Some(rbw::api::LoginCode::TwoFactor { provider, token })
        }
        (None, Some(token)) => Some(rbw::api::LoginCode::NewDevice(token)),
        _ => None,
    };

    let master_password = password(typed_password);
    let result = match crate::actions::server_login(
        sock,
        &email,
        master_password.clone(),
        login_code,
    )
    .await
    {
        Err(rbw::error::Error::TwoFactorRequired {
            providers,
            webauthn,
            ..
        }) if security_key
            && providers
                .contains(&rbw::api::TwoFactorProviderType::WebAuthn) =>
        {
            Ok(crate::security_key::login(
                sock,
                &email,
                master_password.clone(),
                webauthn.as_ref(),
                crate::security_key::Pin::Given(
                    given.filter(|pin| !pin.is_empty()),
                ),
            )
            .await?)
        }
        result => result,
    };
    match result {
        Ok((
            access_token,
            refresh_token,
            kdf,
            iterations,
            memory,
            parallelism,
            protected_key,
        )) => {
            crate::actions::login_success(
                state.clone(),
                access_token,
                refresh_token,
                kdf,
                iterations,
                memory,
                parallelism,
                protected_key,
                master_password,
                db,
                email,
            )
            .await?;
            let session = new_session(&state, session).await?;
            respond(sock, session).await
        }
        Err(rbw::error::Error::TwoFactorRequired {
            providers,
            sso_email_2fa_session_token,
            ..
        }) => {
            if token.is_some() {
                return Err(coded(
                    ErrorCode::IncorrectCode,
                    "the two-step login code is incorrect",
                ));
            }
            let offered: Vec<_> = TWO_STEP_METHODS
                .iter()
                .copied()
                .filter(|(method, _)| providers.contains(method))
                .collect();
            if offered.is_empty() {
                return Err(coded(
                    ErrorCode::TwoStepUnsupported,
                    format!(
                        "none of this account's two-step login methods are \
                         supported{}",
                        security_key_hint(&providers)
                    ),
                ));
            }
            if method == Some(rbw::api::TwoFactorProviderType::Email) {
                rbw::actions::send_two_factor_email(
                    &email,
                    &master_password,
                    sso_email_2fa_session_token.as_deref(),
                )
                .await?;
                return Err(coded(
                    ErrorCode::TwoStepCodeSent,
                    "two-step login code required; Bitwarden emailed it",
                ));
            }
            Err(coded(
                ErrorCode::TwoStepRequired {
                    methods: offered.iter().map(|(_, id)| *id).collect(),
                },
                format!(
                    "two-step login code required; methods: {}",
                    method_ids(&offered)
                ),
            ))
        }
        Err(rbw::error::Error::NewDeviceVerificationRequired) => {
            if token.is_some() {
                return Err(coded(
                    ErrorCode::IncorrectCode,
                    "the new device verification code is incorrect; \
                     Bitwarden emailed a new one",
                ));
            }
            Err(coded(
                ErrorCode::NewDeviceCodeRequired,
                format!(
                    "new device verification code required; Bitwarden \
                     emailed it to {email}"
                ),
            ))
        }
        Err(rbw::error::Error::IncorrectPassword { message }) => {
            if token.is_some() && method.is_none() {
                Err(coded(
                    ErrorCode::IncorrectCode,
                    // the message tells a wrong password, too
                    format!(
                        "new device verification failed: {message} (log in \
                         without a code to have a new one emailed)"
                    ),
                ))
            } else if token.is_some() {
                Err(coded(
                    ErrorCode::IncorrectCode,
                    format!(
                        "the two-step login code is incorrect: {message}"
                    ),
                ))
            } else {
                Err(coded(
                    ErrorCode::IncorrectPassword,
                    format!("incorrect master password: {message}"),
                ))
            }
        }
        Err(e) => Err(e).context("failed to log in to bitwarden instance"),
    }
}

pub async fn register_with(
    sock: &mut crate::sock::Sock,
    client_id: &str,
    client_secret: &str,
) -> anyhow::Result<()> {
    let db = crate::actions::load_db()
        .await
        .unwrap_or_else(|_| rbw::db::Db::new());
    if db.needs_login() {
        let email = crate::actions::config_email().await?;
        let apikey = rbw::locked::ApiKey::new(
            password(client_id),
            password(client_secret),
        );
        match rbw::actions::register(&email, apikey).await {
            Ok(()) => {}
            Err(rbw::error::Error::IncorrectPassword { message }) => {
                return Err(coded(
                    ErrorCode::IncorrectPassword,
                    format!("incorrect api key: {message}"),
                ))
            }
            Err(e) => {
                return Err(e)
                    .context("failed to log in to bitwarden instance")
            }
        }
    }
    sock.send(&rbw::protocol::Response::Ack).await
}

// The account's unlock material, from the local copy of a logged in vault.
struct Account {
    email: String,
    db: rbw::db::Db,
}

async fn logged_in_account() -> anyhow::Result<Account> {
    let db = crate::actions::load_db()
        .await
        .ok()
        .filter(|db| !db.needs_login());
    let Some(db) = db else {
        return Err(coded(ErrorCode::NotLoggedIn, "not logged in"));
    };
    let email = crate::actions::config_email().await?;
    Ok(Account { email, db })
}

pub async fn unlock_with(
    sock: &mut crate::sock::Sock,
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    typed_password: &str,
    session: bool,
) -> anyhow::Result<()> {
    let account = logged_in_account().await?;
    let db = &account.db;
    let (Some(kdf), Some(iterations), Some(protected_key), Some(private_key)) = (
        db.kdf,
        db.iterations,
        db.protected_key.clone(),
        db.protected_private_key.clone(),
    ) else {
        return Err(coded(ErrorCode::NotLoggedIn, "not logged in"));
    };
    let memory = db.memory;
    let parallelism = db.parallelism;
    let org_keys = db.protected_org_keys.clone();
    let account_keys = db.account_keys.clone();
    let security_version = db.security_version;
    let email = account.email.clone();
    let master_password = password(typed_password);
    let derive_key = protected_key.clone();
    // the key derivation takes a moment, so keep it off the event loop
    let unlocked = tokio::task::spawn_blocking(move || {
        rbw::actions::unlock(
            &email,
            &master_password,
            kdf,
            iterations,
            memory,
            parallelism,
            &derive_key,
            &private_key,
            &org_keys,
            account_keys.as_ref(),
            security_version,
        )
    })
    .await
    .context("the password check stopped")?
    .map_err(|e| match e {
        rbw::error::Error::IncorrectPassword { .. } => {
            coded(ErrorCode::IncorrectPassword, "incorrect master password")
        }
        e => anyhow::Error::new(e).context("failed to unlock database"),
    })?;
    crate::actions::unlock_success(state.clone(), unlocked, &protected_key)
        .await?;
    let session = new_session(&state, session).await?;
    respond(sock, session).await
}

// After an unlock with the master password: a new session when the caller
// asked for one, replacing the earlier one.
async fn new_session(
    state: &std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    wanted: bool,
) -> anyhow::Result<Option<rbw::protocol::Secret>> {
    if !wanted {
        return Ok(None);
    }
    let db = crate::actions::load_db().await?;
    let protected_key = db
        .protected_key
        .ok_or_else(|| coded(ErrorCode::NotLoggedIn, "not logged in"))?;
    let (session_key, wrapped) = {
        let state = state.lock().await;
        let vault_key = state
            .key(None)
            .ok_or_else(|| coded(ErrorCode::Locked, "the vault is locked"))?;
        crate::session::wrap(vault_key, &protected_key)?
    };
    crate::session::save(&wrapped)?;
    Ok(Some(session_key))
}

pub async fn unlock_session(
    sock: &mut crate::sock::Sock,
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    session_key: &str,
) -> anyhow::Result<()> {
    if !state.lock().await.needs_unlock() {
        return sock.send(&rbw::protocol::Response::Ack).await;
    }
    let account = logged_in_account().await?;
    let db = &account.db;
    let (Some(protected_key), Some(private_key)) = (
        db.protected_key.as_deref(),
        db.protected_private_key.as_deref(),
    ) else {
        return Err(coded(ErrorCode::NotLoggedIn, "not logged in"));
    };
    let invalid =
        || coded(ErrorCode::SessionInvalid, "the session key is invalid");
    let Some(wrapped) = crate::session::load() else {
        return Err(invalid());
    };
    if !wrapped.is_for(protected_key) {
        // made before the master password changed: it can never work again
        crate::session::delete();
        return Err(invalid());
    }
    let vault_key =
        crate::session::unwrap(&wrapped, session_key, protected_key)
            .map_err(|_| invalid())?;
    let unlocked = rbw::actions::unlock_with_key(
        vault_key,
        private_key,
        &db.protected_org_keys,
        db.account_keys.as_ref(),
        db.security_version,
    )
    .map_err(session_unlock_error)?;
    crate::actions::unlock_success(state, unlocked, protected_key).await?;
    sock.send(&rbw::protocol::Response::Ack).await
}

// Why the key that a session held didn't unlock the vault. A session that
// is at fault is one to drop, and the master password then unlocks; keys
// of the account that don't check out fail with the master password too,
// so a program must not take them for a bad session.
fn session_unlock_error(e: rbw::error::Error) -> anyhow::Error {
    match e {
        e @ (rbw::error::Error::InvalidSignature { .. }
        | rbw::error::Error::AccountKeysRolledBack) => {
            anyhow::Error::new(e).context("failed to unlock database")
        }
        _ => coded(ErrorCode::SessionInvalid, "the session key is invalid"),
    }
}

pub async fn forget_session(
    sock: &mut crate::sock::Sock,
) -> anyhow::Result<()> {
    crate::session::delete();
    sock.send(&rbw::protocol::Response::Ack).await
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn keys_that_dont_check_out_arent_a_bad_session() {
        for e in [
            rbw::error::Error::AccountKeysRolledBack,
            rbw::error::Error::InvalidSignature {
                reason: "test".to_string(),
            },
        ] {
            assert_ne!(
                rbw::error::code(&session_unlock_error(e)),
                ErrorCode::SessionInvalid
            );
        }
        // a session made for another key
        assert_eq!(
            rbw::error::code(&session_unlock_error(
                rbw::error::Error::InvalidMac
            )),
            ErrorCode::SessionInvalid
        );
    }
}
