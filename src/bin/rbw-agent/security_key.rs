// Security keys as the second step of a login. Talking to a key needs the
// fido2 feature (webauthn.rs); without it, a login with one is unsupported.

// Where the key's PIN comes from, when it asks for one.
#[cfg_attr(not(feature = "fido2"), allow(dead_code))]
pub enum Pin<'a> {
    // pinentry, again after a wrong PIN, as long as the key takes more
    Ask {
        pinentry: rbw::pinentry::Pinentry,
        environment: &'a rbw::protocol::Environment,
    },
    // the PIN a program passed with the login, if any, tried once
    Given(Option<&'a str>),
}

// Has a security key sign the server's WebAuthn challenge, and logs in with
// its answer. An answer that the server refuses is an incorrect code.
#[cfg(feature = "fido2")]
pub use crate::webauthn::login;

#[cfg(not(feature = "fido2"))]
#[allow(clippy::unused_async)] // as the one that talks to the key
pub async fn login(
    _sock: &mut crate::sock::Sock,
    _email: &str,
    _password: rbw::locked::Password,
    _challenge: Option<&serde_json::Value>,
    _pin: Pin<'_>,
) -> anyhow::Result<rbw::actions::LoginTokens> {
    Err(rbw::error::coded(
        rbw::protocol::ErrorCode::Unsupported,
        "security keys need rbw built with the fido2 feature",
    ))
}

// Whether an interactive login goes on with the account's next two-step
// method after the key failed this way: no key answered, the person
// declined on it or canceled its PIN prompt, or rbw can't use the key. A
// wrong PIN, a blocked key or one that isn't the account's stays an error,
// for the person at the key to see.
pub fn skippable(error: &anyhow::Error) -> bool {
    matches!(
        rbw::error::code(error),
        rbw::protocol::ErrorCode::SecurityKeyTimeout
            | rbw::protocol::ErrorCode::SecurityKeyCanceled
            | rbw::protocol::ErrorCode::Unsupported
    )
}

// Tells the person at the terminal why the login goes on without the key,
// when the key was asked.
pub async fn skip(
    sock: &mut crate::sock::Sock,
    error: &anyhow::Error,
) -> anyhow::Result<()> {
    if rbw::error::code(error) == rbw::protocol::ErrorCode::Unsupported {
        return Ok(());
    }
    sock.send(&rbw::protocol::Response::Progress {
        message: format!("{error}; trying another two-step login method."),
    })
    .await
}

#[cfg(test)]
mod tests {
    use rbw::protocol::ErrorCode;

    #[test]
    fn a_login_goes_on_without_a_key_that_nobody_used() {
        for (code, skippable) in [
            (ErrorCode::SecurityKeyTimeout, true),
            (ErrorCode::SecurityKeyCanceled, true),
            (ErrorCode::Unsupported, true),
            (ErrorCode::SecurityKeyPinRequired, false),
            (
                ErrorCode::SecurityKeyPinIncorrect { retries: Some(2) },
                false,
            ),
            (ErrorCode::SecurityKeyBlocked, false),
            (ErrorCode::SecurityKeyNotRegistered, false),
            (ErrorCode::IncorrectCode, false),
            (ErrorCode::Other, false),
        ] {
            let error = rbw::error::coded(code.clone(), "failed");
            assert_eq!(super::skippable(&error), skippable, "{code:?}");
        }
        assert!(!super::skippable(&anyhow::anyhow!("network")));
    }
}
