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
