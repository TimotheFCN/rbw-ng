use crate::prelude::*;

pub async fn register(
    email: &str,
    apikey: crate::locked::ApiKey,
) -> Result<()> {
    let (client, config) = api_client_async().await?;

    client
        .register(email, &crate::config::device_id(&config).await?, &apikey)
        .await?;

    Ok(())
}

// What a login gets.
pub struct LoginTokens {
    pub access_token: String,
    pub refresh_token: String,
    pub kdf: crate::api::KdfType,
    pub iterations: u32,
    pub memory: Option<u32>,
    pub parallelism: Option<u32>,
    pub protected_key: String,
}

// An account with an sso_id logs in through its organization's SSO in a
// browser, which `sso` tells the person about.
pub async fn login(
    email: &str,
    password: crate::locked::Password,
    code: Option<crate::api::LoginCode<'_>>,
    sso: &crate::api::Sso,
) -> Result<LoginTokens> {
    let (client, config) = api_client_async().await?;
    let (kdf, iterations, memory, parallelism) =
        client.prelogin(email).await?;

    let identity = crate::identity::Identity::new(
        email,
        &password,
        kdf,
        iterations,
        memory,
        parallelism,
    )?;
    let (access_token, refresh_token, protected_key) = client
        .login(
            email,
            config.sso_id.as_deref(),
            &crate::config::device_id(&config).await?,
            &identity.master_password_hash,
            code,
            sso,
        )
        .await?;

    Ok(LoginTokens {
        access_token,
        refresh_token,
        kdf,
        iterations,
        memory,
        parallelism,
        protected_key,
    })
}

// Has the server email a two-step login code, after a login that failed
// for want of one. Clients ask for it since Bitwarden 2025.5: a server
// doesn't send it by itself to a client that says it is that recent, as
// rbw does. `sso_email_2fa_session_token` is what the failed login gave, if
// anything.
pub async fn send_two_factor_email(
    email: &str,
    password: &crate::locked::Password,
    sso_email_2fa_session_token: Option<&str>,
) -> Result<()> {
    let (client, config) = api_client_async().await?;
    let (kdf, iterations, memory, parallelism) =
        client.prelogin(email).await?;
    let identity = crate::identity::Identity::new(
        email,
        password,
        kdf,
        iterations,
        memory,
        parallelism,
    )?;
    client
        .send_email_login(
            email,
            &crate::config::device_id(&config).await?,
            &identity.master_password_hash,
            sso_email_2fa_session_token,
        )
        .await
}

pub fn unlock<S: std::hash::BuildHasher>(
    email: &str,
    password: &crate::locked::Password,
    kdf: crate::api::KdfType,
    iterations: u32,
    memory: Option<u32>,
    parallelism: Option<u32>,
    protected_key: &str,
    protected_private_key: &str,
    protected_org_keys: &std::collections::HashMap<String, String, S>,
    account_keys: Option<&crate::db::AccountKeys>,
    seen_security_version: Option<u64>,
) -> Result<Unlocked> {
    let key = vault_key(
        email,
        password,
        kdf,
        iterations,
        memory,
        parallelism,
        protected_key,
    )?;
    unlock_with_key(
        key,
        protected_private_key,
        protected_org_keys,
        account_keys,
        seen_security_version,
    )
}

// What an account's key opens.
pub struct Unlocked {
    pub keys: crate::locked::Keys,
    pub org_keys: std::collections::HashMap<String, crate::locked::Keys>,
    // The version of the account's signed security state, which says which
    // formats its data may use: 2 and up stores personal items as one
    // encrypted blob. Accounts without one are at 1.
    pub security_version: u64,
}

// The vault key that the master password decrypts from the protected key.
pub fn vault_key(
    email: &str,
    password: &crate::locked::Password,
    kdf: crate::api::KdfType,
    iterations: u32,
    memory: Option<u32>,
    parallelism: Option<u32>,
    protected_key: &str,
) -> Result<crate::locked::Keys> {
    let identity = crate::identity::Identity::new(
        email,
        password,
        kdf,
        iterations,
        memory,
        parallelism,
    )?;

    let protected_key =
        crate::cipherstring::CipherString::new(protected_key)?;
    // a V1 account's key is 64 bytes, a V2 account's a padded COSE key
    match protected_key.decrypt_key(&identity.keys) {
        Ok(key)
            if key.kind() == crate::locked::KeyKind::AesCbcHmac
                || key.kind() == crate::locked::KeyKind::XAes256Gcm =>
        {
            Ok(key)
        }
        Ok(_) => Err(Error::InvalidKey {
            reason: "the account key is of another kind".to_string(),
        }),
        Err(Error::InvalidMac) => Err(Error::IncorrectPassword {
            message: "Password is incorrect. Try again.".to_string(),
        }),
        Err(e) => Err(e),
    }
}

// `seen_security_version` is the highest security version the account
// unlocked with here before (see Db::security_version): keys of a lower one,
// or of a V1 account, are refused.
pub fn unlock_with_key<S: std::hash::BuildHasher>(
    key: crate::locked::Keys,
    protected_private_key: &str,
    protected_org_keys: &std::collections::HashMap<String, String, S>,
    account_keys: Option<&crate::db::AccountKeys>,
    seen_security_version: Option<u64>,
) -> Result<Unlocked> {
    let protected_private_key =
        crate::cipherstring::CipherString::new(protected_private_key)?;
    let private_key = crate::locked::PrivateKey::new(
        protected_private_key
            .decrypt_locked_symmetric(&key, crate::cose::Content::Pkcs8)?,
    );
    let security_version = match (key.kind(), account_keys) {
        (crate::locked::KeyKind::XAes256Gcm, Some(account_keys)) => {
            verify_account_keys(&key, &private_key, account_keys)?
        }
        // a V2 account has signed keys: without them, whoever served the
        // account could hide its security state
        (crate::locked::KeyKind::XAes256Gcm, None) => {
            return Err(Error::InvalidSignature {
                reason: "the account's signing key is missing".to_string(),
            });
        }
        (_, Some(_)) => {
            return Err(Error::InvalidSignature {
                reason: "an account key of V1 with signed keys".to_string(),
            });
        }
        (_, None) => 1,
    };
    // signatures don't expire: a server could serve the keys and the signed
    // state the account had before it moved up, or before it was V2
    if seen_security_version
        .is_some_and(|seen| account_keys.is_none() || security_version < seen)
    {
        return Err(Error::AccountKeysRolledBack);
    }

    let mut org_keys = std::collections::HashMap::new();
    for (org_id, protected_org_key) in protected_org_keys {
        let protected_org_key =
            crate::cipherstring::CipherString::new(protected_org_key)?;
        let org_key =
            protected_org_key.decrypt_key_asymmetric(&private_key)?;
        org_keys.insert(org_id.clone(), org_key);
    }

    Ok(Unlocked {
        keys: key,
        org_keys,
        security_version,
    })
}

// Checks the signatures over a V2 account's public key and security state,
// with the signing key that the account key decrypts, as Bitwarden's
// clients do before they use the account, and that the signed public key
// is that of the account's private key. Returns the security version.
fn verify_account_keys(
    key: &crate::locked::Keys,
    private_key: &crate::locked::PrivateKey,
    account_keys: &crate::db::AccountKeys,
) -> Result<u64> {
    let crate::cipherstring::CipherString::Cose(signing_key) =
        crate::cipherstring::CipherString::new(
            &account_keys.wrapped_signing_key,
        )?
    else {
        return Err(Error::InvalidKey {
            reason: "the signing key isn't a COSE message".to_string(),
        });
    };
    if signing_key.content() != Some(crate::cose::Content::CoseKey) {
        return Err(Error::InvalidKey {
            reason: "the signing key isn't a COSE key".to_string(),
        });
    }
    let public_key =
        crate::cose::signing_key_public_key(&signing_key.decrypt(key)?)?;
    let decode = |signed: &str| {
        crate::base64::decode(signed)
            .map_err(|source| Error::InvalidBase64 { source })
    };

    let signed_public_key = crate::cose::verify_signed(
        &decode(&account_keys.signed_public_key)?,
        &public_key,
        crate::cose::SIGNING_NAMESPACE_PUBLIC_KEY,
    )?;
    check_signed_public_key(&signed_public_key, private_key)?;
    let state = crate::cose::verify_signed(
        &decode(&account_keys.security_state)?,
        &public_key,
        crate::cose::SIGNING_NAMESPACE_SECURITY_STATE,
    )?;
    let state: ciborium::Value = ciborium::from_reader(state.as_slice())
        .map_err(|_| Error::InvalidCose {
            reason: "the security state isn't CBOR".to_string(),
        })?;
    state
        .as_map()
        .and_then(|state| {
            state.iter().find_map(|(name, value)| {
                (name.as_text() == Some("version"))
                    .then(|| value.as_integer())
                    .flatten()
            })
        })
        .and_then(|version| u64::try_from(version).ok())
        .ok_or_else(|| Error::InvalidCose {
            reason: "the security state has no version".to_string(),
        })
}

// That the public key a V2 account signed, `{"publicKey": SPKI DER, ...}`
// in CBOR, is that of its private key, which organizations encrypt their
// keys for.
fn check_signed_public_key(
    signed: &[u8],
    private_key: &crate::locked::PrivateKey,
) -> Result<()> {
    use rsa::pkcs8::{DecodePrivateKey as _, DecodePublicKey as _};

    let mismatch = || Error::InvalidSignature {
        reason: "the signed public key isn't the account's".to_string(),
    };
    let signed: ciborium::Value = ciborium::from_reader(signed)
        .map_err(|_| invalid_signed_public_key())?;
    let spki = signed
        .as_map()
        .and_then(|signed| {
            signed.iter().find_map(|(name, value)| {
                (name.as_text() == Some("publicKey"))
                    .then(|| value.as_bytes())
                    .flatten()
            })
        })
        .ok_or_else(invalid_signed_public_key)?;
    let signed = rsa::RsaPublicKey::from_public_key_der(spki)
        .map_err(|_| mismatch())?;
    let own = rsa::RsaPrivateKey::from_pkcs8_der(private_key.private_key())
        .map_err(|source| Error::RsaPkcs8 { source })?;
    if signed != own.to_public_key() {
        return Err(mismatch());
    }
    Ok(())
}

fn invalid_signed_public_key() -> Error {
    Error::InvalidCose {
        reason: "the signed public key has no public key".to_string(),
    }
}

pub async fn sync(
    access_token: &str,
    refresh_token: &str,
) -> Result<crate::api::SyncData> {
    with_exchange_refresh_token_async(
        access_token,
        refresh_token,
        |access_token| {
            let access_token = access_token.to_string();
            Box::pin(async move { sync_once(&access_token).await })
        },
    )
    .await
}

async fn sync_once(access_token: &str) -> Result<crate::api::SyncData> {
    let (client, _) = api_client_async().await?;
    client.sync(access_token).await
}

// The cipher as the server has it (see api::Client::cipher_async).
pub async fn cipher(
    access_token: &str,
    refresh_token: &str,
    id: &str,
) -> Result<serde_json::Value> {
    with_exchange_refresh_token_async(
        access_token,
        refresh_token,
        |access_token| {
            let access_token = access_token.to_string();
            let id = id.to_string();
            Box::pin(async move {
                let (client, _) = api_client_async().await?;
                client.cipher_async(&access_token, &id).await
            })
        },
    )
    .await
}

pub fn add(
    access_token: &str,
    refresh_token: &str,
    user_id: &str,
    name: &str,
    data: &crate::db::EntryData,
    fields: &[crate::db::Field],
    notes: Option<&str>,
    folder_id: Option<&str>,
    favorite: bool,
    org: Option<&crate::api::InOrganization>,
    sealed: Option<&crate::api::SealedCipher>,
) -> Result<(Option<RefreshedTokens>, crate::api::SavedCipher)> {
    with_exchange_refresh_token(access_token, refresh_token, |access_token| {
        add_once(
            access_token,
            user_id,
            name,
            data,
            fields,
            notes,
            folder_id,
            favorite,
            org,
            sealed,
        )
    })
}

fn add_once(
    access_token: &str,
    user_id: &str,
    name: &str,
    data: &crate::db::EntryData,
    fields: &[crate::db::Field],
    notes: Option<&str>,
    folder_id: Option<&str>,
    favorite: bool,
    org: Option<&crate::api::InOrganization>,
    sealed: Option<&crate::api::SealedCipher>,
) -> Result<crate::api::SavedCipher> {
    let (client, _) = api_client()?;
    client.add(
        access_token,
        user_id,
        name,
        data,
        fields,
        notes,
        folder_id,
        favorite,
        org,
        sealed,
    )
}

pub fn edit(
    access_token: &str,
    refresh_token: &str,
    user_id: &str,
    id: &str,
    org_id: Option<&str>,
    name: &str,
    data: &crate::db::EntryData,
    fields: &[crate::db::Field],
    notes: Option<&str>,
    folder_uuid: Option<&str>,
    history: &[crate::db::HistoryEntry],
    key: Option<&str>,
    last_known_revision_date: Option<&str>,
    favorite: Option<bool>,
    sealed: Option<&crate::api::SealedCipher>,
    before_put: &dyn Fn(),
) -> Result<(Option<RefreshedTokens>, crate::api::SavedCipher)> {
    with_exchange_refresh_token(access_token, refresh_token, |access_token| {
        edit_once(
            access_token,
            user_id,
            id,
            org_id,
            name,
            data,
            fields,
            notes,
            folder_uuid,
            history,
            key,
            last_known_revision_date,
            favorite,
            sealed,
            before_put,
        )
    })
}

fn edit_once(
    access_token: &str,
    user_id: &str,
    id: &str,
    org_id: Option<&str>,
    name: &str,
    data: &crate::db::EntryData,
    fields: &[crate::db::Field],
    notes: Option<&str>,
    folder_uuid: Option<&str>,
    history: &[crate::db::HistoryEntry],
    key: Option<&str>,
    last_known_revision_date: Option<&str>,
    favorite: Option<bool>,
    sealed: Option<&crate::api::SealedCipher>,
    before_put: &dyn Fn(),
) -> Result<crate::api::SavedCipher> {
    let (client, _) = api_client()?;
    client.edit(
        access_token,
        user_id,
        id,
        org_id,
        name,
        data,
        fields,
        notes,
        folder_uuid,
        history,
        key,
        last_known_revision_date,
        favorite,
        sealed,
        before_put,
    )
}

pub fn remove(
    access_token: &str,
    refresh_token: &str,
    id: &str,
) -> Result<(Option<RefreshedTokens>, ())> {
    with_exchange_refresh_token(access_token, refresh_token, |access_token| {
        remove_once(access_token, id)
    })
}

fn remove_once(access_token: &str, id: &str) -> Result<()> {
    let (client, _) = api_client()?;
    client.remove(access_token, id)?;
    Ok(())
}

pub fn trash(
    access_token: &str,
    refresh_token: &str,
    id: &str,
) -> Result<(Option<RefreshedTokens>, ())> {
    with_exchange_refresh_token(access_token, refresh_token, |access_token| {
        let (client, _) = api_client()?;
        client.trash(access_token, id)
    })
}

pub fn partial(
    access_token: &str,
    refresh_token: &str,
    id: &str,
    change: &crate::api::PartialChange,
) -> Result<(Option<RefreshedTokens>, ())> {
    with_exchange_refresh_token(access_token, refresh_token, |access_token| {
        let (client, _) = api_client()?;
        client.partial(access_token, id, change)
    })
}

pub fn set_collections(
    access_token: &str,
    refresh_token: &str,
    id: &str,
    change: &crate::api::CollectionChange,
) -> Result<(Option<RefreshedTokens>, ())> {
    with_exchange_refresh_token(access_token, refresh_token, |access_token| {
        let (client, _) = api_client()?;
        client.set_collections(access_token, id, change)
    })
}

pub fn icon(host: &str) -> Result<Option<Vec<u8>>> {
    let (client, config) = api_client()?;
    client.icon(&config.icons_url(), host)
}

// The encrypted contents of an attachment, written to `file`, which is empty.
// `size` is their size as the last sync gave it.
pub fn download_attachment(
    access_token: &str,
    refresh_token: &str,
    id: &str,
    attachment_id: &str,
    size: u64,
    file: &mut std::fs::File,
) -> Result<()> {
    use crate::api::AttachmentFile::{LinkRefused, Written};

    let (client, _) = api_client()?;
    let link = |access_token: &str, refresh_token: &str| {
        with_exchange_refresh_token(
            access_token,
            refresh_token,
            |access_token| {
                client.attachment_link(access_token, id, attachment_id)
            },
        )
    };
    let (tokens, first) = link(access_token, refresh_token)?;
    if matches!(client.attachment_file(&first, size, file)?, Written) {
        return Ok(());
    }
    // it can have expired: a new one gets one try. Nothing was written.
    let (access_token, refresh_token) =
        tokens.as_ref().map_or((access_token, refresh_token), |t| {
            (&t.access_token, &t.refresh_token)
        });
    let (_, second) = link(access_token, refresh_token)?;
    match client.attachment_file(&second, size, file)? {
        Written => Ok(()),
        LinkRefused(error) => Err(error),
    }
}

pub fn check_attachable(
    access_token: &str,
    refresh_token: &str,
    to: &crate::api::AttachTo,
) -> Result<(
    Option<RefreshedTokens>,
    (crate::api::CipherKey, Vec<String>),
)> {
    with_exchange_refresh_token(access_token, refresh_token, |access_token| {
        let (client, _) = api_client()?;
        client.check_attachable(access_token, to)
    })
}

pub fn check_attached(
    access_token: &str,
    refresh_token: &str,
    to: &crate::api::AttachTo,
    attachment_id: &str,
    attachment: &crate::api::NewAttachment,
) -> Result<(Option<RefreshedTokens>, Option<crate::api::CipherKey>)> {
    with_exchange_refresh_token(access_token, refresh_token, |access_token| {
        let (client, _) = api_client()?;
        client.check_attached(access_token, to, attachment_id, attachment)
    })
}

// The three steps of adding an attachment only run again when the server
// answered that it did nothing, as the access token expired.
pub fn create_attachment(
    access_token: &str,
    refresh_token: &str,
    to: &crate::api::AttachTo,
    attachment: &crate::api::NewAttachment,
) -> Result<(Option<RefreshedTokens>, crate::api::CreatedAttachment)> {
    with_exchange_refresh_token(access_token, refresh_token, |access_token| {
        let (client, _) = api_client()?;
        client.create_attachment(access_token, to, attachment)
    })
}

pub fn upload_attachment(
    access_token: &str,
    refresh_token: &str,
    id: &str,
    upload: &crate::api::AttachmentUpload,
    attachment: &crate::api::NewAttachment,
    file: &std::fs::File,
    interrupted: &dyn Fn() -> bool,
) -> Result<(Option<RefreshedTokens>, ())> {
    with_exchange_refresh_token(access_token, refresh_token, |access_token| {
        let (client, _) = api_client()?;
        client.upload_attachment(
            access_token,
            id,
            upload,
            attachment.file_name,
            file,
            attachment.size,
            interrupted,
        )
    })
}

pub fn attachments(
    access_token: &str,
    refresh_token: &str,
    id: &str,
) -> Result<(Option<RefreshedTokens>, Vec<(String, String)>)> {
    with_exchange_refresh_token(access_token, refresh_token, |access_token| {
        let (client, _) = api_client()?;
        client.attachments(access_token, id)
    })
}

pub fn delete_attachment(
    access_token: &str,
    refresh_token: &str,
    id: &str,
    attachment_id: &str,
) -> Result<(Option<RefreshedTokens>, ())> {
    with_exchange_refresh_token(access_token, refresh_token, |access_token| {
        let (client, _) = api_client()?;
        client.delete_attachment(access_token, id, attachment_id)
    })
}

pub fn create_folder(
    access_token: &str,
    refresh_token: &str,
    name: &str,
) -> Result<(Option<RefreshedTokens>, String)> {
    with_exchange_refresh_token(access_token, refresh_token, |access_token| {
        create_folder_once(access_token, name)
    })
}

fn create_folder_once(access_token: &str, name: &str) -> Result<String> {
    let (client, _) = api_client()?;
    client.create_folder(access_token, name)
}

// Tokens from a successful refresh. The refresh token is the one to use
// from now on: a new one if the server rotated it, otherwise the one that was
// sent.
#[derive(Debug, Clone)]
pub struct RefreshedTokens {
    pub access_token: String,
    pub refresh_token: String,
}

// What to do after the server rejected the refresh token that was sent.
#[derive(Debug, PartialEq, Eq)]
enum Rejected {
    // It is still the stored token and will never work again. Forget it, so
    // that the next command logs in again instead of every request
    // repeating the same rejection, and so that `rbw login` has something
    // to do.
    Forget,
    // Another process stored a newer token while the request was in
    // flight, without waiting for its turn (see db_file::Renewal), as
    // versions up to 1.23 do. Try that one instead.
    Retry(String),
    // Nothing more to try.
    GiveUp,
}

fn on_rejected(db: &crate::db::Db, sent: &str, retried: bool) -> Rejected {
    match db.refresh_token.as_deref() {
        Some(stored) if stored == sent => Rejected::Forget,
        Some(stored) if !retried => Rejected::Retry(stored.to_string()),
        _ => Rejected::GiveUp,
    }
}

// Saves what the server answered a refresh with, before anything else can
// fail: a rotating server may already have used up the old refresh token.
//
// The db can have lost its tokens meanwhile, when two processes sent the
// same refresh token and the server rejected the other's (see
// Rejected::Forget): these are the login's, and it goes on. Only a db that
// was removed stays that way, and so do tokens other than the one that was
// sent: they are of a newer login or renewal, and the ones here only serve
// the request that needed them.
fn store_refreshed(
    file: std::path::PathBuf,
    sent: &str,
    tokens: &RefreshedTokens,
) -> Result<()> {
    let held = crate::db_file::Held::wait(file);
    let mut db = held.load()?;
    if db.refresh_token.as_deref().is_some_and(|it| it != sent) {
        return Ok(());
    }
    db.access_token = Some(tokens.access_token.clone());
    db.refresh_token = Some(tokens.refresh_token.clone());
    held.save(&db)
}

// After the server rejected the refresh token that was sent: another one to
// try, if there is one.
fn after_rejection(
    file: std::path::PathBuf,
    sent: &str,
    retried: bool,
) -> Option<String> {
    let held = crate::db_file::Held::wait(file);
    let mut db = match held.load() {
        Ok(db) => db,
        Err(e) => {
            log::warn!("failed to load db: {e}");
            return None;
        }
    };
    match on_rejected(&db, sent, retried) {
        Rejected::Forget => {
            db.access_token = None;
            db.refresh_token = None;
            if let Err(e) = held.save(&db) {
                log::warn!("failed to forget refresh token: {e}");
            }
            None
        }
        Rejected::Retry(stored) => Some(stored),
        Rejected::GiveUp => None,
    }
}

fn db_file(config: &crate::config::Config) -> Option<std::path::PathBuf> {
    config
        .email
        .as_deref()
        .map(|email| crate::dirs::db_file(&config.server_name(), email))
}

fn with_exchange_refresh_token<F, T>(
    access_token: &str,
    refresh_token: &str,
    f: F,
) -> Result<(Option<RefreshedTokens>, T)>
where
    F: Fn(&str) -> Result<T>,
{
    match f(access_token) {
        Ok(t) => Ok((None, t)),
        Err(Error::RequestUnauthorized) => {
            let mut renewed = renew(access_token, refresh_token)?;
            let mut res = f(renewed.access_token());
            // what another process stored can have expired since
            if let (
                Renewed::ByAnother(tokens),
                Err(Error::RequestUnauthorized),
            ) = (&renewed, &res)
            {
                renewed = renew(&tokens.access_token, &tokens.refresh_token)?;
                res = f(renewed.access_token());
            }
            Ok((Some(renewed.into_tokens()), res?))
        }
        Err(e) => Err(e),
    }
}

async fn with_exchange_refresh_token_async<F, T>(
    access_token: &str,
    refresh_token: &str,
    f: F,
) -> Result<T>
where
    F: Fn(
            &str,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<T>> + Send>,
        > + Send
        + Sync,
    T: Send,
{
    match f(access_token).await {
        Err(Error::RequestUnauthorized) => {
            let renewed = renew_async(access_token, refresh_token).await?;
            match (f(renewed.access_token()).await, renewed) {
                // see with_exchange_refresh_token
                (
                    Err(Error::RequestUnauthorized),
                    Renewed::ByAnother(tokens),
                ) => {
                    let renewed = renew_async(
                        &tokens.access_token,
                        &tokens.refresh_token,
                    )
                    .await?;
                    f(renewed.access_token()).await
                }
                (res, _) => res,
            }
        }
        res => res,
    }
}

// The tokens to go on with after the server refused an access token.
enum Renewed {
    ByUs(RefreshedTokens),
    // while this process waited for its turn, or before it asked
    ByAnother(RefreshedTokens),
}

impl Renewed {
    fn access_token(&self) -> &str {
        match self {
            Self::ByUs(tokens) | Self::ByAnother(tokens) => {
                &tokens.access_token
            }
        }
    }

    fn into_tokens(self) -> RefreshedTokens {
        match self {
            Self::ByUs(tokens) | Self::ByAnother(tokens) => tokens,
        }
    }
}

// The stored tokens, if they aren't the ones with the access token that the
// server refused.
fn renewed_meanwhile(
    file: &std::path::Path,
    refused: &str,
) -> Option<RefreshedTokens> {
    let db = crate::db::Db::load_from(file).ok()?;
    Some(RefreshedTokens {
        access_token: db.access_token.filter(|token| token != refused)?,
        refresh_token: db.refresh_token?,
    })
}

// Renews the login once for all the processes that find it expired at the
// same time: a server may take a refresh token only once.
fn renew(refused: &str, refresh_token: &str) -> Result<Renewed> {
    let (client, config) = api_client()?;
    let file = db_file(&config);
    let _renewal = file.as_deref().map(crate::db_file::Renewal::wait);
    if let Some(tokens) = file
        .as_deref()
        .and_then(|file| renewed_meanwhile(file, refused))
    {
        return Ok(Renewed::ByAnother(tokens));
    }
    exchange_refresh_token(&client, file, refresh_token).map(Renewed::ByUs)
}

async fn renew_async(refused: &str, refresh_token: &str) -> Result<Renewed> {
    let (client, config) = api_client_async().await?;
    let file = db_file(&config);
    let _renewal = if let Some(file) = file.clone() {
        let refused = refused.to_string();
        let waited = tokio::task::spawn_blocking(move || {
            let renewal = crate::db_file::Renewal::wait(&file);
            (renewal, renewed_meanwhile(&file, &refused))
        })
        .await;
        match waited {
            Ok((_, Some(tokens))) => return Ok(Renewed::ByAnother(tokens)),
            Ok((renewal, None)) => Some(renewal),
            Err(e) => {
                log::warn!("failed to wait to renew the login: {e}");
                None
            }
        }
    } else {
        None
    };
    exchange_refresh_token_async(&client, file, refresh_token)
        .await
        .map(Renewed::ByUs)
}

fn exchange_refresh_token(
    client: &crate::api::Client,
    file: Option<std::path::PathBuf>,
    refresh_token: &str,
) -> Result<RefreshedTokens> {
    let mut sent = refresh_token.to_string();
    let mut retried = false;
    loop {
        match client.exchange_refresh_token(&sent) {
            Ok((access_token, rotated)) => {
                let tokens = RefreshedTokens {
                    access_token,
                    refresh_token: rotated.unwrap_or_else(|| sent.clone()),
                };
                if let Some(file) = file {
                    if let Err(e) = store_refreshed(file, &sent, &tokens) {
                        log::warn!("failed to save refreshed tokens: {e}");
                    }
                }
                return Ok(tokens);
            }
            Err(Error::RefreshTokenInvalid) => {
                sent = file
                    .clone()
                    .and_then(|file| after_rejection(file, &sent, retried))
                    .ok_or(Error::RefreshTokenInvalid)?;
                retried = true;
            }
            Err(e) => return Err(e),
        }
    }
}

// The same for the agent, which changes the db away from its event loop. A
// change that began goes through, also when nobody waits for it any more.
async fn exchange_refresh_token_async(
    client: &crate::api::Client,
    file: Option<std::path::PathBuf>,
    refresh_token: &str,
) -> Result<RefreshedTokens> {
    let mut sent = refresh_token.to_string();
    let mut retried = false;
    loop {
        match client.exchange_refresh_token_async(&sent).await {
            Ok((access_token, rotated)) => {
                let tokens = RefreshedTokens {
                    access_token,
                    refresh_token: rotated.unwrap_or_else(|| sent.clone()),
                };
                if let Some(file) = file {
                    let stored = tokens.clone();
                    match tokio::task::spawn_blocking(move || {
                        store_refreshed(file, &sent, &stored)
                    })
                    .await
                    {
                        Ok(Ok(())) => {}
                        Ok(Err(e)) => {
                            log::warn!(
                                "failed to save refreshed tokens: {e}"
                            );
                        }
                        Err(e) => {
                            log::warn!(
                                "failed to save refreshed tokens: {e}"
                            );
                        }
                    }
                }
                return Ok(tokens);
            }
            Err(Error::RefreshTokenInvalid) => {
                let file = file.clone();
                sent = tokio::task::spawn_blocking(move || {
                    file.and_then(|file| {
                        after_rejection(file, &sent, retried)
                    })
                })
                .await
                .ok()
                .flatten()
                .ok_or(Error::RefreshTokenInvalid)?;
                retried = true;
            }
            Err(e) => return Err(e),
        }
    }
}

fn api_client() -> Result<(crate::api::Client, crate::config::Config)> {
    let config = crate::config::Config::load()?;
    let client = crate::api::Client::new(
        &config.base_url(),
        &config.identity_url(),
        &config.ui_url(),
        config.client_cert_path(),
        config.extra_headers()?,
    );
    Ok((client, config))
}

pub async fn api_client_async(
) -> Result<(crate::api::Client, crate::config::Config)> {
    let config = crate::config::Config::load_async().await?;
    let client = crate::api::Client::new(
        &config.base_url(),
        &config.identity_url(),
        &config.ui_url(),
        config.client_cert_path(),
        config.extra_headers()?,
    );
    Ok((client, config))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::Rejected;
    use coset::{iana::EnumI64 as _, CborSerializable as _};

    // A Sign1 object of a V2 account, signed with the signing key `seed`.
    fn sign(seed: [u8; 32], namespace: i64, payload: &[u8]) -> String {
        use fips204::traits::{KeyGen as _, Signer as _};

        let (_, private_key) =
            fips204::ml_dsa_44::KG::keygen_from_seed(&seed);
        let mut protected = coset::HeaderBuilder::new()
            .value(-80000, ciborium::Value::from(namespace))
            .build();
        protected.alg = Some(coset::Algorithm::Assigned(
            coset::iana::Algorithm::ML_DSA_44,
        ));
        let signed = coset::CoseSign1Builder::new()
            .protected(protected)
            .payload(payload.to_vec())
            .create_signature(&[], |tbs| {
                private_key
                    .try_sign_with_seed(&[9; 32], tbs, &[])
                    .unwrap()
                    .to_vec()
            })
            .build();
        crate::base64::encode(signed.to_vec().unwrap())
    }

    // A PKCS#8 RSA private key: that of the V2 account of the fixtures,
    // as generating one takes a while.
    pub fn rsa_private_key() -> Vec<u8> {
        let fixture: serde_json::Value =
            serde_json::from_str(include_str!("testdata/v2-account.json"))
                .unwrap();
        crate::base64::decode(fixture["private_key"].as_str().unwrap())
            .unwrap()
    }

    // What a V2 account signs of the public key of its private key `der`.
    pub fn public_key_payload(der: &[u8]) -> Vec<u8> {
        use rsa::pkcs8::{DecodePrivateKey as _, EncodePublicKey as _};

        let public_key = rsa::RsaPrivateKey::from_pkcs8_der(der)
            .unwrap()
            .to_public_key()
            .to_public_key_der()
            .unwrap();
        let mut payload = vec![];
        ciborium::into_writer(
            &ciborium::Value::Map(vec![
                (
                    ciborium::Value::Text("algorithm".to_string()),
                    ciborium::Value::from(0),
                ),
                (
                    ciborium::Value::Text("contentFormat".to_string()),
                    ciborium::Value::from(0),
                ),
                (
                    ciborium::Value::Text("publicKey".to_string()),
                    ciborium::Value::Bytes(public_key.as_bytes().to_vec()),
                ),
            ]),
            &mut payload,
        )
        .unwrap();
        payload
    }

    // The signed keys of a V2 account whose account key is `user_key` and
    // private key `private_key` (PKCS#8), signed with the signing key
    // `seed`, at security version `version`.
    pub fn v2_account_keys(
        user_key: &crate::locked::Keys,
        private_key: &[u8],
        seed: [u8; 32],
        version: u64,
    ) -> crate::db::AccountKeys {
        let mut signing_key = coset::CoseKey {
            kty: coset::KeyType::Assigned(coset::iana::KeyType::AKP),
            alg: Some(coset::Algorithm::Assigned(
                coset::iana::Algorithm::ML_DSA_44,
            )),
            ..Default::default()
        };
        signing_key.params.push((
            coset::Label::Int(coset::iana::AkpKeyParameter::Priv.to_i64()),
            ciborium::Value::Bytes(seed.to_vec()),
        ));
        let wrapped_signing_key = crate::cipherstring::CipherString::Cose(
            crate::cose::Encrypt0::seal(
                user_key,
                crate::cose::Content::CoseKey,
                &[],
                &signing_key.to_vec().unwrap(),
            )
            .unwrap(),
        )
        .to_string();
        let mut state = vec![];
        ciborium::into_writer(
            &ciborium::Value::Map(vec![(
                ciborium::Value::Text("version".to_string()),
                ciborium::Value::from(version),
            )]),
            &mut state,
        )
        .unwrap();
        crate::db::AccountKeys {
            wrapped_signing_key,
            signed_public_key: sign(
                seed,
                1,
                &public_key_payload(private_key),
            ),
            security_state: sign(seed, 2, &state),
        }
    }

    // A private key of a V2 account, as Bitwarden's clients wrap it.
    pub fn v2_private_key(
        user_key: &crate::locked::Keys,
        der: &[u8],
    ) -> String {
        crate::cipherstring::CipherString::Cose(
            crate::cose::Encrypt0::seal(
                user_key,
                crate::cose::Content::Pkcs8,
                &[],
                der,
            )
            .unwrap(),
        )
        .to_string()
    }

    #[test]
    fn v2_accounts_unlock_once_their_keys_are_verified() {
        use crate::error::Error;
        use crate::locked::{KeyKind, Keys};

        let unlock = |key: &Keys, keys: Option<&crate::db::AccountKeys>| {
            super::unlock_with_key(
                key.clone(),
                &v2_private_key(key, &rsa_private_key()),
                &std::collections::HashMap::<String, String>::new(),
                keys,
                None,
            )
        };
        let key = Keys::generate(KeyKind::XAes256Gcm);
        for version in [1, 2, 3] {
            let unlocked = unlock(
                &key,
                Some(&v2_account_keys(
                    &key,
                    &rsa_private_key(),
                    [1; 32],
                    version,
                )),
            )
            .unwrap();
            assert_eq!(unlocked.security_version, version);
            assert!(unlocked.keys.same_as(&key));
        }

        let keys = v2_account_keys(&key, &rsa_private_key(), [1; 32], 2);
        let other = v2_account_keys(&key, &rsa_private_key(), [2; 32], 2);
        let invalid = |keys: crate::db::AccountKeys| {
            let result = unlock(&key, Some(&keys));
            assert!(
                matches!(result, Err(Error::InvalidSignature { .. })),
                "{:?}",
                result.err()
            );
        };
        // signed by another key
        invalid(crate::db::AccountKeys {
            security_state: other.security_state.clone(),
            ..keys.clone()
        });
        invalid(crate::db::AccountKeys {
            signed_public_key: other.signed_public_key,
            ..keys.clone()
        });
        // the public key of another private key, signed
        let other_public_key = {
            use rsa::pkcs8::{DecodePrivateKey as _, EncodePublicKey as _};
            use rsa::traits::PublicKeyParts as _;

            let own = rsa::RsaPrivateKey::from_pkcs8_der(&rsa_private_key())
                .unwrap()
                .to_public_key();
            rsa::RsaPublicKey::new(own.n() + 2_u32, own.e().clone())
                .unwrap()
                .to_public_key_der()
                .unwrap()
        };
        let mut payload = vec![];
        ciborium::into_writer(
            &ciborium::Value::Map(vec![(
                ciborium::Value::Text("publicKey".to_string()),
                ciborium::Value::Bytes(other_public_key.as_bytes().to_vec()),
            )]),
            &mut payload,
        )
        .unwrap();
        invalid(crate::db::AccountKeys {
            signed_public_key: sign([1; 32], 1, &payload),
            ..keys.clone()
        });
        // or no public key
        assert!(matches!(
            unlock(
                &key,
                Some(&crate::db::AccountKeys {
                    signed_public_key: sign([1; 32], 1, b"\xa0"),
                    ..keys.clone()
                })
            ),
            Err(Error::InvalidCose { .. })
        ));
        // one signed object in place of the other
        invalid(crate::db::AccountKeys {
            security_state: keys.signed_public_key.clone(),
            ..keys.clone()
        });
        // without its signed keys, a V2 account could be served as one of a
        // lower security version
        assert!(matches!(
            unlock(&key, None),
            Err(Error::InvalidSignature { .. })
        ));
        // a V1 account has none
        let mut v1 = crate::locked::Vec::new();
        v1.extend(std::iter::repeat_n(5, 64));
        let v1 = Keys::new(v1);
        let unlock_v1 = |keys| {
            super::unlock_with_key(
                v1.clone(),
                &crate::cipherstring::CipherString::encrypt_symmetric(
                    &v1, b"key",
                )
                .unwrap()
                .to_string(),
                &std::collections::HashMap::<String, String>::new(),
                keys,
                None,
            )
        };
        assert_eq!(unlock_v1(None).unwrap().security_version, 1);
        assert!(matches!(
            unlock_v1(Some(&keys)),
            Err(Error::InvalidSignature { .. })
        ));
        // a signing key wrapped by another account key
        let stranger = Keys::generate(KeyKind::XAes256Gcm);
        assert!(matches!(
            unlock(
                &key,
                Some(&v2_account_keys(
                    &stranger,
                    &rsa_private_key(),
                    [1; 32],
                    2
                ))
            ),
            Err(Error::WrongKey)
        ));
    }

    #[test]
    fn v2_accounts_refuse_keys_older_than_those_they_had() {
        use crate::error::Error;
        use crate::locked::{KeyKind, Keys};

        let key = Keys::generate(KeyKind::XAes256Gcm);
        let unlock = |version: Option<u64>, seen: Option<u64>| {
            super::unlock_with_key(
                key.clone(),
                &v2_private_key(&key, &rsa_private_key()),
                &std::collections::HashMap::<String, String>::new(),
                version
                    .map(|version| {
                        v2_account_keys(
                            &key,
                            &rsa_private_key(),
                            [1; 32],
                            version,
                        )
                    })
                    .as_ref(),
                seen,
            )
        };
        // the signed state of a security version, as high as or higher than
        // the one the account had here
        for (version, seen) in [(2, None), (2, Some(2)), (3, Some(2))] {
            assert_eq!(
                unlock(Some(version), seen).unwrap().security_version,
                version
            );
        }
        // an older signed state of the account, which still verifies
        assert!(matches!(
            unlock(Some(1), Some(2)),
            Err(Error::AccountKeysRolledBack)
        ));
        // the keys of a V1 account, as the account had before it moved to
        // V2: no signed keys
        let mut v1 = crate::locked::Vec::new();
        v1.extend(std::iter::repeat_n(5, 64));
        let v1 = Keys::new(v1);
        let unlock_v1 = |seen| {
            super::unlock_with_key(
                v1.clone(),
                &crate::cipherstring::CipherString::encrypt_symmetric(
                    &v1, b"key",
                )
                .unwrap()
                .to_string(),
                &std::collections::HashMap::<String, String>::new(),
                None,
                seen,
            )
        };
        assert_eq!(unlock_v1(None).unwrap().security_version, 1);
        for seen in [1, 2] {
            assert!(matches!(
                unlock_v1(Some(seen)),
                Err(Error::AccountKeysRolledBack)
            ));
        }
    }

    fn db_with_tokens(refresh_token: &str) -> crate::db::Db {
        let mut db = crate::db::Db::new();
        db.access_token = Some("access".to_string());
        db.refresh_token = Some(refresh_token.to_string());
        db
    }

    #[test]
    fn v1_and_v2_user_keys_unlock() {
        let password = || {
            let mut password = crate::locked::Vec::new();
            password.extend(b"hunter2".iter().copied());
            crate::locked::Password::new(password)
        };
        let kdf = crate::api::KdfType::Pbkdf2;
        let identity = crate::identity::Identity::new(
            "a@example.com",
            &password(),
            kdf,
            1,
            None,
            None,
        )
        .unwrap();
        let protect = |key: &[u8]| {
            crate::cipherstring::CipherString::encrypt_symmetric(
                &identity.keys,
                key,
            )
            .unwrap()
            .to_string()
        };
        let vault_key = |protected_key: &str| {
            super::vault_key(
                "a@example.com",
                &password(),
                kdf,
                1,
                None,
                None,
                protected_key,
            )
        };

        let key = vault_key(&protect(&[7; 64])).unwrap();
        assert_eq!(key.secret(), [7; 64]);
        // a V2 account's key is a padded COSE key
        let v2 =
            crate::locked::Keys::generate(crate::locked::KeyKind::XAes256Gcm);
        let key = vault_key(&protect(v2.to_encoded().data())).unwrap();
        assert!(key.same_as(&v2));
        assert_eq!(key.kind(), crate::locked::KeyKind::XAes256Gcm);
        // neither
        assert!(matches!(
            vault_key(&protect(&[7; 112])),
            Err(crate::error::Error::InvalidCose { .. })
        ));
        assert!(matches!(
            vault_key(&protect(&[7; 32])),
            Err(crate::error::Error::InvalidKey { .. })
        ));
    }

    #[test]
    fn rejected_refresh_token_is_forgotten() {
        let db = db_with_tokens("rejected");
        assert_eq!(
            super::on_rejected(&db, "rejected", false),
            Rejected::Forget
        );
        assert_eq!(
            super::on_rejected(&db, "rejected", true),
            Rejected::Forget
        );
    }

    #[test]
    fn newer_refresh_token_is_tried_once() {
        // another process rotated the token after this one was sent
        let db = db_with_tokens("rotated");
        assert_eq!(
            super::on_rejected(&db, "rejected", false),
            Rejected::Retry("rotated".to_string())
        );
        assert_eq!(
            super::on_rejected(&db, "rejected", true),
            Rejected::GiveUp
        );
    }

    #[test]
    fn a_db_without_tokens_has_none_to_try() {
        assert_eq!(
            super::on_rejected(&crate::db::Db::new(), "rejected", false),
            Rejected::GiveUp
        );
    }

    fn tokens(refresh_token: &str) -> super::RefreshedTokens {
        super::RefreshedTokens {
            access_token: format!("access of {refresh_token}"),
            refresh_token: refresh_token.to_string(),
        }
    }

    #[test]
    fn a_rotated_token_survives_another_writer() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("db.json");
        let held = || crate::db_file::Held::wait(file.clone());
        held().save(&db_with_tokens("old")).unwrap();

        // one writer has read the db when another has a new token to save
        let writer = held();
        let mut db = writer.load().unwrap();
        std::thread::scope(|scope| {
            scope.spawn(|| {
                super::store_refreshed(file.clone(), "old", &tokens("new"))
                    .unwrap();
            });
            std::thread::sleep(std::time::Duration::from_millis(50));
            db.last_sync = Some("now".to_string());
            writer.save(&db).unwrap();
        });
        let db = held().load().unwrap();
        assert_eq!(db.refresh_token.as_deref(), Some("new"));
        assert_eq!(db.access_token.as_deref(), Some("access of new"));
        assert_eq!(db.last_sync.as_deref(), Some("now"));
    }

    #[test]
    fn two_refreshes_with_the_same_token_leave_the_login() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("db.json");
        let held = || crate::db_file::Held::wait(file.clone());
        // the server took the token from one, which hasn't saved the new one
        // yet when the server's rejection reaches the other
        held().save(&db_with_tokens("old")).unwrap();
        assert_eq!(super::after_rejection(file.clone(), "old", false), None);
        assert!(held().load().unwrap().needs_login());
        super::store_refreshed(file.clone(), "old", &tokens("new")).unwrap();
        // or already has
        assert_eq!(
            super::after_rejection(file.clone(), "old", false).as_deref(),
            Some("new")
        );
        let refresh_token = || held().load().unwrap().refresh_token;
        assert_eq!(refresh_token().as_deref(), Some("new"));
        // a late answer doesn't replace the tokens of a newer login
        super::store_refreshed(file.clone(), "old", &tokens("late")).unwrap();
        assert_eq!(refresh_token().as_deref(), Some("new"));
    }

    #[test]
    fn tokens_that_another_process_renewed_are_used() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("db.json");
        let save = |tokens: Option<super::RefreshedTokens>| {
            let db = crate::db::Db {
                access_token: tokens.as_ref().map(|t| t.access_token.clone()),
                refresh_token: tokens.map(|t| t.refresh_token),
                ..crate::db::Db::new()
            };
            crate::db_file::Held::wait(file.clone()).save(&db).unwrap();
        };
        let found = || {
            super::renewed_meanwhile(&file, "access of old")
                .map(|tokens| tokens.refresh_token)
        };
        // no db, the tokens that were refused, a newer login, and none
        assert_eq!(found(), None);
        save(Some(tokens("old")));
        assert_eq!(found(), None);
        save(Some(tokens("new")));
        assert_eq!(found().as_deref(), Some("new"));
        save(None);
        assert_eq!(found(), None);
    }

    #[test]
    fn tokens_dont_bring_a_purged_db_back() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("db.json");
        let held = || crate::db_file::Held::wait(file.clone());
        held().save(&db_with_tokens("old")).unwrap();
        // the purge comes between another process reading the db and saving
        let writer = held();
        let db = writer.load().unwrap();
        std::thread::scope(|scope| {
            scope.spawn(|| held().remove().unwrap());
            std::thread::sleep(std::time::Duration::from_millis(50));
            writer.save(&db).unwrap();
        });
        // or before
        assert!(super::store_refreshed(file.clone(), "old", &tokens("new"))
            .is_err());
        assert_eq!(super::after_rejection(file.clone(), "old", false), None);
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
    }
}
