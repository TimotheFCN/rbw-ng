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

// What a login gets: the access and refresh tokens, the KDF with its
// iterations, memory and parallelism, and the protected key.
pub type LoginTokens = (
    String,
    String,
    crate::api::KdfType,
    u32,
    Option<u32>,
    Option<u32>,
    String,
);

pub async fn login(
    email: &str,
    password: crate::locked::Password,
    code: Option<crate::api::LoginCode<'_>>,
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
        )
        .await?;

    Ok((
        access_token,
        refresh_token,
        kdf,
        iterations,
        memory,
        parallelism,
        protected_key,
    ))
}

pub async fn send_two_factor_email(
    email: &str,
    sso_email_2fa_session_token: &str,
) -> Result<()> {
    let (client, config) = api_client_async().await?;
    client
        .send_email_login(
            email,
            &crate::config::device_id(&config).await?,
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
) -> Result<(
    crate::locked::Keys,
    std::collections::HashMap<String, crate::locked::Keys>,
)> {
    let key = vault_key(
        email,
        password,
        kdf,
        iterations,
        memory,
        parallelism,
        protected_key,
    )?;
    unlock_with_key(key, protected_private_key, protected_org_keys)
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
    match protected_key.decrypt_locked_symmetric(&identity.keys) {
        // a V2 account's key is a padded COSE key instead of the 64 bytes
        // of an AES-256 key and an HMAC key (the decrypted value keeps its
        // PKCS#7 padding)
        Ok(master_keys)
            if crate::cipherstring::pkcs7_unpad(master_keys.data())
                .is_none_or(|key| key.len() != 64) =>
        {
            Err(Error::UnsupportedAccountEncryption)
        }
        Ok(master_keys) => Ok(crate::locked::Keys::new(master_keys)),
        Err(Error::InvalidMac) => Err(Error::IncorrectPassword {
            message: "Password is incorrect. Try again.".to_string(),
        }),
        Err(e) => Err(e),
    }
}

pub fn unlock_with_key<S: std::hash::BuildHasher>(
    key: crate::locked::Keys,
    protected_private_key: &str,
    protected_org_keys: &std::collections::HashMap<String, String, S>,
) -> Result<(
    crate::locked::Keys,
    std::collections::HashMap<String, crate::locked::Keys>,
)> {
    let protected_private_key =
        crate::cipherstring::CipherString::new(protected_private_key)?;
    let private_key = crate::locked::PrivateKey::new(
        protected_private_key.decrypt_locked_symmetric(&key)?,
    );

    let mut org_keys = std::collections::HashMap::new();
    for (org_id, protected_org_key) in protected_org_keys {
        let protected_org_key =
            crate::cipherstring::CipherString::new(protected_org_key)?;
        let org_key = crate::locked::Keys::new(
            protected_org_key.decrypt_locked_asymmetric(&private_key)?,
        );
        org_keys.insert(org_id.clone(), org_key);
    }

    Ok((key, org_keys))
}

pub async fn sync(
    access_token: &str,
    refresh_token: &str,
) -> Result<(Option<RefreshedTokens>, crate::api::SyncData)> {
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

pub fn list_folders(
    access_token: &str,
    refresh_token: &str,
) -> Result<(Option<RefreshedTokens>, Vec<(String, String)>)> {
    with_exchange_refresh_token(access_token, refresh_token, |access_token| {
        list_folders_once(access_token)
    })
}

fn list_folders_once(access_token: &str) -> Result<Vec<(String, String)>> {
    let (client, _) = api_client()?;
    client.folders(access_token)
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

impl RefreshedTokens {
    pub fn store_in(self, db: &mut crate::db::Db) {
        db.access_token = Some(self.access_token);
        db.refresh_token = Some(self.refresh_token);
    }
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
    // flight, for example the agent rotating it during a sync while `rbw
    // edit` waited for the editor. Try that one instead.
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

fn forget_tokens(db: &mut crate::db::Db) {
    db.access_token = None;
    db.refresh_token = None;
}

// A rotating server may already have used up the old refresh token, so the
// new tokens are saved before anything else can fail. A db without tokens
// was logged out in the meantime and stays that way.
fn store_refreshed(db: &mut crate::db::Db, tokens: &RefreshedTokens) -> bool {
    if db.refresh_token.is_none() {
        return false;
    }
    tokens.clone().store_in(db);
    true
}

fn db_location(config: &crate::config::Config) -> Option<(String, &str)> {
    config
        .email
        .as_deref()
        .map(|email| (config.server_name(), email))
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
            let tokens = exchange_refresh_token(refresh_token)?;
            let t = f(&tokens.access_token)?;
            Ok((Some(tokens), t))
        }
        Err(e) => Err(e),
    }
}

async fn with_exchange_refresh_token_async<F, T>(
    access_token: &str,
    refresh_token: &str,
    f: F,
) -> Result<(Option<RefreshedTokens>, T)>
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
        Ok(t) => Ok((None, t)),
        Err(Error::RequestUnauthorized) => {
            let tokens = exchange_refresh_token_async(refresh_token).await?;
            let t = f(&tokens.access_token).await?;
            Ok((Some(tokens), t))
        }
        Err(e) => Err(e),
    }
}

fn exchange_refresh_token(refresh_token: &str) -> Result<RefreshedTokens> {
    let (client, config) = api_client()?;
    let location = db_location(&config);
    let load = || {
        location
            .as_ref()
            .map(|(server, email)| crate::db::Db::load(server, email))
            .transpose()
    };
    let save = |db: &crate::db::Db| {
        location
            .as_ref()
            .map_or(Ok(()), |(server, email)| db.save(server, email))
    };

    let mut sent = refresh_token.to_string();
    let mut retried = false;
    loop {
        match client.exchange_refresh_token(&sent) {
            Ok((access_token, rotated)) => {
                let tokens = RefreshedTokens {
                    access_token,
                    refresh_token: rotated.unwrap_or(sent),
                };
                let stored = load().and_then(|db| {
                    db.map_or(Ok(()), |mut db| {
                        if store_refreshed(&mut db, &tokens) {
                            save(&db)
                        } else {
                            Ok(())
                        }
                    })
                });
                if let Err(e) = stored {
                    log::warn!("failed to save refreshed tokens: {e}");
                }
                return Ok(tokens);
            }
            Err(Error::RefreshTokenInvalid) => {
                let Some(mut db) = load().unwrap_or_else(|e| {
                    log::warn!("failed to load db: {e}");
                    None
                }) else {
                    return Err(Error::RefreshTokenInvalid);
                };
                match on_rejected(&db, &sent, retried) {
                    Rejected::Forget => {
                        forget_tokens(&mut db);
                        if let Err(e) = save(&db) {
                            log::warn!("failed to forget refresh token: {e}");
                        }
                        return Err(Error::RefreshTokenInvalid);
                    }
                    Rejected::Retry(stored) => {
                        sent = stored;
                        retried = true;
                    }
                    Rejected::GiveUp => {
                        return Err(Error::RefreshTokenInvalid)
                    }
                }
            }
            Err(e) => return Err(e),
        }
    }
}

async fn exchange_refresh_token_async(
    refresh_token: &str,
) -> Result<RefreshedTokens> {
    let (client, config) = api_client_async().await?;
    let location = db_location(&config);

    let mut sent = refresh_token.to_string();
    let mut retried = false;
    loop {
        match client.exchange_refresh_token_async(&sent).await {
            Ok((access_token, rotated)) => {
                let tokens = RefreshedTokens {
                    access_token,
                    refresh_token: rotated.unwrap_or(sent),
                };
                if let Some((server, email)) = &location {
                    let stored = async {
                        let mut db =
                            crate::db::Db::load_async(server, email).await?;
                        if store_refreshed(&mut db, &tokens) {
                            db.save_async(server, email).await?;
                        }
                        Ok::<_, Error>(())
                    }
                    .await;
                    if let Err(e) = stored {
                        log::warn!("failed to save refreshed tokens: {e}");
                    }
                }
                return Ok(tokens);
            }
            Err(Error::RefreshTokenInvalid) => {
                let Some((server, email)) = &location else {
                    return Err(Error::RefreshTokenInvalid);
                };
                let mut db =
                    match crate::db::Db::load_async(server, email).await {
                        Ok(db) => db,
                        Err(e) => {
                            log::warn!("failed to load db: {e}");
                            return Err(Error::RefreshTokenInvalid);
                        }
                    };
                match on_rejected(&db, &sent, retried) {
                    Rejected::Forget => {
                        forget_tokens(&mut db);
                        if let Err(e) = db.save_async(server, email).await {
                            log::warn!("failed to forget refresh token: {e}");
                        }
                        return Err(Error::RefreshTokenInvalid);
                    }
                    Rejected::Retry(stored) => {
                        sent = stored;
                        retried = true;
                    }
                    Rejected::GiveUp => {
                        return Err(Error::RefreshTokenInvalid)
                    }
                }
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
mod tests {
    use super::Rejected;

    fn db_with_tokens(refresh_token: &str) -> crate::db::Db {
        let mut db = crate::db::Db::new();
        db.access_token = Some("access".to_string());
        db.refresh_token = Some(refresh_token.to_string());
        db
    }

    #[test]
    fn a_v2_user_key_is_unsupported() {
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
        assert_eq!(key.as_bytes(), [7; 64]);
        // a padded COSE key is longer
        assert!(matches!(
            vault_key(&protect(&[7; 112])),
            Err(crate::error::Error::UnsupportedAccountEncryption)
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
    fn logged_out_db_is_left_alone() {
        let mut db = crate::db::Db::new();
        assert_eq!(
            super::on_rejected(&db, "rejected", false),
            Rejected::GiveUp
        );
        let tokens = super::RefreshedTokens {
            access_token: "access".to_string(),
            refresh_token: "refresh".to_string(),
        };
        assert!(!super::store_refreshed(&mut db, &tokens));
        assert!(db.refresh_token.is_none());
    }
}
