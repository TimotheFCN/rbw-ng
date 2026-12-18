use anyhow::Context as _;

pub async fn register(
    sock: &mut crate::sock::Sock,
    environment: &rbw::protocol::Environment,
) -> anyhow::Result<()> {
    let db = load_db().await.unwrap_or_else(|_| rbw::db::Db::new());

    if db.needs_login() {
        let url_str = config_base_url().await?;
        let url = reqwest::Url::parse(&url_str)
            .context("failed to parse base url")?;
        let Some(host) = url.host_str() else {
            return Err(anyhow::anyhow!(
                "couldn't find host in rbw base url {url_str}"
            ));
        };

        let email = config_email().await?;

        let mut err_msg = None;
        for i in 1_u8..=3 {
            let err = if i > 1 {
                // this unwrap is safe because we only ever continue the loop
                // if we have set err_msg
                Some(format!("{} (attempt {}/3)", err_msg.unwrap(), i))
            } else {
                None
            };
            let client_id = rbw::pinentry::getpin(
                &config_pinentry().await?,
                "API key client__id",
                &format!("Log in to {host}"),
                err.as_deref(),
                environment,
                false,
            )
            .await
            .context("failed to read client_id from pinentry")?;
            let client_secret = rbw::pinentry::getpin(
                &config_pinentry().await?,
                "API key client__secret",
                &format!("Log in to {host}"),
                err.as_deref(),
                environment,
                false,
            )
            .await
            .context("failed to read client_secret from pinentry")?;
            let apikey = rbw::locked::ApiKey::new(client_id, client_secret);
            match rbw::actions::register(&email, apikey.clone()).await {
                Ok(()) => {
                    break;
                }
                Err(rbw::error::Error::IncorrectPassword { message }) => {
                    if i == 3 {
                        return Err(rbw::error::Error::IncorrectPassword {
                            message,
                        })
                        .context("failed to log in to bitwarden instance");
                    }
                    err_msg = Some(message);
                }
                Err(e) => {
                    return Err(e)
                        .context("failed to log in to bitwarden instance")
                }
            }
        }
    }

    respond_ack(sock).await?;

    Ok(())
}

pub async fn login(
    sock: &mut crate::sock::Sock,
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    environment: &rbw::protocol::Environment,
) -> anyhow::Result<()> {
    let db = load_db().await.unwrap_or_else(|_| rbw::db::Db::new());

    if db.needs_login() {
        let url_str = config_base_url().await?;
        let url = reqwest::Url::parse(&url_str)
            .context("failed to parse base url")?;
        let Some(host) = url.host_str() else {
            return Err(anyhow::anyhow!(
                "couldn't find host in rbw base url {url_str}"
            ));
        };

        let email = config_email().await?;

        let mut err_msg = None;
        'attempts: for i in 1_u8..=3 {
            let err = if i > 1 {
                // this unwrap is safe because we only ever continue the loop
                // if we have set err_msg
                Some(format!("{} (attempt {}/3)", err_msg.unwrap(), i))
            } else {
                None
            };
            let password = rbw::pinentry::getpin(
                &config_pinentry().await?,
                "Master Password",
                &format!("Log in to {host}"),
                err.as_deref(),
                environment,
                true,
            )
            .await
            .context("failed to read password from pinentry")?;
            match rbw::actions::login(&email, password.clone(), None).await {
                Ok((
                    access_token,
                    refresh_token,
                    kdf,
                    iterations,
                    memory,
                    parallelism,
                    protected_key,
                )) => {
                    login_success(
                        state.clone(),
                        access_token,
                        refresh_token,
                        kdf,
                        iterations,
                        memory,
                        parallelism,
                        protected_key,
                        password,
                        db,
                        email,
                    )
                    .await?;
                    break 'attempts;
                }
                Err(rbw::error::Error::NewDeviceVerificationRequired) => {
                    let (
                        access_token,
                        refresh_token,
                        kdf,
                        iterations,
                        memory,
                        parallelism,
                        protected_key,
                    ) = login_with_code(
                        environment,
                        &email,
                        password.clone(),
                        CodePrompt::NewDevice,
                    )
                    .await?;
                    login_success(
                        state.clone(),
                        access_token,
                        refresh_token,
                        kdf,
                        iterations,
                        memory,
                        parallelism,
                        protected_key,
                        password,
                        db,
                        email,
                    )
                    .await?;
                    break 'attempts;
                }
                Err(rbw::error::Error::TwoFactorRequired {
                    providers,
                    webauthn,
                    sso_email_2fa_session_token,
                }) => {
                    // a security key comes after the codes typed at once,
                    // since waiting for one that isn't plugged in takes a
                    // while, and before an emailed code, which is where the
                    // login goes on when no key answers
                    let mut offered = [
                        rbw::api::TwoFactorProviderType::Authenticator,
                        rbw::api::TwoFactorProviderType::Yubikey,
                        rbw::api::TwoFactorProviderType::WebAuthn,
                        rbw::api::TwoFactorProviderType::Email,
                    ]
                    .into_iter()
                    .filter(|provider| providers.contains(provider))
                    .peekable();
                    while let Some(provider) = offered.next() {
                        if provider == rbw::api::TwoFactorProviderType::Email
                        {
                            if let Some(sso_email_2fa_session_token) =
                                &sso_email_2fa_session_token
                            {
                                rbw::actions::send_two_factor_email(
                                    &email,
                                    sso_email_2fa_session_token,
                                )
                                .await?;
                            }
                        }
                        let tokens = if provider
                            == rbw::api::TwoFactorProviderType::WebAuthn
                        {
                            match crate::security_key::login(
                                sock,
                                &email,
                                password.clone(),
                                webauthn.as_ref(),
                                crate::security_key::Pin::Ask {
                                    pinentry: config_pinentry().await?,
                                    environment,
                                },
                            )
                            .await
                            {
                                Ok(tokens) => tokens,
                                Err(e)
                                    if offered.peek().is_some()
                                        && crate::security_key::skippable(
                                            &e,
                                        ) =>
                                {
                                    crate::security_key::skip(sock, &e)
                                        .await?;
                                    continue;
                                }
                                Err(e) => return Err(e),
                            }
                        } else {
                            login_with_code(
                                environment,
                                &email,
                                password.clone(),
                                CodePrompt::TwoFactor(provider),
                            )
                            .await?
                        };
                        let (
                            access_token,
                            refresh_token,
                            kdf,
                            iterations,
                            memory,
                            parallelism,
                            protected_key,
                        ) = tokens;
                        login_success(
                            state.clone(),
                            access_token,
                            refresh_token,
                            kdf,
                            iterations,
                            memory,
                            parallelism,
                            protected_key,
                            password,
                            db,
                            email,
                        )
                        .await?;
                        break 'attempts;
                    }
                    return Err(anyhow::anyhow!(
                        "unsupported two factor methods: {providers:?}"
                    ));
                }
                Err(rbw::error::Error::IncorrectPassword { message }) => {
                    if i == 3 {
                        return Err(rbw::error::Error::IncorrectPassword {
                            message,
                        })
                        .context("failed to log in to bitwarden instance");
                    }
                    err_msg = Some(message);
                }
                Err(e) => {
                    return Err(e)
                        .context("failed to log in to bitwarden instance")
                }
            }
        }
    }

    respond_ack(sock).await?;

    Ok(())
}

// Minimum time to wait for a code the server sent by email.
const EMAILED_CODE_TIMEOUT_SECS: u64 = 600;

// The code the second step of a login asks for.
#[derive(Clone, Copy)]
enum CodePrompt {
    TwoFactor(rbw::api::TwoFactorProviderType),
    // Bitwarden emails this code when an account without two-step login
    // signs in from a device it has not seen before.
    NewDevice,
}

async fn login_with_code(
    environment: &rbw::protocol::Environment,
    email: &str,
    password: rbw::locked::Password,
    prompt: CodePrompt,
) -> anyhow::Result<rbw::actions::LoginTokens> {
    let (header, description, grab) = match prompt {
        CodePrompt::TwoFactor(provider) => (
            provider.header(),
            provider.message().to_string(),
            provider.grab(),
        ),
        CodePrompt::NewDevice => (
            "New Device Verification",
            format!(
                "Enter the verification code Bitwarden emailed to {email} \
                 to approve this device."
            ),
            // the person needs to switch to their mail client
            false,
        ),
    };

    let mut pinentry = config_pinentry().await?;
    // a code sent by email can take a while to arrive, and timing out means
    // starting over with a new code
    let emailed = matches!(
        prompt,
        CodePrompt::NewDevice
            | CodePrompt::TwoFactor(rbw::api::TwoFactorProviderType::Email)
    );
    if emailed && pinentry.timeout != 0 {
        pinentry.timeout = pinentry.timeout.max(EMAILED_CODE_TIMEOUT_SECS);
    }

    let mut err_msg: Option<String> = None;
    for i in 1_u8..=3 {
        let err = err_msg
            .as_deref()
            .map(|message| format!("{message} (attempt {i}/3)"));
        let input = rbw::pinentry::getpin(
            &pinentry,
            header,
            &description,
            err.as_deref(),
            environment,
            grab,
        )
        .await
        .context("failed to read code from pinentry")?;
        let code = std::str::from_utf8(input.password())
            .context("code was not valid utf8")?
            .trim();

        let message = match prompt {
            // sending no code would make Bitwarden email a new one
            CodePrompt::NewDevice if code.is_empty() => {
                "Enter the code from the email".to_string()
            }
            _ => {
                let login_code = match prompt {
                    CodePrompt::TwoFactor(provider) => {
                        rbw::api::LoginCode::TwoFactor {
                            provider,
                            token: code,
                        }
                    }
                    CodePrompt::NewDevice => {
                        rbw::api::LoginCode::NewDevice(code)
                    }
                };
                match rbw::actions::login(
                    email,
                    password.clone(),
                    Some(login_code),
                )
                .await
                {
                    Ok(tokens) => return Ok(tokens),
                    Err(rbw::error::Error::IncorrectPassword { message }) => {
                        message
                    }
                    // can get this if the user passes an empty string
                    Err(rbw::error::Error::TwoFactorRequired { .. }) => {
                        "TOTP code is not a number".to_string()
                    }
                    Err(rbw::error::Error::NewDeviceVerificationRequired) => {
                        "Bitwarden emailed a new verification code"
                            .to_string()
                    }
                    Err(e) => {
                        return Err(e).context(
                            "failed to log in to bitwarden instance",
                        )
                    }
                }
            }
        };
        if i == 3 {
            return Err(rbw::error::Error::IncorrectPassword { message })
                .context("failed to log in to bitwarden instance");
        }
        err_msg = Some(message);
    }

    unreachable!()
}

pub async fn login_success(
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    access_token: String,
    refresh_token: String,
    kdf: rbw::api::KdfType,
    iterations: u32,
    memory: Option<u32>,
    parallelism: Option<u32>,
    protected_key: String,
    password: rbw::locked::Password,
    mut db: rbw::db::Db,
    email: String,
) -> anyhow::Result<()> {
    db.access_token = Some(access_token.clone());
    db.refresh_token = Some(refresh_token.clone());
    db.kdf = Some(kdf);
    db.iterations = Some(iterations);
    db.memory = memory;
    db.parallelism = parallelism;
    db.protected_key = Some(protected_key.clone());
    save_db(&db).await?;

    sync(None, state.clone()).await?;
    let db = load_db().await?;

    let Some(protected_private_key) = db.protected_private_key else {
        return Err(anyhow::anyhow!(
            "failed to find protected private key in db"
        ));
    };

    let res = rbw::actions::unlock(
        &email,
        &password,
        kdf,
        iterations,
        memory,
        parallelism,
        &protected_key,
        &protected_private_key,
        &db.protected_org_keys,
        db.account_keys.as_ref(),
        db.security_version,
    );

    match res {
        Ok(unlocked) => {
            unlock_success(state, unlocked, &protected_key).await?;
        }
        Err(e) => return Err(e).context("failed to unlock database"),
    }

    Ok(())
}

async fn unlock_state(
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    environment: &rbw::protocol::Environment,
) -> anyhow::Result<()> {
    let unlock_lock = state.lock().await.unlock_lock.clone();
    let _unlock_guard = unlock_lock.lock().await;

    if state.lock().await.needs_unlock() {
        let db = load_db().await?;

        let Some(kdf) = db.kdf else {
            return Err(anyhow::anyhow!("failed to find kdf type in db"));
        };

        let Some(iterations) = db.iterations else {
            return Err(anyhow::anyhow!(
                "failed to find number of iterations in db"
            ));
        };

        let memory = db.memory;
        let parallelism = db.parallelism;

        let Some(protected_key) = db.protected_key.as_deref() else {
            return Err(anyhow::anyhow!(
                "failed to find protected key in db"
            ));
        };
        let Some(protected_private_key) = db.protected_private_key.as_deref()
        else {
            return Err(anyhow::anyhow!(
                "failed to find protected private key in db"
            ));
        };

        let config = rbw::config::Config::load_async().await?;
        let email = config.email.ok_or_else(|| {
            anyhow::anyhow!("failed to find email address in config")
        })?;

        #[cfg(target_os = "macos")]
        if unlock_with_touch_id(
            &state,
            &db,
            protected_key,
            protected_private_key,
        )
        .await?
        {
            return Ok(());
        }

        let mut err_msg = None;
        for i in 1_u8..=3 {
            let err = if i > 1 {
                // this unwrap is safe because we only ever continue the loop
                // if we have set err_msg
                Some(format!("{} (attempt {}/3)", err_msg.unwrap(), i))
            } else {
                None
            };
            let password = rbw::pinentry::getpin(
                &config_pinentry().await?,
                "Master Password",
                &format!(
                    "Unlock the local database for '{}'",
                    rbw::dirs::profile()
                ),
                err.as_deref(),
                environment,
                true,
            )
            .await
            .context("failed to read password from pinentry")?;
            match rbw::actions::unlock(
                &email,
                &password,
                kdf,
                iterations,
                memory,
                parallelism,
                protected_key,
                protected_private_key,
                &db.protected_org_keys,
                db.account_keys.as_ref(),
                db.security_version,
            ) {
                Ok(unlocked) => {
                    unlock_success(state, unlocked, protected_key).await?;
                    break;
                }
                Err(rbw::error::Error::IncorrectPassword { message }) => {
                    if i == 3 {
                        return Err(rbw::error::Error::IncorrectPassword {
                            message,
                        })
                        .context("failed to unlock database");
                    }
                    err_msg = Some(message);
                }
                Err(e) => return Err(e).context("failed to unlock database"),
            }
        }
    }

    Ok(())
}

pub async fn unlock(
    sock: &mut crate::sock::Sock,
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    environment: &rbw::protocol::Environment,
) -> anyhow::Result<()> {
    unlock_state(state, environment).await?;

    respond_ack(sock).await?;

    Ok(())
}

// Unlocks with Touch ID if it can: true once unlocked, false when only the
// master password can unlock.
#[cfg(target_os = "macos")]
async fn unlock_with_touch_id(
    state: &std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    db: &rbw::db::Db,
    protected_key: &str,
    protected_private_key: &str,
) -> anyhow::Result<bool> {
    let biometric_unlock = {
        let state = state.lock().await;
        if state.touch_id_unlock {
            state.biometric_unlock.clone()
        } else {
            None
        }
    };
    let Some(biometric_unlock) = biometric_unlock else {
        return Ok(false);
    };
    if !biometric_unlock.matches(protected_key) {
        state.lock().await.biometric_unlock = None;
        return Ok(false);
    }
    let biometric_unlock_for_task = biometric_unlock.clone();
    let biometric_key = tokio::task::spawn_blocking(move || {
        biometric_unlock_for_task.unlock()
    })
    .await
    .context("failed to join Touch ID task")?;
    match biometric_key {
        Ok(key) => match rbw::actions::unlock_with_key(
            key,
            protected_private_key,
            &db.protected_org_keys,
            db.account_keys.as_ref(),
            db.security_version,
        ) {
            Ok(unlocked) => {
                let security_version = signed_security_version(&unlocked);
                if set_biometric_unlocked(
                    state.clone(),
                    &biometric_unlock,
                    unlocked,
                )
                .await
                {
                    if let Some(security_version) = security_version {
                        store_security_version(security_version).await;
                    }
                    Ok(true)
                } else {
                    Err(rbw::error::coded(
                        rbw::protocol::ErrorCode::TouchIdUnavailable,
                        "Touch ID session was revoked",
                    ))
                }
            }
            Err(error) => {
                log::warn!("failed to unlock with cached vault key: {error}");
                state.lock().await.biometric_unlock = None;
                Ok(false)
            }
        },
        Err(crate::biometric::UnlockError::Canceled) => {
            Err(rbw::error::coded(
                rbw::protocol::ErrorCode::TouchIdCanceled,
                "Touch ID was canceled",
            ))
        }
        Err(crate::biometric::UnlockError::PasswordRequested) => Ok(false),
        Err(crate::biometric::UnlockError::Unavailable(error)) => {
            log::warn!("Touch ID is unavailable: {error}");
            Ok(false)
        }
    }
}

// Whether Touch ID can unlock the vault now: it is on, and the vault was
// unlocked with the master password since the agent started.
#[cfg(target_os = "macos")]
async fn touch_id_ready(
    state: &std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
) -> bool {
    let protected_key =
        load_db_meta().await.ok().and_then(|db| db.protected_key);
    let state = state.lock().await;
    state.touch_id_unlock
        && state
            .biometric_unlock
            .as_ref()
            .zip(protected_key)
            .is_some_and(|(session, key)| session.matches(&key))
}

// Unlocks with Touch ID only, never asking for the master password.
pub async fn unlock_touch_id(
    sock: &mut crate::sock::Sock,
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
) -> anyhow::Result<()> {
    let unavailable = || {
        rbw::error::coded(
            rbw::protocol::ErrorCode::TouchIdUnavailable,
            "Touch ID can't unlock the vault now; unlock with the master \
             password first",
        )
    };
    let unlock_lock = state.lock().await.unlock_lock.clone();
    let _unlock_guard = unlock_lock.lock().await;
    if state.lock().await.needs_unlock() {
        #[cfg(target_os = "macos")]
        {
            let db = load_db().await?;
            let (Some(protected_key), Some(protected_private_key)) = (
                db.protected_key.as_deref(),
                db.protected_private_key.as_deref(),
            ) else {
                return Err(rbw::error::coded(
                    rbw::protocol::ErrorCode::NotLoggedIn,
                    "not logged in",
                ));
            };
            if !unlock_with_touch_id(
                &state,
                &db,
                protected_key,
                protected_private_key,
            )
            .await?
            {
                return Err(unavailable());
            }
        }
        #[cfg(not(target_os = "macos"))]
        return Err(unavailable());
    }
    respond_ack(sock).await
}

pub async fn reload_config(
    sock: &mut crate::sock::Sock,
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
) -> anyhow::Result<()> {
    let config = rbw::config::Config::load_async().await?;
    // the next request makes a client with the settings as they are now
    rbw::api::forget_clients();
    let mut state = state.lock().await;
    state.device_approval_revoked.send_replace(());
    state.timeout_duration =
        std::time::Duration::from_secs(config.lock_timeout);
    if !state.needs_unlock() {
        state.set_timeout();
    }
    state.sync_timeout_duration =
        std::time::Duration::from_secs(config.sync_interval);
    if state.sync_timeout_duration > std::time::Duration::ZERO {
        state.set_sync_timeout();
    } else {
        state.sync_timeout.clear();
    }
    state.ssh_confirm = config.confirms_ssh_signatures();
    #[cfg(target_os = "macos")]
    {
        state.touch_id_unlock = config.touch_id_unlock;
        if !config.touch_id_unlock {
            state.biometric_unlock = None;
        }
    }
    drop(state);
    respond_ack(sock).await
}

// The socket stays until the agent exits: then the service, which rbw
// loads, binds the path again. A socket whose file was removed or replaced
// by something other than rbw ssh-agent uninstall, which asks the agent to
// stop, is bound again: ssh finds a listener by its path only.
pub async fn serve_service_socket(
    sock: &mut crate::sock::Sock,
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
) -> anyhow::Result<()> {
    let mut locked = state.lock().await;
    let path = rbw::dirs::service_ssh_agent_socket_file();
    if !locked
        .service_socket
        .as_ref()
        .is_some_and(|socket| socket.is_at(&path))
    {
        // stop listening on a file that no longer has the path
        locked.service_socket = None;
        // one left by an agent that stopped; the service isn't loaded, or
        // rbw wouldn't ask
        if std::fs::symlink_metadata(&path).is_ok_and(|metadata| {
            std::os::unix::fs::FileTypeExt::is_socket(&metadata.file_type())
        }) {
            std::fs::remove_file(&path).with_context(|| {
                format!("failed to remove {}", path.display())
            })?;
        }
        let listener =
            tokio::net::UnixListener::bind(&path).with_context(|| {
                format!("failed to listen on {}", path.display())
            })?;
        let file = crate::state::file_id(&path)
            .with_context(|| format!("failed to read {}", path.display()))?;
        let agent = crate::ssh_agent::SshAgent::new(state.clone());
        let task = tokio::spawn(async move {
            if let Err(e) =
                ssh_agent_lib::agent::listen(listener, agent).await
            {
                log::warn!("the service's SSH socket stopped: {e}");
            }
        });
        locked.service_socket = Some(crate::state::ServiceSocket {
            file,
            task: task.abort_handle(),
        });
    }
    drop(locked);
    respond_ack(sock).await
}

// rbw ssh-agent uninstall: the agent stops listening at the service's path
// and removes the socket it made there. A file that took the path since
// isn't the agent's, and stays.
pub async fn stop_service_socket(
    sock: &mut crate::sock::Sock,
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
) -> anyhow::Result<()> {
    let socket = state.lock().await.service_socket.take();
    if let Some(socket) = socket {
        let path = rbw::dirs::service_ssh_agent_socket_file();
        if socket.is_at(&path) {
            std::fs::remove_file(&path).with_context(|| {
                format!("failed to remove {}", path.display())
            })?;
        }
        // stops the listener
        drop(socket);
    }
    respond_ack(sock).await
}

pub async fn status(
    sock: &mut crate::sock::Sock,
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
) -> anyhow::Result<()> {
    let unlocked = !state.lock().await.needs_unlock();
    #[cfg(target_os = "macos")]
    let touch_id = !unlocked && touch_id_ready(&state).await;
    #[cfg(not(target_os = "macos"))]
    let touch_id = false;
    sock.send(&rbw::protocol::Response::Status { unlocked, touch_id })
        .await
}

pub async fn unlock_success(
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    unlocked: rbw::actions::Unlocked,
    protected_key: &str,
) -> anyhow::Result<()> {
    #[cfg(not(target_os = "macos"))]
    let _ = protected_key;

    #[cfg(target_os = "macos")]
    let biometric_unlock = {
        let enabled = state.lock().await.touch_id_unlock;
        if enabled {
            let keys = unlocked.keys.clone();
            let protected_key = protected_key.to_string();
            match tokio::task::spawn_blocking(move || {
                crate::biometric::Session::new(&keys, &protected_key)
            })
            .await
            {
                Ok(Ok(session)) => Some(std::sync::Arc::new(session)),
                Ok(Err(error)) => {
                    log::warn!(
                        "failed to initialize Touch ID unlock: {error}"
                    );
                    None
                }
                Err(error) => {
                    log::warn!(
                        "failed to join Touch ID initialization task: {error}"
                    );
                    None
                }
            }
        } else {
            None
        }
    };

    let security_version = signed_security_version(&unlocked);
    let mut locked = state.lock().await;
    locked.set_unlocked(unlocked);
    #[cfg(target_os = "macos")]
    {
        locked.biometric_unlock = biometric_unlock;
    }
    drop(locked);
    store_known_macs(&state).await;
    if let Some(security_version) = security_version {
        store_security_version(security_version).await;
    }
    Ok(())
}

// The security version that an unlock verified the signature of: that of
// a V2 account.
pub fn signed_security_version(
    unlocked: &rbw::actions::Unlocked,
) -> Option<u64> {
    (unlocked.keys.kind() == rbw::locked::KeyKind::XAes256Gcm)
        .then_some(unlocked.security_version)
}

// Raises the security version under which the account's keys are refused
// from now on (see Db::security_version). Failing to store it leaves the
// lower one, as before this unlock.
pub async fn store_security_version(security_version: u64) {
    let stored = async {
        let mut db = load_db().await?;
        if db
            .security_version
            .is_none_or(|seen| seen < security_version)
        {
            db.security_version = Some(security_version);
            save_db(&db).await?;
        }
        anyhow::Ok(())
    }
    .await;
    if let Err(e) = stored {
        log::warn!("failed to store the account's security version: {e:#}");
    }
}

// After a sync while the vault was locked, which couldn't vouch for what
// it learned of the vault. The MACs only spare a later agent a sync, so
// failing to store them fails nothing. The state stays locked, so that no
// sync writes the local copy meanwhile.
async fn store_known_macs(
    state: &std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
) {
    let state = state.lock().await;
    let Some(macs) = state.known_macs() else {
        return;
    };
    let stored = async {
        let mut db = load_db().await?;
        if db.known_mac.as_deref() != Some(macs.known.as_str())
            || db.reprompt_mac.as_deref() != Some(macs.reprompt.as_str())
        {
            db.known_mac = Some(macs.known);
            db.reprompt_mac = Some(macs.reprompt);
            save_db(&db).await?;
        }
        anyhow::Ok(())
    }
    .await;
    if let Err(e) = stored {
        log::warn!("failed to store the MAC of the vault: {e:#}");
    }
}

#[cfg(target_os = "macos")]
async fn set_biometric_unlocked(
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    biometric_unlock: &std::sync::Arc<crate::biometric::Session>,
    unlocked: rbw::actions::Unlocked,
) -> bool {
    let mut state = state.lock().await;
    let is_current_session =
        state.biometric_unlock.as_ref().is_some_and(|session| {
            std::sync::Arc::ptr_eq(session, biometric_unlock)
        });
    if !is_current_session {
        return false;
    }
    state.set_unlocked(unlocked);
    true
}

pub async fn lock(
    sock: &mut crate::sock::Sock,
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
) -> anyhow::Result<()> {
    state.lock().await.clear();
    // like bw lock, which ends its sessions
    crate::session::delete();

    respond_ack(sock).await?;

    Ok(())
}

pub async fn check_lock(
    sock: &mut crate::sock::Sock,
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
) -> anyhow::Result<()> {
    if state.lock().await.needs_unlock() {
        return Err(anyhow::anyhow!("agent is locked"));
    }

    respond_ack(sock).await?;

    Ok(())
}

pub async fn sync(
    sock: Option<&mut crate::sock::Sock>,
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
) -> anyhow::Result<()> {
    // a timer, a notification from the server and several programs can
    // ask at once; one sync answers them all
    let sync_flight = state.lock().await.sync_flight.clone();
    // boxed: the request and the answer it parses are large, and every
    // caller's future would carry them
    sync_flight.run(Box::pin(sync_once(state))).await?;

    if let Some(sock) = sock {
        respond_ack(sock).await?;
    }

    Ok(())
}

async fn sync_once(
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
) -> anyhow::Result<()> {
    let db = load_db().await?;

    let access_token = if let Some(access_token) = &db.access_token {
        access_token.clone()
    } else {
        return Err(anyhow::anyhow!("failed to find access token in db"));
    };
    let refresh_token = if let Some(refresh_token) = &db.refresh_token {
        refresh_token.clone()
    } else {
        return Err(anyhow::anyhow!("failed to find refresh token in db"));
    };
    let (tokens, synced) = rbw::actions::sync(&access_token, &refresh_token)
        .await
        .context("failed to sync database from server")?;
    let known = crate::reprompt::Known::new(
        &synced.entries,
        &synced.folders,
        &synced.collections,
    );
    // The state stays locked until the local copy is written, with no
    // request to the server meanwhile, and the agent learns the new vault
    // only once it is: a program that the agent tells a value is stale
    // finds the values the agent knows when it reads the local copy again,
    // and a local copy that fails to be written leaves the agent with the
    // vault it knew.
    let mut locked = state.lock().await;
    // the rbw command line can write the db while the sync is in flight, for
    // example to store tokens it refreshed, so apply the results to what is
    // on disk now rather than to the copy read before the request
    let mut db = load_db().await?;
    #[cfg(target_os = "macos")]
    let protected_key_changed = db
        .protected_key
        .as_deref()
        .is_some_and(|old| old != synced.protected_key);
    if db.user_id.as_deref() != Some(synced.user_id.as_str()) {
        // another account under the same address, such as one deleted and
        // made again
        db.security_version = None;
    } else if db.security_version.is_some() && synced.account_keys.is_none() {
        // the keys of the account before it was V2, which unlocking would
        // refuse; the local copy keeps those it has
        return Err(rbw::error::Error::AccountKeysRolledBack)
            .context("failed to sync database from server");
    }
    let macs = locked.macs_of(&known);
    if let Some(tokens) = tokens {
        tokens.store_in(&mut db);
    }
    db.protected_key = Some(synced.protected_key);
    db.protected_private_key = Some(synced.protected_private_key);
    db.protected_org_keys = synced.protected_org_keys;
    db.account_keys = synced.account_keys;
    db.user_id = Some(synced.user_id);
    db.entries = synced.entries;
    db.folders = synced.folders;
    db.organizations = synced.organizations;
    db.collections = synced.collections;
    // a locked vault can't vouch for the new vault; the old MACs still do
    // if it didn't change, as they are checked against it
    if let Some(macs) = macs {
        db.known_mac = Some(macs.known);
        db.reprompt_mac = Some(macs.reprompt);
    }
    db.last_sync =
        Some(rbw::api::format_rfc3339(std::time::SystemTime::now()));
    save_db(&db).await?;
    locked.set_known(known);
    #[cfg(target_os = "macos")]
    if protected_key_changed {
        // Changing the password wrapper does not necessarily rotate the live
        // vault key. Revoke only the cached alternative unlock route; changing
        // the cross-platform lock state here would be an unrelated behavior
        // change. A later unlock also checks the digest before using a session.
        locked.biometric_unlock = None;
    }
    drop(locked);

    if let Some(access_token) = db.access_token {
        if let Err(e) =
            subscribe_to_notifications(state.clone(), access_token).await
        {
            eprintln!("failed to subscribe to notifications: {e}");
        }
    }

    Ok(())
}

async fn decrypt_cipher(
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    environment: &rbw::protocol::Environment,
    cipherstring: &str,
    entry_key: Option<&str>,
    org_id: Option<&str>,
) -> anyhow::Result<rbw::protocol::Secret> {
    learn_known(&state).await?;
    let mut state = state.lock().await;
    decrypt_in_request(
        &mut state,
        environment,
        cipherstring,
        entry_key,
        org_id,
        &mut DecryptRequest::default(),
    )
    .await
}

// What a request that decrypts several values keeps from one to the next.
#[derive(Default)]
struct DecryptRequest<'a> {
    // If the user cancels or fails a master password reprompt, the remaining
    // reprompt-protected values in the same request fail without asking
    // again.
    reprompt_declined: bool,
    // whether the master password was given in this request for a value
    // that no entry of the vault holds, which it then asks for no more
    unknown_confirmed: bool,
    // Some for a request that decrypts values the agent encrypted lately
    // (see state::Minted), with those it decrypted
    minted: Option<Vec<[u8; 32]>>,
    // whether pinentry asked for the master password, which can take
    // minutes, since the request last checked the lock timeout
    prompted: bool,
    // the individual keys of the entries, by organization and encrypted
    // key, so that an entry's values don't each decrypt it again
    entry_keys: std::collections::HashMap<
        (Option<&'a str>, &'a str),
        rbw::locked::Keys,
    >,
}

// Decrypts one cipherstring as part of a request that may decrypt several,
// with the state locked. A password given to a master password reprompt
// that checks out opens the entry, as rbw item unlock does.
async fn decrypt_in_request<'a>(
    state: &mut crate::state::State,
    environment: &rbw::protocol::Environment,
    cipherstring: &str,
    entry_key: Option<&'a str>,
    org_id: Option<&'a str>,
    request: &mut DecryptRequest<'a>,
) -> anyhow::Result<rbw::protocol::Secret> {
    let cipherstring = rbw::cipherstring::CipherString::new(cipherstring)
        .context("failed to parse encrypted secret")?;

    if state.needs_unlock() {
        return Err(anyhow::anyhow!(
            "failed to find decryption keys in in-memory state"
        ));
    }
    let Some(known) = &state.known else {
        return Err(anyhow::anyhow!(
            "the agent doesn't know yet which entries ask for the master \
             password again; try again"
        ));
    };
    // most vaults have no entry with reprompt, which spares the hash
    let closed = if known.has_reprompt() {
        let fingerprint = cipherstring.fingerprint();
        match known.closing(&fingerprint, state.views.as_ref()) {
            // a value of an entry that rbw is writing
            Some(crate::reprompt::Closed::Unknown)
                if request.minted.is_some()
                    && state.minted.contains(&fingerprint) =>
            {
                request
                    .minted
                    .as_mut()
                    .expect("checked above")
                    .push(fingerprint);
                None
            }
            closed => closed,
        }
    } else {
        None
    };
    if let Some(closed) = closed {
        check_reprompt(state, environment, &closed, request).await?;
    }

    let Some(keys) = state.key(org_id) else {
        return Err(anyhow::anyhow!(
            "failed to find decryption keys in in-memory state"
        ));
    };
    let entry_key = if let Some(entry_key) = entry_key {
        if let std::collections::hash_map::Entry::Vacant(vacant) =
            request.entry_keys.entry((org_id, entry_key))
        {
            let key_cipherstring = rbw::cipherstring::CipherString::new(
                entry_key,
            )
            .context("failed to parse individual item encryption key")?;
            vacant.insert(key_cipherstring.decrypt_key(keys).context(
                "failed to decrypt individual item encryption key",
            )?);
        }
        request.entry_keys.get(&(org_id, entry_key))
    } else {
        None
    };

    let plaintext = String::from_utf8(
        cipherstring
            .decrypt_symmetric(keys, entry_key)
            .context("failed to decrypt encrypted secret")?,
    )
    .map_err(|e| {
        // the bytes are the secret, even if they aren't text
        zeroize::Zeroize::zeroize(&mut e.into_bytes());
        anyhow::anyhow!("failed to parse decrypted secret")
    })?;

    Ok(rbw::protocol::Secret::new(plaintext))
}

// Asks for the master password again before a request reads what
// `closed` keeps closed: unless the entry is open, or, for a value that no
// entry of the vault holds, unless the request asked already. Such a value
// opens no entry: it may be an older copy of one, so it asks each time.
async fn check_reprompt(
    state: &mut crate::state::State,
    environment: &rbw::protocol::Environment,
    closed: &crate::reprompt::Closed,
    request: &mut DecryptRequest<'_>,
) -> anyhow::Result<()> {
    let entry_id = match closed {
        crate::reprompt::Closed::Entry(entry_id) => {
            if state.use_unlocked_entry(entry_id) {
                return Ok(());
            }
            Some(entry_id.as_str())
        }
        crate::reprompt::Closed::Unknown => {
            if request.unknown_confirmed {
                return Ok(());
            }
            None
        }
    };
    if environment.is_noninteractive() {
        return Err(rbw::error::coded(
            rbw::protocol::ErrorCode::RepromptRequired,
            entry_id.map_or_else(
                || {
                    "the value isn't one of the vault as the agent last \
                     synced it, such as an older copy of an entry, so it \
                     asks for the master password again; read the entry \
                     from the local copy of the vault again"
                        .to_string()
                },
                |entry_id| {
                    format!(
                        "the entry {entry_id} asks for the master password \
                         again; open it with rbw item unlock"
                    )
                },
            ),
        ));
    }
    if request.reprompt_declined {
        return Err(anyhow::anyhow!(
            "master password reprompt was declined earlier in this request"
        ));
    }
    // other requests wait for the state until pinentry is answered
    request.prompted = true;
    let account = PasswordCheck::load(state).await?;
    if let Err(e) = confirm_master_password(environment, &account).await {
        request.reprompt_declined = true;
        return Err(e);
    }
    match entry_id {
        Some(entry_id) => state.unlock_entry(entry_id),
        None => request.unknown_confirmed = true,
    }
    Ok(())
}

// Before the agent decrypts anything, it learns the vault, which tells the
// values that need the master password again (see reprompt.rs): from the
// local copy of the vault if it carries the agent's MAC, or else from a
// sync.
async fn learn_known(
    state: &std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
) -> anyhow::Result<()> {
    {
        let mut state = state.lock().await;
        if state.known.is_some() || state.needs_unlock() {
            return Ok(());
        }
        state.trust_known(&load_db().await?);
        if state.known.is_some() {
            return Ok(());
        }
    }
    sync(None, state.clone()).await.context(
        "failed to sync, which tells the agent which entries ask for the \
         master password again",
    )
}

// Checks a master password against the vault this agent has unlocked.
struct PasswordCheck {
    email: String,
    kdf: rbw::api::KdfType,
    iterations: u32,
    memory: Option<u32>,
    parallelism: Option<u32>,
    protected_key: String,
    vault_key: rbw::locked::Keys,
}

impl PasswordCheck {
    async fn load(state: &crate::state::State) -> anyhow::Result<Self> {
        let Some(vault_key) = state.priv_key.clone() else {
            return Err(rbw::error::coded(
                rbw::protocol::ErrorCode::Locked,
                "the vault is locked",
            ));
        };
        let db = load_db().await?;
        let Some(kdf) = db.kdf else {
            return Err(anyhow::anyhow!("failed to find kdf type in db"));
        };
        let Some(iterations) = db.iterations else {
            return Err(anyhow::anyhow!(
                "failed to find number of iterations in db"
            ));
        };
        let Some(protected_key) = db.protected_key else {
            return Err(anyhow::anyhow!(
                "failed to find protected key in db"
            ));
        };
        let email = config_email().await?;
        Ok(Self {
            email,
            kdf,
            iterations,
            memory: db.memory,
            parallelism: db.parallelism,
            protected_key,
            vault_key,
        })
    }

    // The local copy of the vault, where the key derivation's settings and
    // the protected key come from, is a file another program could replace
    // with ones its own password opens. So the password must yield the key
    // of the vault that is unlocked.
    async fn check(
        &self,
        password: &rbw::locked::Password,
    ) -> anyhow::Result<()> {
        let email = self.email.clone();
        let password = password.clone();
        let (kdf, iterations, memory, parallelism) =
            (self.kdf, self.iterations, self.memory, self.parallelism);
        let protected_key = self.protected_key.clone();
        // the key derivation takes a moment, so keep it off the event loop
        let vault_key = tokio::task::spawn_blocking(move || {
            rbw::actions::vault_key(
                &email,
                &password,
                kdf,
                iterations,
                memory,
                parallelism,
                &protected_key,
            )
        })
        .await
        .context("the password check stopped")?;
        let incorrect = || {
            rbw::error::coded(
                rbw::protocol::ErrorCode::IncorrectPassword,
                "incorrect master password",
            )
        };
        match vault_key {
            Ok(vault_key) if same_key(&vault_key, &self.vault_key) => Ok(()),
            Ok(_) | Err(rbw::error::Error::IncorrectPassword { .. }) => {
                Err(incorrect())
            }
            Err(e) => Err(e).context("failed to check the password"),
        }
    }
}

// In constant time, as the other key can be one another program chose.
fn same_key(a: &rbw::locked::Keys, b: &rbw::locked::Keys) -> bool {
    a.same_as(b)
}

// Opens an entry with master password reprompt for a while, once the master
// password checks out: the one given, or else the one pinentry asks for.
// The state isn't locked meanwhile, so that other requests go on.
pub async fn unlock_entry(
    sock: &mut crate::sock::Sock,
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    environment: &rbw::protocol::Environment,
    id: &str,
    password: Option<&str>,
) -> anyhow::Result<()> {
    let account = PasswordCheck::load(&*state.lock().await).await?;
    match password {
        Some(password) => {
            let mut bytes = rbw::locked::Vec::new();
            bytes.extend(password.as_bytes().iter().copied());
            account.check(&rbw::locked::Password::new(bytes)).await?;
        }
        None => confirm_master_password(environment, &account).await?,
    }
    let mut state = state.lock().await;
    // locking meanwhile closes every entry
    if state
        .priv_key
        .as_ref()
        .is_none_or(|key| !same_key(key, &account.vault_key))
    {
        return Err(rbw::error::coded(
            rbw::protocol::ErrorCode::Locked,
            "the vault is locked",
        ));
    }
    state.unlock_entry(id);
    drop(state);
    respond_ack(sock).await
}

// Asks pinentry for the master password, three times at most.
async fn confirm_master_password(
    environment: &rbw::protocol::Environment,
    account: &PasswordCheck,
) -> anyhow::Result<()> {
    let mut err = None;
    for i in 1_u8..=3 {
        let password = rbw::pinentry::getpin(
            &config_pinentry().await?,
            "Master Password",
            "Accessing this entry requires the master password",
            err.as_deref(),
            environment,
            true,
        )
        .await
        .context("failed to read password from pinentry")?;
        match account.check(&password).await {
            Ok(()) => return Ok(()),
            Err(e)
                if i < 3
                    && rbw::error::code(&e)
                        == rbw::protocol::ErrorCode::IncorrectPassword =>
            {
                err = Some(format!("{e} (attempt {}/3)", i + 1));
            }
            Err(e) => return Err(e),
        }
    }
    unreachable!()
}

pub async fn decrypt(
    sock: &mut crate::sock::Sock,
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    environment: &rbw::protocol::Environment,
    cipherstring: &str,
    entry_key: Option<&str>,
    org_id: Option<&str>,
) -> anyhow::Result<()> {
    let plaintext =
        decrypt_cipher(state, environment, cipherstring, entry_key, org_id)
            .await?;
    respond_decrypt(sock, plaintext).await?;

    Ok(())
}

pub async fn decrypt_many(
    sock: &mut crate::sock::Sock,
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    environment: &rbw::protocol::Environment,
    items: &[rbw::protocol::DecryptItem],
) -> anyhow::Result<()> {
    let to_error = |e: &anyhow::Error| rbw::protocol::DecryptError {
        error: format!("{e:#}"),
        code: Some(rbw::error::code(e)),
    };
    // once for the whole request; a failure fails each value
    let learned = learn_known(&state).await.map_err(|e| to_error(&e));
    // the state stays locked for the whole request, as it does while
    // pinentry asks for the master password
    let mut state = state.lock().await;
    let mut request = DecryptRequest::default();
    let mut plaintexts = Vec::with_capacity(items.len());
    for item in items {
        if let Err(error) = &learned {
            plaintexts.push(Err(error.clone()));
            continue;
        }
        // handle_request checked the lock deadline before the request, but
        // a reprompt can keep it running for minutes (or across a sleep), so
        // check again after one, as separate requests would
        if std::mem::take(&mut request.prompted) {
            state.lock_if_expired();
            if state.needs_unlock() {
                request.entry_keys.clear();
            }
        }
        plaintexts.push(
            decrypt_in_request(
                &mut state,
                environment,
                &item.cipherstring,
                item.entry_key.as_deref(),
                item.org_id.as_deref(),
                &mut request,
            )
            .await
            .map_err(|e| to_error(&e)),
        );
    }
    drop(state);
    sock.send(&rbw::protocol::Response::DecryptMany { plaintexts })
        .await?;

    Ok(())
}

pub async fn encrypt(
    sock: &mut crate::sock::Sock,
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    plaintext: &str,
    entry_key: Option<&str>,
    org_id: Option<&str>,
) -> anyhow::Result<()> {
    let mut state = state.lock().await;
    let Some(keys) = state.key(org_id) else {
        return Err(anyhow::anyhow!(
            "failed to find encryption keys in in-memory state"
        ));
    };
    let entry_keys = if let Some(entry_key) = entry_key {
        let key_cipherstring =
            rbw::cipherstring::CipherString::new(entry_key)
                .context("failed to parse individual item encryption key")?;
        Some(
            key_cipherstring.decrypt_key(keys).context(
                "failed to decrypt individual item encryption key",
            )?,
        )
    } else {
        None
    };
    let cipherstring = rbw::cipherstring::CipherString::encrypt_symmetric(
        entry_keys.as_ref().unwrap_or(keys),
        plaintext.as_bytes(),
    )
    .context("failed to encrypt plaintext secret")?;
    // for SealEntry to seal it (see state::Minted)
    state.minted.add(cipherstring.fingerprint());
    drop(state);

    respond_encrypt(sock, cipherstring.to_string()).await?;

    Ok(())
}

#[cfg(feature = "clipboard")]
pub async fn clipboard_store(
    sock: &mut crate::sock::Sock,
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    text: &str,
) -> anyhow::Result<()> {
    let mut state = state.lock().await;
    if let Some(clipboard) = &mut state.clipboard {
        clipboard.set_text(text).map_err(|e| {
            anyhow::anyhow!("couldn't store value to clipboard: {e}")
        })?;
    }

    respond_ack(sock).await?;

    Ok(())
}

#[cfg(not(feature = "clipboard"))]
pub async fn clipboard_store(
    sock: &mut crate::sock::Sock,
    _state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    _text: &str,
) -> anyhow::Result<()> {
    sock.send(&rbw::protocol::Response::Error {
        error: "clipboard not supported".to_string(),
        code: Some(rbw::protocol::ErrorCode::Unsupported),
    })
    .await?;

    Ok(())
}

pub async fn version(sock: &mut crate::sock::Sock) -> anyhow::Result<()> {
    sock.send(&rbw::protocol::Response::Version {
        version: rbw::protocol::VERSION,
    })
    .await?;

    Ok(())
}

// Views of the sealed items of V2 accounts (see views.rs). An entry that
// isn't sealed comes back as it was.
pub async fn open_entries(
    sock: &mut crate::sock::Sock,
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    entries: &[rbw::db::Entry],
) -> anyhow::Result<()> {
    let to_error = |e: &anyhow::Error| rbw::protocol::DecryptError {
        error: format!("{e:#}"),
        code: Some(rbw::error::code(e)),
    };
    // a view notes the values that reprompt keeps closed, so the agent has
    // to know which items have it first
    learn_known(&state).await?;
    let mut state = state.lock().await;
    if state.needs_unlock() {
        return Err(anyhow::anyhow!(
            "failed to find decryption keys in in-memory state"
        ));
    }
    // an item that doesn't open fails alone
    let opened = entries
        .iter()
        .map(|entry| open_entry(&mut state, entry).map_err(|e| to_error(&e)))
        .collect();
    drop(state);
    sock.send(&rbw::protocol::Response::Entries { entries: opened })
        .await?;

    Ok(())
}

fn open_entry(
    state: &mut crate::state::State,
    entry: &rbw::db::Entry,
) -> anyhow::Result<rbw::db::Entry> {
    let Some(blob) = &entry.blob else {
        return Ok(entry.clone());
    };
    let sealed = rbw::blob::Sealed::parse(blob)?;
    let Some(key) = state.key(entry.org_id.as_deref()).cloned() else {
        return Err(anyhow::anyhow!(
            "failed to find decryption keys in in-memory state"
        ));
    };
    let item_key = entry
        .key
        .as_deref()
        .map(|item_key| {
            rbw::cipherstring::CipherString::new(item_key)?.decrypt_key(&key)
        })
        .transpose()
        .context("failed to decrypt individual item encryption key")?;
    let plain = rbw::db::PlainEntry(
        sealed
            .open(item_key.as_ref().unwrap_or(&key))
            .with_context(|| {
                format!("failed to open the entry {}", entry.id)
            })?
            .to_entry(entry)?,
    );
    let Some(views) = state.views.as_mut() else {
        return Err(anyhow::anyhow!(
            "failed to find decryption keys in in-memory state"
        ));
    };
    let mut view = views.view(&plain, &sealed, &key)?;
    view.blob = Some(blob.clone());
    Ok(view)
}

// The sealed item to write for an entry whose values the agent can
// decrypt, if it is to be written sealed (see Action::SealEntry).
pub async fn seal_entry(
    sock: &mut crate::sock::Sock,
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    environment: &rbw::protocol::Environment,
    entry: &rbw::db::Entry,
) -> anyhow::Result<()> {
    let sealed = seal(state, environment, entry).await?;
    sock.send(&rbw::protocol::Response::Sealed { sealed })
        .await?;

    Ok(())
}

async fn seal(
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    environment: &rbw::protocol::Environment,
    entry: &rbw::db::Entry,
) -> anyhow::Result<Option<rbw::api::SealedCipher>> {
    learn_known(&state).await?;
    // what the item is now, by the agent's own copy rather than by what
    // the caller says: whether it is sealed, its key and its organization
    let db = load_db().await?;
    let base = if entry.id.is_empty() {
        None
    } else {
        Some(
            db.entries
                .iter()
                .find(|base| base.id == entry.id)
                .cloned()
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "the entry {} isn't in the local copy of the vault; \
                         run rbw sync and try again",
                        entry.id
                    )
                })?,
        )
    };
    let org_id = base
        .as_ref()
        .map_or_else(|| entry.org_id.clone(), |base| base.org_id.clone());
    if entry.org_id != org_id {
        return Err(anyhow::anyhow!(
            "the entry {} is in another organization than the local copy \
             of the vault says; run rbw sync and try again",
            entry.id
        ));
    }
    {
        let state = state.lock().await;
        if state.needs_unlock() {
            return Err(anyhow::anyhow!(
                "failed to find encryption keys in in-memory state"
            ));
        }
        // a sealed item stays sealed. Bitwarden's clients seal the
        // account's own items once its security state asks for it, but
        // not yet those of organizations.
        let sealed = match &base {
            Some(base) if base.blob.is_some() => true,
            _ => {
                org_id.is_none()
                    && state.security_version >= rbw::blob::SECURITY_VERSION
            }
        };
        if !sealed {
            return Ok(None);
        }
    }
    // the server's copy of an item that isn't sealed holds what its entry
    // doesn't (see Content::adopt_legacy), and that of an item without a
    // key of its own tells whether it has attachments
    let server = match &base {
        Some(base) if base.blob.is_none() || base.key.is_none() => {
            Some(server_cipher(&db, &base.id).await?)
        }
        _ => None,
    };

    let mut state = state.lock().await;
    let Some(key) = state.key(org_id.as_deref()).cloned() else {
        return Err(anyhow::anyhow!(
            "failed to find encryption keys in in-memory state"
        ));
    };
    // the values of the entry being written were encrypted just before
    let mut request = DecryptRequest {
        minted: Some(vec![]),
        ..DecryptRequest::default()
    };
    // a sealed item carries over what the entry doesn't show, so writing
    // one that reprompt keeps closed opens it, and so does writing one the
    // agent can't place, such as an older copy. The same goes for a value
    // of the local copy, which is decrypted below to be sealed again when
    // the copy isn't sealed: the copy is a file another program could have
    // put another entry's values in, or older ones, so each is checked as
    // Decrypt checks it.
    let closed = match (&base, &state.known) {
        (Some(base), Some(known)) => known.closing_entry(base)?,
        _ => vec![],
    };
    for closed in closed {
        check_reprompt(&mut state, environment, &closed, &mut request)
            .await?;
    }
    // the caller's values, decrypted as Decrypt would, and those the agent
    // encrypted lately
    let mut values = vec![];
    entry.map_values(|path, value| {
        values.push((path.to_string(), value.to_string()));
        Ok::<_, std::convert::Infallible>(String::new())
    })?;
    let mut plaintexts = std::collections::HashMap::new();
    for (path, value) in &values {
        let plaintext = decrypt_in_request(
            &mut state,
            environment,
            value,
            entry.key.as_deref(),
            entry.org_id.as_deref(),
            &mut request,
        )
        .await?;
        plaintexts.insert(path.as_str(), plaintext);
    }
    // sealed once: a value the agent encrypted lately isn't sealed again
    // without the master password
    for fingerprint in request.minted.take().unwrap_or_default() {
        state.minted.remove(&fingerprint);
    }
    let plain = rbw::db::PlainEntry(entry.map_values(|path, _| {
        plaintexts
            .get(path)
            .map(|plaintext| plaintext.to_string())
            .ok_or_else(|| anyhow::anyhow!("failed to find the value {path}"))
    })?);
    drop(plaintexts);

    let now = rbw::api::format_rfc3339(std::time::SystemTime::now());
    let old_item_key = base
        .as_ref()
        .and_then(|base| base.key.as_deref())
        .map(|item_key| {
            rbw::cipherstring::CipherString::new(item_key)?.decrypt_key(&key)
        })
        .transpose()
        .context("failed to decrypt individual item encryption key")?;
    let content = match &base {
        None => rbw::blob::Content::new(&plain),
        Some(base) => {
            if let Some(blob) = &base.blob {
                let mut content = rbw::blob::Sealed::parse(blob)?
                    .open(old_item_key.as_ref().unwrap_or(&key))?;
                content.update(&plain, Some(&now))?;
                content
            } else {
                let server = server.as_ref().expect("fetched above");
                if server_is_sealed(server) {
                    return Err(anyhow::anyhow!(
                        "the entry {} changed on the server; run rbw sync \
                         and try again",
                        base.id
                    ));
                }
                let item_key = old_item_key.as_ref();
                let decrypt = |value: &str| -> rbw::error::Result<String> {
                    let plaintext =
                        rbw::cipherstring::CipherString::new(value)?
                            .decrypt_symmetric(&key, item_key)?;
                    String::from_utf8(plaintext).map_err(|e| {
                        zeroize::Zeroize::zeroize(&mut e.into_bytes());
                        rbw::error::Error::InvalidBlob {
                            reason: "a value isn't text".to_string(),
                        }
                    })
                };
                let base_plain = rbw::db::PlainEntry(
                    base.map_values(|_, value| decrypt(value))?,
                );
                let mut content = rbw::blob::Content::new(&base_plain);
                if !content
                    .adopt_legacy(server, &mut |value| decrypt(value))?
                {
                    // written as it was, so as not to lose what rbw-ng
                    // doesn't know
                    return Ok(None);
                }
                content.update(&plain, Some(&now))?;
                content
            }
        }
    };

    // the item's key, or a new one for a new item, or for one without a
    // key whose attachments don't need the old one
    let (item_key, wrapped_item_key) = match (&base, old_item_key) {
        (Some(base), Some(item_key)) => (Some(item_key), base.key.clone()),
        (Some(_), None) if server.as_ref().is_some_and(has_attachments) => {
            (None, None)
        }
        _ => {
            let item_key =
                rbw::locked::Keys::generate(rbw::locked::KeyKind::AesCbcHmac);
            let wrapped = rbw::cipherstring::CipherString::encrypt_key(
                &key, &item_key,
            )?
            .to_string();
            (Some(item_key), Some(wrapped))
        }
    };
    let data =
        rbw::blob::Sealed::seal(&content, item_key.as_ref().unwrap_or(&key))?;
    // the server checks which key of the account the item is for, once the
    // account has a key id
    let key_id = (org_id.is_none()
        && key.kind() != rbw::locked::KeyKind::AesCbcHmac)
        .then(|| {
            key.key_id().iter().fold(String::new(), |mut hex, byte| {
                use std::fmt::Write as _;
                write!(hex, "{byte:02x}").expect("a String takes text");
                hex
            })
        });
    Ok(Some(rbw::api::SealedCipher {
        data,
        key: wrapped_item_key,
        key_id,
    }))
}

async fn server_cipher(
    db: &rbw::db::Db,
    id: &str,
) -> anyhow::Result<serde_json::Value> {
    let (Some(access_token), Some(refresh_token)) =
        (&db.access_token, &db.refresh_token)
    else {
        return Err(anyhow::anyhow!("failed to find access token in db"));
    };
    let (tokens, cipher) =
        rbw::actions::cipher(access_token, refresh_token, id)
            .await
            .context("failed to fetch the entry from the server")?;
    if let Some(tokens) = tokens {
        // the rbw command line may have written the db meanwhile
        let mut db = load_db().await?;
        tokens.store_in(&mut db);
        save_db(&db).await?;
    }
    Ok(cipher)
}

fn json_field<'a>(
    cipher: &'a serde_json::Value,
    key: &str,
) -> Option<&'a serde_json::Value> {
    cipher
        .as_object()?
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(key))
        .map(|(_, value)| value)
}

fn server_is_sealed(cipher: &serde_json::Value) -> bool {
    json_field(cipher, "data")
        .and_then(serde_json::Value::as_str)
        .is_some_and(rbw::blob::is_blob)
}

fn has_attachments(cipher: &serde_json::Value) -> bool {
    json_field(cipher, "attachments")
        .and_then(serde_json::Value::as_array)
        .is_some_and(|attachments| !attachments.is_empty())
}

async fn respond_ack(sock: &mut crate::sock::Sock) -> anyhow::Result<()> {
    sock.send(&rbw::protocol::Response::Ack).await?;

    Ok(())
}

async fn respond_decrypt(
    sock: &mut crate::sock::Sock,
    plaintext: rbw::protocol::Secret,
) -> anyhow::Result<()> {
    sock.send(&rbw::protocol::Response::Decrypt { plaintext })
        .await?;

    Ok(())
}

async fn respond_encrypt(
    sock: &mut crate::sock::Sock,
    cipherstring: String,
) -> anyhow::Result<()> {
    sock.send(&rbw::protocol::Response::Encrypt { cipherstring })
        .await?;

    Ok(())
}

pub async fn config_email() -> anyhow::Result<String> {
    let config = rbw::config::Config::load_async().await?;
    config.email.map_or_else(
        || Err(anyhow::anyhow!("failed to find email address in config")),
        Ok,
    )
}

pub async fn load_db() -> anyhow::Result<rbw::db::Db> {
    let config = rbw::config::Config::load_async().await?;
    if let Some(email) = &config.email {
        rbw::db::Db::load_async(&config.server_name(), email)
            .await
            .map_err(anyhow::Error::new)
    } else {
        Err(anyhow::anyhow!("failed to find email address in config"))
    }
}

// What the db says of the login, without its entries (see DbMeta).
#[cfg(target_os = "macos")]
async fn load_db_meta() -> anyhow::Result<rbw::db::DbMeta> {
    let config = rbw::config::Config::load_async().await?;
    let email = config.email.as_ref().ok_or_else(|| {
        anyhow::anyhow!("failed to find email address in config")
    })?;
    rbw::db::Db::load_meta_async(&config.server_name(), email)
        .await
        .map_err(anyhow::Error::new)
}

async fn save_db(db: &rbw::db::Db) -> anyhow::Result<()> {
    let config = rbw::config::Config::load_async().await?;
    if let Some(email) = &config.email {
        db.save_async(&config.server_name(), email)
            .await
            .map_err(anyhow::Error::new)
    } else {
        Err(anyhow::anyhow!("failed to find email address in config"))
    }
}

async fn config_base_url() -> anyhow::Result<String> {
    let config = rbw::config::Config::load_async().await?;
    Ok(config.base_url())
}

pub async fn config_pinentry() -> anyhow::Result<rbw::pinentry::Pinentry> {
    let config = rbw::config::Config::load_async().await?;
    Ok(rbw::pinentry::Pinentry {
        program: config.pinentry,
        timeout: config.pinentry_timeout,
    })
}

// With the access token that the sync just used, rather than reading the
// db again.
pub async fn subscribe_to_notifications(
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    access_token: String,
) -> anyhow::Result<()> {
    if state.lock().await.notifications_handler.is_connected() {
        return Ok(());
    }

    let config = rbw::config::Config::load_async()
        .await
        .context("Config is missing")?;

    let websocket_url = crate::notifications::websocket_url(
        &config.notifications_url(),
        &access_token,
    );

    let extra_headers = config.extra_headers()?;

    let mut state = state.lock().await;
    state
        .notifications_handler
        .connect(websocket_url, extra_headers)
        .await
        .map_err(|err| {
            anyhow::anyhow!(crate::notifications::redact(
                &err.to_string(),
                &access_token
            ))
        })
}

// The SSH keys of the local copy, with views of the sealed ones in their
// place, as rbw reads them (see open_entries). Other entries stay sealed.
async fn load_ssh_key_entries(
    state: &std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
) -> anyhow::Result<Vec<rbw::db::Entry>> {
    let db = load_db().await?;
    let ssh_keys: Vec<_> = db
        .entries
        .into_iter()
        .filter(|entry| {
            matches!(entry.data, rbw::db::EntryData::SshKey { .. })
        })
        .collect();
    if ssh_keys.iter().all(|entry| entry.blob.is_none()) {
        return Ok(ssh_keys);
    }
    learn_known(state).await?;
    let mut state = state.lock().await;
    let mut entries = Vec::with_capacity(ssh_keys.len());
    for entry in ssh_keys {
        if entry.blob.is_none() {
            entries.push(entry);
            continue;
        }
        match open_entry(&mut state, &entry) {
            Ok(view) => entries.push(view),
            Err(e) => log::warn!(
                "skipping entry {} that can't be opened: {e:#}",
                entry.id
            ),
        }
    }
    Ok(entries)
}

pub async fn get_ssh_public_keys(
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
) -> anyhow::Result<Vec<ssh_agent_lib::proto::Identity>> {
    let environment = {
        let mut state = state.lock().await;
        state.lock_if_expired();
        state.set_timeout();
        state.last_environment().clone()
    };
    unlock_state(state.clone(), &environment).await?;

    let entries = load_ssh_key_entries(&state).await?;
    let mut identities = Vec::new();

    for entry in entries {
        let rbw::db::EntryData::SshKey {
            public_key: Some(encrypted),
            ..
        } = &entry.data
        else {
            continue;
        };
        // archived entries stay out of use, as in the official clients
        if entry.archived {
            continue;
        }
        // one broken entry should not hide every other key
        let plaintext = match decrypt_cipher(
            state.clone(),
            &environment,
            encrypted,
            entry.key.as_deref(),
            entry.org_id.as_deref(),
        )
        .await
        {
            Ok(plaintext) => plaintext,
            Err(e) => {
                log::warn!(
                    "skipping entry {} whose SSH public key can't be \
                     decrypted: {e:#}",
                    entry.id
                );
                continue;
            }
        };
        let public_key =
            match ssh_agent_lib::ssh_key::PublicKey::from_openssh(&plaintext)
            {
                Ok(public_key) => public_key,
                Err(e) => {
                    log::warn!(
                        "skipping entry {} with an unreadable SSH public \
                         key: {e}",
                        entry.id
                    );
                    continue;
                }
            };
        // keys generated by Bitwarden carry no comment, so name them after
        // their entry to tell them apart in `ssh-add -l`
        let comment = if public_key.comment().is_empty() {
            decrypt_cipher(
                state.clone(),
                &environment,
                &entry.name,
                entry.key.as_deref(),
                entry.org_id.as_deref(),
            )
            .await
            .map(|name| name.to_string())
            .unwrap_or_default()
        } else {
            public_key.comment().to_string()
        };
        identities.push(ssh_agent_lib::proto::Identity {
            pubkey: public_key.key_data().clone(),
            comment,
        });
    }

    Ok(identities)
}

pub async fn find_ssh_private_key(
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    request_public_key: ssh_agent_lib::ssh_key::PublicKey,
) -> anyhow::Result<(String, ssh_agent_lib::ssh_key::PrivateKey)> {
    let environment = {
        let mut state = state.lock().await;
        state.lock_if_expired();
        state.set_timeout();
        state.last_environment().clone()
    };
    unlock_state(state.clone(), &environment).await?;

    let request_bytes = request_public_key.to_bytes();

    let entries = load_ssh_key_entries(&state).await?;

    for entry in entries {
        if let rbw::db::EntryData::SshKey {
            private_key,
            public_key,
            ..
        } = &entry.data
        {
            let Some(public_key_enc) = public_key else {
                continue;
            };
            if entry.archived {
                continue;
            }
            // one broken entry, for example of an organization whose key is
            // missing, should not stop the search for the requested key
            let public_key_plaintext = match decrypt_cipher(
                state.clone(),
                &environment,
                public_key_enc,
                entry.key.as_deref(),
                entry.org_id.as_deref(),
            )
            .await
            {
                Ok(plaintext) => plaintext,
                Err(e) => {
                    log::warn!(
                        "skipping entry {} whose SSH public key can't be \
                         decrypted: {e:#}",
                        entry.id
                    );
                    continue;
                }
            };
            // a malformed entry cannot be the requested key, and should not
            // stop the search for it
            let Ok(public_key) =
                ssh_agent_lib::ssh_key::PublicKey::from_openssh(
                    &public_key_plaintext,
                )
            else {
                continue;
            };

            if public_key.to_bytes() == request_bytes {
                let private_key_enc =
                    private_key.as_ref().ok_or_else(|| {
                        anyhow::anyhow!("Matching entry has no private key")
                    })?;

                let private_key_plaintext = decrypt_cipher(
                    state.clone(),
                    &environment,
                    private_key_enc,
                    entry.key.as_deref(),
                    entry.org_id.as_deref(),
                )
                .await?;

                let private_key =
                    ssh_agent_lib::ssh_key::PrivateKey::from_openssh(
                        private_key_plaintext.as_str(),
                    )
                    .map_err(anyhow::Error::new)?;
                let name = decrypt_cipher(
                    state.clone(),
                    &environment,
                    &entry.name,
                    entry.key.as_deref(),
                    entry.org_id.as_deref(),
                )
                .await?;
                return Ok((name.to_string(), private_key));
            }
        }
    }

    Err(anyhow::anyhow!("No matching private key found"))
}
