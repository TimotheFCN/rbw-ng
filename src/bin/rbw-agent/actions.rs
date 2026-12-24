use anyhow::Context as _;

pub mod yolo;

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
            let client_id = rbw::pinentry::getpin_until(
                &config_pinentry().await?,
                "API key client__id",
                &format!("Log in to {host}"),
                err.as_deref(),
                environment,
                false,
                sock.closed(),
            )
            .await
            .context("failed to read client_id from pinentry")?;
            let client_secret = rbw::pinentry::getpin_until(
                &config_pinentry().await?,
                "API key client__secret",
                &format!("Log in to {host}"),
                err.as_deref(),
                environment,
                false,
                sock.closed(),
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
            let password = rbw::pinentry::getpin_until(
                &config_pinentry().await?,
                "Master Password",
                &format!("Log in to {host}"),
                err.as_deref(),
                environment,
                true,
                sock.closed(),
            )
            .await
            .context("failed to read password from pinentry")?;
            match server_login(sock, &email, password.clone(), None).await {
                Ok(login) => {
                    login_success(state.clone(), login, password, email)
                        .await?;
                    break 'attempts;
                }
                Err(rbw::error::Error::NewDeviceVerificationRequired) => {
                    let login = login_with_code(
                        sock,
                        environment,
                        &email,
                        password.clone(),
                        CodePrompt::NewDevice,
                    )
                    .await?;
                    login_success(state.clone(), login, password, email)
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
                            rbw::actions::send_two_factor_email(
                                &email,
                                &password,
                                sso_email_2fa_session_token.as_deref(),
                            )
                            .await?;
                        }
                        let login = if provider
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
                                Ok(login) => login,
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
                                sock,
                                environment,
                                &email,
                                password.clone(),
                                CodePrompt::TwoFactor(provider),
                            )
                            .await?
                        };
                        login_success(state.clone(), login, password, email)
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
    } else {
        finish_login(&db, state).await?;
    }

    respond_ack(sock).await?;

    Ok(())
}

// A login saves its tokens before it syncs. If that sync failed, the db has
// a login but no private key, which only a sync brings and unlocking needs:
// sync now, or logging in again would never get further.
pub async fn finish_login(
    db: &rbw::db::Db,
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
) -> anyhow::Result<()> {
    if db.protected_private_key.is_none() {
        sync(None, state).await?;
    }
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
    sock: &mut crate::sock::Sock,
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
        let input = rbw::pinentry::getpin_until(
            &pinentry,
            header,
            &description,
            err.as_deref(),
            environment,
            grab,
            sock.closed(),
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
                match server_login(
                    sock,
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

// Logs in as rbw::actions::login does, for the client at `sock`. An SSO
// login tells it the address of the SSO page, as a line for the person at
// the terminal, and stops waiting for the browser once the client hangs up,
// which closes the port the browser was to come back to.
pub async fn server_login(
    sock: &mut crate::sock::Sock,
    email: &str,
    password: rbw::locked::Password,
    code: Option<rbw::api::LoginCode<'_>>,
) -> rbw::error::Result<rbw::actions::LoginTokens> {
    // even with RBW_NONINTERACTIVE: a program that logs in to an SSO
    // account leaves the login to the browser on the same desktop
    let (notices, shown) = tokio::sync::mpsc::unbounded_channel();
    let sso = rbw::api::Sso::new(notices);
    for_client(
        sock,
        shown,
        rbw::actions::login(email, password, code, &sso),
    )
    .await
}

// Runs `work` while its client stays connected, passing on to the client
// the lines that `work` has for the person at the terminal.
async fn for_client<T>(
    sock: &mut crate::sock::Sock,
    mut shown: tokio::sync::mpsc::UnboundedReceiver<String>,
    work: impl std::future::Future<Output = rbw::error::Result<T>>,
) -> rbw::error::Result<T> {
    tokio::pin!(work);
    loop {
        tokio::select! {
            result = &mut work => return result,
            Some(message) = shown.recv() => {
                if sock
                    .send(&rbw::protocol::Response::Progress { message })
                    .await
                    .is_err()
                {
                    return Err(rbw::error::Error::ClientHungUp);
                }
            }
            () = sock.closed() => {
                return Err(rbw::error::Error::ClientHungUp);
            }
        }
    }
}

pub async fn login_success(
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    login: rbw::actions::LoginTokens,
    password: rbw::locked::Password,
    email: String,
) -> anyhow::Result<()> {
    let rbw::actions::LoginTokens {
        access_token,
        refresh_token,
        kdf,
        iterations,
        memory,
        parallelism,
        protected_key,
    } = login;
    // what a db that is there says besides the login, such as the security
    // version, stays
    let held = hold_db().await?;
    let mut db = held
        .load_async()
        .await
        .unwrap_or_else(|_| rbw::db::Db::new());
    db.access_token = Some(access_token);
    db.refresh_token = Some(refresh_token);
    db.kdf = Some(kdf);
    db.iterations = Some(iterations);
    db.memory = memory;
    db.parallelism = parallelism;
    db.protected_key = Some(protected_key.clone());
    held.save_async(&db).await?;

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

// `client` is the client that asked, if any, whose hang-up ends the prompt.
pub async fn unlock_state(
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    environment: &rbw::protocol::Environment,
    client: Option<&crate::sock::Sock>,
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
            let password = rbw::pinentry::getpin_until(
                &config_pinentry().await?,
                "Master Password",
                &format!(
                    "Unlock the local database for '{}'",
                    rbw::dirs::profile()
                ),
                err.as_deref(),
                environment,
                true,
                crate::sock::hung_up(client),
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
    unlock_state(state, environment, Some(sock)).await?;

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
                if set_biometric_unlocked(
                    state.clone(),
                    &biometric_unlock,
                    unlocked,
                )
                .await
                {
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
    // these settings leave a device approval as it is, unless the file
    // also changed the account it is for
    state.device_approval.config_changed(&config);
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
    let new_ssh_confirm = config.confirms_ssh_signatures();
    let new_ssh_confirm_ttl =
        std::time::Duration::from_secs(config.ssh_confirm_ttl);
    if (state.ssh_confirm && !new_ssh_confirm)
        || state.ssh_confirm_ttl != new_ssh_confirm_ttl
    {
        // asking again from now on, or under a different ttl, says nothing
        // about approvals given before
        if !state.ssh_approvals.is_empty() {
            log::info!(
                "dropped the approvals to sign with ssh keys: ssh_confirm \
                 settings changed"
            );
        }
        state.ssh_approvals.clear();
    }
    state.ssh_confirm = new_ssh_confirm;
    state.ssh_confirm_ttl = new_ssh_confirm_ttl;
    // SSH requests stop waiting for a device approval once it is off
    if state.ssh_unlock_with_device && !config.ssh_unlock_with_device {
        state.device_approval.ssh_unlock_turned_off();
    }
    state.ssh_unlock_with_device = config.ssh_unlock_with_device;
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
            if let Err(e) = agent.serve(listener).await {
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

    #[cfg(target_os = "macos")]
    {
        state.lock().await.biometric_unlock = biometric_unlock;
    }
    finish_unlock(state.lock().await, unlocked).await;
    Ok(())
}

// What every way of unlocking ends with, once the keys check out. It takes
// the locked state, so that no sync writes the local copy meanwhile, and
// keeps it, so that nothing comes after under the same lock.
//
// The local copy is written first, and nothing waits once the state is
// unlocked: a device approval stops the work that unlocks for it as soon as
// the state is (see device_approval::run), and whatever came after that
// would never run. Neither thing written is needed to unlock, so failing
// to write them fails nothing: the security version stays the lower one,
// as before this unlock, and a later agent syncs before it decrypts. So
// they aren't worth a long wait for the local copy either, as the state stays
// locked meanwhile.
pub async fn finish_unlock(
    mut state: tokio::sync::MutexGuard<'_, crate::state::State>,
    unlocked: rbw::actions::Unlocked,
) {
    let stored = async {
        let file = db_file().await?;
        let held = tokio::task::spawn_blocking(move || {
            rbw::db_file::Held::wait_at_most(
                &file,
                std::time::Duration::from_secs(1),
            )
        })
        .await?
        .context("another rbw process is changing the local copy")?;
        let mut db = held.load_async().await?;
        if note_unlock(&mut db, state.known.as_ref(), &unlocked) {
            held.save_async(&db).await?;
        }
        anyhow::Ok(())
    }
    .await;
    if let Err(e) = stored {
        log::warn!(
            "failed to store the account's security version and the MAC \
             of the vault: {e:#}"
        );
    }
    state.set_unlocked(unlocked);
}

// What an unlock leaves in the local copy of the vault, and whether that
// changed it.
fn note_unlock(
    db: &mut rbw::db::Db,
    known: Option<&crate::reprompt::Known>,
    unlocked: &rbw::actions::Unlocked,
) -> bool {
    // The security version of a V2 account, whose signature the unlock
    // verified: the account's keys are refused under it from now on (see
    // Db::security_version).
    let mut changed = unlocked.keys.kind()
        == rbw::locked::KeyKind::XAes256Gcm
        && raise_security_version(db, unlocked.security_version);
    // After a sync while the vault was locked, which couldn't vouch for
    // what it learned of the vault. The MACs spare a later agent a sync.
    if let Some(known) = known {
        let macs = crate::reprompt::macs(&unlocked.keys, known);
        if db.known_mac.as_deref() != Some(macs.known.as_str())
            || db.reprompt_mac.as_deref() != Some(macs.reprompt.as_str())
            || (macs.item_keys.is_some()
                && db.item_keys_mac != macs.item_keys)
            || (macs.ssh_entries.is_some()
                && db.ssh_entries_mac != macs.ssh_entries)
        {
            db.known_mac = Some(macs.known);
            db.reprompt_mac = Some(macs.reprompt);
            // Don't turn a failed verification into a missing legacy MAC.
            if macs.item_keys.is_some() {
                db.item_keys_mac = macs.item_keys;
            }
            if macs.ssh_entries.is_some() {
                db.ssh_entries_mac = macs.ssh_entries;
            }
            changed = true;
        }
    }
    changed
}

// Whether the security version under which the account's keys are refused
// went up.
fn raise_security_version(
    db: &mut rbw::db::Db,
    security_version: u64,
) -> bool {
    let raised = db
        .security_version
        .is_none_or(|seen| seen < security_version);
    if raised {
        db.security_version = Some(security_version);
    }
    raised
}

#[cfg(target_os = "macos")]
async fn set_biometric_unlocked(
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    biometric_unlock: &std::sync::Arc<crate::biometric::Session>,
    unlocked: rbw::actions::Unlocked,
) -> bool {
    let state = state.lock().await;
    let is_current_session =
        state.biometric_unlock.as_ref().is_some_and(|session| {
            std::sync::Arc::ptr_eq(session, biometric_unlock)
        });
    if !is_current_session {
        return false;
    }
    finish_unlock(state, unlocked).await;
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
    sync_flight
        .run(Box::pin(sync_and_keep_error(state.clone())))
        .await?;

    if let Some(sock) = sock {
        respond_ack(sock).await?;
    }

    Ok(())
}

// Syncs once for all the notifications and timers that ask while a sync
// runs: a server that sends many would otherwise leave a task waiting for
// each.
pub async fn sync_in_background(
    state: &std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
) {
    let sync_flight = state.lock().await.sync_flight.clone();
    if !sync_flight.queue() {
        return;
    }
    let state = state.clone();
    tokio::spawn(async move {
        // this could fail if we aren't logged in, but we don't care about
        // that
        if let Err(e) = sync_flight
            .run_queued(Box::pin(sync_and_keep_error(state)))
            .await
        {
            eprintln!("failed to sync: {e:#}");
        }
    });
}

async fn sync_and_keep_error(
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
) -> anyhow::Result<()> {
    let res = sync_once(&state).await;
    if let Err(e) = &res {
        // Revoke even if recording the error fails. Release the state
        // before waiting for the file lock in keep_sync_error.
        if rbw::error::code(e) == rbw::protocol::ErrorCode::NotLoggedIn {
            state.lock().await.yolo.off();
        }
        if let Err(e) = keep_sync_error(e).await {
            log::warn!("failed to keep why the sync failed: {e:#}");
        }
    }
    res
}

async fn sync_once(
    state: &tokio::sync::Mutex<crate::state::State>,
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
    let synced = rbw::actions::sync(&access_token, &refresh_token)
        .await
        .context("failed to sync database from server")?;
    let known = crate::reprompt::Known::new(
        &synced.entries,
        &synced.folders,
        &synced.collections,
        &synced.left_out_keys,
    );
    // The state stays locked until the local copy is written, with no
    // request to the server meanwhile, and the agent learns the new vault
    // only once it is: a program that the agent tells a value is stale
    // finds the values the agent knows when it reads the local copy again,
    // and a local copy that fails to be written leaves the agent with the
    // vault it knew.
    let (mut locked, held) = lock_with_db(state, db_file().await?).await?;
    // the rbw command line can write the db while the sync is in flight, for
    // example to store tokens it refreshed, so apply the results to what is
    // on disk now rather than to the copy read before the request
    let mut db = held.load_async().await?;
    let learned = learn_sync(&locked, &mut db, synced, &known)
        .context("failed to sync database from server")?;
    held.save_async(&db).await?;
    locked.set_known(known);
    learned.apply(&mut locked);
    drop(locked);

    if let Some(access_token) = db.access_token {
        // the token that the sync just used
        state
            .lock()
            .await
            .notifications_handler
            .subscribe(access_token);
    }

    Ok(())
}

// Keeps why a sync failed in the local copy of the vault, where rbw status
// reads it without asking the agent, and where it outlives the agent and
// the unlock; the next sync that succeeds clears it (see learn_sync).
async fn keep_sync_error(error: &anyhow::Error) -> anyhow::Result<()> {
    let held = hold_db().await?;
    // without a local copy, there is no sync to tell of
    let Ok(mut db) = held.load_async().await else {
        return Ok(());
    };
    if note_sync_error(&mut db, error, std::time::SystemTime::now()) {
        held.save_async(&db).await?;
    }
    Ok(())
}

// Puts why a sync failed in the local copy of the vault, `db`, which the
// caller then writes if this returns true. The message leaves out the
// login's tokens. A profile that isn't logged in has no sync to tell of,
// but for the sync that found that the server no longer accepts its login:
// that sync forgot the tokens, and the error says why the profile is now
// logged out.
fn note_sync_error(
    db: &mut rbw::db::Db,
    error: &anyhow::Error,
    at: std::time::SystemTime,
) -> bool {
    if db.needs_login()
        && rbw::error::code(error) != rbw::protocol::ErrorCode::NotLoggedIn
    {
        return false;
    }
    let secrets: Vec<&str> =
        [db.access_token.as_deref(), db.refresh_token.as_deref()]
            .into_iter()
            .flatten()
            .collect();
    let sync_error = rbw::db::SyncError::new(error, &secrets, at);
    db.sync_error = Some(sync_error);
    true
}

// What a sync leaves the unlocked agent to do once the local copy of the
// vault is written.
#[must_use]
struct Learned {
    keys: KeysAfterSync,
    revoke_yolo: bool,
    #[cfg(target_os = "macos")]
    protected_key_changed: bool,
}

enum KeysAfterSync {
    // the vault is locked, or the account's keys are those it unlocked
    // with
    Same,
    // the keys of the organizations and the security version to go on
    // with
    Refreshed(rbw::actions::Unlocked),
    // the key the vault unlocked with isn't the account's any more
    Gone,
}

impl Learned {
    fn apply(self, state: &mut crate::state::State) {
        if self.revoke_yolo {
            state.yolo.off();
        }
        match self.keys {
            KeysAfterSync::Same => {}
            KeysAfterSync::Refreshed(unlocked) => {
                state.refresh_keys(unlocked);
            }
            KeysAfterSync::Gone => state.clear(),
        }
        #[cfg(target_os = "macos")]
        if self.protected_key_changed {
            // Changing the password wrapper does not necessarily rotate
            // the live vault key, so the vault stays unlocked. Revoke only
            // the cached alternative unlock route. A later unlock also
            // checks the digest before using a session.
            state.biometric_unlock = None;
        }
    }
}

// Puts what a sync brought in the local copy of the vault, `db`, which the
// caller then writes, with the state locked. The tokens stay as they are: if
// the sync refreshed them, it saved them then, and another process may have
// saved newer ones since.
//
// An unlocked agent holds the account's keys as they were when it unlocked.
// When a sync changes them, it checks the new ones as an unlock does, with
// the account key it holds: it goes on with the keys of the organizations
// the account is in now and with the security version the account signed
// now, or locks if its account key isn't the account's any more, as after
// another client moved the account to V2. Otherwise it would go on writing
// entries for the old key, and in the older format.
fn learn_sync(
    state: &crate::state::State,
    db: &mut rbw::db::Db,
    synced: rbw::api::SyncData,
    known: &crate::reprompt::Known,
) -> rbw::error::Result<Learned> {
    // The keys of the account before it was V2, which unlocking would
    // refuse; the local copy keeps those it has. Nothing the server says
    // lifts this, not even that the account is another one under the same
    // address: only the person does, with rbw purge.
    if db.security_version.is_some() && synced.account_keys.is_none() {
        return Err(rbw::error::Error::AccountKeysRolledBack);
    }
    #[cfg(target_os = "macos")]
    let protected_key_changed = db
        .protected_key
        .as_deref()
        .is_some_and(|old| old != synced.protected_key);
    let keys_changed = db.protected_private_key.as_deref()
        != Some(synced.protected_private_key.as_str())
        || db.protected_org_keys != synced.protected_org_keys
        || db.account_keys != synced.account_keys;
    let revoke_yolo = keys_changed
        || db.protected_key.as_deref() != Some(synced.protected_key.as_str());
    let keys = match &state.priv_key {
        Some(key) if !state.needs_unlock() && keys_changed => {
            match rbw::actions::unlock_with_key(
                key.clone(),
                &synced.protected_private_key,
                &synced.protected_org_keys,
                synced.account_keys.as_ref(),
                db.security_version,
            ) {
                Ok(unlocked) => {
                    if unlocked.keys.kind()
                        == rbw::locked::KeyKind::XAes256Gcm
                    {
                        raise_security_version(db, unlocked.security_version);
                    }
                    KeysAfterSync::Refreshed(unlocked)
                }
                Err(e) => {
                    log::warn!(
                        "the account's keys changed and the vault's key \
                         doesn't open them, so the vault locks: {e}"
                    );
                    KeysAfterSync::Gone
                }
            }
        }
        _ => KeysAfterSync::Same,
    };
    db.protected_key = Some(synced.protected_key);
    db.protected_private_key = Some(synced.protected_private_key);
    db.protected_org_keys = synced.protected_org_keys;
    db.account_keys = synced.account_keys;
    db.user_id = Some(synced.user_id);
    db.entries = synced.entries;
    db.folders = synced.folders;
    db.organizations = synced.organizations;
    db.collections = synced.collections;
    db.left_out_keys = synced.left_out_keys;
    db.unknown_items = Some(synced.unknown_items);
    // a locked vault can't vouch for the new vault, nor can one that is
    // about to lock; the old MACs still do if it didn't change, as they
    // are checked against it
    if !matches!(keys, KeysAfterSync::Gone) {
        if let Some(macs) = state.macs_of(known) {
            db.known_mac = Some(macs.known);
            db.reprompt_mac = Some(macs.reprompt);
            db.item_keys_mac = macs.item_keys;
            db.ssh_entries_mac = macs.ssh_entries;
        }
    }
    db.last_sync =
        Some(rbw::api::format_rfc3339(std::time::SystemTime::now()));
    db.sync_error = None;
    Ok(Learned {
        keys,
        revoke_yolo,
        #[cfg(target_os = "macos")]
        protected_key_changed,
    })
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
    // the client that asked, whose hang-up ends a reprompt
    client: Option<&'a crate::sock::Sock>,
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
    let fingerprint = cipherstring.fingerprint();
    let closed = match known.closing(&fingerprint, state.views.as_ref()) {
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
    };
    if let Some(closed) = closed {
        check_reprompt(state, environment, &closed, request).await?;
    }

    // a value of a view is under the views' key, whatever key the caller
    // names (see views.rs)
    let view = state
        .views
        .as_ref()
        .and_then(|views| views.decrypt(&fingerprint, &cipherstring));
    let plaintext = if let Some(plaintext) = view {
        plaintext
    } else {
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
        cipherstring.decrypt_symmetric(keys, entry_key)
    };
    let plaintext = String::from_utf8(
        plaintext.context("failed to decrypt encrypted secret")?,
    )
    .map_err(|e| {
        // the bytes are the secret, even if they aren't text
        zeroize::Zeroize::zeroize(&mut e.into_bytes());
        anyhow::anyhow!("failed to parse decrypted secret")
    })?;

    Ok(rbw::protocol::Secret::new(plaintext))
}

// Asks for the master password again before a request reads what
// `closed` keeps closed, unless the entry is open. A value that the agent
// can't place in the vault fails instead, master password or not (see
// stale_value).
async fn check_reprompt(
    state: &mut crate::state::State,
    environment: &rbw::protocol::Environment,
    closed: &crate::reprompt::Closed,
    request: &mut DecryptRequest<'_>,
) -> anyhow::Result<()> {
    let entry_id = match closed {
        crate::reprompt::Closed::Entry(entry_id) => entry_id,
        crate::reprompt::Closed::Unknown => return Err(stale_value()),
    };
    if state.use_unlocked_entry(entry_id) {
        return Ok(());
    }
    if environment.is_noninteractive() {
        return Err(reprompt_required(entry_id));
    }
    if request.reprompt_declined {
        return Err(anyhow::anyhow!(
            "master password reprompt was declined earlier in this request"
        ));
    }
    // other requests wait for the state until pinentry is answered
    request.prompted = true;
    let account = PasswordCheck::load(state).await?;
    if let Err(e) =
        confirm_master_password(environment, request.client, &account).await
    {
        request.reprompt_declined = true;
        return Err(e);
    }
    state.unlock_entry(entry_id);
    Ok(())
}

fn reprompt_required(entry_id: &str) -> anyhow::Error {
    rbw::error::coded(
        rbw::protocol::ErrorCode::RepromptRequired,
        format!(
            "the entry {entry_id} asks for the master password again; open \
             it with rbw item unlock"
        ),
    )
}

// A value, or sealed item, that isn't one of the vault as the agent last
// synced it. Most often a program read the local copy of the vault just
// before a sync changed the entry, and reading it again gives the values
// the agent knows. It can also be an older copy of an entry, which can hold
// what the entry holds now, behind its reprompt or not: the master
// password doesn't make it any less old, so the agent doesn't ask for it.
fn stale_value() -> anyhow::Error {
    rbw::error::coded(
        rbw::protocol::ErrorCode::StaleValue,
        "the value isn't one of the vault as the agent last synced it, \
         such as one read from the local copy of the vault just before a \
         sync changed its entry; read the local copy of the vault again",
    )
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

// The same before the agent encrypts anything with the key of an item, which
// takes knowing whose key it is.
async fn learn_item_keys(
    state: &std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
) -> anyhow::Result<()> {
    learn_known(state).await?;
    {
        let state = state.lock().await;
        if state.needs_unlock()
            || state
                .known
                .as_ref()
                .is_some_and(crate::reprompt::Known::item_keys_vouched)
        {
            return Ok(());
        }
    }
    sync(None, state.clone()).await.context(
        "failed to sync, which tells the agent which entries ask for the \
         master password again",
    )
}

// What keeps `item_key`, which a caller named as the encrypted key of an
// item, closed to it (see Known::closing_item_key). `key` is what it
// decrypts to.
fn closing_item_key(
    state: &crate::state::State,
    item_key: &str,
    org_id: Option<&str>,
    key: &rbw::locked::Keys,
) -> anyhow::Result<Option<crate::reprompt::Closed>> {
    let Some(known) = state
        .known
        .as_ref()
        .filter(|known| known.item_keys_vouched())
    else {
        return Err(anyhow::anyhow!(
            "the agent doesn't know yet which entries ask for the master \
             password again; try again"
        ));
    };
    Ok(known.closing_item_key(
        &rbw::db::ItemKey {
            org_id: org_id.map(str::to_string),
            key: item_key.to_string(),
        },
        |item| is_item_key(state, item, key),
    ))
}

// The own key of an entry of the local copy, if it has one, and what keeps
// the entry closed to a caller that wants something encrypted with it. The
// local copy can have another entry's key in this one's place: a key that
// isn't one of the vault as the agent last synced it is stale, and what keeps
// the entry it belongs to closed counts too.
fn local_entry_key(
    state: &crate::state::State,
    entry: &rbw::db::Entry,
) -> anyhow::Result<(Option<rbw::locked::Keys>, Vec<crate::reprompt::Closed>)>
{
    let Some(known) = &state.known else {
        return Err(anyhow::anyhow!(
            "the agent doesn't know yet which entries ask for the master \
             password again; try again"
        ));
    };
    if entry.key.as_ref().is_some_and(|key| {
        !known
            .item_keys()
            .any(|item| item.key == *key && item.org_id == entry.org_id)
    }) {
        return Err(stale_value());
    }
    let mut closed = known.closing_entry(entry)?;
    let Some(encrypted) = &entry.key else {
        return Ok((None, closed));
    };
    let org_id = entry.org_id.as_deref();
    let key = item_key(state, encrypted, org_id)?;
    closed.extend(closing_item_key(state, encrypted, org_id, &key)?);
    closed.sort_unstable();
    closed.dedup();
    Ok((Some(key), closed))
}

// Whether the encrypted key of an item is this key.
fn is_item_key(
    state: &crate::state::State,
    item: &rbw::db::ItemKey,
    key: &rbw::locked::Keys,
) -> bool {
    state
        .key(item.org_id.as_deref())
        .and_then(|keys| {
            rbw::cipherstring::CipherString::new(&item.key)
                .and_then(|item_key| item_key.decrypt_key(keys))
                .ok()
        })
        .is_some_and(|item_key| same_key(&item_key, key))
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
        None => {
            confirm_master_password(environment, Some(sock), &account)
                .await?;
        }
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

// As for an entry reprompt, a password must open this very vault. The
// caller cannot supply one over the control socket.
#[cfg(not(target_os = "macos"))]
pub async fn approve_yolo(
    state: &std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    environment: &rbw::protocol::Environment,
    client: &crate::sock::Sock,
    reason: &str,
) -> anyhow::Result<()> {
    let password = rbw::pinentry::getpin_until(
        &config_pinentry().await?,
        "Master Password",
        reason,
        None,
        environment,
        true,
        client.closed(),
    )
    .await?;
    let account = PasswordCheck::load(&*state.lock().await).await?;
    account.check(&password).await
}

// Asks pinentry for the master password, three times at most.
async fn confirm_master_password(
    environment: &rbw::protocol::Environment,
    client: Option<&crate::sock::Sock>,
    account: &PasswordCheck,
) -> anyhow::Result<()> {
    let mut err = None;
    for i in 1_u8..=3 {
        let password = rbw::pinentry::getpin_until(
            &config_pinentry().await?,
            "Master Password",
            "Accessing this entry requires the master password",
            err.as_deref(),
            environment,
            true,
            crate::sock::hung_up(client),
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
    learn_known(&state).await?;
    let plaintext = decrypt_in_request(
        &mut *state.lock().await,
        environment,
        cipherstring,
        entry_key,
        org_id,
        &mut DecryptRequest {
            client: Some(sock),
            ..DecryptRequest::default()
        },
    )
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
    let mut request = DecryptRequest {
        client: Some(sock),
        ..DecryptRequest::default()
    };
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

pub async fn attachment_key(
    sock: &mut crate::sock::Sock,
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    environment: &rbw::protocol::Environment,
    key: &str,
    entry_key: Option<&str>,
    org_id: Option<&str>,
) -> anyhow::Result<()> {
    learn_known(&state).await?;
    let key = attachment_key_in_request(
        &mut *state.lock().await,
        environment,
        key,
        entry_key,
        org_id,
        &mut DecryptRequest {
            client: Some(sock),
            ..DecryptRequest::default()
        },
    )
    .await?;
    sock.send(&rbw::protocol::Response::AttachmentKey { key })
        .await?;

    Ok(())
}

// The key of an attachment, with the state locked: only one that the agent
// knows as such, once the entry's reprompt is answered. It opens that one
// file. The keys around it open more, and never leave the agent.
async fn attachment_key_in_request(
    state: &mut crate::state::State,
    environment: &rbw::protocol::Environment,
    key: &str,
    entry_key: Option<&str>,
    org_id: Option<&str>,
    request: &mut DecryptRequest<'_>,
) -> anyhow::Result<rbw::protocol::Secret> {
    let cipherstring = rbw::cipherstring::CipherString::new(key)
        .context("failed to parse the attachment's key")?;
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
    if let Some(closed) =
        known.closing_attachment_key(&cipherstring.fingerprint())
    {
        check_reprompt(state, environment, &closed, request).await?;
    }

    let Some(keys) = state.key(org_id) else {
        return Err(anyhow::anyhow!(
            "failed to find decryption keys in in-memory state"
        ));
    };
    let entry_key = entry_key
        .map(|entry_key| {
            rbw::cipherstring::CipherString::new(entry_key)?.decrypt_key(keys)
        })
        .transpose()
        .context("failed to decrypt individual item encryption key")?;
    let key = cipherstring
        .decrypt_key(entry_key.as_ref().unwrap_or(keys))
        .context("failed to decrypt the attachment's key")?;
    if key.kind() != rbw::locked::KeyKind::AesCbcHmac {
        return Err(rbw::error::Error::UnsupportedEncryption {
            what: "an attachment with a key of this kind".to_string(),
        }
        .into());
    }
    // the server chose what is under the attachment's key (see reprompt.rs)
    if state
        .priv_key
        .iter()
        .chain(state.org_keys.iter().flat_map(|keys| keys.values()))
        .chain(&entry_key)
        .any(|other| same_key(other, &key))
        || state
            .known
            .iter()
            .flat_map(crate::reprompt::Known::item_keys)
            .any(|item| is_item_key(state, item, &key))
    {
        return Err(anyhow::anyhow!(
            "the attachment's key is another key of the vault, which the \
             agent doesn't give out"
        ));
    }
    Ok(rbw::base64::encode(key.secret()).into())
}

pub async fn new_attachment(
    sock: &mut crate::sock::Sock,
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    environment: &rbw::protocol::Environment,
    entry_id: &str,
    entry_key: Option<&str>,
    org_id: Option<&str>,
    name: &str,
) -> anyhow::Result<()> {
    learn_item_keys(&state).await?;
    let db = load_db().await?;
    let entry = db
        .entries
        .iter()
        .find(|entry| {
            entry.id == entry_id
                && entry.key.as_deref() == entry_key
                && entry.org_id.as_deref() == org_id
        })
        .ok_or_else(stale_value)?;
    let response = new_attachment_in_request(
        &mut *state.lock().await,
        environment,
        entry,
        name,
        &mut DecryptRequest {
            client: Some(sock),
            ..DecryptRequest::default()
        },
    )
    .await?;
    sock.send(&response).await?;

    Ok(())
}

// A key for a new attachment of an entry of the local copy, with the state
// locked, once the entry's reprompt is answered, as for an edit.
//
// The agent makes the key, and wraps no key that a caller gives it: the
// key around it, the entry's, the account's or the organization's, never
// leaves the agent. A caller learns nothing of the vault here, and ends up
// with two values that the agent didn't know before. It decrypts neither,
// and seals neither into an entry, before a sync finds them in the vault as
// an attachment's: they aren't among the values it knows, nor among those
// encrypted lately (see state::Minted), which are for entries.
async fn new_attachment_in_request(
    state: &mut crate::state::State,
    environment: &rbw::protocol::Environment,
    entry: &rbw::db::Entry,
    name: &str,
    request: &mut DecryptRequest<'_>,
) -> anyhow::Result<rbw::protocol::Response> {
    if state.needs_unlock() {
        return Err(anyhow::anyhow!(
            "failed to find encryption keys in in-memory state"
        ));
    }
    let (entry_key, closed) = local_entry_key(state, entry)?;
    for closed in closed {
        check_reprompt(state, environment, &closed, request).await?;
    }

    let Some(keys) = state.key(entry.org_id.as_deref()) else {
        return Err(anyhow::anyhow!(
            "failed to find encryption keys in in-memory state"
        ));
    };
    let around = entry_key.as_ref().unwrap_or(keys);
    let key = rbw::locked::Keys::generate(rbw::locked::KeyKind::AesCbcHmac);
    Ok(rbw::protocol::Response::NewAttachment {
        encrypted_key: rbw::cipherstring::CipherString::encrypt_key(
            around, &key,
        )
        .context("failed to encrypt the attachment's key")?
        .to_string(),
        encrypted_name: rbw::cipherstring::CipherString::encrypt_symmetric(
            around,
            name.as_bytes(),
        )
        .context("failed to encrypt the attachment's name")?
        .to_string(),
        key: rbw::base64::encode(key.secret()).into(),
    })
}

pub async fn same_entry_key(
    sock: &mut crate::sock::Sock,
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    then: (Option<&str>, Option<&str>),
    now: (Option<&str>, Option<&str>),
) -> anyhow::Result<()> {
    learn_item_keys(&state).await?;
    let same = same_entry_key_in_state(&*state.lock().await, then, now)?;
    sock.send(&rbw::protocol::Response::SameEntryKey { same })
        .await?;

    Ok(())
}

// Whether two entry keys, each with its organization, are the same. Either
// can be a text that the agent never saw, as the server can have it since the
// last sync, so what keeps them closed goes by the keys themselves.
//
// An answer is certain: a key that the agent can't decrypt, such as one of an
// organization that it doesn't know, is an error, as is one that is closed.
// As for Encrypt, it is enough that its entry was opened since the vault was
// unlocked: the upload this is for can take hours.
fn same_entry_key_in_state(
    state: &crate::state::State,
    then: (Option<&str>, Option<&str>),
    now: (Option<&str>, Option<&str>),
) -> anyhow::Result<bool> {
    let key = |(entry_key, org_id): (Option<&str>, Option<&str>)| {
        let Some(encrypted) = entry_key else {
            return state.key(org_id).cloned().ok_or_else(|| {
                anyhow::anyhow!(
                    "failed to find decryption keys in in-memory state"
                )
            });
        };
        let key = item_key(state, encrypted, org_id)?;
        match closing_item_key(state, encrypted, org_id, &key)? {
            Some(crate::reprompt::Closed::Entry(id))
                if !state.opened_entry(&id) =>
            {
                Err(reprompt_required(&id))
            }
            Some(crate::reprompt::Closed::Unknown) => Err(stale_value()),
            _ => Ok(key),
        }
    };
    Ok(same_key(&key(then)?, &key(now)?))
}

// The key of an item, which the account's or the organization's encrypts.
fn item_key(
    state: &crate::state::State,
    item_key: &str,
    org_id: Option<&str>,
) -> anyhow::Result<rbw::locked::Keys> {
    let Some(keys) = state.key(org_id) else {
        return Err(anyhow::anyhow!(
            "failed to find encryption keys in in-memory state"
        ));
    };
    rbw::cipherstring::CipherString::new(item_key)
        .context("failed to parse individual item encryption key")?
        .decrypt_key(keys)
        .context("failed to decrypt individual item encryption key")
}

pub async fn encrypt(
    sock: &mut crate::sock::Sock,
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    environment: &rbw::protocol::Environment,
    plaintext: &str,
    entry_key: Option<&str>,
    org_id: Option<&str>,
) -> anyhow::Result<()> {
    if entry_key.is_some() {
        learn_item_keys(&state).await?;
    }
    let cipherstring = encrypt_in_request(
        &mut *state.lock().await,
        environment,
        plaintext,
        entry_key,
        org_id,
        &mut DecryptRequest {
            client: Some(sock),
            ..DecryptRequest::default()
        },
    )
    .await?;

    respond_encrypt(sock, cipherstring).await?;

    Ok(())
}

// Encrypts a value for an entry, with the state locked. The key of an entry
// with reprompt encrypts nothing before the entry was opened once: a program
// could otherwise change the entry without the master password, with values
// that the agent made for it.
async fn encrypt_in_request(
    state: &mut crate::state::State,
    environment: &rbw::protocol::Environment,
    plaintext: &str,
    entry_key: Option<&str>,
    org_id: Option<&str>,
    request: &mut DecryptRequest<'_>,
) -> anyhow::Result<String> {
    let entry_keys = entry_key
        .map(|entry_key| item_key(state, entry_key, org_id))
        .transpose()?;
    if let (Some(encrypted), Some(key)) = (entry_key, &entry_keys) {
        match closing_item_key(state, encrypted, org_id, key)? {
            Some(crate::reprompt::Closed::Entry(id))
                if state.opened_entry(&id) => {}
            Some(closed) => {
                check_reprompt(state, environment, &closed, request).await?;
            }
            None => {}
        }
    }
    let Some(keys) = state.key(org_id) else {
        return Err(anyhow::anyhow!(
            "failed to find encryption keys in in-memory state"
        ));
    };
    let cipherstring = rbw::cipherstring::CipherString::encrypt_symmetric(
        entry_keys.as_ref().unwrap_or(keys),
        plaintext.as_bytes(),
    )
    .context("failed to encrypt plaintext secret")?;
    // for SealEntry to seal it (see state::Minted)
    state.minted.add(cipherstring.fingerprint());
    Ok(cipherstring.to_string())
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
    let mut view = views.view(&plain, &sealed)?;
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
    let sealed = seal(state, environment, Some(sock), entry).await?;
    sock.send(&rbw::protocol::Response::Sealed { sealed })
        .await?;

    Ok(())
}

async fn seal(
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    environment: &rbw::protocol::Environment,
    client: Option<&crate::sock::Sock>,
    entry: &rbw::db::Entry,
) -> anyhow::Result<Option<rbw::api::SealedCipher>> {
    // a new item gets a new key
    if entry.id.is_empty() {
        learn_known(&state).await?;
    } else {
        learn_item_keys(&state).await?;
    }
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
    let plaintexts = seal_plaintexts(
        &mut state,
        environment,
        client,
        base.as_ref(),
        entry,
    )
    .await?;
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

// The plaintexts of the values of an entry that SealEntry seals, by path,
// once what it writes over checks out, with the state locked.
async fn seal_plaintexts(
    state: &mut crate::state::State,
    environment: &rbw::protocol::Environment,
    client: Option<&crate::sock::Sock>,
    base: Option<&rbw::db::Entry>,
    entry: &rbw::db::Entry,
) -> anyhow::Result<std::collections::HashMap<String, rbw::protocol::Secret>>
{
    // the values of the entry being written were encrypted just before
    let mut request = DecryptRequest {
        minted: Some(vec![]),
        client,
        ..DecryptRequest::default()
    };
    // a sealed item carries over what the entry doesn't show, so writing
    // one that reprompt keeps closed opens it, and writing one the agent
    // can't place, such as an older copy, fails. The same goes for a value
    // of the local copy, which is decrypted to be sealed again when the
    // copy isn't sealed: the copy is a file another program could have put
    // another entry's values in, or older ones, so each is checked as
    // Decrypt checks it, and the item's key as Encrypt checks it: what the
    // caller writes is sealed with it. A sync since seal read the local copy makes the
    // copy older too, when it changed the entry; rbw takes that for a
    // conflict.
    let closed = match base {
        Some(base) => local_entry_key(state, base)?.1,
        None => vec![],
    };
    for closed in closed {
        check_reprompt(state, environment, &closed, &mut request).await?;
    }
    // the caller's values, decrypted as Decrypt would, and those the agent
    // encrypted lately
    let mut values = vec![];
    entry.map_values(|path, value| {
        values.push((path.to_string(), value.to_string()));
        Ok::<_, std::convert::Infallible>(String::new())
    })?;
    let mut plaintexts = std::collections::HashMap::new();
    for (path, value) in values {
        let plaintext = decrypt_in_request(
            state,
            environment,
            &value,
            entry.key.as_deref(),
            entry.org_id.as_deref(),
            &mut request,
        )
        .await?;
        plaintexts.insert(path, plaintext);
    }
    // sealed once. This only bounds what a caller that wrote an entry
    // leaves behind: a program that wants a value sealed again can have
    // the agent encrypt it again.
    for fingerprint in request.minted.take().unwrap_or_default() {
        state.minted.remove(&fingerprint);
    }
    Ok(plaintexts)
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
    rbw::actions::cipher(access_token, refresh_token, id)
        .await
        .context("failed to fetch the entry from the server")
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

async fn db_file() -> anyhow::Result<std::path::PathBuf> {
    let config = rbw::config::Config::load_async().await?;
    let email = config.email.as_ref().ok_or_else(|| {
        anyhow::anyhow!("failed to find email address in config")
    })?;
    Ok(rbw::dirs::db_file(&config.server_name(), email))
}

// The local copy of the vault, to change it. This can wait for another
// process, so not with the state locked: see lock_with_db for a change that
// needs both.
async fn hold_db() -> anyhow::Result<rbw::db_file::Held> {
    let file = db_file().await?;
    Ok(
        tokio::task::spawn_blocking(move || rbw::db_file::Held::wait(file))
            .await?,
    )
}

// The state locked and the local copy of the vault held, for a change to the
// one that has to fit the other. While it waits for one of them, it leaves
// the other to whoever wants it: a prompt for the master password can keep
// the state locked for minutes, and a stuck process the local copy for
// seconds.
async fn lock_with_db(
    state: &tokio::sync::Mutex<crate::state::State>,
    file: std::path::PathBuf,
) -> anyhow::Result<(
    tokio::sync::MutexGuard<'_, crate::state::State>,
    rbw::db_file::Held,
)> {
    let mut waited = std::time::Duration::ZERO;
    loop {
        let locked = state.lock().await;
        let file = file.clone();
        let enough = rbw::db_file::Held::waited_enough(waited);
        let held = tokio::task::spawn_blocking(move || {
            rbw::db_file::Held::now(&file).or_else(|| {
                enough.then(|| rbw::db_file::Held::without_lock(file))
            })
        })
        .await?;
        if let Some(held) = held {
            return Ok((locked, held));
        }
        drop(locked);
        tokio::time::sleep(rbw::db_file::RETRY).await;
        waited += rbw::db_file::RETRY;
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
    open_ssh_key_entries(state, ssh_keys).await
}

async fn open_ssh_key_entries(
    state: &std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    ssh_keys: Vec<rbw::db::Entry>,
) -> anyhow::Result<Vec<rbw::db::Entry>> {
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
    environment: &rbw::protocol::Environment,
) -> anyhow::Result<Vec<ssh_agent_lib::proto::Identity>> {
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
        if !entry.discoverable() {
            continue;
        }
        // one broken entry should not hide every other key
        let plaintext = match decrypt_cipher(
            state.clone(),
            environment,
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
        if let Some(why) =
            crate::ssh_agent::unusable_key(public_key.key_data())
        {
            log::warn!("skipping entry {} with an SSH key: {why}", entry.id);
            continue;
        }
        // keys generated by Bitwarden carry no comment, so name them after
        // their entry to tell them apart in `ssh-add -l`
        let comment = if public_key.comment().is_empty() {
            decrypt_cipher(
                state.clone(),
                environment,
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
    environment: &rbw::protocol::Environment,
    request_public_key: ssh_agent_lib::ssh_key::PublicKey,
) -> anyhow::Result<(String, ssh_agent_lib::ssh_key::PrivateKey)> {
    let request_bytes = request_public_key.to_bytes();

    let entries = load_ssh_key_entries(&state).await?;
    let mut unreadable = None;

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
            if !entry.discoverable() {
                continue;
            }
            // one broken entry, for example of an organization whose key is
            // missing, should not stop the search for the requested key
            let public_key_plaintext = match decrypt_cipher(
                state.clone(),
                environment,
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
                    environment,
                    private_key_enc,
                    entry.key.as_deref(),
                    entry.org_id.as_deref(),
                )
                .await?;

                // another entry can hold the same key; a declined reprompt
                // above still ends the search
                let private_key = match rbw::ssh::private_key_from_openssh(
                    private_key_plaintext.as_str(),
                ) {
                    Ok(private_key) => private_key,
                    Err(e) => {
                        log::warn!(
                            "skipping entry {} whose SSH private key \
                                 can't be read: {e}",
                            entry.id
                        );
                        unreadable = Some(anyhow::Error::new(e));
                        continue;
                    }
                };
                let name = decrypt_cipher(
                    state.clone(),
                    environment,
                    &entry.name,
                    entry.key.as_deref(),
                    entry.org_id.as_deref(),
                )
                .await?;
                return Ok((name.to_string(), private_key));
            }
        }
    }

    Err(unreadable
        .unwrap_or_else(|| anyhow::anyhow!("No matching private key found")))
}

#[cfg(test)]
mod test {
    use super::*;

    fn keys() -> rbw::locked::Keys {
        let mut keys = rbw::locked::Vec::new();
        keys.extend((0..64).map(|i: u8| i.wrapping_mul(37)));
        rbw::locked::Keys::new(keys)
    }

    fn encrypt(keys: &rbw::locked::Keys, text: &str) -> String {
        rbw::cipherstring::CipherString::encrypt_symmetric(
            keys,
            text.as_bytes(),
        )
        .unwrap()
        .to_string()
    }

    fn fingerprint(value: &str) -> [u8; 32] {
        rbw::cipherstring::CipherString::new(value)
            .unwrap()
            .fingerprint()
    }

    fn login(
        keys: &rbw::locked::Keys,
        id: &str,
        password: &str,
        reprompt: bool,
    ) -> rbw::db::Entry {
        rbw::db::Entry {
            id: id.to_string(),
            org_id: None,
            collection_ids: vec![],
            folder: None,
            folder_id: None,
            name: encrypt(keys, id),
            data: rbw::db::EntryData::Login {
                username: Some(encrypt(keys, "me")),
                password: Some(encrypt(keys, password)),
                totp: None,
                uris: vec![],
            },
            fields: vec![],
            notes: Some(encrypt(keys, &format!("{id} notes"))),
            history: vec![],
            key: None,
            master_password_reprompt: if reprompt {
                rbw::api::CipherRepromptType::Password
            } else {
                rbw::api::CipherRepromptType::None
            },
            revision_date: None,
            favorite: false,
            archived: false,
            read_only: false,
            blob: None,
            attachments: None,
        }
    }

    // The entry sealed, as V2 accounts keep it.
    fn sealed(keys: &rbw::locked::Keys, entry: &rbw::db::Entry) -> String {
        let plain = rbw::db::PlainEntry(
            entry
                .map_values(|_, value| {
                    let plaintext =
                        rbw::cipherstring::CipherString::new(value)?
                            .decrypt_symmetric(keys, None)?;
                    Ok::<_, rbw::error::Error>(
                        String::from_utf8(plaintext).unwrap(),
                    )
                })
                .unwrap(),
        );
        rbw::blob::Sealed::seal(&rbw::blob::Content::new(&plain), keys)
            .unwrap()
    }

    fn as_sealed(entry: &rbw::db::Entry, blob: String) -> rbw::db::Entry {
        rbw::db::Entry {
            name: String::new(),
            data: rbw::db::EntryData::Login {
                username: None,
                password: None,
                totp: None,
                uris: vec![],
            },
            notes: None,
            blob: Some(blob),
            ..entry.clone()
        }
    }

    fn interactive() -> rbw::protocol::Environment {
        rbw::protocol::Environment::new(
            Some("/dev/pts/3".into()),
            vec![("DISPLAY".into(), ":0".into())],
        )
    }

    fn noninteractive() -> rbw::protocol::Environment {
        rbw::protocol::Environment::new(
            None,
            vec![("RBW_NONINTERACTIVE".into(), "1".into())],
        )
    }

    fn state(entries: &[rbw::db::Entry]) -> crate::state::State {
        let mut state = crate::state::State::unlocked_for_test(keys());
        state.set_known(crate::reprompt::Known::new(entries, &[], &[], &[]));
        state
    }

    // As Decrypt and DecryptMany decrypt a value.
    async fn decrypt(
        state: &mut crate::state::State,
        environment: &rbw::protocol::Environment,
        value: &str,
    ) -> anyhow::Result<String> {
        decrypt_in_request(
            state,
            environment,
            value,
            None,
            None,
            &mut DecryptRequest::default(),
        )
        .await
        .map(|plaintext| plaintext.to_string())
    }

    fn code<T>(result: anyhow::Result<T>) -> rbw::protocol::ErrorCode {
        rbw::error::code(&result.err().expect("an error"))
    }

    // A new entry whose values the agent just encrypted, as rbw add has
    // them encrypted before it seals the entry.
    fn minted(
        state: &mut crate::state::State,
        keys: &rbw::locked::Keys,
        id: &str,
    ) -> rbw::db::Entry {
        let entry = login(keys, id, "new password", false);
        for value in entry.values() {
            state.minted.add(fingerprint(value));
        }
        entry
    }

    #[tokio::test]
    async fn what_isnt_in_the_vault_fails_without_asking() {
        let keys = keys();
        let note = login(&keys, "note", "note password", false);
        let bank = login(&keys, "bank", "bank password", true);
        for vault in [vec![note.clone(), bank], vec![note.clone()]] {
            let mut state = state(&vault);
            // the vault as the agent synced it opens
            assert_eq!(
                decrypt(&mut state, &interactive(), &note.name)
                    .await
                    .unwrap(),
                "note"
            );
            // an older copy of a value, and one from elsewhere, fail in a
            // terminal too, with or without an entry that has reprompt:
            // asking would run pinentry, which this agent has none of
            let older = encrypt(&keys, "note password");
            for environment in [interactive(), noninteractive()] {
                for value in [&older, &encrypt(&keys, "elsewhere")] {
                    assert_eq!(
                        code(decrypt(&mut state, &environment, value).await),
                        rbw::protocol::ErrorCode::StaleValue
                    );
                }
            }
        }
    }

    #[tokio::test]
    async fn decrypt_refuses_what_the_agent_just_encrypted() {
        let keys = keys();
        let mut state = state(&[login(&keys, "note", "password", false)]);
        let entry = minted(&mut state, &keys, "new");
        let rbw::db::EntryData::Login {
            password: Some(password),
            ..
        } = &entry.data
        else {
            unreachable!()
        };
        for environment in [interactive(), noninteractive()] {
            assert_eq!(
                code(decrypt(&mut state, &environment, password).await),
                rbw::protocol::ErrorCode::StaleValue
            );
        }
        // and so does the request that DecryptMany makes of several
        let mut request = DecryptRequest::default();
        for value in entry.values() {
            assert_eq!(
                code(
                    decrypt_in_request(
                        &mut state,
                        &noninteractive(),
                        value,
                        None,
                        None,
                        &mut request,
                    )
                    .await
                ),
                rbw::protocol::ErrorCode::StaleValue
            );
        }
    }

    #[tokio::test]
    async fn seal_takes_what_the_agent_just_encrypted_once() {
        let keys = keys();
        let mut state = state(&[login(&keys, "note", "password", false)]);
        let entry = minted(&mut state, &keys, "new");
        let new = rbw::db::Entry {
            id: String::new(),
            ..entry
        };
        let plaintexts =
            seal_plaintexts(&mut state, &noninteractive(), None, None, &new)
                .await
                .unwrap();
        assert_eq!(*plaintexts["data.password"], "new password");
        assert_eq!(
            code(
                seal_plaintexts(
                    &mut state,
                    &noninteractive(),
                    None,
                    None,
                    &new
                )
                .await
            ),
            rbw::protocol::ErrorCode::StaleValue
        );
    }

    #[tokio::test]
    async fn seal_refuses_a_base_it_cant_place() {
        let keys = keys();
        let note = login(&keys, "note", "note password", false);
        let bank = login(&keys, "bank", "bank password", true);
        // the same note, before it was last saved
        let older = login(&keys, "note", "note password", false);
        let sealed_note = as_sealed(&note, sealed(&keys, &note));
        let sealed_bank = as_sealed(&bank, sealed(&keys, &bank));
        let sealed_older = as_sealed(&older, sealed(&keys, &older));

        for (vault, note, older, bank) in [
            (
                vec![note.clone(), bank.clone()],
                note.clone(),
                older.clone(),
                bank.clone(),
            ),
            (
                vec![sealed_note.clone(), sealed_bank.clone()],
                sealed_note,
                sealed_older,
                sealed_bank,
            ),
        ] {
            let mut state = state(&vault);
            let mut seal = async |base: &rbw::db::Entry| {
                let edit = rbw::db::Entry {
                    id: "note".to_string(),
                    ..minted(&mut state, &keys, "note")
                };
                seal_plaintexts(
                    &mut state,
                    &noninteractive(),
                    None,
                    Some(base),
                    &edit,
                )
                .await
                .map(|_| ())
            };
            // the local copy as the agent synced it
            seal(&note).await.unwrap();
            // swapped for an older copy of the entry
            assert_eq!(
                code(seal(&older).await),
                rbw::protocol::ErrorCode::StaleValue
            );
            // or for another entry's, which reprompt keeps closed
            let other = rbw::db::Entry {
                id: "note".to_string(),
                master_password_reprompt: rbw::api::CipherRepromptType::None,
                ..bank.clone()
            };
            assert_eq!(
                code(seal(&other).await),
                rbw::protocol::ErrorCode::RepromptRequired
            );
        }
    }

    // an entry without reprompt, with the key of one that has it: what the
    // caller writes would be sealed with that key
    #[tokio::test]
    async fn seal_uses_no_key_that_reprompt_keeps_closed() {
        use rbw::cipherstring::CipherString;

        let account = keys();
        let new_key =
            || rbw::locked::Keys::generate(rbw::locked::KeyKind::AesCbcHmac);
        let wrap = |key: &_| {
            CipherString::encrypt_key(&account, key)
                .unwrap()
                .to_string()
        };
        let (note_key, bank_key, trashed_key) =
            (new_key(), new_key(), new_key());
        let entry = |id: &str, key: &_, reprompt| rbw::db::Entry {
            key: Some(wrap(key)),
            ..login(key, id, "password", reprompt)
        };
        let note = entry("note", &note_key, false);
        let bank = entry("bank", &bank_key, true);
        let bank_name = bank.name.clone();
        // under the account's key
        let plain = login(&account, "note", "password", false);
        let trashed = wrap(&trashed_key);
        for (note, bank) in [
            (note.clone(), bank.clone()),
            (
                as_sealed(&note, sealed(&note_key, &note)),
                as_sealed(&bank, sealed(&bank_key, &bank)),
            ),
        ] {
            // knows the name also when the bank's item is sealed
            let named = rbw::db::Entry {
                name: bank_name.clone(),
                ..login(&account, "named", "password", false)
            };
            let mut state =
                crate::state::State::unlocked_for_test(account.clone());
            state.set_known(crate::reprompt::Known::new(
                &[note.clone(), bank.clone(), plain.clone(), named.clone()],
                &[],
                &[],
                &[rbw::db::ItemKey {
                    org_id: None,
                    key: trashed.clone(),
                }],
            ));
            let seal = async |state: &mut _, base: &rbw::db::Entry| {
                let edit = minted(state, &account, "note");
                seal_plaintexts(
                    state,
                    &noninteractive(),
                    None,
                    Some(base),
                    &edit,
                )
                .await
                .map(|_| ())
            };
            seal(&mut state, &note).await.unwrap();
            for open in [&note, &plain] {
                let with = |key: &String| rbw::db::Entry {
                    key: Some(key.clone()),
                    // which a list shows, and so is open
                    name: bank_name.clone(),
                    ..open.clone()
                };
                assert_eq!(
                    code(
                        seal(&mut state, &with(bank.key.as_ref().unwrap()))
                            .await
                    ),
                    rbw::protocol::ErrorCode::RepromptRequired
                );
                // another encryption of it, a key that isn't one of the
                // vault, and one of an item in the trash
                for key in [&wrap(&bank_key), &wrap(&new_key()), &trashed] {
                    assert_eq!(
                        code(seal(&mut state, &with(key)).await),
                        rbw::protocol::ErrorCode::StaleValue
                    );
                }
            }
            state.unlock_entry("bank");
            seal(&mut state, &bank).await.unwrap();
        }
    }

    fn attachment(
        name: String,
        key: &rbw::cipherstring::CipherString,
    ) -> rbw::db::Attachment {
        rbw::db::Attachment {
            id: "a".to_string(),
            file_name: name,
            key: Some(key.to_string()),
            size: 65,
        }
    }

    async fn attachment_key(
        state: &mut crate::state::State,
        entry: &rbw::db::Entry,
        key: &str,
    ) -> anyhow::Result<Vec<u8>> {
        attachment_key_in_request(
            state,
            &noninteractive(),
            key,
            entry.key.as_deref(),
            entry.org_id.as_deref(),
            &mut DecryptRequest::default(),
        )
        .await
        .map(|key| rbw::base64::decode(key.as_str()).unwrap())
    }

    #[tokio::test]
    async fn the_agent_gives_out_the_keys_of_attachments_only() {
        use rbw::cipherstring::CipherString;

        let generate = rbw::locked::Keys::generate;
        let cbc = rbw::locked::KeyKind::AesCbcHmac;
        // a V1 account key, and a V2 one
        for account in [keys(), generate(rbw::locked::KeyKind::XAes256Gcm)] {
            for with_key in [true, false] {
                let item_key = generate(cbc);
                let wrapped_item_key =
                    CipherString::encrypt_key(&account, &item_key)
                        .unwrap()
                        .to_string();
                let around = if with_key { &item_key } else { &account };
                let own = generate(cbc);
                let wrap =
                    |key| CipherString::encrypt_key(around, key).unwrap();
                let entry = |id: &str, reprompt| rbw::db::Entry {
                    key: with_key.then(|| wrapped_item_key.clone()),
                    attachments: Some(vec![attachment(
                        encrypt(around, "a.pdf"),
                        &wrap(&own),
                    )]),
                    ..login(around, id, "password", reprompt)
                };
                let note = entry("note", false);
                // The key of an entry in the trash, and one of the closed
                // entry's that the server sent encrypted once more, as it
                // was before an edit.
                let trashed_key = generate(cbc);
                let bank_key = generate(cbc);
                let bank = rbw::db::Entry {
                    key: Some(
                        CipherString::encrypt_key(&account, &bank_key)
                            .unwrap()
                            .to_string(),
                    ),
                    attachments: Some(vec![attachment(
                        encrypt(&bank_key, "a.pdf"),
                        &CipherString::encrypt_key(&bank_key, &own).unwrap(),
                    )]),
                    ..login(&bank_key, "bank", "password", true)
                };
                // as a server that means to get a key out of the agent can
                // name it: under the key of the attachments
                let mut planted = vec![&trashed_key, &bank_key, &item_key];
                if account.kind() == cbc {
                    planted.push(&account);
                }
                let trap = rbw::db::Entry {
                    attachments: Some(
                        planted
                            .iter()
                            .map(|key| {
                                attachment(encrypt(around, "a"), &wrap(key))
                            })
                            .collect(),
                    ),
                    ..entry("trap", false)
                };
                let mut state =
                    crate::state::State::unlocked_for_test(account.clone());
                state.set_known(crate::reprompt::Known::new(
                    &[note.clone(), bank.clone(), trap.clone()],
                    &[],
                    &[],
                    &[rbw::db::ItemKey {
                        org_id: None,
                        key: CipherString::encrypt_key(
                            &account,
                            &trashed_key,
                        )
                        .unwrap()
                        .to_string(),
                    }],
                ));

                let key = |entry: &rbw::db::Entry, i: usize| {
                    entry.attachments()[i].key.clone().unwrap()
                };
                assert_eq!(
                    attachment_key(&mut state, &note, &key(&note, 0))
                        .await
                        .unwrap(),
                    own.secret()
                );
                assert_eq!(
                    code(
                        attachment_key(&mut state, &bank, &key(&bank, 0))
                            .await
                    ),
                    rbw::protocol::ErrorCode::RepromptRequired
                );
                state.unlock_entry("bank");
                attachment_key(&mut state, &bank, &key(&bank, 0))
                    .await
                    .unwrap();
                // not one that isn't in the vault, nor a value of it, nor
                // the key of an item
                for other in
                    [&wrap(&own).to_string(), &note.name, &wrapped_item_key]
                {
                    assert_eq!(
                        code(attachment_key(&mut state, &note, other).await),
                        rbw::protocol::ErrorCode::StaleValue
                    );
                }
                for (i, _) in planted.iter().enumerate() {
                    let error =
                        attachment_key(&mut state, &trap, &key(&trap, i))
                            .await
                            .map(|_| ());
                    // without a key of its own, the item has none to give
                    if i == 2 && !with_key {
                        error.unwrap();
                        continue;
                    }
                    let error = error.unwrap_err().to_string();
                    assert!(error.contains("another key"), "{error}");
                }
                // and Decrypt gives out none
                assert_eq!(
                    code(
                        decrypt(
                            &mut state,
                            &noninteractive(),
                            &key(&note, 0)
                        )
                        .await
                    ),
                    rbw::protocol::ErrorCode::StaleValue
                );
            }
        }
    }

    // An entry's key can be encrypted again on the server, or be another one
    // there: an answer has to be certain, as an attachment is deleted by it.
    #[tokio::test]
    async fn an_entrys_key_is_compared_however_it_is_encrypted() {
        let generate = rbw::locked::Keys::generate;
        let cbc = rbw::locked::KeyKind::AesCbcHmac;
        // a V1 account key, and a V2 one
        for account in [keys(), generate(rbw::locked::KeyKind::XAes256Gcm)] {
            let (item_key, bank_key, other, org) =
                (generate(cbc), generate(cbc), generate(cbc), generate(cbc));
            let wrap = |around: &rbw::locked::Keys, key: &_| {
                rbw::cipherstring::CipherString::encrypt_key(around, key)
                    .unwrap()
                    .to_string()
            };
            let entry = |id: &str, own, reprompt| rbw::db::Entry {
                key: Some(wrap(&account, own)),
                ..login(own, id, "password", reprompt)
            };
            let (note, bank) = (
                entry("note", &item_key, false),
                entry("bank", &bank_key, true),
            );
            let mut state =
                crate::state::State::unlocked_for_test(account.clone());
            state.org_keys = Some(std::collections::HashMap::from([(
                "org".to_string(),
                org.clone(),
            )]));
            state.set_known(crate::reprompt::Known::new(
                &[note.clone(), bank.clone()],
                &[],
                &[],
                &[rbw::db::ItemKey {
                    org_id: None,
                    key: wrap(&account, &other),
                }],
            ));
            let same = |state: &_, then, now: Option<&str>, org_id| {
                same_entry_key_in_state(state, (then, None), (now, org_id))
            };
            let then = note.key.as_deref();
            for (now, org_id, expected) in [
                (Some(wrap(&account, &item_key)), None, true),
                // moved to an organization, or without a key now
                (Some(wrap(&org, &item_key)), Some("org"), true),
                (Some(wrap(&account, &generate(cbc))), None, false),
                (Some(wrap(&org, &generate(cbc))), Some("org"), false),
                (None, None, false),
                (None, Some("org"), false),
            ] {
                assert_eq!(
                    same(&state, then, now.as_deref(), org_id).unwrap(),
                    expected,
                    "{now:?} {org_id:?}"
                );
            }
            // the entry had none
            assert!(!same(&state, None, then, None).unwrap());
            assert!(!same(&state, None, None, Some("org")).unwrap());
            // nothing tells
            for (now, org_id) in [
                (Some(wrap(&generate(cbc), &item_key)), None),
                (Some(wrap(&org, &item_key)), None),
                (Some(wrap(&org, &item_key)), Some("unknown")),
                (Some("2.garbage".to_string()), None),
                (None, Some("unknown")),
            ] {
                same(&state, then, now.as_deref(), org_id).unwrap_err();
            }
            // the key of an item that isn't an entry
            assert_eq!(
                code(same(&state, then, Some(&wrap(&account, &other)), None)),
                rbw::protocol::ErrorCode::StaleValue
            );

            let again = wrap(&account, &bank_key);
            let then = bank.key.as_deref();
            assert_eq!(
                code(same(&state, then, Some(&again), None)),
                rbw::protocol::ErrorCode::RepromptRequired
            );
            state.unlock_entry("bank");
            assert!(same(&state, then, Some(&again), None).unwrap());
            state.clear();
            same(&state, then, Some(&again), None).unwrap_err();
        }
    }

    #[tokio::test]
    async fn a_new_attachment_gets_a_key_of_its_own() {
        use rbw::cipherstring::CipherString;

        let generate = rbw::locked::Keys::generate;
        let cbc = rbw::locked::KeyKind::AesCbcHmac;
        // a V1 account key, and a V2 one
        for account in [keys(), generate(rbw::locked::KeyKind::XAes256Gcm)] {
            for with_key in [true, false] {
                let (item_key, bank_key) = (generate(cbc), generate(cbc));
                let around = if with_key { &item_key } else { &account };
                let wrap = |key| {
                    CipherString::encrypt_key(&account, key)
                        .unwrap()
                        .to_string()
                };
                let entry = |id: &str, own, reprompt| rbw::db::Entry {
                    key: with_key.then(|| wrap(own)),
                    ..login(
                        if with_key { own } else { &account },
                        id,
                        "password",
                        reprompt,
                    )
                };
                let (note, bank) = (
                    entry("note", &item_key, false),
                    entry("bank", &bank_key, true),
                );
                let mut state =
                    crate::state::State::unlocked_for_test(account.clone());
                state.set_known(crate::reprompt::Known::new(
                    &[note.clone(), bank.clone()],
                    &[],
                    &[],
                    &[],
                ));
                let new = async |state: &mut _, entry: &_| {
                    new_attachment_in_request(
                        state,
                        &noninteractive(),
                        entry,
                        "a.pdf",
                        &mut DecryptRequest::default(),
                    )
                    .await
                };
                let rbw::protocol::Response::NewAttachment {
                    key,
                    encrypted_key,
                    encrypted_name,
                } = new(&mut state, &note).await.unwrap()
                else {
                    panic!("another answer");
                };
                let key = rbw::base64::decode(key.as_str()).unwrap();
                assert_eq!(key.len(), 64);
                let inner = CipherString::new(&encrypted_key)
                    .unwrap()
                    .decrypt_key(around)
                    .unwrap();
                assert_eq!(inner.secret(), key);
                assert_eq!(
                    CipherString::new(&encrypted_name)
                        .unwrap()
                        .decrypt_symmetric(around, None)
                        .unwrap(),
                    b"a.pdf"
                );
                // the agent takes neither for one of the vault's
                assert_eq!(
                    code(
                        attachment_key(&mut state, &note, &encrypted_key)
                            .await
                    ),
                    rbw::protocol::ErrorCode::StaleValue
                );
                for value in [&encrypted_key, &encrypted_name] {
                    assert_eq!(
                        code(
                            decrypt(&mut state, &noninteractive(), value)
                                .await
                        ),
                        rbw::protocol::ErrorCode::StaleValue
                    );
                    assert!(!state.minted.contains(&fingerprint(value)));
                }

                // reprompt, by what the agent knows, not by the local copy
                let open = rbw::db::Entry {
                    master_password_reprompt:
                        rbw::api::CipherRepromptType::None,
                    ..bank.clone()
                };
                for entry in [&bank, &open] {
                    assert_eq!(
                        code(new(&mut state, entry).await),
                        rbw::protocol::ErrorCode::RepromptRequired
                    );
                }
                // also when another entry of the local copy has its key
                if with_key {
                    let trap = rbw::db::Entry {
                        key: bank.key.clone(),
                        ..note.clone()
                    };
                    assert_eq!(
                        code(new(&mut state, &trap).await),
                        rbw::protocol::ErrorCode::RepromptRequired
                    );
                }
                state.unlock_entry("bank");
                new(&mut state, &bank).await.unwrap();

                // a key that isn't an item's, and values that the agent
                // doesn't know
                for unknown in [
                    rbw::db::Entry {
                        key: Some(wrap(&generate(cbc))),
                        ..note.clone()
                    },
                    rbw::db::Entry {
                        notes: Some(encrypt(around, "older notes")),
                        ..note.clone()
                    },
                ] {
                    assert_eq!(
                        code(new(&mut state, &unknown).await),
                        rbw::protocol::ErrorCode::StaleValue
                    );
                }
            }
        }
    }

    // whatever encryption of the key a caller names, and whatever entry of
    // the local copy it took it from
    #[tokio::test]
    async fn the_key_of_a_closed_entry_encrypts_nothing() {
        use rbw::cipherstring::CipherString;

        let account = keys();
        let new_key =
            || rbw::locked::Keys::generate(rbw::locked::KeyKind::AesCbcHmac);
        let wrap = |key: &_| {
            CipherString::encrypt_key(&account, key)
                .unwrap()
                .to_string()
        };
        let (note_key, bank_key, trashed_key) =
            (new_key(), new_key(), new_key());
        let entry = |id: &str, key: &_, reprompt| rbw::db::Entry {
            key: Some(wrap(key)),
            ..login(key, id, "password", reprompt)
        };
        let note = entry("note", &note_key, false);
        let bank = entry("bank", &bank_key, true);
        let trashed = wrap(&trashed_key);
        let mut state =
            crate::state::State::unlocked_for_test(account.clone());
        state.set_known(crate::reprompt::Known::new(
            &[note.clone(), bank.clone()],
            &[],
            &[],
            &[rbw::db::ItemKey {
                org_id: None,
                key: trashed.clone(),
            }],
        ));
        let encrypted = async |state: &mut _, key: Option<&str>| {
            encrypt_in_request(
                state,
                &noninteractive(),
                "new",
                key,
                None,
                &mut DecryptRequest::default(),
            )
            .await
        };
        let older = wrap(&bank_key);
        // an entry's own key, one of an entry that rbw doesn't know yet, and
        // the account's
        for open in [note.key.clone(), Some(wrap(&new_key())), None] {
            encrypted(&mut state, open.as_deref()).await.unwrap();
        }
        for closed in [&bank.key.clone().unwrap(), &older] {
            assert_eq!(
                code(encrypted(&mut state, Some(closed)).await),
                rbw::protocol::ErrorCode::RepromptRequired
            );
        }
        for closed in [&trashed, &wrap(&trashed_key)] {
            assert_eq!(
                code(encrypted(&mut state, Some(closed)).await),
                rbw::protocol::ErrorCode::StaleValue
            );
        }

        // a person can take longer in an editor than an entry stays open
        state.unlock_entry("bank");
        state.unlocked_entries.clear();
        for key in [&bank.key.clone().unwrap(), &older] {
            encrypted(&mut state, Some(key)).await.unwrap();
        }
        state.clear();
        assert!(!state.opened_entry("bank"));
    }

    // a V2 account keeps the attachments of a sealed item outside of it,
    // under the item's key
    #[tokio::test]
    async fn a_view_keeps_the_attachments_of_its_item() {
        let keys = keys();
        let bank = rbw::db::Entry {
            attachments: Some(vec![attachment(
                encrypt(&keys, "statement.pdf"),
                &rbw::cipherstring::CipherString::encrypt_key(
                    &keys,
                    &rbw::locked::Keys::generate(
                        rbw::locked::KeyKind::AesCbcHmac,
                    ),
                )
                .unwrap(),
            )]),
            ..login(&keys, "bank", "bank password", true)
        };
        let sealed_bank = as_sealed(&bank, sealed(&keys, &bank));
        let mut state = state(std::slice::from_ref(&sealed_bank));
        let view = open_entry(&mut state, &sealed_bank).unwrap();
        assert_eq!(view.attachments, bank.attachments);
        let name = view.attachments()[0].file_name.clone();
        let read = async |state: &mut _| {
            decrypt(state, &noninteractive(), &name).await
        };
        assert_eq!(
            code(read(&mut state).await),
            rbw::protocol::ErrorCode::RepromptRequired
        );
        state.unlock_entry("bank");
        assert_eq!(read(&mut state).await.unwrap(), "statement.pdf");
    }

    // The organizations' keys come from the local copy of the vault, where
    // a program can add one it knows. Had a view carried the views' key
    // encrypted with the key its caller names, that program would read
    // every view by itself.
    #[tokio::test]
    async fn a_view_carries_no_key() {
        let keys = keys();
        let bank = login(&keys, "bank", "bank password", true);
        let sealed_bank = as_sealed(&bank, sealed(&keys, &bank));
        let mut state = state(std::slice::from_ref(&sealed_bank));
        let mut planted = rbw::locked::Vec::new();
        planted.extend((0..64).map(|i: u8| i.wrapping_mul(11)));
        let planted = rbw::locked::Keys::new(planted);
        state
            .org_keys
            .as_mut()
            .unwrap()
            .insert("planted".to_string(), planted.clone());
        let own = login(&planted, "own", "x", false);
        let own = rbw::db::Entry {
            org_id: Some("planted".to_string()),
            key: Some(
                rbw::cipherstring::CipherString::encrypt_key(
                    &planted, &planted,
                )
                .unwrap()
                .to_string(),
            ),
            ..as_sealed(&own, sealed(&planted, &own))
        };
        assert_eq!(open_entry(&mut state, &own).unwrap().key, None);

        let view = open_entry(&mut state, &sealed_bank).unwrap();
        assert_eq!(view.key, None);
        let rbw::db::EntryData::Login {
            password: Some(password),
            ..
        } = &view.data
        else {
            unreachable!()
        };
        // the agent reads the view whatever key the caller names, and
        // keeps what reprompt closes closed
        for org_id in [None, Some("planted")] {
            let mut request = DecryptRequest::default();
            let name = decrypt_in_request(
                &mut state,
                &noninteractive(),
                &view.name,
                None,
                org_id,
                &mut request,
            )
            .await
            .unwrap();
            assert_eq!(*name, "bank");
            assert_eq!(
                code(
                    decrypt_in_request(
                        &mut state,
                        &noninteractive(),
                        password,
                        None,
                        org_id,
                        &mut request,
                    )
                    .await
                ),
                rbw::protocol::ErrorCode::RepromptRequired
            );
        }
    }

    // The V2 account of the fixtures (see tools/v2-fixtures): what a sync
    // of it brings, and what unlocking it gives.
    fn v2_account() -> (rbw::api::SyncData, rbw::actions::Unlocked) {
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../../testdata/v2-account.json"
        ))
        .unwrap();
        let profile = &fixture["sync"]["profile"];
        let text =
            |value: &serde_json::Value| value.as_str().unwrap().to_string();
        let keys = &profile["accountKeys"];
        let synced = rbw::api::SyncData {
            account_keys: Some(rbw::db::AccountKeys {
                wrapped_signing_key: text(
                    &keys["signatureKeyPair"]["wrappedSigningKey"],
                ),
                signed_public_key: text(
                    &keys["publicKeyEncryptionKeyPair"]["signedPublicKey"],
                ),
                security_state: text(&keys["securityState"]["securityState"]),
            }),
            protected_key: text(&profile["key"]),
            protected_private_key: text(&profile["privateKey"]),
            protected_org_keys: profile["organizations"]
                .as_array()
                .unwrap()
                .iter()
                .map(|org| (text(&org["id"]), text(&org["key"])))
                .collect(),
            user_id: text(&profile["id"]),
            entries: vec![],
            folders: vec![],
            organizations: vec![],
            collections: vec![],
            left_out_keys: vec![],
            unknown_items: vec![],
        };
        let mut password = rbw::locked::Vec::new();
        password.extend(fixture["password"].as_str().unwrap().bytes());
        let unlocked = rbw::actions::unlock(
            fixture["email"].as_str().unwrap(),
            &rbw::locked::Password::new(password),
            rbw::api::KdfType::Pbkdf2,
            u32::try_from(fixture["iterations"].as_u64().unwrap()).unwrap(),
            None,
            None,
            &synced.protected_key,
            &synced.protected_private_key,
            &synced.protected_org_keys,
            synced.account_keys.as_ref(),
            None,
        )
        .unwrap();
        (synced, unlocked)
    }

    #[test]
    fn an_unlock_leaves_its_security_version_and_macs_in_the_local_copy() {
        let (_, unlocked) = v2_account();
        let known = crate::reprompt::Known::new(&[], &[], &[], &[]);
        let mut db = rbw::db::Db::new();
        assert!(note_unlock(&mut db, None, &unlocked));
        assert_eq!(db.security_version, Some(2));
        assert_eq!(db.known_mac, None);
        // after a sync while the vault was locked
        assert!(note_unlock(&mut db, Some(&known), &unlocked));
        assert!(crate::reprompt::trusted(&unlocked.keys, &db).is_some());
        assert!(!note_unlock(&mut db, Some(&known), &unlocked));
        // never down, and a V1 account has none
        db.security_version = Some(3);
        assert!(!note_unlock(&mut db, Some(&known), &unlocked));
        assert_eq!(db.security_version, Some(3));
        let v1 = rbw::actions::Unlocked {
            keys: keys(),
            org_keys: std::collections::HashMap::new(),
            security_version: 1,
        };
        let mut db = rbw::db::Db::new();
        assert!(!note_unlock(&mut db, None, &v1));
        assert_eq!(db.security_version, None);
    }

    fn v1_sync(user_id: &str) -> rbw::api::SyncData {
        rbw::api::SyncData {
            account_keys: None,
            protected_key: encrypt(&keys(), "key"),
            protected_private_key: encrypt(&keys(), "private key"),
            protected_org_keys: std::collections::HashMap::new(),
            user_id: user_id.to_string(),
            entries: vec![],
            folders: vec![],
            organizations: vec![],
            collections: vec![],
            left_out_keys: vec![],
            unknown_items: vec![],
        }
    }

    #[tokio::test]
    async fn a_wait_for_the_state_or_the_local_copy_leaves_the_other() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("db.json");
        let state = std::sync::Arc::new(tokio::sync::Mutex::new(
            crate::state::State::unlocked_for_test(keys()),
        ));
        let lock_both = || {
            let (state, file) = (state.clone(), file.clone());
            tokio::spawn(
                async move { lock_with_db(&state, file).await.map(drop) },
            )
        };
        let pause = std::time::Duration::from_millis(50);

        // a prompt has the state
        let prompt = state.lock().await;
        let waiting = lock_both();
        tokio::time::sleep(pause).await;
        assert!(rbw::db_file::Held::now(&file).is_some());
        assert!(!waiting.is_finished());
        drop(prompt);
        waiting.await.unwrap().unwrap();

        // another process has the local copy
        let held = rbw::db_file::Held::now(&file).unwrap();
        let waiting = lock_both();
        tokio::time::sleep(pause).await;
        for _ in 0..10 {
            drop(tokio::time::timeout(pause, state.lock()).await.unwrap());
        }
        assert!(!waiting.is_finished());
        drop(held);
        waiting.await.unwrap().unwrap();
    }

    fn no_known() -> crate::reprompt::Known {
        crate::reprompt::Known::new(&[], &[], &[], &[])
    }

    // The id comes with the keys, from the server that would roll them
    // back.
    #[tokio::test]
    async fn no_sync_lifts_the_security_version_an_account_had() {
        let state = crate::state::State::unlocked_for_test(keys());
        for user_id in ["account", "another account"] {
            let mut db = rbw::db::Db {
                user_id: Some("account".to_string()),
                security_version: Some(2),
                ..rbw::db::Db::new()
            };
            let learned =
                learn_sync(&state, &mut db, v1_sync(user_id), &no_known());
            assert!(matches!(
                learned,
                Err(rbw::error::Error::AccountKeysRolledBack)
            ));
            assert_eq!(db.security_version, Some(2));
            assert_eq!(db.user_id.as_deref(), Some("account"));
            assert_eq!(db.protected_key, None);
        }
    }

    #[tokio::test]
    async fn a_sync_that_brings_another_account_key_locks_the_vault() {
        // unlocked before another client moved the account to V2
        let mut state = crate::state::State::unlocked_for_test(keys());
        let old = v1_sync("account");
        let mut db = rbw::db::Db {
            protected_private_key: Some(old.protected_private_key),
            ..rbw::db::Db::new()
        };
        let (synced, _) = v2_account();
        let learned =
            learn_sync(&state, &mut db, synced, &no_known()).unwrap();
        // the local copy holds the account as it is now, with no MAC from
        // a key that isn't the account's
        assert!(db.account_keys.is_some());
        assert_eq!(db.known_mac, None);
        learned.apply(&mut state);
        assert!(state.needs_unlock());
    }

    #[tokio::test]
    async fn a_sync_brings_an_unlocked_vault_the_keys_the_account_has_now() {
        let (synced, unlocked) = v2_account();
        let organizations: Vec<_> =
            synced.protected_org_keys.keys().cloned().collect();
        assert_ne!(organizations, Vec::<String>::new());
        // unlocked before the account joined its organizations and moved
        // its security version up
        let mut state = crate::state::State::unlocked_for_test(unlocked.keys);
        assert_eq!(state.security_version, 1);
        let mut db = rbw::db::Db::new();
        let learned =
            learn_sync(&state, &mut db, synced, &no_known()).unwrap();
        assert_eq!(db.security_version, Some(2));
        assert!(db.known_mac.is_some());
        learned.apply(&mut state);
        assert!(!state.needs_unlock());
        assert_eq!(state.security_version, 2);
        for organization in &organizations {
            assert!(state.key(Some(organization)).is_some());
        }

        // and a sync that changes none of the keys leaves them be
        let (synced, _) = v2_account();
        let learned =
            learn_sync(&state, &mut db, synced, &no_known()).unwrap();
        assert!(matches!(learned.keys, KeysAfterSync::Same));
    }

    // an SSO login that waits for the browser on a port of its own
    #[tokio::test]
    async fn a_login_shows_its_client_the_sso_page_and_stops_when_it_hangs_up(
    ) {
        use tokio::io::AsyncBufReadExt as _;

        let _guard = crate::SPAWN_LOCK.lock().await;

        let (client, agent) = tokio::net::UnixStream::pair().unwrap();
        let mut sock = crate::sock::Sock::new(agent);
        let (notices, shown) = tokio::sync::mpsc::unbounded_channel();
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let port = listener.local_addr().unwrap().port();
        let login = async move {
            let _listener = listener;
            notices
                .send("Open https://sso.example.com".to_string())
                .unwrap();
            std::future::pending::<rbw::error::Result<()>>().await
        };
        let person = async move {
            let mut lines = tokio::io::BufReader::new(client).lines();
            let line = lines.next_line().await.unwrap().unwrap();
            // Ctrl-C
            drop(lines);
            line
        };
        let (result, line) = tokio::join!(
            tokio::time::timeout(
                std::time::Duration::from_secs(5),
                for_client(&mut sock, shown, login)
            ),
            person
        );
        assert_eq!(
            line,
            r#"{"type":"Progress","message":"Open https://sso.example.com"}"#
        );
        assert!(matches!(
            result.expect("the login stops when the client hangs up"),
            Err(rbw::error::Error::ClientHungUp)
        ));
        assert!(tokio::net::TcpListener::bind(("127.0.0.1", port))
            .await
            .is_ok());
    }

    #[tokio::test]
    async fn a_failed_sync_is_kept_until_one_succeeds() {
        let at = std::time::UNIX_EPOCH
            + std::time::Duration::from_secs(1_798_797_600);
        let failed = |message: String| {
            anyhow::Error::new(rbw::error::Error::RequestUnauthorized)
                .context(message)
                .context("failed to sync database from server")
        };

        // nothing to tell of a profile that isn't logged in
        let mut db = rbw::db::Db::new();
        assert!(!note_sync_error(
            &mut db,
            &anyhow::anyhow!("failed to find access token in db"),
            at
        ));
        assert_eq!(db.sync_error, None);
        // but for the sync that found its login gone, and forgot it
        assert!(note_sync_error(
            &mut db,
            &anyhow::Error::new(rbw::error::Error::RefreshTokenInvalid),
            at
        ));
        assert_eq!(db.sync_error.unwrap().code(), "not_logged_in");

        let mut db = rbw::db::Db {
            access_token: Some("access-token".to_string()),
            refresh_token: Some("refresh-token".to_string()),
            kdf: Some(rbw::api::KdfType::Pbkdf2),
            iterations: Some(600_000),
            protected_key: Some("2.key".to_string()),
            last_sync: Some("2026-11-26T10:00:00Z".to_string()),
            ..rbw::db::Db::new()
        };
        assert!(note_sync_error(
            &mut db,
            &failed("sent access-token and refresh-token".to_string()),
            at
        ));
        let error = db.sync_error.clone().unwrap();
        assert_eq!(error.code(), "not_logged_in");
        assert_eq!(error.at, "2027-01-01T10:00:00Z");
        assert_eq!(
            error.message,
            "failed to sync database from server: sent [redacted] and \
             [redacted]: api request unauthorized"
        );
        // the last success stays as it was
        assert_eq!(db.last_sync.as_deref(), Some("2026-11-26T10:00:00Z"));

        // a later failure replaces it
        let later = at + std::time::Duration::from_secs(60);
        assert!(note_sync_error(
            &mut db,
            &rbw::error::coded(
                rbw::protocol::ErrorCode::Network,
                "the server can't be reached"
            ),
            later
        ));
        assert_eq!(db.sync_error.as_ref().unwrap().code(), "network");
        assert_eq!(
            db.sync_error.as_ref().unwrap().at,
            "2027-01-01T10:01:00Z"
        );

        // and a sync that succeeds clears it, and leaves the tokens, which
        // another process can have refreshed during the sync
        let state = crate::state::State::unlocked_for_test(keys());
        let _learned =
            learn_sync(&state, &mut db, v1_sync("account"), &no_known())
                .unwrap();
        assert_eq!(db.sync_error, None);
        assert_ne!(db.last_sync.as_deref(), Some("2026-11-26T10:00:00Z"));
    }
}
