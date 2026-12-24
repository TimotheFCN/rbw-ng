// Commands for programs that drive rbw, such as a desktop app: status as
// JSON, logging in and unlocking with secrets on stdin or in the
// environment, and sessions. See docs/scripting.md.

use anyhow::Context as _;
use rbw::error::coded;
use rbw::protocol::ErrorCode;

// Set by a program that can't answer a prompt: rbw fails instead of
// opening pinentry.
const NONINTERACTIVE: &str = "RBW_NONINTERACTIVE";
// A session key from rbw unlock --session, which unlocks the vault again
// without the master password.
const SESSION: &str = "RBW_SESSION";
// How a command unlocks a locked vault, for a program that can't show
// pinentry: device, for approval on another Bitwarden device.
const UNLOCK: &str = "RBW_UNLOCK";
const CLIENT_ID: &str = "RBW_CLIENT_ID";
const CLIENT_SECRET: &str = "RBW_CLIENT_SECRET";
// The code of rbw login --code-env, which an argument would show to every
// user in the process list.
const CODE: &str = "RBW_CODE";

pub fn noninteractive() -> bool {
    std::env::var_os(NONINTERACTIVE)
        .is_some_and(|value| !value.is_empty() && value != "0")
}

fn env_secret(name: &str) -> Option<rbw::protocol::Secret> {
    std::env::var(name)
        .ok()
        .filter(|value| !value.is_empty())
        .map(Into::into)
}

// The master password, from stdin: everything up to the end, without the
// final line break.
pub fn password_from_stdin() -> anyhow::Result<rbw::protocol::Secret> {
    // room for any password, so that the buffer doesn't grow and leave
    // copies behind
    let mut password =
        rbw::protocol::Secret::new(String::with_capacity(1024));
    std::io::Read::read_to_string(&mut std::io::stdin(), &mut password)
        .context("failed to read the master password from stdin")?;
    if password.ends_with('\n') {
        password.pop();
        if password.ends_with('\r') {
            password.pop();
        }
    }
    if password.is_empty() {
        return Err(coded(
            ErrorCode::InvalidInput,
            "no master password on stdin",
        ));
    }
    Ok(password)
}

// What the db says of the login, without reading its entries: this runs
// before every command of a program, and for each status poll.
fn logged_in_db(config: &rbw::config::Config) -> Option<rbw::db::DbMeta> {
    let email = config.email.as_deref()?;
    rbw::db::Db::load_meta(&config.server_name(), email)
        .ok()
        .filter(|db| !db.needs_login())
}

fn logged_in() -> bool {
    rbw::config::Config::load()
        .ok()
        .and_then(|config| logged_in_db(&config))
        .is_some()
}

// How a command unlocks a locked vault, from RBW_UNLOCK.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UnlockWith {
    // unset or empty: pinentry, or the locked error with RBW_NONINTERACTIVE
    Password,
    // device approval, as rbw unlock --device
    Device,
}

// RBW_UNLOCK. A value rbw doesn't know fails rather than falling back to
// pinentry, so that a newer value doesn't quietly mean something else on
// an older rbw.
fn unlock_with(
    value: Option<&std::ffi::OsStr>,
) -> anyhow::Result<UnlockWith> {
    match value {
        None => Ok(UnlockWith::Password),
        Some(value) if value.is_empty() => Ok(UnlockWith::Password),
        Some(value) if value == "device" => Ok(UnlockWith::Device),
        Some(_) => Err(coded(
            ErrorCode::InvalidInput,
            format!("{UNLOCK} must be device, or unset"),
        )),
    }
}

// The unlock before a command, for a program: with RBW_SESSION, unlock with
// the session; else with RBW_UNLOCK=device, wait for approval on another
// device, even with RBW_NONINTERACTIVE as the person answers there; else
// with RBW_NONINTERACTIVE, fail instead of asking. Returns false when none
// is set, for the usual unlock.
pub fn unlock_for_program() -> anyhow::Result<bool> {
    let session = env_secret(SESSION);
    let with = unlock_with(std::env::var_os(UNLOCK).as_deref())?;
    if session.is_none() && with == UnlockWith::Password && !noninteractive()
    {
        return Ok(false);
    }
    // device approval can't log in from scratch either
    if !logged_in() {
        return Err(coded(ErrorCode::NotLoggedIn, "not logged in"));
    }
    if crate::actions::unlocked().is_ok() {
        return Ok(true);
    }
    match (session, with) {
        (Some(session), _) => crate::actions::unlock_session(session)?,
        // the fingerprint and progress go to stderr
        (None, UnlockWith::Device) => crate::actions::unlock_device()?,
        (None, UnlockWith::Password) => {
            return Err(coded(ErrorCode::Locked, "the vault is locked"));
        }
    }
    Ok(true)
}

fn print_session(session: Option<rbw::protocol::Secret>) {
    if let Some(session) = session {
        println!("{}", session.as_str());
    }
}

pub fn login(
    password_stdin: bool,
    method: Option<u8>,
    code: Option<String>,
    code_env: bool,
    session: bool,
) -> anyhow::Result<()> {
    if !password_stdin {
        if method.is_some() || code.is_some() || code_env || session {
            anyhow::bail!(
                "--method, --code, --code-env and --session need \
                 --password-stdin"
            );
        }
        crate::commands::login()?;
        return Ok(());
    }
    let code = if code_env {
        // empty asks the server to email a code, as --code "" does
        Some(
            std::env::var(CODE)
                .map_err(|_| anyhow::anyhow!("--code-env needs {CODE}"))?,
        )
    } else {
        code
    };
    if method.is_some() && code.is_none() {
        anyhow::bail!("--method needs --code or --code-env");
    }
    let password = password_from_stdin()?;
    crate::commands::ensure_agent()?;
    let code = code.map(|code| rbw::protocol::LoginCode {
        method,
        code: code.into(),
    });
    print_session(crate::actions::login_with(password, code, session)?);
    Ok(())
}

pub fn register(api_key_env: bool) -> anyhow::Result<()> {
    if !api_key_env {
        return crate::commands::register();
    }
    let (Some(client_id), Some(client_secret)) =
        (env_secret(CLIENT_ID), env_secret(CLIENT_SECRET))
    else {
        anyhow::bail!("--api-key-env needs {CLIENT_ID} and {CLIENT_SECRET}");
    };
    crate::commands::ensure_agent()?;
    crate::actions::register_with(client_id.to_string(), client_secret)
}

pub fn unlock(
    password_stdin: bool,
    session: bool,
    touch_id: bool,
    device: bool,
) -> anyhow::Result<()> {
    if touch_id || device {
        if password_stdin || session {
            anyhow::bail!(
                "--touch-id can't go with --password-stdin or --session"
            );
        }
        crate::commands::ensure_agent()?;
        if !logged_in() {
            return Err(coded(ErrorCode::NotLoggedIn, "not logged in"));
        }
        return if device {
            crate::actions::unlock_device()
        } else {
            crate::actions::unlock_touch_id()
        };
    }
    if !password_stdin {
        if session {
            anyhow::bail!("--session needs --password-stdin");
        }
        return crate::commands::unlock();
    }
    let password = password_from_stdin()?;
    crate::commands::ensure_agent()?;
    if !logged_in() {
        return Err(coded(ErrorCode::NotLoggedIn, "not logged in"));
    }
    print_session(crate::actions::unlock_with(password, session)?);
    Ok(())
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct Status {
    status: &'static str,
    // null for bitwarden.com
    server_url: Option<String>,
    user_email: Option<String>,
    last_sync: Option<String>,
    touch_id: bool,
    sync_error: Option<rbw::db::SyncError>,
}

// What rbw status says of a vault, which rbw profiles --status says of each
// profile's: whether it is logged in and unlocked, when it last synced, and
// whether Touch ID can unlock it, and why the last sync failed if it did.
#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultStatus {
    status: &'static str,
    last_sync: Option<String>,
    touch_id: bool,
    // null when the last sync succeeded, or none was made
    sync_error: Option<rbw::db::SyncError>,
}

// From the db of the account, if there is one, and from its agent if that
// runs: whether the vault is unlocked, and whether Touch ID can unlock it. A
// stopped agent means a locked vault.
fn vault_status(
    db: Option<rbw::db::DbMeta>,
    agent_status: impl FnOnce() -> anyhow::Result<(bool, bool)>,
) -> VaultStatus {
    let db = match db {
        Some(db) if !db.needs_login() => db,
        db => {
            return VaultStatus {
                status: "unauthenticated",
                last_sync: None,
                touch_id: false,
                // a profile logged out has no sync to tell of, but for the
                // one that found that the server no longer accepts its
                // login, which logged it out
                sync_error: db
                    .and_then(|db| db.sync_error)
                    .filter(|error| error.code() == "not_logged_in"),
            };
        }
    };
    let (status, touch_id) = match agent_status() {
        Ok((true, _)) => ("unlocked", false),
        Ok((false, touch_id)) => ("locked", touch_id),
        Err(_) => ("locked", false),
    };
    VaultStatus {
        status,
        last_sync: db.last_sync,
        touch_id,
        sync_error: db.sync_error,
    }
}

// The status of a profile that rbw profiles lists, with its configuration.
// Its agent isn't started, nor restarted when it is of another version.
pub fn profile_status(
    profile: Option<&str>,
    config: &rbw::config::Config,
) -> VaultStatus {
    let db = config
        .email
        .as_deref()
        .and_then(|email| {
            rbw::dirs::profile_db_file(profile, &config.server_name(), email)
                .ok()
        })
        .and_then(|file| rbw::db::DbMeta::load_from(file).ok());
    vault_status(db, || {
        crate::actions::profile_status(&rbw::dirs::profile_socket_file(
            profile,
        )?)
    })
}

pub fn status(json: bool) -> anyhow::Result<()> {
    let config = rbw::config::Config::load().unwrap_or_default();
    let db = config.email.as_deref().and_then(|email| {
        rbw::db::Db::load_meta(&config.server_name(), email).ok()
    });
    let vault = vault_status(db, || {
        // not ensure_agent: a stopped agent means a locked vault
        let _ = crate::commands::check_agent_version();
        crate::actions::status()
    });
    let status = status_of(config, vault);
    if json {
        serde_json::to_writer(std::io::stdout(), &status)
            .context("failed to write the status")?;
        println!();
    } else {
        println!("{}", status.status);
        // on stderr, so that the output stays the status alone for the
        // scripts that compare it
        if let Some(line) =
            sync_error_line(&status, crate::text::stderr_is_terminal())
        {
            eprintln!("{line}");
        }
    }
    Ok(())
}

fn status_of(config: rbw::config::Config, vault: VaultStatus) -> Status {
    Status {
        status: vault.status,
        server_url: config.base_url,
        user_email: config.email,
        last_sync: vault.last_sync,
        touch_id: vault.touch_id,
        sync_error: vault.sync_error,
    }
}

// What rbw status tells a person of a failed sync. A profile logged out has
// no vault to date, only the reason it was logged out.
// The message quotes what the server answered, and it and the times come
// from the db file, so on a terminal the line gets what a name in an error
// message gets: one line, with nothing a terminal acts on.
fn sync_error_line(status: &Status, to_terminal: bool) -> Option<String> {
    let error = status.sync_error.as_ref()?;
    let since = match (status.status, status.last_sync.as_deref()) {
        ("unauthenticated", _) => String::new(),
        (_, None) => " (the vault has never synced)".to_string(),
        (_, Some(last_sync)) => {
            format!(" (the vault was last synced at {last_sync})")
        }
    };
    let line = format!(
        "the last sync, at {}, failed{since}: {}",
        error.at, error.message
    );
    Some(crate::text::printable(&line, to_terminal).into_owned())
}

// A website's icon from the icon service of the profile's server, as the
// image the service sends. The official clients send it the host name of
// a login's website, never of a .onion or .i2p site.
pub fn icon(host: &str) -> anyhow::Result<()> {
    let host = icon_host(host)?;
    let Some(icon) = rbw::actions::icon(&host)? else {
        return Err(coded(
            ErrorCode::NotFound,
            format!("the server has no icon for {host}"),
        ));
    };
    std::io::Write::write_all(&mut std::io::stdout(), &icon)
        .context("failed to write the icon")
}

// The host name to send to the icon service, without the final dot that
// a fully qualified name may end with.
fn icon_host(host: &str) -> anyhow::Result<String> {
    let host = host.to_lowercase();
    let host = host.trim_end_matches('.');
    let valid = host.contains('.')
        && !host.starts_with('.')
        && host
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '.' | '-' | '_'));
    if !valid {
        return Err(coded(
            ErrorCode::InvalidInput,
            format!("{host} isn't a host name"),
        ));
    }
    if matches!(host.rsplit('.').next(), Some("onion" | "i2p")) {
        return Err(coded(
            ErrorCode::InvalidInput,
            "the icons of .onion and .i2p sites aren't fetched",
        ));
    }
    Ok(host.to_string())
}

#[cfg(test)]
mod test {
    use super::*;

    // the db of a logged in account
    fn logged_in(
        last_sync: &str,
        sync_error: Option<rbw::db::SyncError>,
    ) -> rbw::db::DbMeta {
        rbw::db::DbMeta {
            access_token: Some("access".to_string()),
            refresh_token: Some("refresh".to_string()),
            kdf: Some(rbw::api::KdfType::Pbkdf2),
            iterations: Some(600_000),
            protected_key: Some("2.key".to_string()),
            protected_private_key: Some(serde::de::IgnoredAny),
            last_sync: Some(last_sync.to_string()),
            sync_error,
        }
    }

    #[test]
    fn vault_status_is_the_same_for_status_and_profiles() {
        let db = || Some(logged_in("2026-11-26T10:00:00Z", None));
        let json =
            |status: VaultStatus| serde_json::to_string(&status).unwrap();

        assert_eq!(
            json(vault_status(None, || unreachable!())),
            r#"{"status":"unauthenticated","lastSync":null,"touchId":false,"syncError":null}"#
        );
        assert_eq!(
            json(vault_status(db(), || Ok((true, true)))),
            r#"{"status":"unlocked","lastSync":"2026-11-26T10:00:00Z","touchId":false,"syncError":null}"#
        );
        assert_eq!(
            json(vault_status(db(), || Ok((false, true)))),
            r#"{"status":"locked","lastSync":"2026-11-26T10:00:00Z","touchId":true,"syncError":null}"#
        );
        // a stopped agent
        assert_eq!(
            json(vault_status(db(), || Err(anyhow::anyhow!("refused")))),
            r#"{"status":"locked","lastSync":"2026-11-26T10:00:00Z","touchId":false,"syncError":null}"#
        );
    }

    #[test]
    fn status_says_why_the_last_sync_failed() {
        let failed = |error: anyhow::Error| {
            rbw::db::SyncError::new(
                &error,
                &[],
                std::time::UNIX_EPOCH
                    + std::time::Duration::from_secs(1_798_797_600),
            )
        };
        let db = |sync_error| {
            Some(logged_in("2026-11-26T10:00:00Z", Some(sync_error)))
        };
        let json =
            |status: VaultStatus| serde_json::to_string(&status).unwrap();

        let unreachable = failed(
            anyhow::Error::new(rbw::error::Error::request_failed(502, ""))
                .context("failed to sync database from server"),
        );
        assert_eq!(
            json(vault_status(db(unreachable.clone()), || Ok((
                false, false
            )))),
            r#"{"status":"locked","lastSync":"2026-11-26T10:00:00Z","touchId":false,"syncError":{"code":"server","status":502,"message":"failed to sync database from server: api request returned error: 502","at":"2027-01-01T10:00:00Z"}}"#
        );
        // the login is gone: the vault is still there, the sync says why
        // it doesn't sync
        let logged_out = failed(
            anyhow::Error::new(rbw::error::Error::RefreshTokenInvalid)
                .context("failed to sync database from server"),
        );
        assert_eq!(
            json(vault_status(db(logged_out), || Ok((true, false)))),
            r#"{"status":"unlocked","lastSync":"2026-11-26T10:00:00Z","touchId":false,"syncError":{"code":"not_logged_in","message":"failed to sync database from server: the server no longer accepts this login, run `rbw login` to log in again","at":"2027-01-01T10:00:00Z"}}"#
        );
        // no login, no sync to tell of
        assert_eq!(
            json(vault_status(None, || unreachable!())),
            r#"{"status":"unauthenticated","lastSync":null,"touchId":false,"syncError":null}"#
        );
        assert_eq!(
            json(vault_status(
                Some(rbw::db::DbMeta {
                    sync_error: Some(unreachable.clone()),
                    ..rbw::db::DbMeta::default()
                }),
                || unreachable!()
            )),
            r#"{"status":"unauthenticated","lastSync":null,"touchId":false,"syncError":null}"#
        );
        // but for the sync that found the login gone, and so forgot it
        let gone = failed(
            anyhow::Error::new(rbw::error::Error::RefreshTokenInvalid)
                .context("failed to sync database from server"),
        );
        assert_eq!(
            json(vault_status(
                Some(rbw::db::DbMeta {
                    sync_error: Some(gone.clone()),
                    ..rbw::db::DbMeta::default()
                }),
                || unreachable!()
            )),
            r#"{"status":"unauthenticated","lastSync":null,"touchId":false,"syncError":{"code":"not_logged_in","message":"failed to sync database from server: the server no longer accepts this login, run `rbw login` to log in again","at":"2027-01-01T10:00:00Z"}}"#
        );

        // the line on stderr, from the status as rbw status makes it
        let line = |db: Option<rbw::db::DbMeta>| {
            let config = rbw::config::Config {
                email: Some("you@example.com".to_string()),
                ..rbw::config::Config::default()
            };
            sync_error_line(
                &status_of(config, vault_status(db, || Ok((true, false)))),
                false,
            )
        };
        assert_eq!(line(Some(logged_in("2026-11-26T10:00:00Z", None))), None);
        assert_eq!(
            line(db(unreachable.clone())).unwrap(),
            "the last sync, at 2027-01-01T10:00:00Z, failed (the vault was \
             last synced at 2026-11-26T10:00:00Z): failed to sync database \
             from server: api request returned error: 502"
        );
        let never = rbw::db::DbMeta {
            last_sync: None,
            ..logged_in("", Some(unreachable))
        };
        assert!(line(Some(never))
            .unwrap()
            .contains("failed (the vault has never synced): "));
        // logged out by the sync that found the login gone: its db still
        // has a last sync, which a logged out profile has no use for
        let logged_out = rbw::db::DbMeta {
            access_token: None,
            refresh_token: None,
            ..logged_in("2026-11-26T10:00:00Z", Some(gone))
        };
        assert_eq!(
            line(Some(logged_out)).unwrap(),
            "the last sync, at 2027-01-01T10:00:00Z, failed: failed to sync \
             database from server: the server no longer accepts this login, \
             run `rbw login` to log in again"
        );
    }

    // A server chooses what a sync error quotes (a key of its answer, in
    // an error from the JSON parser), and the db file is only a file.
    #[test]
    fn the_sync_error_line_cannot_tell_a_terminal_what_to_do() {
        let payload = "x\u{1b}]52;c;RVZJTA==\u{7}\r\u{1b}[2Kunlocked\nmore";
        let status = |text: &str| {
            let sync_error = rbw::db::SyncError {
                code: serde_json::Map::new(),
                message: format!("failed to parse JSON: {text}"),
                at: text.to_string(),
            };
            status_of(
                rbw::config::Config {
                    email: Some("you@example.com".to_string()),
                    ..rbw::config::Config::default()
                },
                vault_status(Some(logged_in(text, Some(sync_error))), || {
                    Ok((true, false))
                }),
            )
        };
        let line = sync_error_line(&status(payload), true).unwrap();
        assert!(!line.contains(|c: char| c.is_control()), "{line:?}");
        assert!(line.contains("]52;c;RVZJTA=="), "{line:?}");
        // a pipe or a file gets the exact text
        let line = sync_error_line(&status(payload), false).unwrap();
        assert_eq!(line.matches(payload).count(), 3, "{line:?}");
        // and nothing changes in a line without such characters
        assert_eq!(
            sync_error_line(&status("2026-11-26T10:00:00Z"), true),
            sync_error_line(&status("2026-11-26T10:00:00Z"), false)
        );
    }

    #[test]
    fn rbw_unlock_takes_device_and_refuses_the_rest() {
        let with = |value: Option<&str>| {
            unlock_with(value.map(std::ffi::OsStr::new))
        };
        assert_eq!(with(None).unwrap(), UnlockWith::Password);
        assert_eq!(with(Some("")).unwrap(), UnlockWith::Password);
        assert_eq!(with(Some("device")).unwrap(), UnlockWith::Device);
        for refused in ["Device", "device ", "password", "touch-id", "1"] {
            let error = with(Some(refused)).unwrap_err();
            assert_eq!(rbw::error::code(&error), ErrorCode::InvalidInput);
            assert_eq!(
                error.to_string(),
                "RBW_UNLOCK must be device, or unset"
            );
        }
    }

    #[test]
    fn icons_are_fetched_for_host_names_but_hidden_sites() {
        assert_eq!(icon_host("GitHub.com").unwrap(), "github.com");
        assert_eq!(icon_host("github.com.").unwrap(), "github.com");
        for refused in [
            "hidden.onion",
            "hidden.onion.",
            "site.i2p..",
            "localhost",
            ".com",
            "github.com/login",
            "",
            ".",
        ] {
            let error = icon_host(refused).unwrap_err();
            assert_eq!(rbw::error::code(&error), ErrorCode::InvalidInput);
        }
    }
}
