use std::{io::Read as _, os::unix::ffi::OsStringExt as _};

use anyhow::Context as _;

pub fn register() -> anyhow::Result<()> {
    simple_action(rbw::protocol::Action::Register)
}

pub fn login() -> anyhow::Result<()> {
    simple_action(rbw::protocol::Action::Login)
}

pub fn unlock() -> anyhow::Result<()> {
    simple_action(rbw::protocol::Action::Unlock)
}

pub fn unlocked() -> anyhow::Result<()> {
    match crate::sock::Sock::connect() {
        Ok(mut sock) => {
            sock.send(&rbw::protocol::Request::new(
                get_environment(),
                rbw::protocol::Action::CheckLock,
            ))?;

            let res = sock.recv()?;
            match res {
                rbw::protocol::Response::Ack => Ok(()),
                rbw::protocol::Response::Error { error, code } => {
                    Err(agent_error(error, code))
                }
                _ => Err(anyhow::anyhow!("unexpected message: {res:?}")),
            }
        }
        Err(e) => {
            if matches!(
                e.kind(),
                std::io::ErrorKind::ConnectionRefused
                    | std::io::ErrorKind::NotFound
            ) {
                anyhow::bail!("agent not running");
            }
            Err(e.into())
        }
    }
}

pub fn sync() -> anyhow::Result<()> {
    simple_action(rbw::protocol::Action::Sync)
}

pub fn lock() -> anyhow::Result<()> {
    simple_action(rbw::protocol::Action::Lock)
}

pub fn quit() -> anyhow::Result<()> {
    match crate::sock::Sock::connect() {
        Ok(mut sock) => {
            let pidfile = rbw::dirs::pid_file();
            let mut pid = String::new();
            std::fs::File::open(pidfile)?.read_to_string(&mut pid)?;
            let Some(pid) =
                rustix::process::Pid::from_raw(pid.trim_end().parse()?)
            else {
                anyhow::bail!("failed to read pid from pidfile");
            };
            sock.send(&rbw::protocol::Request::new(
                get_environment(),
                rbw::protocol::Action::Quit,
            ))?;
            wait_for_exit(pid);
            Ok(())
        }
        Err(e) => match e.kind() {
            // if the socket doesn't exist, or the socket exists but nothing
            // is listening on it, the agent must already be not running
            std::io::ErrorKind::ConnectionRefused
            | std::io::ErrorKind::NotFound => Ok(()),
            _ => Err(e.into()),
        },
    }
}

// decrypt a batch of cipherstrings with a single agent round trip; each
// item succeeds or fails individually
pub fn decrypt_many(
    items: Vec<rbw::protocol::DecryptItem>,
) -> anyhow::Result<Vec<Result<String, rbw::protocol::DecryptError>>> {
    let environment = get_environment();
    decrypt_many_with(items, &environment)
}

// like decrypt_many, but an item that would ask for the master password
// fails with RepromptRequired instead of opening pinentry
pub fn decrypt_many_noninteractive(
    items: Vec<rbw::protocol::DecryptItem>,
) -> anyhow::Result<Vec<Result<String, rbw::protocol::DecryptError>>> {
    let environment = get_environment().noninteractive();
    decrypt_many_with(items, &environment)
}

fn decrypt_many_with(
    items: Vec<rbw::protocol::DecryptItem>,
    environment: &rbw::protocol::Environment,
) -> anyhow::Result<Vec<Result<String, rbw::protocol::DecryptError>>> {
    if items.is_empty() {
        return Ok(vec![]);
    }

    let req = rbw::protocol::Request::new(
        environment.clone(),
        rbw::protocol::Action::DecryptMany { items },
    );
    let mut sock = connect()?;
    sock.send(&req)?;

    let res = sock.recv()?;
    match res {
        rbw::protocol::Response::DecryptMany { plaintexts } => {
            // a stale value fails the request, so that a command that
            // leaves out what it can't decrypt doesn't show the rest as if
            // it were the vault, and runs again instead (see
            // once_more_if_stale)
            if let Some(Err(stale)) = plaintexts.iter().find(|plaintext| {
                plaintext.as_ref().is_err_and(|error| {
                    error.code == Some(rbw::protocol::ErrorCode::StaleValue)
                })
            }) {
                return Err(stale.clone().into_error());
            }
            Ok(plaintexts
                .into_iter()
                .map(|plaintext| plaintext.map(into_string))
                .collect())
        }
        rbw::protocol::Response::Error { error, .. }
            if error.contains("unknown variant `DecryptMany`") =>
        {
            // an agent from before batch decryption with the same protocol
            // version (a development build, for example) can't parse the
            // request. its error quotes the whole request, so don't show it,
            // and decrypt one value per request like that agent expects.
            log::debug!("agent does not support DecryptMany, falling back");
            let (rbw::protocol::Action::DecryptMany { items }, _) =
                req.into_parts()
            else {
                unreachable!()
            };
            items
                .iter()
                .map(|item| decrypt_one(item, environment))
                .collect()
        }
        rbw::protocol::Response::Error { error, code } => {
            Err(agent_error(error, code).context("failed to decrypt"))
        }
        _ => Err(anyhow::anyhow!("unexpected message: {res:?}")),
    }
}

// decrypt a single cipherstring. connection and protocol problems are
// returned as errors, and a decryption failure reported by the agent as the
// inner Err, matching one item of decrypt_many.
fn decrypt_one(
    item: &rbw::protocol::DecryptItem,
    environment: &rbw::protocol::Environment,
) -> anyhow::Result<Result<String, rbw::protocol::DecryptError>> {
    let mut sock = connect()?;
    sock.send(&rbw::protocol::Request::new(
        environment.clone(),
        rbw::protocol::Action::Decrypt {
            cipherstring: item.cipherstring.clone(),
            entry_key: item.entry_key.clone(),
            org_id: item.org_id.clone(),
        },
    ))?;

    let res = sock.recv()?;
    match res {
        rbw::protocol::Response::Decrypt { plaintext } => {
            Ok(Ok(into_string(plaintext)))
        }
        rbw::protocol::Response::Error { error, code } => {
            Ok(Err(rbw::protocol::DecryptError { error, code }))
        }
        _ => Err(anyhow::anyhow!("unexpected message: {res:?}")),
    }
}

// The plaintexts go into what rbw prints, so it takes the strings without
// a copy.
fn into_string(mut secret: rbw::protocol::Secret) -> String {
    std::mem::take(&mut *secret)
}

pub fn encrypt(
    plaintext: &str,
    entry_key: Option<&str>,
    org_id: Option<&str>,
) -> anyhow::Result<String> {
    let mut sock = connect()?;
    sock.send(&rbw::protocol::Request::new(
        get_environment(),
        rbw::protocol::Action::Encrypt {
            plaintext: plaintext.to_string().into(),
            entry_key: entry_key.map(std::string::ToString::to_string),
            org_id: org_id.map(std::string::ToString::to_string),
        },
    ))?;

    let res = sock.recv()?;
    match res {
        rbw::protocol::Response::Encrypt { cipherstring } => Ok(cipherstring),
        rbw::protocol::Response::Error { error, code } => {
            Err(agent_error(error, code).context("failed to encrypt"))
        }
        _ => Err(anyhow::anyhow!("unexpected message: {res:?}")),
    }
}

// The key of an attachment's contents (see Action::AttachmentKey).
pub fn attachment_key(
    key: &str,
    entry_key: Option<&str>,
    org_id: Option<&str>,
) -> anyhow::Result<rbw::locked::Keys> {
    let mut sock = connect()?;
    sock.send(&rbw::protocol::Request::new(
        get_environment(),
        rbw::protocol::Action::AttachmentKey {
            key: key.to_string(),
            entry_key: entry_key.map(std::string::ToString::to_string),
            org_id: org_id.map(std::string::ToString::to_string),
        },
    ))?;

    let res = sock.recv()?;
    match res {
        rbw::protocol::Response::AttachmentKey { key } => {
            let key = zeroize::Zeroizing::new(
                rbw::base64::decode(key.as_str())
                    .context("the agent answered with an invalid key")?,
            );
            Ok(rbw::locked::Keys::from_encoded(&key)?)
        }
        rbw::protocol::Response::Error { error, code } => {
            Err(agent_error(error, code)
                .context("failed to decrypt the attachment's key"))
        }
        _ => Err(anyhow::anyhow!("unexpected message")),
    }
}

// What a new attachment of an entry is encrypted with (see
// Action::NewAttachment).
pub struct NewAttachment {
    pub key: rbw::locked::Keys,
    pub encrypted_key: String,
    pub encrypted_name: String,
}

pub fn new_attachment(
    entry: &rbw::db::Entry,
    name: &str,
) -> anyhow::Result<NewAttachment> {
    let mut sock = connect()?;
    sock.send(&rbw::protocol::Request::new(
        get_environment(),
        rbw::protocol::Action::NewAttachment {
            entry_id: entry.id.clone(),
            entry_key: entry.key.clone(),
            org_id: entry.org_id.clone(),
            name: name.to_string().into(),
        },
    ))?;

    match sock.recv()? {
        rbw::protocol::Response::NewAttachment {
            key,
            encrypted_key,
            encrypted_name,
        } => {
            let key = zeroize::Zeroizing::new(
                rbw::base64::decode(key.as_str())
                    .context("the agent answered with an invalid key")?,
            );
            Ok(NewAttachment {
                key: rbw::locked::Keys::from_encoded(&key)?,
                encrypted_key,
                encrypted_name,
            })
        }
        rbw::protocol::Response::Error { error, code } => {
            Err(agent_error(error, code)
                .context("failed to make a key for the attachment"))
        }
        _ => Err(anyhow::anyhow!("unexpected message")),
    }
}

// Whether the key that an entry has on the server now is the one that it had
// when `entry` was read. An error means that nothing tells.
pub fn has_same_key(
    entry: &rbw::db::Entry,
    now: &rbw::api::CipherKey,
) -> anyhow::Result<bool> {
    let same_org = match (&entry.org_id, &now.org_id) {
        (Some(then), Some(now)) => then.eq_ignore_ascii_case(now),
        (then, now) => then == now,
    };
    if same_org && entry.key == now.key {
        return Ok(true);
    }
    let mut sock = connect()?;
    sock.send(&rbw::protocol::Request::new(
        get_environment(),
        rbw::protocol::Action::SameEntryKey {
            entry_key: entry.key.clone(),
            org_id: entry.org_id.clone(),
            now_entry_key: now.key.clone(),
            now_org_id: if same_org {
                // as the local copy writes it
                entry.org_id.clone()
            } else {
                now.org_id.clone()
            },
        },
    ))?;

    match sock.recv()? {
        rbw::protocol::Response::SameEntryKey { same } => Ok(same),
        rbw::protocol::Response::Error { error, code } => {
            Err(agent_error(error, code)
                .context("failed to compare the entry's keys"))
        }
        _ => Err(anyhow::anyhow!("unexpected message")),
    }
}

// Views of the sealed items of V2 accounts (see Action::OpenEntries), in the
// same order.
pub fn open_entries(
    entries: Vec<rbw::db::Entry>,
) -> anyhow::Result<Vec<Result<rbw::db::Entry, rbw::protocol::DecryptError>>>
{
    let mut sock = connect()?;
    sock.send(&rbw::protocol::Request::new(
        get_environment(),
        rbw::protocol::Action::OpenEntries { entries },
    ))?;

    let res = sock.recv()?;
    match res {
        rbw::protocol::Response::Entries { entries } => Ok(entries),
        rbw::protocol::Response::Error { error, code } => {
            Err(agent_error(error, code)
                .context("failed to open the entries"))
        }
        _ => Err(anyhow::anyhow!("unexpected message: {res:?}")),
    }
}

// The sealed item to write for an entry (see Action::SealEntry), or None to
// write it as it is.
pub fn seal_entry(
    entry: rbw::db::Entry,
) -> anyhow::Result<Option<rbw::api::SealedCipher>> {
    let mut sock = connect()?;
    sock.send(&rbw::protocol::Request::new(
        get_environment(),
        rbw::protocol::Action::SealEntry { entry },
    ))?;

    let res = sock.recv()?;
    match res {
        rbw::protocol::Response::Sealed { sealed } => Ok(sealed),
        rbw::protocol::Response::Error { error, code } => {
            Err(agent_error(error, code)
                .context("failed to encrypt the entry"))
        }
        _ => Err(anyhow::anyhow!("unexpected message: {res:?}")),
    }
}

pub fn clipboard_store(text: &str) -> anyhow::Result<()> {
    simple_action(rbw::protocol::Action::ClipboardStore {
        text: text.to_string().into(),
    })
}

pub fn version() -> anyhow::Result<u32> {
    let mut sock = connect()?;
    sock.send(&rbw::protocol::Request::new(
        get_environment(),
        rbw::protocol::Action::Version,
    ))?;

    let res = sock.recv()?;
    match res {
        rbw::protocol::Response::Version { version } => Ok(version),
        rbw::protocol::Response::Error { error, code } => {
            Err(agent_error(error, code).context("failed to get version"))
        }
        _ => Err(anyhow::anyhow!("unexpected message: {res:?}")),
    }
}

pub fn login_with(
    password: rbw::protocol::Secret,
    code: Option<rbw::protocol::LoginCode>,
    session: bool,
) -> anyhow::Result<Option<rbw::protocol::Secret>> {
    session_action(rbw::protocol::Action::LoginWith {
        password,
        code,
        session,
    })
}

pub fn register_with(
    client_id: String,
    client_secret: rbw::protocol::Secret,
) -> anyhow::Result<()> {
    simple_action(rbw::protocol::Action::RegisterWith {
        client_id,
        client_secret,
    })
}

pub fn unlock_with(
    password: rbw::protocol::Secret,
    session: bool,
) -> anyhow::Result<Option<rbw::protocol::Secret>> {
    session_action(rbw::protocol::Action::UnlockWith { password, session })
}

pub fn unlock_entry(
    id: String,
    password: Option<rbw::protocol::Secret>,
) -> anyhow::Result<()> {
    simple_action(rbw::protocol::Action::UnlockEntry { id, password })
}

pub fn reload_config() -> anyhow::Result<()> {
    simple_action(rbw::protocol::Action::ReloadConfig)
}

#[cfg(target_os = "macos")]
pub fn serve_service_socket() -> anyhow::Result<()> {
    simple_action(rbw::protocol::Action::ServeServiceSocket)
}

#[cfg(target_os = "macos")]
pub fn stop_service_socket() -> anyhow::Result<()> {
    simple_action(rbw::protocol::Action::StopServiceSocket)
}

pub fn unlock_touch_id() -> anyhow::Result<()> {
    simple_action(rbw::protocol::Action::UnlockTouchId)
}

pub fn unlock_device() -> anyhow::Result<()> {
    simple_action(rbw::protocol::Action::UnlockDevice)
}

// The fingerprint of the device approval an SSH agent request waits for,
// and the program that made the request.
pub fn ssh_approval() -> anyhow::Result<(String, String)> {
    let mut sock = connect()?;
    sock.send(&rbw::protocol::Request::new(
        get_environment(),
        rbw::protocol::Action::SshApproval,
    ))?;
    match sock.recv()? {
        rbw::protocol::Response::SshApproval {
            fingerprint,
            program,
        } => Ok((fingerprint, program)),
        rbw::protocol::Response::Error { error, code } => {
            Err(agent_error(error, code))
        }
        res => Err(anyhow::anyhow!("unexpected message: {res:?}")),
    }
}

// Whether the vault is unlocked, and whether Touch ID can unlock it.
pub fn status() -> anyhow::Result<(bool, bool)> {
    status_from(connect()?)
}

// The same for the agent of another profile, at its socket; an agent that
// doesn't run isn't started.
pub fn profile_status(
    socket: &std::path::Path,
) -> anyhow::Result<(bool, bool)> {
    status_from(crate::sock::Sock::connect_to(socket)?)
}

fn status_from(mut sock: crate::sock::Sock) -> anyhow::Result<(bool, bool)> {
    sock.send(&rbw::protocol::Request::new(
        get_environment(),
        rbw::protocol::Action::Status,
    ))?;
    match sock.recv()? {
        rbw::protocol::Response::Status { unlocked, touch_id } => {
            Ok((unlocked, touch_id))
        }
        rbw::protocol::Response::Error { error, code } => {
            Err(agent_error(error, code))
        }
        res => Err(anyhow::anyhow!("unexpected message: {res:?}")),
    }
}

pub fn unlock_session(session: rbw::protocol::Secret) -> anyhow::Result<()> {
    simple_action(rbw::protocol::Action::UnlockSession { session })
}

// An action that answers with a session key when it made one.
fn session_action(
    action: rbw::protocol::Action,
) -> anyhow::Result<Option<rbw::protocol::Secret>> {
    let mut sock = connect()?;

    sock.send(&rbw::protocol::Request::new(get_environment(), action))?;

    let res = sock.recv()?;
    match res {
        rbw::protocol::Response::Ack => Ok(None),
        rbw::protocol::Response::Session { session } => Ok(Some(session)),
        rbw::protocol::Response::Error { error, code } => {
            Err(agent_error(error, code))
        }
        _ => Err(anyhow::anyhow!("unexpected message: {res:?}")),
    }
}

fn simple_action(action: rbw::protocol::Action) -> anyhow::Result<()> {
    let mut sock = connect()?;

    sock.send(&rbw::protocol::Request::new(get_environment(), action))?;

    let res = sock.recv()?;
    match res {
        rbw::protocol::Response::Ack => Ok(()),
        rbw::protocol::Response::Error { error, code } => {
            Err(agent_error(error, code))
        }
        _ => Err(anyhow::anyhow!("unexpected message: {res:?}")),
    }
}

// An error the agent answered with, with its code.
fn agent_error(
    error: String,
    code: Option<rbw::protocol::ErrorCode>,
) -> anyhow::Error {
    rbw::error::coded(code.unwrap_or(rbw::protocol::ErrorCode::Other), error)
}

fn connect() -> anyhow::Result<crate::sock::Sock> {
    crate::sock::Sock::connect().map_err(|e| {
        let log = rbw::dirs::agent_stderr_file();
        rbw::error::coded(
            rbw::protocol::ErrorCode::Agent,
            format!(
                "failed to connect to rbw-agent \
                (this often means that the agent failed to start; \
                check {} for agent logs): {e}",
                log.display()
            ),
        )
    })
}

fn wait_for_exit(pid: rustix::process::Pid) {
    loop {
        if rustix::process::test_kill_process(pid).is_err() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}

fn get_environment() -> rbw::protocol::Environment {
    let tty = std::env::var_os("RBW_TTY").or_else(|| {
        rustix::termios::ttyname(std::io::stdin(), vec![])
            .ok()
            .map(|p| std::ffi::OsString::from_vec(p.as_bytes().to_vec()))
    });

    let env_vars = std::env::vars_os()
        .filter(|(var_name, _)| {
            (*rbw::protocol::ENVIRONMENT_VARIABLES_OS).contains(var_name)
        })
        .collect();
    rbw::protocol::Environment::new(tty, env_vars)
}
