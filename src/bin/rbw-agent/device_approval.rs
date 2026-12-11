use std::{
    future::Future,
    io::Write as _,
    os::fd::OwnedFd,
    sync::Arc,
    time::{Duration, SystemTime},
};

use anyhow::Context as _;
use rbw::{
    device_approval,
    error::{code, coded},
    protocol::{ErrorCode, Response},
};
use tokio::{
    sync::{watch, Mutex},
    time::Instant,
};

use crate::{sock::Sock, state::State};

const APPROVAL_TIMEOUT: Duration = Duration::from_secs(15 * 60);

pub async fn unlock(
    sock: &mut Sock,
    state: &Arc<Mutex<State>>,
) -> anyhow::Result<()> {
    unlock_from(Requester::Cli(sock), state).await?;
    sock.send(&Response::Ack).await
}

pub async fn unlock_ssh(
    socket: &OwnedFd,
    terminal: Option<std::fs::File>,
    state: &Arc<Mutex<State>>,
) -> anyhow::Result<()> {
    unlock_from(Requester::Ssh { socket, terminal }, state).await
}

pub async fn show_ssh_approval(
    sock: &mut Sock,
    state: &Arc<Mutex<State>>,
) -> anyhow::Result<()> {
    let mut approval = state.lock().await.ssh_approval.subscribe();
    let pending = tokio::time::timeout(
        Duration::from_secs(60),
        approval.wait_for(Option::is_some),
    );
    let fingerprint = tokio::select! {
        () = sock.closed() => return Err(canceled()),
        current = pending => current
            .context("no SSH agent device approval is pending")??
            .as_ref()
            .unwrap()
            .clone(),
    };
    sock.send(&Response::SshApproval { fingerprint }).await
}

// Never leave a fingerprint visible for an approval that ended.
struct PublishedApproval(watch::Sender<Option<String>>);

impl Drop for PublishedApproval {
    fn drop(&mut self) {
        self.0.send_replace(None);
    }
}

enum Requester<'a> {
    Cli(&'a mut Sock),
    Ssh {
        socket: &'a OwnedFd,
        terminal: Option<std::fs::File>,
    },
}

impl Requester<'_> {
    async fn closed(&self) {
        match self {
            Self::Cli(sock) => sock.closed().await,
            Self::Ssh { socket, .. } => {
                while !ssh_socket_closed(socket) {
                    tokio::time::sleep(Duration::from_millis(250)).await;
                }
            }
        }
    }

    async fn report(&mut self, phrase: &str) -> anyhow::Result<()> {
        let comparison = "Approve only if this phrase matches the one on your other Bitwarden device.";
        match self {
            Self::Cli(sock) => {
                let message = format!(
                    "Device approval fingerprint: {phrase}\n\
                     {comparison}\n\
                     Waiting for approval (Ctrl-C to cancel)…"
                );
                sock.send(&Response::Progress { message }).await
            }
            Self::Ssh { terminal, .. } => {
                if let Some(terminal) = terminal {
                    let _ = writeln!(
                        terminal,
                        "\nDevice approval fingerprint: {phrase}\n{comparison}\n\
                         Waiting for approval (Ctrl-C to cancel)…"
                    );
                }
                Ok(())
            }
        }
    }
}

#[cfg(not(target_os = "macos"))]
fn ssh_socket_closed(socket: &OwnedFd) -> bool {
    use rustix::event::{poll, PollFd, PollFlags, Timespec};

    // The agent protocol owns reads; a queued request must stay in its socket.
    let mut fds = [PollFd::new(socket, PollFlags::empty())];
    match poll(&mut fds, Some(&Timespec::default())) {
        Ok(count) => count != 0,
        Err(rustix::io::Errno::INTR) => false,
        Err(_) => true,
    }
}

#[cfg(target_os = "macos")]
fn ssh_socket_closed(socket: &OwnedFd) -> bool {
    use std::os::fd::AsRawFd as _;

    use rustix::event::kqueue::{
        kevent, kqueue, Event, EventFilter, EventFlags,
    };

    // macOS poll doesn't report this socket hangup with no events requested.
    // kqueue reports EOF even if an agent request is still queued.
    let Ok(queue) = kqueue() else {
        return true;
    };
    let read = Event::new(
        EventFilter::Read(socket.as_raw_fd()),
        EventFlags::ADD,
        std::ptr::null_mut(),
    );
    let mut events = [read];
    // SAFETY: the borrowed socket outlives this private kqueue.
    match unsafe {
        kevent(&queue, &[read], &mut events[..], Some(Duration::ZERO))
    } {
        Ok(0) | Err(rustix::io::Errno::INTR) => false,
        Ok(_) => events[0]
            .flags()
            .intersects(EventFlags::EOF | EventFlags::ERROR),
        Err(_) => true,
    }
}

async fn unlock_from(
    mut requester: Requester<'_>,
    state: &Arc<Mutex<State>>,
) -> anyhow::Result<()> {
    let (_approval_guard, unlock_lock, mut revoked, published) = {
        let state = state.lock().await;
        if !state.needs_unlock() {
            return Ok(());
        }
        if matches!(&requester, Requester::Ssh { .. }) {
            anyhow::ensure!(
                state.ssh_unlock_with_device,
                "SSH agent device unlock is disabled"
            );
        }
        // Only one device request at a time. Password unlock uses its own lock.
        (
            state
                .device_approval_lock
                .clone()
                .try_lock_owned()
                .context("another device approval is in progress")?,
            state.unlock_lock.clone(),
            state.device_approval_revoked.subscribe(),
            matches!(&requester, Requester::Ssh { .. })
                .then(|| PublishedApproval(state.ssh_approval.clone())),
        )
    };
    let deadline = Instant::now() + APPROVAL_TIMEOUT;
    let started = SystemTime::now();

    let prepare = async {
        let db = crate::actions::load_db().await?;
        if db.needs_login() {
            return Err(coded(ErrorCode::NotLoggedIn, "not logged in"));
        }
        let (api, config) = rbw::actions::api_client_async().await?;
        let email = normalized_email(&config)?;
        let device_id =
            tokio::fs::read_to_string(rbw::dirs::device_id_file())
                .await
                .context(
                    "could not read the existing rbw device identifier",
                )?;
        let user_id = db
            .user_id
            .clone()
            .context("missing cached account ID; run rbw sync first")?;
        anyhow::ensure!(
            db.protected_key.is_some() && db.protected_private_key.is_some(),
            "missing cached vault keys; run rbw sync first"
        );
        let client = api.device_approval_client(device_id.trim()).await?;
        let check_session = async |db: &rbw::db::Db| {
            let token =
                db.access_token.as_deref().context("missing access token")?;
            client.check_session(token, &user_id, &email).await
        };
        if let Err(error) = check_session(&db).await {
            if code(&error) != ErrorCode::DeviceApprovalSessionInvalid {
                return Err(error);
            }
            // A refresh may rotate the token. Let sync save it even if the
            // command disconnects while the exchange is in flight.
            if let Err(error) =
                tokio::spawn(crate::actions::sync(None, state.clone()))
                    .await?
            {
                if code(&error) == ErrorCode::NotLoggedIn {
                    return Err(coded(
                        ErrorCode::DeviceApprovalSessionInvalid,
                        "could not refresh the rbw login; run rbw login",
                    ));
                }
                return Err(error).context("could not refresh the rbw login");
            }
            check_session(&crate::actions::load_db().await?).await?;
        }
        let request =
            tokio::task::spawn_blocking(device_approval::Request::new)
                .await??;
        let public_key = request.public_key()?;
        let phrase =
            device_approval::fingerprint(&email, public_key.as_bytes())?;
        let id = client
            .start(&request, &email, public_key.as_bytes())
            .await?;
        Ok((user_id, email, config, client, request, id, phrase))
    };
    let (user_id, email, config, client, request, id, phrase) =
        while_pending(&requester, &mut revoked, deadline, prepare).await?;
    if let Some(published) = &published {
        published.0.send_replace(Some(phrase.clone()));
    }
    tokio::time::timeout_at(deadline, requester.report(&phrase))
        .await
        .map_err(|_| expired())??;

    let poll_interval =
        Duration::from_secs(config.device_approval_poll_interval.get());
    let generation = revoked.clone();
    while_pending(&requester, &mut revoked, deadline, async {
        let response = loop {
            tokio::time::sleep(poll_interval).await;
            match client.poll(&request, id).await {
                Ok(Some(response)) => break response,
                Ok(None) => {}
                Err(error)
                    if matches!(
                        code(&error),
                        ErrorCode::Network
                            | ErrorCode::Server { status: Some(429) }
                    ) => {}
                Err(error) => return Err(error),
            }
        };

        let _unlock_guard = unlock_lock.lock().await;
        let current_config = rbw::config::Config::load_async().await?;
        let db = crate::actions::load_db().await?;
        if normalized_email(&current_config)? != email
            || config.base_url() != current_config.base_url()
            || config.identity_url() != current_config.identity_url()
            || db.user_id.as_deref() != Some(user_id.as_str())
            || db.needs_login()
        {
            return Err(coded(
                ErrorCode::DeviceApprovalCanceled,
                "the rbw account changed during device approval",
            ));
        }
        // A sync can rotate tokens or update wrapped keys during approval.
        // Validate the recovered key against the current cached vault.
        let key = request.recover_user_key(
            &response,
            db.protected_key
                .as_deref()
                .context("missing cached protected key")?,
        )?;
        drop(request);
        let (keys, org_keys) = rbw::actions::unlock_with_key(
            key,
            db.protected_private_key
                .as_deref()
                .context("missing cached private key")?,
            &db.protected_org_keys,
        )
        .context("device approval key could not unlock the cached vault")?;

        let mut state = state.lock().await;
        if matches!(
            &requester,
            Requester::Ssh { socket, .. }
                if !state.ssh_unlock_with_device || ssh_socket_closed(socket)
        ) {
            return Err(canceled());
        }
        // Cancellation may have arrived since select last polled the receiver.
        if !matches!(generation.has_changed(), Ok(false)) {
            return Err(canceled());
        }
        // The monotonic timer may pause while the host is suspended.
        if started
            .elapsed()
            .map_or(true, |elapsed| elapsed >= APPROVAL_TIMEOUT)
        {
            return Err(expired());
        }
        state.set_unlocked(keys, org_keys);
        state.set_timeout();
        Ok(())
    })
    .await
}

fn normalized_email(config: &rbw::config::Config) -> anyhow::Result<String> {
    Ok(config
        .email
        .as_deref()
        .context("missing rbw account email")?
        .trim()
        .to_lowercase())
}

fn canceled() -> anyhow::Error {
    coded(
        ErrorCode::DeviceApprovalCanceled,
        "device approval was canceled",
    )
}

fn expired() -> anyhow::Error {
    coded(ErrorCode::DeviceApprovalExpired, "device approval expired")
}

async fn while_pending<T>(
    requester: &Requester<'_>,
    revoked: &mut watch::Receiver<()>,
    deadline: Instant,
    work: impl Future<Output = anyhow::Result<T>>,
) -> anyhow::Result<T> {
    tokio::select! {
        biased;
        () = requester.closed() => Err(canceled()),
        _ = revoked.changed() => Err(canceled()),
        () = tokio::time::sleep_until(deadline) => Err(expired()),
        result = work => result,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn revocation_beats_a_ready_approval() {
        let (_cli, agent) = tokio::net::UnixStream::pair().unwrap();
        let mut sock = Sock::new(agent);
        let requester = Requester::Cli(&mut sock);
        let (revoke, mut revoked) = watch::channel(());
        revoke.send_replace(());
        let deadline = Instant::now() + APPROVAL_TIMEOUT;
        let error =
            while_pending::<()>(&requester, &mut revoked, deadline, async {
                panic!("revoked approval ran")
            })
            .await
            .unwrap_err();
        assert_eq!(error.to_string(), "device approval was canceled");
        assert_eq!(code(&error), ErrorCode::DeviceApprovalCanceled);
    }

    #[tokio::test]
    async fn client_disconnect_and_deadline_stop_pending_work() {
        let (cli, agent) = tokio::net::UnixStream::pair().unwrap();
        let mut sock = Sock::new(agent);
        let requester = Requester::Cli(&mut sock);
        let (_revoke, mut revoked) = watch::channel(());
        let timeout = while_pending(
            &requester,
            &mut revoked,
            Instant::now(),
            std::future::pending::<anyhow::Result<()>>(),
        )
        .await
        .unwrap_err();
        assert_eq!(timeout.to_string(), "device approval expired");
        assert_eq!(code(&timeout), ErrorCode::DeviceApprovalExpired);
        drop(cli);
        let canceled = while_pending(
            &requester,
            &mut revoked,
            Instant::now() + APPROVAL_TIMEOUT,
            std::future::pending::<anyhow::Result<()>>(),
        )
        .await
        .unwrap_err();
        assert_eq!(canceled.to_string(), "device approval was canceled");
        assert_eq!(code(&canceled), ErrorCode::DeviceApprovalCanceled);
    }

    #[tokio::test]
    async fn ssh_disconnect_cancels_approval_without_reading_requests() {
        use std::os::fd::AsFd as _;
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let (mut cli, mut agent) = tokio::net::UnixStream::pair().unwrap();
        let socket = agent.as_fd().try_clone_to_owned().unwrap();
        let requester = Requester::Ssh {
            socket: &socket,
            terminal: None,
        };
        cli.write_all(b"queued request").await.unwrap();
        assert!(!ssh_socket_closed(&socket));
        drop(cli);
        let (_revoke, mut revoked) = watch::channel(());
        let error = while_pending(
            &requester,
            &mut revoked,
            Instant::now() + Duration::from_secs(2),
            std::future::pending::<anyhow::Result<()>>(),
        )
        .await
        .unwrap_err();
        assert_eq!(error.to_string(), "device approval was canceled");
        assert_eq!(code(&error), ErrorCode::DeviceApprovalCanceled);
        let mut data = [0; b"queued request".len()];
        agent.read_exact(&mut data).await.unwrap();
        assert_eq!(&data, b"queued request");
    }
}
