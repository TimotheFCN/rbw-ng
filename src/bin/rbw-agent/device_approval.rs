use std::{
    future::Future,
    sync::Arc,
    time::{Duration, SystemTime},
};

use anyhow::Context as _;
use rbw::{
    device_approval,
    error::coded,
    protocol::{ErrorCode, Response},
};
use tokio::{
    sync::{watch, Mutex},
    time::Instant,
};

use crate::{sock::Sock, state::State};

const POLL_INTERVAL: Duration = Duration::from_secs(5);
const APPROVAL_TIMEOUT: Duration = Duration::from_secs(15 * 60);

pub async fn unlock(
    sock: &mut Sock,
    state: &Arc<Mutex<State>>,
) -> anyhow::Result<()> {
    let (_unlock_guard, mut revoked) = {
        let state = state.lock().await;
        if !state.needs_unlock() {
            drop(state);
            return sock.send(&Response::Ack).await;
        }
        // A queued unlock could send another request immediately after a denial.
        (
            state
                .unlock_lock
                .clone()
                .try_lock_owned()
                .context("another vault unlock is in progress")?,
            state.device_approval_revoked.subscribe(),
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
            .as_deref()
            .context("missing cached account ID; run rbw sync first")?;
        anyhow::ensure!(
            db.protected_private_key.is_some(),
            "missing cached vault keys; run rbw sync first"
        );
        let token =
            db.access_token.as_deref().context("missing access token")?;
        let client = api.device_approval_client(device_id.trim()).await?;
        client.check_session(token, user_id, &email).await?;
        let request =
            tokio::task::spawn_blocking(device_approval::Request::new)
                .await??;
        let public_key = request.public_key()?;
        let phrase =
            device_approval::fingerprint(&email, public_key.as_bytes())?;
        let id = client
            .start(&request, &email, public_key.as_bytes())
            .await?;
        let message = format!(
            "Device approval fingerprint: {phrase}\n\
             Approve only if this phrase matches the one on your other Bitwarden device.\n\
             Waiting for approval (Ctrl-C to cancel)…"
        );
        Ok((db, config, client, request, id, message))
    };
    let (db, config, client, request, id, message) =
        while_pending(sock, &mut revoked, deadline, prepare).await?;
    tokio::time::timeout_at(
        deadline,
        sock.send(&Response::Progress { message }),
    )
    .await
    .context("device approval expired")??;

    let generation = revoked.clone();
    while_pending(sock, &mut revoked, deadline, async {
        let response = loop {
            tokio::time::sleep(POLL_INTERVAL).await;
            if let Some(response) = client.poll(&request, id).await? {
                break response;
            }
        };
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

        let email = normalized_email(&config)?;
        client
            .check_session(
                db.access_token.as_deref().context("missing access token")?,
                db.user_id.as_deref().context("missing cached account ID")?,
                &email,
            )
            .await?;
        let current_config = rbw::config::Config::load_async().await?;
        let current = crate::actions::load_db().await?;
        anyhow::ensure!(
            normalized_email(&current_config)? == email
                && config.base_url() == current_config.base_url()
                && config.identity_url() == current_config.identity_url()
                && db.user_id == current.user_id
                && db.access_token == current.access_token
                && db.refresh_token == current.refresh_token
                && db.protected_key == current.protected_key
                && db.protected_private_key == current.protected_private_key
                && db.protected_org_keys == current.protected_org_keys,
            "the rbw account or session changed during device approval"
        );

        let mut state = state.lock().await;
        // Cancellation may have arrived since select last polled the receiver.
        anyhow::ensure!(
            generation.has_changed().is_ok_and(|changed| !changed),
            "device approval was canceled"
        );
        // The monotonic timer may pause while the host is suspended.
        anyhow::ensure!(
            started
                .elapsed()
                .is_ok_and(|elapsed| elapsed < APPROVAL_TIMEOUT),
            "device approval expired"
        );
        state.set_unlocked(keys, org_keys);
        state.set_timeout();
        Ok(())
    })
    .await?;
    sock.send(&Response::Ack).await
}

fn normalized_email(config: &rbw::config::Config) -> anyhow::Result<String> {
    Ok(config
        .email
        .as_deref()
        .context("missing rbw account email")?
        .trim()
        .to_lowercase())
}

async fn while_pending<T>(
    sock: &Sock,
    revoked: &mut watch::Receiver<()>,
    deadline: Instant,
    work: impl Future<Output = anyhow::Result<T>>,
) -> anyhow::Result<T> {
    tokio::select! {
        biased;
        () = sock.closed() => anyhow::bail!("device approval was canceled"),
        _ = revoked.changed() => anyhow::bail!("device approval was canceled"),
        () = tokio::time::sleep_until(deadline) => anyhow::bail!("device approval expired"),
        result = work => result,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn revocation_beats_a_ready_approval() {
        let (_cli, agent) = tokio::net::UnixStream::pair().unwrap();
        let sock = Sock::new(agent);
        let (revoke, mut revoked) = watch::channel(());
        revoke.send_replace(());
        let deadline = Instant::now() + APPROVAL_TIMEOUT;
        let error =
            while_pending::<()>(&sock, &mut revoked, deadline, async {
                panic!("revoked approval ran")
            })
            .await
            .unwrap_err();
        assert_eq!(error.to_string(), "device approval was canceled");
    }

    #[tokio::test]
    async fn client_disconnect_and_deadline_stop_pending_work() {
        let (cli, agent) = tokio::net::UnixStream::pair().unwrap();
        let sock = Sock::new(agent);
        let (_revoke, mut revoked) = watch::channel(());
        let timeout = while_pending(
            &sock,
            &mut revoked,
            Instant::now(),
            std::future::pending::<anyhow::Result<()>>(),
        )
        .await
        .unwrap_err();
        assert_eq!(timeout.to_string(), "device approval expired");
        drop(cli);
        let canceled = while_pending(
            &sock,
            &mut revoked,
            Instant::now() + APPROVAL_TIMEOUT,
            std::future::pending::<anyhow::Result<()>>(),
        )
        .await
        .unwrap_err();
        assert_eq!(canceled.to_string(), "device approval was canceled");
    }
}
