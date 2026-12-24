use futures_util::StreamExt as _;

pub struct Agent {
    timer_r: tokio::sync::mpsc::UnboundedReceiver<()>,
    sync_timer_r: tokio::sync::mpsc::UnboundedReceiver<()>,
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
}

impl Agent {
    pub fn new(
        timer_r: tokio::sync::mpsc::UnboundedReceiver<()>,
        sync_timer_r: tokio::sync::mpsc::UnboundedReceiver<()>,
        state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    ) -> Self {
        Self {
            timer_r,
            sync_timer_r,
            state,
        }
    }

    pub async fn run(
        self,
        listener: tokio::net::UnixListener,
    ) -> anyhow::Result<()> {
        pub enum Event {
            Request(std::io::Result<tokio::net::UnixStream>),
            Timeout(()),
            Logout(()),
            Sync(()),
        }

        let notifications = self
            .state
            .lock()
            .await
            .notifications_handler
            .get_channel()
            .await;
        let notifications =
            tokio_stream::wrappers::UnboundedReceiverStream::new(
                notifications,
            )
            .map(|message| match message {
                crate::notifications::Message::Logout => Event::Logout(()),
                crate::notifications::Message::Sync => Event::Sync(()),
            })
            .boxed();

        let mut stream = futures_util::stream::select_all([
            tokio_stream::wrappers::UnixListenerStream::new(listener)
                .map(Event::Request)
                .boxed(),
            tokio_stream::wrappers::UnboundedReceiverStream::new(
                self.timer_r,
            )
            .map(Event::Timeout)
            .boxed(),
            tokio_stream::wrappers::UnboundedReceiverStream::new(
                self.sync_timer_r,
            )
            .map(Event::Sync)
            .boxed(),
            notifications,
        ]);
        while let Some(event) = stream.next().await {
            match event {
                Event::Request(res) => {
                    // a failed accept (for example from running out of file
                    // descriptors) only affects that client, so keep serving
                    // instead of exiting and losing the unlocked state
                    let stream = match res {
                        Ok(stream) => stream,
                        Err(e) => {
                            log::warn!(
                                "failed to accept incoming connection: {e}"
                            );
                            // don't spin while the condition lasts
                            tokio::time::sleep(
                                std::time::Duration::from_millis(100),
                            )
                            .await;
                            continue;
                        }
                    };
                    let mut sock = crate::sock::Sock::new(stream);
                    let state = self.state.clone();
                    tokio::spawn(async move {
                        let res =
                            handle_request(&mut sock, state.clone()).await;
                        if let Err(e) = res {
                            // the client may have disconnected already, so
                            // we can't do anything useful with a send
                            // failure; just log it instead of panicking
                            if let Err(send_err) = sock
                                .send(&rbw::protocol::Response::Error {
                                    error: format!("{e:#}"),
                                    code: Some(rbw::error::code(&e)),
                                })
                                .await
                            {
                                log::warn!(
                                    "failed to send error response to client: {send_err:#}"
                                );
                            }
                        }
                    });
                }
                Event::Timeout(()) => {
                    self.state.lock().await.timed_out();
                }
                Event::Logout(()) => {
                    self.state.lock().await.clear_all();
                }
                Event::Sync(()) => {
                    crate::actions::sync_in_background(&self.state).await;
                    self.state.lock().await.set_sync_timeout();
                }
            }
        }
        Ok(())
    }
}

async fn handle_request(
    sock: &mut crate::sock::Sock,
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
) -> anyhow::Result<()> {
    let req = sock.recv().await?;
    let req = match req {
        Ok(msg) => msg,
        Err(error) => {
            sock.send(&rbw::protocol::Response::Error {
                error,
                code: Some(rbw::protocol::ErrorCode::InvalidInput),
            })
            .await?;
            return Ok(());
        }
    };
    let (action, environment) = req.into_parts();
    // Quit and Version never touch the keys, and must not wait for the state
    // lock, which a pending master password reprompt holds
    if !matches!(
        action,
        rbw::protocol::Action::Quit | rbw::protocol::Action::Version
    ) {
        state.lock().await.lock_if_expired();
    }
    let set_timeout = match &action {
        rbw::protocol::Action::Register => {
            crate::actions::register(sock, &environment).await?;
            true
        }
        rbw::protocol::Action::Login => {
            crate::actions::login(sock, state.clone(), &environment).await?;
            true
        }
        rbw::protocol::Action::Unlock => {
            crate::actions::unlock(sock, state.clone(), &environment).await?;
            true
        }
        rbw::protocol::Action::CheckLock => {
            crate::actions::check_lock(sock, state.clone()).await?;
            false
        }
        rbw::protocol::Action::Lock => {
            crate::actions::lock(sock, state.clone()).await?;
            false
        }
        rbw::protocol::Action::Sync => {
            crate::actions::sync(Some(sock), state.clone()).await?;
            false
        }
        rbw::protocol::Action::Decrypt {
            cipherstring,
            entry_key,
            org_id,
        } => {
            let cipherstring = cipherstring.clone();
            let entry_key = entry_key.clone();
            let org_id = org_id.clone();
            crate::actions::decrypt(
                sock,
                state.clone(),
                &environment,
                &cipherstring,
                entry_key.as_deref(),
                org_id.as_deref(),
            )
            .await?;
            true
        }
        rbw::protocol::Action::DecryptMany { items } => {
            crate::actions::decrypt_many(
                sock,
                state.clone(),
                &environment,
                items,
            )
            .await?;
            true
        }
        rbw::protocol::Action::AttachmentKey {
            key,
            entry_key,
            org_id,
        } => {
            crate::actions::attachment_key(
                sock,
                state.clone(),
                &environment,
                key,
                entry_key.as_deref(),
                org_id.as_deref(),
            )
            .await?;
            true
        }
        rbw::protocol::Action::NewAttachment {
            entry_id,
            entry_key,
            org_id,
            name,
        } => {
            crate::actions::new_attachment(
                sock,
                state.clone(),
                &environment,
                entry_id,
                entry_key.as_deref(),
                org_id.as_deref(),
                name,
            )
            .await?;
            true
        }
        rbw::protocol::Action::SameEntryKey {
            entry_key,
            org_id,
            now_entry_key,
            now_org_id,
        } => {
            crate::actions::same_entry_key(
                sock,
                state.clone(),
                (entry_key.as_deref(), org_id.as_deref()),
                (now_entry_key.as_deref(), now_org_id.as_deref()),
            )
            .await?;
            true
        }
        rbw::protocol::Action::OpenEntries { entries } => {
            crate::actions::open_entries(sock, state.clone(), entries)
                .await?;
            true
        }
        rbw::protocol::Action::SealEntry { entry } => {
            crate::actions::seal_entry(
                sock,
                state.clone(),
                &environment,
                entry,
            )
            .await?;
            true
        }
        rbw::protocol::Action::Encrypt {
            plaintext,
            entry_key,
            org_id,
        } => {
            crate::actions::encrypt(
                sock,
                state.clone(),
                &environment,
                plaintext,
                entry_key.as_deref(),
                org_id.as_deref(),
            )
            .await?;
            true
        }
        rbw::protocol::Action::ClipboardStore { text } => {
            crate::actions::clipboard_store(sock, state.clone(), text)
                .await?;
            true
        }
        rbw::protocol::Action::LoginWith {
            password,
            code,
            session,
        } => {
            crate::scripted::login_with(
                sock,
                state.clone(),
                password,
                code.as_ref(),
                *session,
            )
            .await?;
            true
        }
        rbw::protocol::Action::RegisterWith {
            client_id,
            client_secret,
        } => {
            crate::scripted::register_with(sock, client_id, client_secret)
                .await?;
            true
        }
        rbw::protocol::Action::UnlockWith { password, session } => {
            crate::scripted::unlock_with(
                sock,
                state.clone(),
                password,
                *session,
            )
            .await?;
            true
        }
        rbw::protocol::Action::UnlockSession { session } => {
            crate::scripted::unlock_session(sock, state.clone(), session)
                .await?;
            true
        }
        rbw::protocol::Action::UnlockEntry { id, password } => {
            crate::actions::unlock_entry(
                sock,
                state.clone(),
                &environment,
                id,
                password.as_ref().map(|password| password.as_str()),
            )
            .await?;
            true
        }
        rbw::protocol::Action::UnlockTouchId => {
            crate::actions::unlock_touch_id(sock, state.clone()).await?;
            true
        }
        rbw::protocol::Action::UnlockDevice => {
            crate::device_approval::unlock(sock, &state).await?;
            false
        }
        rbw::protocol::Action::YoloList { sync } => {
            let keys =
                crate::state::yolo::list(&state, &environment, *sync).await?;
            return sock
                .send(&rbw::protocol::Response::YoloKeys { keys })
                .await;
        }
        rbw::protocol::Action::YoloStart {
            fingerprints,
            seconds,
            allow_forwarded,
        } => {
            let status = crate::state::yolo::start(
                &state,
                &environment,
                sock,
                fingerprints,
                *seconds,
                *allow_forwarded,
            )
            .await?;
            return sock.send(&status).await;
        }
        rbw::protocol::Action::YoloStatus => {
            let status = state.lock().await.yolo.status();
            return sock.send(&status).await;
        }
        rbw::protocol::Action::YoloOff => {
            state.lock().await.yolo.off();
            return sock.send(&rbw::protocol::Response::Ack).await;
        }
        rbw::protocol::Action::SshApproval => {
            crate::device_approval::show_ssh_approval(sock, &state).await?;
            return Ok(());
        }
        rbw::protocol::Action::ReloadConfig => {
            crate::actions::reload_config(sock, state.clone()).await?;
            false
        }
        rbw::protocol::Action::ServeServiceSocket => {
            crate::actions::serve_service_socket(sock, state.clone()).await?;
            false
        }
        rbw::protocol::Action::StopServiceSocket => {
            crate::actions::stop_service_socket(sock, state.clone()).await?;
            false
        }
        rbw::protocol::Action::Status => {
            crate::actions::status(sock, state.clone()).await?;
            false
        }
        rbw::protocol::Action::ForgetSession => {
            crate::scripted::forget_session(sock).await?;
            false
        }
        rbw::protocol::Action::Quit => std::process::exit(0),
        rbw::protocol::Action::Version => {
            crate::actions::version(sock).await?;
            false
        }
    };

    let mut state = state.lock().await;
    if keeps_environment(&action, &environment) {
        state.set_last_environment(environment);
    }
    if set_timeout {
        state.set_timeout();
    }

    Ok(())
}

// Whether the SSH agent may reuse a request's environment for its prompts
// (see State::last_environment). A program that polls the agent without a
// terminal or a display, such as a desktop app that runs rbw status every
// few seconds with RBW_NONINTERACTIVE, must not replace the environment of
// the last person who used rbw, or the SSH agent could no longer ask for
// the master password or confirm a signature.
fn keeps_environment(
    action: &rbw::protocol::Action,
    environment: &rbw::protocol::Environment,
) -> bool {
    !environment.is_noninteractive()
        && !matches!(
            action,
            rbw::protocol::Action::Status
                | rbw::protocol::Action::CheckLock
                | rbw::protocol::Action::Version
        )
}

#[cfg(test)]
mod test {
    use super::*;

    fn environment(vars: &[(&str, &str)]) -> rbw::protocol::Environment {
        rbw::protocol::Environment::new(
            Some("/dev/pts/3".into()),
            vars.iter()
                .map(|(name, value)| ((*name).into(), (*value).into()))
                .collect(),
        )
    }

    #[test]
    fn polls_dont_replace_the_environment_of_ssh_prompts() {
        let interactive = environment(&[("DISPLAY", ":0")]);
        let program = environment(&[("RBW_NONINTERACTIVE", "1")]);

        assert!(keeps_environment(
            &rbw::protocol::Action::Unlock,
            &interactive
        ));
        assert!(!keeps_environment(&rbw::protocol::Action::Unlock, &program));
        for action in [
            rbw::protocol::Action::Status,
            rbw::protocol::Action::CheckLock,
            rbw::protocol::Action::Version,
        ] {
            assert!(!keeps_environment(&action, &interactive));
        }
        assert!(keeps_environment(
            &rbw::protocol::Action::Unlock,
            &environment(&[("RBW_NONINTERACTIVE", "0")])
        ));

        // what the SSH agent prompts with stays the interactive one
        let mut last = interactive.clone();
        for (action, environment) in [
            (rbw::protocol::Action::Status, program.clone()),
            (rbw::protocol::Action::Sync, program),
        ] {
            if keeps_environment(&action, &environment) {
                last = environment;
            }
        }
        assert!(!last.is_noninteractive());
        assert_eq!(last.tty(), interactive.tty());
    }
}
