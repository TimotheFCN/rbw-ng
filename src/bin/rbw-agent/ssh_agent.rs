use std::os::fd::{AsFd as _, OwnedFd};

use signature::{RandomizedSigner as _, SignatureEncoding as _, Signer as _};

const SSH_AGENT_RSA_SHA2_256: u32 = 2;
const SSH_AGENT_RSA_SHA2_512: u32 = 4;

#[derive(Clone)]
pub struct SshAgent {
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
}

impl SshAgent {
    pub fn new(
        state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    ) -> Self {
        Self { state }
    }

    // Serves the sockets the service manager passed, and the usual socket
    // unless one of those is already at its path: systemd's socket unit
    // opens it there, while launchd's socket has a path of its own.
    pub async fn run(
        self,
        activated: Vec<std::os::unix::net::UnixListener>,
    ) -> anyhow::Result<()> {
        let path = rbw::dirs::ssh_agent_socket_file();
        let has_usual_path = activated.iter().any(|listener| {
            listener
                .local_addr()
                .ok()
                .and_then(|addr| addr.as_pathname().map(|p| p == path))
                .unwrap_or(false)
        });

        let mut listeners = activated
            .into_iter()
            .map(tokio::net::UnixListener::from_std)
            .collect::<Result<Vec<_>, _>>()?;
        if !has_usual_path {
            let _ = std::fs::remove_file(&path); // Ignore error if it doesn't exist
            listeners.push(tokio::net::UnixListener::bind(&path)?);
        }

        futures::future::try_join_all(listeners.into_iter().map(
            |listener| ssh_agent_lib::agent::listen(listener, self.clone()),
        ))
        .await?;

        Ok(())
    }
}

impl ssh_agent_lib::agent::Agent<tokio::net::UnixListener> for SshAgent {
    fn new_session(
        &mut self,
        socket: &tokio::net::UnixStream,
    ) -> impl ssh_agent_lib::agent::Session {
        SshSession {
            state: self.state.clone(),
            peer: crate::peer::describe(socket),
            socket: socket.as_fd().try_clone_to_owned(),
            #[cfg(target_os = "linux")]
            pid: socket.peer_cred().ok().and_then(|cred| cred.pid()),
        }
    }
}

// One prompt at a time: concurrent requests queue up instead of stacking
// dialogs the person cannot tell apart.
static PROMPT_LOCK: tokio::sync::Mutex<()> =
    tokio::sync::Mutex::const_new(());

// Entry names come from the vault, which can be shared with others.
const MAX_KEY_NAME_CHARS: usize = 100;

// One connection from an ssh client.
pub struct SshSession {
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    // Who is asking, for the confirmation prompt.
    peer: String,
    socket: std::io::Result<OwnedFd>,
    #[cfg(target_os = "linux")]
    pid: Option<libc::pid_t>,
}

impl SshSession {
    async fn unlock_if_needed(
        &self,
    ) -> anyhow::Result<rbw::protocol::Environment> {
        let (locked, use_device, environment) = {
            let mut state = self.state.lock().await;
            state.lock_if_expired();
            let locked = state.needs_unlock();
            let use_device = state.ssh_unlock_with_device;
            if !locked || !use_device {
                state.set_timeout();
            }
            (locked, use_device, state.last_environment().clone())
        };
        if locked {
            if use_device {
                let socket = self.socket.as_ref().map_err(|error| {
                    anyhow::anyhow!(
                        "could not monitor the SSH agent connection: {error}"
                    )
                })?;
                #[cfg(target_os = "linux")]
                let terminal = self.pid.and_then(crate::peer::terminal);
                #[cfg(not(target_os = "linux"))]
                let terminal = None;
                crate::device_approval::unlock_ssh(
                    socket,
                    terminal,
                    &self.state,
                )
                .await?;
            } else {
                crate::actions::unlock_state(
                    self.state.clone(),
                    &environment,
                )
                .await?;
            }
        }
        Ok(environment)
    }

    // With ssh_confirm on, asks the person to approve the signature: Touch
    // ID, an Apple Watch or the login password on macOS, a pinentry dialog
    // elsewhere. Anything but an approval refuses the signature.
    async fn confirm_sign(
        &self,
        key_name: &str,
    ) -> Result<(), ssh_agent_lib::error::AgentError> {
        if !self.state.lock().await.ssh_confirm {
            return Ok(());
        }
        let key_name = crate::peer::printable(key_name, MAX_KEY_NAME_CHARS);

        let _guard = PROMPT_LOCK.lock().await;
        self.ask(&key_name).await.map_err(|e| {
            log::warn!("refused to sign with \"{key_name}\": {e:#}");
            ssh_agent_lib::error::AgentError::Other(e.into())
        })?;

        // the key was decrypted before the request waited for the prompt
        // and the ones queued ahead of it, so don't sign if the agent
        // locked in the meantime
        let mut state = self.state.lock().await;
        state.lock_if_expired();
        if state.needs_unlock() {
            log::warn!(
                "refused to sign with \"{key_name}\": the agent locked \
                 while waiting for approval"
            );
            return Err(ssh_agent_lib::error::AgentError::Other(
                anyhow::anyhow!(
                    "the agent locked while waiting for approval"
                )
                .into(),
            ));
        }
        Ok(())
    }

    #[cfg(target_os = "macos")]
    async fn ask(&self, key_name: &str) -> anyhow::Result<()> {
        // macOS shows this as "rbw-agent is trying to <reason>."
        let reason =
            format!("sign with the SSH key \"{key_name}\" for {}", self.peer);
        crate::presence::confirm(&reason).await?;
        Ok(())
    }

    #[cfg(not(target_os = "macos"))]
    async fn ask(&self, key_name: &str) -> anyhow::Result<()> {
        let pinentry = crate::actions::config_pinentry().await?;
        // ssh requests carry no environment, so use the last one an rbw
        // command sent, like the unlock prompt does
        let environment = self.state.lock().await.last_environment().clone();
        let desc = format!(
            "Allow {} to sign with the SSH key \"{key_name}\"?",
            self.peer
        );
        rbw::pinentry::confirm(&pinentry, &desc, &environment).await?;
        Ok(())
    }
}

#[ssh_agent_lib::async_trait]
impl ssh_agent_lib::agent::Session for SshSession {
    // Lists keys and signs; the keys come from the vault, so adding,
    // removing and locking them through SSH doesn't apply. Anything else
    // gets SSH_AGENT_FAILURE, as the protocol asks of an extension the
    // agent doesn't know, such as session-bind@openssh.com, which ssh sends
    // before every authentication: an error in the log for each would hide
    // the real ones.
    async fn handle(
        &mut self,
        message: ssh_agent_lib::proto::Request,
    ) -> Result<
        ssh_agent_lib::proto::Response,
        ssh_agent_lib::error::AgentError,
    > {
        use ssh_agent_lib::proto::{Request, Response};

        match message {
            Request::RequestIdentities => Ok(Response::IdentitiesAnswer(
                self.request_identities().await?,
            )),
            Request::SignRequest(request) => {
                Ok(Response::SignResponse(self.sign(request).await?))
            }
            Request::Extension(extension) => {
                log::debug!(
                    "unsupported SSH agent extension {}",
                    extension.name
                );
                Ok(Response::Failure)
            }
            other => {
                log::debug!(
                    "unsupported SSH agent request {}",
                    other.message_id()
                );
                Ok(Response::Failure)
            }
        }
    }

    async fn request_identities(
        &mut self,
    ) -> Result<
        Vec<ssh_agent_lib::proto::Identity>,
        ssh_agent_lib::error::AgentError,
    > {
        let result = async {
            let environment = self.unlock_if_needed().await?;
            crate::actions::get_ssh_public_keys(
                self.state.clone(),
                &environment,
            )
            .await
        }
        .await;
        match result {
            Ok(identities) => Ok(identities),
            Err(e) => {
                // ssh only says "agent refused operation", so say here why.
                // A vault still locked after the request failed is one
                // that couldn't be unlocked; anything else failed after.
                if self.state.lock().await.needs_unlock() {
                    log::warn!(
                        "{} asked for SSH keys while the vault was locked, \
                         and it couldn't be unlocked: {e:#}. Unlock the \
                         vault (rbw unlock) and try again",
                        self.peer
                    );
                }
                Err(ssh_agent_lib::error::AgentError::Other(e.into()))
            }
        }
    }

    async fn sign(
        &mut self,
        request: ssh_agent_lib::proto::SignRequest,
    ) -> Result<
        ssh_agent_lib::ssh_key::Signature,
        ssh_agent_lib::error::AgentError,
    > {
        let pubkey =
            ssh_agent_lib::ssh_key::PublicKey::new(request.pubkey, "");

        let environment = self
            .unlock_if_needed()
            .await
            .map_err(|e| ssh_agent_lib::error::AgentError::Other(e.into()))?;
        let (key_name, private_key) = crate::actions::find_ssh_private_key(
            self.state.clone(),
            &environment,
            pubkey,
        )
        .await
        .map_err(|e| ssh_agent_lib::error::AgentError::Other(e.into()))?;

        self.confirm_sign(&key_name).await?;

        match private_key.key_data() {
            ssh_agent_lib::ssh_key::private::KeypairData::Ed25519(key) => key
                .try_sign(&request.data)
                .map_err(ssh_agent_lib::error::AgentError::other),

            ssh_agent_lib::ssh_key::private::KeypairData::Rsa(key) => {
                let p = rsa::BigUint::from_bytes_be(key.private.p.as_bytes());
                let q = rsa::BigUint::from_bytes_be(key.private.q.as_bytes());
                let e = rsa::BigUint::from_bytes_be(key.public.e.as_bytes());
                let rsa_key = rsa::RsaPrivateKey::from_p_q(p, q, e)
                    .map_err(ssh_agent_lib::error::AgentError::other)?;

                let mut rng = rand_8::rngs::OsRng;

                let (algorithm, sig_bytes) = if request.flags
                    & SSH_AGENT_RSA_SHA2_512
                    != 0
                {
                    let signing_key =
                        rsa::pkcs1v15::SigningKey::<sha2::Sha512>::new(
                            rsa_key,
                        );
                    let signature = signing_key
                        .try_sign_with_rng(&mut rng, &request.data)
                        .map_err(ssh_agent_lib::error::AgentError::other)?;

                    ("rsa-sha2-512", signature.to_bytes())
                } else if request.flags & SSH_AGENT_RSA_SHA2_256 != 0 {
                    let signing_key =
                        rsa::pkcs1v15::SigningKey::<sha2::Sha256>::new(
                            rsa_key,
                        );
                    let signature = signing_key
                        .try_sign_with_rng(&mut rng, &request.data)
                        .map_err(ssh_agent_lib::error::AgentError::other)?;

                    ("rsa-sha2-256", signature.to_bytes())
                } else {
                    let signing_key = rsa::pkcs1v15::SigningKey::<sha1::Sha1>::new_unprefixed(rsa_key);
                    let signature = signing_key
                        .try_sign_with_rng(&mut rng, &request.data)
                        .map_err(ssh_agent_lib::error::AgentError::other)?;

                    ("ssh-rsa", signature.to_bytes())
                };

                Ok(ssh_agent_lib::ssh_key::Signature::new(
                    ssh_agent_lib::ssh_key::Algorithm::new(algorithm)
                        .map_err(ssh_agent_lib::error::AgentError::other)?,
                    sig_bytes,
                )
                .map_err(ssh_agent_lib::error::AgentError::other)?)
            }

            // TODO: Check which other key types are supported by bitwarden
            other => Err(ssh_agent_lib::error::AgentError::Other(
                format!("Unsupported key type: {other:?}").into(),
            )),
        }
    }
}
