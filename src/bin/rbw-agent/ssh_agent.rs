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
        let chain = crate::peer::describe_chain(socket);
        SshSession {
            state: self.state.clone(),
            programs: chain.ids(),
            chain,
        }
    }
}

// One prompt at a time: concurrent requests queue up instead of stacking
// dialogs the person cannot tell apart.
static PROMPT_LOCK: tokio::sync::Mutex<()> =
    tokio::sync::Mutex::const_new(());

// Entry names come from the vault, which can be shared with others.
const MAX_KEY_NAME_CHARS: usize = 100;

// A step is short enough for the dialog to keep it on one line.
const MAX_PROMPT_NAME_CHARS: usize = 32;

// One connection from an ssh client.
pub struct SshSession {
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    // Who is asking, for the confirmation prompt.
    chain: crate::peer::Chain,
    // The programs behind the request, for keeping an approval: this ssh
    // and the ones that started it (see peer::chain).
    programs: Vec<crate::peer::Id>,
}

impl SshSession {
    // With ssh_confirm on, asks the person to approve the signature: Touch
    // ID, an Apple Watch or the login password on macOS, a pinentry dialog
    // elsewhere. Anything but an approval refuses the signature.
    //
    // An approval holds for the programs that asked and that key for a
    // while (see state::SshApprovals), so an agent that signs over and over
    // doesn't keep the person at the prompt.
    async fn confirm_sign(
        &self,
        key_name: &str,
        key: &str,
    ) -> Result<(), ssh_agent_lib::error::AgentError> {
        if !self.state.lock().await.ssh_confirm {
            return Ok(());
        }
        let description =
            crate::peer::printable(key_name, MAX_KEY_NAME_CHARS);
        if self.approved(key).await {
            log::info!(
                "signing with {key} for {} without asking: approved earlier",
                self.chain.one_line()
            );
            return Ok(());
        }

        let _guard = PROMPT_LOCK.lock().await;
        // a request from the same programs may have been approved while
        // this one waited for the prompt
        if self.approved(key).await {
            log::info!(
                "signing with {key} for {} without asking: approved while it \
                 waited",
                self.chain.one_line()
            );
            return Ok(());
        }
        // an approval answers with nothing, so say what is being asked. The
        // name of the entry is for the person reading the prompt: the log
        // keeps the key's fingerprint and the programs.
        log::info!("asking to sign with {key} for {}", self.chain.one_line());
        let generation = self.state.lock().await.ssh_approvals.generation();
        let (text, shown) = self.prompt(&description);
        self.ask(&text).await.map_err(|e| {
            log::warn!("refused to sign with {key}: {e:#}");
            ssh_agent_lib::error::AgentError::Other(e.into())
        })?;

        // the key was decrypted before the request waited for the prompt
        // and the ones queued ahead of it, so don't sign if the agent
        // locked in the meantime
        let mut state = self.state.lock().await;
        state.lock_if_expired();
        if state.needs_unlock() {
            log::warn!(
                "refused to sign with {key}: the agent locked while waiting \
                 for approval"
            );
            return Err(ssh_agent_lib::error::AgentError::Other(
                anyhow::anyhow!(
                    "the agent locked while waiting for approval"
                )
                .into(),
            ));
        }
        // asking again from now on says nothing about an approval the person
        // gave while the prompt was on, and neither does a prompt that the
        // approvals were dropped behind
        if !state.ssh_confirm {
            return Ok(());
        }
        if !state
            .ssh_approvals
            .add(generation, key, &self.programs[..shown])
        {
            log::info!(
                "not keeping the approval for {key}: the approvals were \
                 dropped while the prompt was up"
            );
        }
        Ok(())
    }

    // Whether the person already approved this key for these programs.
    async fn approved(&self, key: &str) -> bool {
        self.state
            .lock()
            .await
            .ssh_approvals
            .allows(key, &self.programs)
    }

    // The text to show, and how many of the covered programs it fits.
    fn prompt(&self, key_name: &str) -> (String, usize) {
        prompt_text(&self.chain, key_name, PROMPT_BUDGET)
    }

    #[cfg(target_os = "macos")]
    async fn ask(&self, text: &str) -> anyhow::Result<()> {
        // macOS shows this as "rbw-agent is trying to <reason>."
        crate::presence::confirm(text).await?;
        Ok(())
    }

    #[cfg(not(target_os = "macos"))]
    async fn ask(&self, text: &str) -> anyhow::Result<()> {
        let pinentry = crate::actions::config_pinentry().await?;
        // ssh requests carry no environment, so use the last one an rbw
        // command sent, like the unlock prompt does
        let environment = self.state.lock().await.last_environment().clone();
        rbw::pinentry::confirm(&pinentry, text, &environment).await?;
        Ok(())
    }
}

// How long an approval lasts, in the words of the prompt.
fn approval_window() -> String {
    let seconds = crate::state::ssh_approval_ttl().as_secs();
    let hours = seconds / 3600;
    if hours > 0 {
        format!("{hours} hours")
    } else {
        format!("{} minutes", seconds / 60)
    }
}

// The longest prompt text the dialog shows. macOS's own dialog has no such
// limit; a pinentry is sent one Assuan line, and anything past this is cut
// off -- so the prompt is cut here instead, and what is cut is not covered.
#[cfg(target_os = "macos")]
const PROMPT_BUDGET: Option<usize> = None;
#[cfg(not(target_os = "macos"))]
const PROMPT_BUDGET: Option<usize> = Some(rbw::pinentry::MAX_ASSUAN_ARGUMENT);

// What the prompt shows: how long an approval lasts, then the programs
// behind the request, one under the one that started it, since a line of
// text is all the system dialog takes. The dialog shows the text as it is,
// newlines and all. Returns the text and how many of the covered programs
// it fit, which is all an approval can be for.
fn prompt_text(
    chain: &crate::peer::Chain,
    key_name: &str,
    budget: Option<usize>,
) -> (String, usize) {
    let steps = chain.covered();
    if steps.is_empty() {
        return (
            format!(
                "sign with the SSH key \"{key_name}\" for a program it \
                 cannot name"
            ),
            0,
        );
    }
    let mut lines = vec![
        format!("sign with the SSH key \"{key_name}\" for these programs:"),
        format!(
            "(then no prompt for {}, or until the vault locks)",
            approval_window()
        ),
    ];
    let inside = chain.started_from().map(|started_from| {
        format!(
            "(inside {})",
            crate::peer::printable(started_from, MAX_PROMPT_NAME_CHARS)
        )
    });
    let mut shown = 0;
    for (i, step) in steps.iter().enumerate() {
        let indent = " ".repeat(2 + 3 * i);
        let name = crate::peer::printable(&step.name, MAX_PROMPT_NAME_CHARS);
        let branch = if i == 0 { "" } else { "└─ " };
        let line = format!("{indent}{branch}{name} (pid {})", step.pid);
        // only what fits is covered, so that the person sees every program
        // their approval will sign for. Measured before the escaping would
        // cut the text, and with the last line counted, since that is where
        // a cut would land.
        if let Some(budget) = budget {
            let mut whole = lines.join("\n");
            whole.push('\n');
            whole.push_str(&line);
            if let Some(inside) = &inside {
                whole.push('\n');
                whole.push_str(inside);
            }
            if rbw::pinentry::assuan_escaped_len(&whole) > budget {
                break;
            }
        }
        lines.push(line);
        shown += 1;
    }
    if let Some(inside) = inside {
        lines.push(inside);
    }
    (lines.join("\n"), shown)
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
        match crate::actions::get_ssh_public_keys(self.state.clone()).await {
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
                        self.chain.one_line()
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

        let (key_name, private_key) =
            crate::actions::find_ssh_private_key(self.state.clone(), pubkey)
                .await
                .map_err(|e| {
                    ssh_agent_lib::error::AgentError::Other(e.into())
                })?;

        // the name of the entry is for the person reading the prompt; what
        // an approval is for has to be the key itself, since two entries can
        // have one name
        let key = private_key
            .fingerprint(ssh_agent_lib::ssh_key::HashAlg::Sha256)
            .to_string();
        self.confirm_sign(&key_name, &key).await?;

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

#[cfg(test)]
mod tests {
    // The prompt is one line of text in the system dialog, so the chain has
    // to be one program per line.
    #[tokio::test]
    async fn the_prompt_lists_the_programs_one_under_another() {
        let (a, _b) = tokio::net::UnixStream::pair().unwrap();
        let chain = crate::peer::describe_chain(&a);
        let (text, shown) = super::prompt_text(&chain, "yzd-first", None);
        let pid = std::process::id();

        assert_eq!(
            text.lines().next(),
            Some("sign with the SSH key \"yzd-first\" for these programs:")
        );
        assert!(
            text.lines()
                .nth(1)
                .unwrap()
                .starts_with("(then no prompt for "),
            "{text}"
        );
        let first = text.lines().nth(2).unwrap();
        assert!(first.starts_with("  "), "{first}");
        assert!(first.ends_with(&format!("(pid {pid})")), "{first}");
        if let Some(second) = text.lines().nth(3) {
            if second.starts_with("     └─ ") {
                assert!(shown >= 2, "{shown}");
            }
        }
    }
}
