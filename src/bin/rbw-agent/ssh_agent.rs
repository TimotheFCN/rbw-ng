use std::os::fd::OwnedFd;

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

        futures::future::try_join_all(
            listeners
                .into_iter()
                .map(|listener| self.clone().serve(listener)),
        )
        .await?;

        Ok(())
    }

    // Serves one socket (see ssh_socket.rs).
    pub async fn serve(
        self,
        listener: tokio::net::UnixListener,
    ) -> Result<(), ssh_agent_lib::error::AgentError> {
        ssh_agent_lib::agent::listen(
            crate::ssh_socket::Listener::new(listener),
            self,
        )
        .await
    }
}

impl ssh_agent_lib::agent::Agent<crate::ssh_socket::Listener> for SshAgent {
    fn new_session(
        &mut self,
        connection: &crate::ssh_socket::Connection,
    ) -> impl ssh_agent_lib::agent::Session {
        SshSession {
            state: self.state.clone(),
            peer: crate::peer::peer(connection.stream()),
            chain: None,
            binding: SessionBinding::Unbound,
            socket: connection.socket(),
        }
    }
}

// One prompt at a time: concurrent requests queue up instead of stacking
// dialogs the person cannot tell apart.
pub static PROMPT_LOCK: tokio::sync::Mutex<()> =
    tokio::sync::Mutex::const_new(());

// Entry names come from the vault, which can be shared with others.
const MAX_KEY_NAME_CHARS: usize = 100;

// A step is short enough for the dialog to keep it on one line.
const MAX_PROMPT_NAME_CHARS: usize = 32;

// Whether this agent connection is known to be a local user authentication
// or a forwarded agent connection, from OpenSSH's session-bind@openssh.com
// extension. Forwarded connections, and connections where we can't tell
// (older OpenSSH, non-OpenSSH clients), never use or store cached approvals
// for logging in. Only OpenSSH's own agent forwarding binds a connection as
// forwarded: a relay of the socket itself (socat, `ssh -R` onto the agent's
// socket, a container's socket service) passes on whatever the far end
// sends, including a session-bind that says it isn't forwarded, which is why
// target() also wants the program that connected to be ssh.
#[derive(Clone, Debug, PartialEq, Eq)]
enum SessionBinding {
    Unbound,
    // Bound for logging in to this server.
    LocalAuth(BoundServer),
    // Keep the first session ID until the next bind, to reject a repeat.
    Forwarded(Vec<u8>),
    ForwardedAuth,
    MultiHop,
    InvalidForwarded,
    Invalid,
}

impl SessionBinding {
    fn is_forwarded(&self) -> bool {
        matches!(
            self,
            Self::Forwarded(_)
                | Self::ForwardedAuth
                | Self::MultiHop
                | Self::InvalidForwarded
        )
    }

    fn invalidate(&mut self) {
        // Keep the forwarding warning on the ordinary confirmation prompt.
        *self = if self.is_forwarded() {
            Self::InvalidForwarded
        } else {
            Self::Invalid
        };
    }

    fn allows_yolo(&self, allow_forwarded: bool) -> bool {
        match self {
            Self::Unbound | Self::LocalAuth(_) => true,
            Self::Forwarded(_) | Self::ForwardedAuth => allow_forwarded,
            Self::MultiHop | Self::InvalidForwarded | Self::Invalid => false,
        }
    }
}

// The server a connection was bound to log in to, as session-bind gave it
// and with its signature checked.
#[derive(Clone, Debug, PartialEq, Eq)]
struct BoundServer {
    session_id: Vec<u8>,
    // the SHA256 fingerprint of its host key
    host_key: String,
}

// One connection from an ssh client.
pub struct SshSession {
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    // The connecting process, its pid and start time, taken when the socket
    // is accepted without walking its parents.
    peer: Option<crate::peer::Peer>,
    // Walked lazily when signing with ssh_confirm enabled.
    chain: Option<crate::peer::Chain>,
    // Session binding state from session-bind@openssh.com.
    binding: SessionBinding,
    socket: std::io::Result<OwnedFd>,
}

impl SshSession {
    // Unlocks the vault for a request that needs it: with device approval
    // when ssh_unlock_with_device is on, and the connection isn't one that
    // OpenSSH forwarded, or with the usual prompt.
    async fn unlock_if_needed(
        &mut self,
    ) -> anyhow::Result<rbw::protocol::Environment> {
        let (locked, use_device, environment) = {
            let mut state = self.state.lock().await;
            state.lock_if_expired();
            let locked = state.needs_unlock();
            let mut use_device = state.ssh_unlock_with_device;
            if locked && use_device && !self.may_ask_for_device_approval() {
                log::warn!(
                    "{} asked through a forwarded SSH agent connection, or \
                     one with an invalid session-bind, while the vault was \
                     locked: device approval is never used for such a \
                     connection, so the usual unlock prompt asks instead",
                    crate::peer::describe_pid(
                        self.peer.map(|peer| peer.pid())
                    )
                );
                use_device = false;
            }
            if !locked || !use_device {
                state.set_timeout();
            }
            (locked, use_device, state.last_environment().clone())
        };
        if locked {
            if use_device {
                let program = self.ensure_chain().one_line();
                let socket = self.socket.as_ref().map_err(|error| {
                    anyhow::anyhow!(
                        "could not monitor the SSH agent connection: {error}"
                    )
                })?;
                crate::device_approval::unlock_ssh(
                    socket,
                    self.peer,
                    &program,
                    &self.state,
                )
                .await?;
            } else {
                // asked on another socket, whose hang-up stops the request
                crate::actions::unlock_state(
                    self.state.clone(),
                    &environment,
                    None,
                )
                .await?;
            }
        }
        Ok(environment)
    }

    // A host the agent is forwarded to must not be able to send approval
    // requests to the person's phone: approving one there unlocks the vault
    // here. ssh-add and ssh-keygen don't bind their connections, so an
    // unbound one can ask; a relay of the socket (socat, `ssh -R` onto it)
    // arrives unbound too, and can ask as well. OpenSSH never sends a
    // malformed or badly signed session-bind, so a connection that did
    // can't ask either.
    fn may_ask_for_device_approval(&self) -> bool {
        matches!(
            self.binding,
            SessionBinding::Unbound | SessionBinding::LocalAuth(_)
        )
    }

    fn ensure_chain(&mut self) -> &crate::peer::Chain {
        self.chain
            .get_or_insert_with(|| crate::peer::describe_chain(self.peer))
    }

    fn handle_session_bind(
        &mut self,
        extension: &ssh_agent_lib::proto::Extension,
    ) -> ssh_agent_lib::proto::Response {
        use ssh_agent_lib::proto::extension::SessionBind;
        use ssh_agent_lib::proto::Response;
        use ssh_agent_lib::ssh_encoding::Decode as _;

        // parse_message accepts a prefix. A binding must consume the whole
        // message before it can qualify a connection for unattended use.
        let mut bytes = extension.details.as_ref();
        let Ok(bind) = SessionBind::decode(&mut bytes) else {
            self.binding.invalidate();
            return Response::Failure;
        };
        if !bytes.is_empty()
            || bind.session_id.is_empty()
            || bind.verify_signature().is_err()
        {
            log::warn!("invalid session-bind@openssh.com");
            self.binding.invalidate();
            return Response::Failure;
        }
        self.binding = match &self.binding {
            SessionBinding::Unbound if bind.is_forwarding => {
                SessionBinding::Forwarded(bind.session_id)
            }
            SessionBinding::Unbound => {
                SessionBinding::LocalAuth(BoundServer {
                    session_id: bind.session_id,
                    host_key: bind
                        .host_key
                        .fingerprint(ssh_agent_lib::ssh_key::HashAlg::Sha256)
                        .to_string(),
                })
            }
            // Only forwarding binds count. The ssh on the first host can
            // bind again to authenticate to the Git server, not to forward.
            SessionBinding::Forwarded(first) if first != &bind.session_id => {
                if bind.is_forwarding {
                    SessionBinding::MultiHop
                } else {
                    SessionBinding::ForwardedAuth
                }
            }
            // Further hops always use ordinary confirmation. No need to
            // retain an unbounded chain of session IDs for that decision.
            SessionBinding::MultiHop => SessionBinding::MultiHop,
            _ => {
                // Duplicate session, rebinding after authentication, or a
                // previous invalid bind: never return to an eligible state.
                self.binding.invalidate();
                return Response::Failure;
            }
        };
        Response::Success
    }

    // What a signature with `data` is for, for the prompt, and whether an
    // approval for it can be kept:
    // - for logging in, on a connection bound to the server that the data
    //   names, so that what it is for is the server's own host key and not
    //   something the program asking could choose, when the program that
    //   connected is ssh by the kernel's name for it (`asking`). A relay of
    //   the socket (socat, `ssh -R` onto the agent's socket, a container's
    //   socket service) passes on the far end's session-bind, which can say
    //   that it isn't forwarded, but the program that connected is then the
    //   relay;
    // - for a signature by `ssh-keygen -Y sign` (how git signs commits),
    //   which never binds its connection, when the program that connected
    //   is ssh-keygen. An agent forwarded by OpenSSH 8.9 or later always
    //   binds the connection as forwarded, and the program on this end of
    //   it is ssh, so that excludes a forwarded request, and a relay isn't
    //   ssh-keygen.
    // Anything else is asked every time, and so is a user or a namespace
    // that the prompt can't show as it is (see shown_whole). A relay that
    // runs as ssh itself, such as the `ssh -R` that forwards a socket,
    // still looks like a local ssh.
    fn target(
        &self,
        data: &[u8],
        asking: Option<&str>,
    ) -> (Option<crate::signed::Target>, bool) {
        use crate::signed::{Signed, Target};

        match crate::signed::parse(data) {
            Signed::Login {
                session_id,
                user,
                host_key,
            } => {
                let server = match &self.binding {
                    SessionBinding::LocalAuth(server)
                        if server.session_id == session_id
                            && host_key.as_deref().is_none_or(|blob| {
                                fingerprint(blob).as_ref()
                                    == Some(&server.host_key)
                            }) =>
                    {
                        Some(server.host_key.clone())
                    }
                    _ => None,
                };
                let keep = server.is_some()
                    && asking == Some("ssh")
                    && shown_whole(&user);
                (
                    Some(Target::Login {
                        user,
                        host_key: server,
                    }),
                    keep,
                )
            }
            Signed::Sshsig { namespace } => {
                let keep = self.binding == SessionBinding::Unbound
                    && asking == Some("ssh-keygen")
                    && shown_whole(&namespace);
                (Some(Target::Sshsig { namespace }), keep)
            }
            Signed::Other => (None, false),
        }
    }

    // With ssh_confirm on, asks the person to approve the signature: Touch
    // ID, an Apple Watch or the login password on macOS, a pinentry dialog
    // elsewhere. Anything but an approval refuses the signature.
    //
    // When ssh_confirm_ttl > 0 and the agent knows what the signature is for
    // (see target()), an approval holds for the listed programs, that key
    // and that target for ssh_confirm_ttl or until the vault locks.
    async fn confirm_sign(
        &mut self,
        key_name: &str,
        key: &str,
        data: &[u8],
    ) -> Result<(), ssh_agent_lib::error::AgentError> {
        let (ssh_confirm, ttl) = {
            let state = self.state.lock().await;
            (state.ssh_confirm, state.ssh_confirm_ttl)
        };
        if !ssh_confirm {
            return Ok(());
        }

        let (programs, one_line, asking) = {
            let chain = self.ensure_chain();
            (
                chain.ids(),
                chain.one_line(),
                chain.asking_kernel_name().map(str::to_string),
            )
        };
        let (target, keep) = self.target(data, asking.as_deref());
        // an approval is kept only for something to keep it for
        let kept_for =
            target.as_ref().filter(|_| keep && !programs.is_empty());
        let for_what = target
            .as_ref()
            .map_or_else(String::new, |target| format!(" ({target})"));
        if let Some(target) = kept_for.filter(|_| !ttl.is_zero()) {
            let mut state = self.state.lock().await;
            state.lock_if_expired();
            if state.needs_unlock() {
                return Err(locked_while_waiting(key));
            }
            if !state.ssh_confirm {
                return Ok(());
            }
            if !state.ssh_confirm_ttl.is_zero()
                && state.ssh_approvals.allows(key, target, &programs)
            {
                log::info!(
                    "signing with {key}{for_what} for {one_line} without \
                     asking: approved earlier"
                );
                return Ok(());
            }
        }

        let _guard = PROMPT_LOCK.lock().await;

        // Re-check vault lock (the machine may have slept while waiting for
        // another prompt), settings, and cached approvals.
        let (generation, effective_ttl) = {
            let mut state = self.state.lock().await;
            state.lock_if_expired();
            if state.needs_unlock() {
                return Err(locked_while_waiting(key));
            }
            if !state.ssh_confirm {
                return Ok(());
            }
            let current_ttl = state.ssh_confirm_ttl;
            if let Some(target) = kept_for {
                if !current_ttl.is_zero()
                    && state.ssh_approvals.allows(key, target, &programs)
                {
                    log::info!(
                        "signing with {key}{for_what} for {one_line} \
                         without asking: approved while it waited"
                    );
                    return Ok(());
                }
            }
            (state.ssh_approvals.generation(), current_ttl)
        };

        let cache_ttl = kept_for
            .filter(|_| !effective_ttl.is_zero())
            .map(|_| effective_ttl);
        let forwarded = self.binding.is_forwarded();

        // an approval answers with nothing, so say what is being asked. The
        // name of the entry is for the person reading the prompt: the log
        // keeps the key's fingerprint and the programs.
        log::info!("asking to sign with {key}{for_what} for {one_line}");
        let action = action_text(key_name, target.as_ref());
        let (text, shown) = {
            let chain = self.ensure_chain();
            prompt_text(
                chain,
                &action,
                PROMPT_STYLE,
                cache_ttl,
                forwarded,
                PROMPT_BUDGET,
            )
        };
        crate::ssh_socket::while_connected(&self.socket, self.ask(&text))
            .await
            .map_err(|e| {
                log::warn!("refused to sign with {key}: {e:#}");
                ssh_agent_lib::error::AgentError::Other(e.into())
            })?;

        // the key was decrypted before the request waited for the prompt
        // and the ones queued ahead of it, so don't sign if the agent
        // locked in the meantime
        let mut state = self.state.lock().await;
        state.lock_if_expired();
        if state.needs_unlock() {
            return Err(locked_while_waiting(key));
        }
        // asking again from now on says nothing about an approval the person
        // gave while the prompt was on, and neither does a prompt that the
        // approvals were dropped behind
        if !state.ssh_confirm {
            return Ok(());
        }
        if let (Some(ttl), Some(target)) = (cache_ttl, kept_for) {
            if shown > 0
                && !state.ssh_approvals.add(
                    generation,
                    key,
                    target,
                    &programs[..shown],
                    ttl,
                )
            {
                log::info!(
                    "not keeping the approval for {key}: the approvals were \
                     dropped while the prompt was up"
                );
            }
        }
        Ok(())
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

// Why the agent can't sign with a key of this type, if it can't: such a key
// stays out of the list it gives (see actions::get_ssh_public_keys), so that
// ssh doesn't offer it to a server only to fail. A security key signs on its
// authenticator, which ssh reaches without an agent.
pub fn unusable_key(
    key: &ssh_agent_lib::ssh_key::public::KeyData,
) -> Option<String> {
    use ssh_agent_lib::ssh_key::public::KeyData;
    match key {
        KeyData::Ed25519(_) | KeyData::Ecdsa(_) | KeyData::Rsa(_) => None,
        KeyData::SkEd25519(_) | KeyData::SkEcdsaSha2NistP256(_) => Some(
            "it is a security key, which signs on its authenticator: ssh \
             uses it without the agent, from its key file"
                .to_string(),
        ),
        other => Some(format!(
            "the agent doesn't sign with {} keys",
            other.algorithm()
        )),
    }
}

// Why the agent refuses a signature before looking for its key, if it does.
// An RSA signature with SHA-1 (ssh-rsa), which a server too old for
// rsa-sha2-256 asks for, can't be passed on through ssh-agent-lib.
fn refusal(
    key: &ssh_agent_lib::ssh_key::public::KeyData,
    flags: u32,
) -> Option<String> {
    if let Some(why) = unusable_key(key) {
        return Some(why);
    }
    if matches!(key, ssh_agent_lib::ssh_key::public::KeyData::Rsa(_))
        && flags & (SSH_AGENT_RSA_SHA2_256 | SSH_AGENT_RSA_SHA2_512) == 0
    {
        return Some(
            "the agent signs with RSA keys only with rsa-sha2-256 or \
             rsa-sha2-512, not with SHA-1 (ssh-rsa), which the server \
             asked for; use an Ed25519 or ECDSA key with this server"
                .to_string(),
        );
    }
    None
}

// The SHA256 fingerprint of a host key, from its wire encoding.
fn fingerprint(blob: &[u8]) -> Option<String> {
    let key = ssh_agent_lib::ssh_key::PublicKey::from_bytes(blob).ok()?;
    Some(
        key.fingerprint(ssh_agent_lib::ssh_key::HashAlg::Sha256)
            .to_string(),
    )
}

// A name as the prompt shows it between quotes: printable, and with no
// quote of its own, which would end it early and let what follows pass for
// the prompt's own words. The names of entries come from the vault, which
// can be shared with others, and the program that asks chooses the user
// and the namespace: `x" with the SSH key "prod` read as another key, and
// a key named after a server's host key as another server.
fn quoted(name: &str, max_chars: usize) -> String {
    crate::peer::printable(name, max_chars).replace('"', "'")
}

// Whether the prompt shows a user or a namespace as it is. One that it
// cuts or changes reads the same as others that aren't it, so an approval
// that is kept for it is one for something the person didn't see.
fn shown_whole(name: &str) -> bool {
    quoted(name, MAX_PROMPT_NAME_CHARS) == name
}

// What the signature does, in the words of the prompt: "log in as "git"
// with the SSH key "work" to the server whose host key is SHA256:...", or
// "sign for "git" with the SSH key "work"". The user and the namespace are
// in the data that gets signed, so they say what the signature is for.
fn action_text(
    key_name: &str,
    target: Option<&crate::signed::Target>,
) -> String {
    use crate::signed::Target;

    let key_name = quoted(key_name, MAX_KEY_NAME_CHARS);
    match target {
        Some(Target::Login { user, host_key }) => {
            let user = quoted(user, MAX_PROMPT_NAME_CHARS);
            let server = host_key.as_ref().map_or_else(String::new, |key| {
                format!(" to the server whose host key is {key}")
            });
            format!(
                "log in as \"{user}\" with the SSH key \"{key_name}\"{server}"
            )
        }
        Some(Target::Sshsig { namespace }) => {
            let namespace = quoted(namespace, MAX_PROMPT_NAME_CHARS);
            format!(
                "sign for \"{namespace}\" with the SSH key \"{key_name}\""
            )
        }
        None => format!("sign with the SSH key \"{key_name}\""),
    }
}

fn locked_while_waiting(key: &str) -> ssh_agent_lib::error::AgentError {
    log::warn!(
        "refused to sign with {key}: the agent locked while waiting for \
         approval"
    );
    ssh_agent_lib::error::AgentError::Other(
        anyhow::anyhow!("the agent locked while waiting for approval").into(),
    )
}

// How long an approval lasts, in the words of the prompt.
fn approval_window(ttl: std::time::Duration) -> String {
    let total = ttl.as_secs();
    let hours = total / 3600;
    let minutes = (total % 3600) / 60;
    let seconds = total % 60;
    let mut parts = Vec::new();
    if hours > 0 {
        parts.push(if hours == 1 {
            "1 hour".to_string()
        } else {
            format!("{hours} hours")
        });
    }
    if minutes > 0 {
        parts.push(if minutes == 1 {
            "1 minute".to_string()
        } else {
            format!("{minutes} minutes")
        });
    }
    if seconds > 0 || parts.is_empty() {
        parts.push(if seconds == 1 {
            "1 second".to_string()
        } else {
            format!("{seconds} seconds")
        });
    }
    parts.join(" ")
}

#[allow(dead_code)] // Each platform constructs its own variant; tests cover both.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PromptStyle {
    // macOS shows "rbw-agent is trying to <reason>."
    Macos,
    // pinentry shows SETDESC as a standalone question.
    Pinentry,
}

// How much of the prompt the dialog shows, and so what an approval can
// cover: only the programs the prompt lists are covered.
#[derive(Clone, Copy, Debug)]
struct PromptBudget {
    // The longest text, measured as one Assuan line: a pinentry is sent
    // one, and anything past MAX_ASSUAN_ARGUMENT is cut off -- so the prompt
    // is cut here instead.
    assuan_len: Option<usize>,
    // The most programs listed.
    programs: usize,
}

// Apple doesn't say how much of a long reason the Touch ID and password
// dialogs show, and a cut that hid programs would have an approval cover
// programs the person never saw. So the list stops early, and a longer
// chain is covered only as far as it is listed: ssh, git, the shell an agent
// runs it through, the agent, and one more.
#[cfg(target_os = "macos")]
const PROMPT_BUDGET: PromptBudget = PromptBudget {
    assuan_len: Some(rbw::pinentry::MAX_ASSUAN_ARGUMENT),
    programs: 5,
};
#[cfg(not(target_os = "macos"))]
const PROMPT_BUDGET: PromptBudget = PromptBudget {
    assuan_len: Some(rbw::pinentry::MAX_ASSUAN_ARGUMENT),
    programs: usize::MAX,
};

#[cfg(target_os = "macos")]
const PROMPT_STYLE: PromptStyle = PromptStyle::Macos;
#[cfg(not(target_os = "macos"))]
const PROMPT_STYLE: PromptStyle = PromptStyle::Pinentry;

// What the prompt shows: what the signature does, the programs behind the
// request, one under the one that started it, plus how long an approval
// lasts when caching applies. `action` is what action_text() says. Returns
// the text and how many of the covered programs it fit, which is all an
// approval can be for (or 0 when not caching).
fn prompt_text(
    chain: &crate::peer::Chain,
    action: &str,
    style: PromptStyle,
    cache_ttl: Option<std::time::Duration>,
    forwarded: bool,
    budget: PromptBudget,
) -> (String, usize) {
    let steps = chain.shown();
    if steps.is_empty() {
        let text = match (style, forwarded) {
            (PromptStyle::Macos, true) => {
                format!("{action} for a forwarded SSH connection")
            }
            (PromptStyle::Macos, false) => {
                format!("{action} for an unknown program")
            }
            (PromptStyle::Pinentry, true) => {
                format!("Allow a forwarded SSH connection to {action}?")
            }
            (PromptStyle::Pinentry, false) => {
                format!("Allow an unknown program to {action}?")
            }
        };
        return (not_rich_text(style, text), 0);
    }
    // nothing to keep an approval for: the program that asked is listed,
    // and asked about every time
    let cache_ttl = cache_ttl.filter(|_| !chain.covered().is_empty());

    let mut lines = match (style, cache_ttl, forwarded) {
        (PromptStyle::Macos, Some(ttl), _) => vec![
            format!("{action} for these programs (and any they start):"),
            format!(
                "(no prompt for {}, or until the vault locks)",
                approval_window(ttl)
            ),
        ],
        (PromptStyle::Macos, None, true) => {
            vec![format!("{action} for a forwarded SSH connection through:")]
        }
        (PromptStyle::Macos, None, false) => vec![format!("{action} for:")],
        (PromptStyle::Pinentry, Some(ttl), _) => vec![
            format!("Allow these programs (and any they start) to {action}?"),
            format!(
                "(no prompt for {}, or until the vault locks)",
                approval_window(ttl)
            ),
        ],
        (PromptStyle::Pinentry, None, true) => {
            vec![format!("Allow a forwarded SSH connection to {action}?")]
        }
        (PromptStyle::Pinentry, None, false) => {
            let subject = if steps.len() == 1 {
                "this program"
            } else {
                "these programs"
            };
            vec![format!("Allow {subject} to {action}?")]
        }
    };
    lines[0] = not_rich_text(style, std::mem::take(&mut lines[0]));

    let inside = chain.started_from().map(|started_from| {
        format!(
            "(inside {})",
            crate::peer::printable(started_from, MAX_PROMPT_NAME_CHARS)
        )
    });
    let mut shown = 0;
    for (i, step) in steps.iter().enumerate() {
        let indent = " ".repeat(2 + 3 * i);
        let label = step.prompt_label(MAX_PROMPT_NAME_CHARS);
        let branch = if i == 0 { "" } else { "└─ " };
        let line = format!("{indent}{branch}{label}");
        // only what fits is covered, so that the person sees every program
        // their approval will sign for. Measured before the escaping would
        // cut the text, and with the last line counted, since that is where
        // a cut would land.
        if shown == budget.programs {
            break;
        }
        if let Some(budget) = budget.assuan_len {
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
    let covered_shown = if cache_ttl.is_some() { shown } else { 0 };
    (lines.join("\n"), covered_shown)
}

// pinentry-qt before 1.2 shows the text of a confirmation as rich text when
// its first line looks like HTML to Qt: a tag, or "&lt;". A user name or a
// namespace there (both chosen by the program asking) with "<br>" or "<!--"
// in it could then add lines to the prompt or hide the programs it lists.
// Qt looks at the first line only, so for a pinentry, that line's '<' is
// swapped for a look-alike, and so is the '&' of "&lt;". `line` is that
// first line.
fn not_rich_text(style: PromptStyle, line: String) -> String {
    if style != PromptStyle::Pinentry {
        return line;
    }
    line.replace('<', "\u{2039}").replace("&lt;", "\u{ff06}lt;")
}

#[ssh_agent_lib::async_trait]
impl ssh_agent_lib::agent::Session for SshSession {
    // Lists keys, signs, and handles OpenSSH's session-bind@openssh.com and
    // query extensions; adding, removing and locking keys through SSH
    // doesn't apply. Anything else gets SSH_AGENT_FAILURE.
    async fn handle(
        &mut self,
        message: ssh_agent_lib::proto::Request,
    ) -> Result<
        ssh_agent_lib::proto::Response,
        ssh_agent_lib::error::AgentError,
    > {
        use ssh_agent_lib::proto::extension::QueryResponse;
        use ssh_agent_lib::proto::{Extension, Request, Response};

        match message {
            Request::RequestIdentities => Ok(Response::IdentitiesAnswer(
                self.request_identities().await?,
            )),
            Request::SignRequest(request) => {
                // refused before anything is unlocked or asked, with a
                // reason that names the key: ssh only says "agent refused
                // operation"
                if let Some(why) = refusal(&request.pubkey, request.flags) {
                    log::warn!(
                        "refused to sign with {}: {why}",
                        ssh_agent_lib::ssh_key::PublicKey::new(
                            request.pubkey,
                            ""
                        )
                        .fingerprint(ssh_agent_lib::ssh_key::HashAlg::Sha256)
                    );
                    return Ok(Response::Failure);
                }
                Ok(Response::SignResponse(self.sign(request).await?))
            }
            Request::Extension(extension) => match extension.name.as_str() {
                "query" => {
                    let response = Extension::new_message(QueryResponse {
                        extensions: vec![
                            "query".into(),
                            "session-bind@openssh.com".into(),
                        ],
                    })
                    .map_err(ssh_agent_lib::error::AgentError::other)?;
                    Ok(Response::ExtensionResponse(response))
                }
                "session-bind@openssh.com" => {
                    Ok(self.handle_session_bind(&extension))
                }
                _ => {
                    log::debug!(
                        "unsupported SSH agent extension {}",
                        extension.name
                    );
                    Ok(Response::Failure)
                }
            },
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
        // OpenSSH lists identities before signing. Don't unlock the vault
        // or keep it awake just to discover an authorized key.
        {
            let mut state = self.state.lock().await;
            state.lock_if_expired();
            let locked = state.needs_unlock();
            if let Some(identities) = state.yolo.identities(locked) {
                return Ok(identities);
            }
        }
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
                        crate::peer::describe_pid(
                            self.peer.map(|peer| peer.pid())
                        )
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
        // Check the scope and sign under the same lock: a replacement
        // grant may not allow forwarding even for the same key.
        {
            let mut state = self.state.lock().await;
            if self.binding.allows_yolo(state.yolo.allows_forwarded()) {
                if let Some(key) = state.yolo.signer(&request.pubkey) {
                    return signature(
                        key,
                        "SSH YOLO",
                        &request.data,
                        request.flags,
                    );
                }
            }
        }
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

        // the name of the entry is for the person reading the prompt; what
        // an approval is for has to be the key itself, since two entries can
        // have one name
        let key = private_key
            .fingerprint(ssh_agent_lib::ssh_key::HashAlg::Sha256)
            .to_string();
        self.confirm_sign(&key_name, &key, &request.data).await?;

        signature(&private_key, &key_name, &request.data, request.flags)
    }
}

// A signature of the data with the private key, as an SSH agent answers it.
// `name` is the entry's, for the error. refusal() turned down what the
// agent doesn't sign with.
fn signature(
    private_key: &ssh_agent_lib::ssh_key::PrivateKey,
    name: &str,
    data: &[u8],
    flags: u32,
) -> Result<ssh_agent_lib::ssh_key::Signature, ssh_agent_lib::error::AgentError>
{
    match private_key.key_data() {
        ssh_agent_lib::ssh_key::private::KeypairData::Ed25519(key) => key
            .try_sign(data)
            .map_err(ssh_agent_lib::error::AgentError::other),

        ssh_agent_lib::ssh_key::private::KeypairData::Rsa(key) => {
            let p = rsa::BigUint::from_bytes_be(key.private.p.as_bytes());
            let q = rsa::BigUint::from_bytes_be(key.private.q.as_bytes());
            let e = rsa::BigUint::from_bytes_be(key.public.e.as_bytes());
            let rsa_key = rsa::RsaPrivateKey::from_p_q(p, q, e)
                .map_err(ssh_agent_lib::error::AgentError::other)?;

            let mut rng = rand_8::rngs::OsRng;

            let (algorithm, sig_bytes) = if flags & SSH_AGENT_RSA_SHA2_512
                != 0
            {
                let signing_key =
                    rsa::pkcs1v15::SigningKey::<sha2::Sha512>::new(rsa_key);
                let signature = signing_key
                    .try_sign_with_rng(&mut rng, data)
                    .map_err(ssh_agent_lib::error::AgentError::other)?;

                ("rsa-sha2-512", signature.to_bytes())
            } else {
                // refusal() turned down SHA-1 already
                let signing_key =
                    rsa::pkcs1v15::SigningKey::<sha2::Sha256>::new(rsa_key);
                let signature = signing_key
                    .try_sign_with_rng(&mut rng, data)
                    .map_err(ssh_agent_lib::error::AgentError::other)?;

                ("rsa-sha2-256", signature.to_bytes())
            };

            Ok(ssh_agent_lib::ssh_key::Signature::new(
                ssh_agent_lib::ssh_key::Algorithm::new(algorithm)
                    .map_err(ssh_agent_lib::error::AgentError::other)?,
                sig_bytes,
            )
            .map_err(ssh_agent_lib::error::AgentError::other)?)
        }

        // with SHA-256, SHA-384 or SHA-512 for P-256, P-384 or P-521,
        // as OpenSSH's ecdsa-sha2-* names say
        ssh_agent_lib::ssh_key::private::KeypairData::Ecdsa(key) => key
            .try_sign(data)
            .map_err(ssh_agent_lib::error::AgentError::other),

        // refusal() turned down the other types already; this is for a
        // private key of another type than its entry's public key
        other => Err(ssh_agent_lib::error::AgentError::Other(
            format!(
                "the private key of {name} is a {} key, which the \
                 agent doesn't sign with",
                other.algorithm().map_or_else(
                    |_| "unknown".to_string(),
                    |algorithm| algorithm.to_string()
                )
            )
            .into(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SESSION_ID: &[u8] = b"test-session-id";

    const PINENTRY_BUDGET: PromptBudget = PromptBudget {
        assuan_len: Some(rbw::pinentry::MAX_ASSUAN_ARGUMENT),
        programs: usize::MAX,
    };

    const MACOS_BUDGET: PromptBudget = PromptBudget {
        assuan_len: None,
        programs: usize::MAX,
    };

    fn host_keypair() -> ssh_agent_lib::ssh_key::private::Ed25519Keypair {
        ssh_agent_lib::ssh_key::private::Ed25519Keypair::from_seed(
            &[42u8; 32],
        )
    }

    // The host key the session-binds below are signed with, as the wire
    // encodes it.
    fn host_key_blob() -> Vec<u8> {
        ssh_agent_lib::ssh_key::PublicKey::from(
            ssh_agent_lib::ssh_key::public::KeyData::Ed25519(
                host_keypair().public,
            ),
        )
        .to_bytes()
        .unwrap()
    }

    fn make_session_bind_extension(
        is_forwarding: bool,
        corrupt_sig: bool,
    ) -> ssh_agent_lib::proto::Extension {
        session_bind(SESSION_ID, is_forwarding, corrupt_sig)
    }

    fn session_bind(
        id: &[u8],
        is_forwarding: bool,
        corrupt_sig: bool,
    ) -> ssh_agent_lib::proto::Extension {
        let keypair = host_keypair();
        let session_id = id.to_vec();
        let mut sig = keypair.try_sign(&session_id).unwrap();
        if corrupt_sig {
            let mut bytes = sig.as_bytes().to_vec();
            bytes[0] ^= 0xff;
            sig = ssh_agent_lib::ssh_key::Signature::new(
                sig.algorithm(),
                bytes,
            )
            .unwrap();
        }
        let bind = ssh_agent_lib::proto::extension::SessionBind {
            host_key: ssh_agent_lib::ssh_key::public::KeyData::Ed25519(
                keypair.public,
            ),
            session_id,
            signature: sig,
            is_forwarding,
        };
        ssh_agent_lib::proto::Extension::new_message(bind).unwrap()
    }

    fn dummy_session() -> SshSession {
        let (timeout, _r) = crate::timeout::Timeout::new();
        let (sync_timeout, _sr) = crate::timeout::Timeout::new();
        let state = std::sync::Arc::new(tokio::sync::Mutex::new(
            crate::state::State {
                priv_key: None,
                org_keys: None,
                security_version: 1,
                views: None,
                timeout,
                timeout_duration: std::time::Duration::from_secs(60),
                sync_timeout,
                sync_timeout_duration: std::time::Duration::ZERO,
                notifications_handler: crate::notifications::Handler::new(),
                known: None,
                minted: crate::state::Minted::default(),
                unlocked_entries: std::collections::HashMap::new(),
                opened_entries: std::collections::HashSet::new(),
                ssh_approvals: crate::state::SshApprovals::default(),
                yolo: crate::state::yolo::Yolo::default(),
                unlock_lock: std::sync::Arc::new(tokio::sync::Mutex::new(())),
                device_approval: crate::device_approval::Slot::default(),
                sync_flight: std::sync::Arc::default(),
                #[cfg(target_os = "macos")]
                touch_id_unlock: false,
                ssh_confirm: true,
                ssh_confirm_ttl: std::time::Duration::from_secs(3600),
                ssh_unlock_with_device: false,
                ssh_waiters: crate::device_approval::SshWaiters::default(),
                service_socket: None,
                #[cfg(target_os = "macos")]
                biometric_unlock: None,
                last_environment: rbw::protocol::Environment::default(),
                #[cfg(feature = "clipboard")]
                clipboard: None,
            },
        ));
        SshSession {
            state,
            peer: None,
            chain: None,
            binding: SessionBinding::Unbound,
            socket: Err(std::io::Error::other("no socket")),
        }
    }

    #[tokio::test]
    async fn yolo_signs_after_idle_lock_but_not_after_explicit_lock() {
        use signature::Verifier as _;
        use ssh_agent_lib::agent::Session as _;
        use ssh_agent_lib::proto::SignRequest;
        use ssh_agent_lib::ssh_key::{HashAlg, PrivateKey};

        let mut session = dummy_session();
        let private = PrivateKey::from(host_keypair());
        let pubkey = private.public_key().key_data().clone();
        let other =
            ssh_agent_lib::ssh_key::private::Ed25519Keypair::from_seed(
                &[43; 32],
            );
        let other =
            ssh_agent_lib::ssh_key::public::KeyData::Ed25519(other.public);
        let candidate = crate::actions::yolo::Candidate {
            info: rbw::protocol::YoloKey {
                name: "staging".into(),
                fingerprint: private.fingerprint(HashAlg::Sha256).to_string(),
                algorithm: "ssh-ed25519".into(),
                policy: rbw::protocol::YoloPolicy::Enabled,
            },
            identity: ssh_agent_lib::proto::Identity {
                pubkey: pubkey.clone(),
                comment: "staging".into(),
            },
            private: Some(private),
        };
        {
            let mut state = session.state.lock().await;
            state.priv_key = Some(rbw::locked::Keys::generate(
                rbw::locked::KeyKind::AesCbcHmac,
            ));
            state.org_keys = Some(std::collections::HashMap::new());
            state.yolo.install(
                &session.state,
                vec![candidate],
                std::time::Duration::from_secs(8 * 3600),
                true,
            );
            assert!(state.yolo.signer(&other).is_none());
            state.timed_out();
            assert!(state.needs_unlock());
        }
        let listed = session.request_identities().await.unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].pubkey, pubkey);
        let data = b"a commit";
        let sign = || SignRequest {
            pubkey: pubkey.clone(),
            data: data.to_vec(),
            flags: 0,
        };
        for _ in 0..2 {
            let signature = session.sign(sign()).await.unwrap();
            pubkey.verify(data, &signature).unwrap();
        }
        session.handle_session_bind(&session_bind(b"jump", true, false));
        let signature = session.sign(sign()).await.unwrap();
        pubkey.verify(data, &signature).unwrap();
        session.handle_session_bind(&session_bind(b"git", false, false));
        let signature = session.sign(sign()).await.unwrap();
        pubkey.verify(data, &signature).unwrap();
        let mut state = session.state.lock().await;
        assert!(state.needs_unlock());
        state.clear();
        assert!(state.yolo.signer(&pubkey).is_none());
        assert!(state.yolo.identities(true).is_none());
    }

    #[tokio::test]
    async fn session_bind_tracks_local_vs_forwarded_connections() {
        use ssh_agent_lib::proto::Response;

        // Valid local user authentication
        let mut session = dummy_session();
        assert_eq!(session.binding, SessionBinding::Unbound);
        assert!(session.binding.allows_yolo(false));
        let resp = session
            .handle_session_bind(&make_session_bind_extension(false, false));
        assert!(matches!(resp, Response::Success));
        assert_eq!(
            session.binding,
            SessionBinding::LocalAuth(BoundServer {
                session_id: SESSION_ID.to_vec(),
                host_key: fingerprint(&host_key_blob()).unwrap(),
            })
        );
        assert!(!session.binding.is_forwarded());
        assert!(session.binding.allows_yolo(false));

        // Rebinding a LocalAuth session is rejected and becomes Invalid
        let resp = session
            .handle_session_bind(&make_session_bind_extension(false, false));
        assert!(matches!(resp, Response::Failure));
        assert_eq!(session.binding, SessionBinding::Invalid);

        let mut session = dummy_session();
        session.handle_session_bind(&session_bind(b"jump", true, false));
        assert!(session.binding.is_forwarded());
        assert!(!session.binding.allows_yolo(false));
        assert!(session.binding.allows_yolo(true));
        session.handle_session_bind(&session_bind(b"git", false, false));
        assert!(session.binding.is_forwarded());
        assert!(!session.binding.allows_yolo(false));
        assert!(session.binding.allows_yolo(true));
        assert!(!session.may_ask_for_device_approval());
        session.handle_session_bind(&session_bind(b"rebind", true, false));
        assert!(!session.binding.allows_yolo(true));

        // Invalid signature fails closed
        let mut session = dummy_session();
        let resp = session
            .handle_session_bind(&make_session_bind_extension(false, true));
        assert!(matches!(resp, Response::Failure));
        assert_eq!(session.binding, SessionBinding::Invalid);
        assert!(!session.binding.allows_yolo(true));
    }

    #[tokio::test]
    async fn a_second_forward_or_bad_bind_cannot_use_yolo() {
        use ssh_agent_lib::proto::Response;
        let mut session = dummy_session();
        for id in [b"jump", b"next", b"last"] {
            session.handle_session_bind(&session_bind(id, true, false));
            assert_eq!(session.binding.allows_yolo(true), id == b"jump");
        }
        session.handle_session_bind(&session_bind(b"git", false, false));
        assert!(!session.binding.allows_yolo(true));
        assert!(session.binding.is_forwarded());
        assert!(!session.may_ask_for_device_approval());

        let mut malformed = session_bind(b"other", false, false);
        let mut bytes = malformed.details.into_bytes();
        bytes.push(0);
        malformed.details = bytes.into();
        for bad in [
            malformed,
            session_bind(b"jump", false, false),
            session_bind(b"other", true, true),
        ] {
            let mut session = dummy_session();
            session.handle_session_bind(&session_bind(b"jump", true, false));
            assert!(matches!(
                session.handle_session_bind(&bad),
                Response::Failure
            ));
            session.handle_session_bind(&session_bind(b"git", false, false));
            assert!(!session.binding.allows_yolo(true));
            assert!(session.binding.is_forwarded());
            assert!(!session.may_ask_for_device_approval());
        }
    }

    #[tokio::test]
    async fn a_forwarded_connection_never_asks_for_device_approval() {
        let mut session = dummy_session();
        assert!(session.may_ask_for_device_approval());
        session
            .handle_session_bind(&make_session_bind_extension(false, false));
        assert!(session.may_ask_for_device_approval());

        let mut session = dummy_session();
        session
            .handle_session_bind(&make_session_bind_extension(true, false));
        assert!(!session.may_ask_for_device_approval());
    }

    #[tokio::test]
    async fn an_invalid_session_bind_never_asks_for_device_approval() {
        // badly signed
        let mut session = dummy_session();
        session
            .handle_session_bind(&make_session_bind_extension(false, true));
        assert_eq!(session.binding, SessionBinding::Invalid);
        assert!(!session.may_ask_for_device_approval());

        // bound again after binding for a login
        let mut session = dummy_session();
        session
            .handle_session_bind(&make_session_bind_extension(false, false));
        session
            .handle_session_bind(&make_session_bind_extension(false, false));
        assert_eq!(session.binding, SessionBinding::Invalid);
        assert!(!session.may_ask_for_device_approval());
    }

    #[tokio::test]
    async fn locked_vault_refuses_even_with_cached_approval() {
        let (a, _b) = tokio::net::UnixStream::pair().unwrap();
        let mut session = dummy_session();
        session.peer = crate::peer::peer(&a);
        session
            .handle_session_bind(&make_session_bind_extension(false, false));
        let data = crate::signed::tests::login(SESSION_ID, "git", None);
        let (target, keep) = session.target(&data, Some("ssh"));
        assert!(keep);
        let ids = session.ensure_chain().ids();
        assert_ne!(ids, Vec::new());
        {
            let mut state = session.state.lock().await;
            let generation = state.ssh_approvals.generation();
            assert!(state.ssh_approvals.add(
                generation,
                "SHA256:test",
                &target.unwrap(),
                &ids,
                std::time::Duration::from_secs(3600),
            ));
        }
        // priv_key is None (vault locked), so confirm_sign must refuse
        // instead of using the cached approval
        let err = session
            .confirm_sign("test-key", "SHA256:test", &data)
            .await
            .unwrap_err();
        assert!(
            err.to_string()
                .contains("locked while waiting for approval"),
            "{err}"
        );
    }

    // An approval for logging in is kept only when the connection was bound
    // to the server that the data to sign is for, so that it is kept for that
    // server's host key.
    #[tokio::test]
    async fn an_approval_is_kept_for_the_server_the_connection_is_bound_to() {
        use crate::signed::tests::login;
        use crate::signed::Target;

        let host_key = fingerprint(&host_key_blob()).unwrap();
        let bound = || {
            let mut session = dummy_session();
            session.handle_session_bind(&make_session_bind_extension(
                false, false,
            ));
            session
        };
        let to_server = Target::Login {
            user: "git".to_string(),
            host_key: Some(host_key),
        };
        let unknown_server = Target::Login {
            user: "git".to_string(),
            host_key: None,
        };

        assert_eq!(
            bound().target(&login(SESSION_ID, "git", None), Some("ssh")),
            (Some(to_server.clone()), true)
        );
        // but not one for a user that the prompt can't show as it is
        let (_, keep) =
            bound().target(&login(SESSION_ID, "a\"b", None), Some("ssh"));
        assert!(!keep);
        assert_eq!(
            bound().target(
                &login(SESSION_ID, "git", Some(&host_key_blob())),
                Some("ssh")
            ),
            (Some(to_server), true)
        );
        // a login for another session, or that names another server, is not
        // for the server the connection is bound to
        assert_eq!(
            bound()
                .target(&login(b"another session", "git", None), Some("ssh")),
            (Some(unknown_server.clone()), false)
        );
        let other_host = ssh_agent_lib::ssh_key::PublicKey::from(
            ssh_agent_lib::ssh_key::public::KeyData::Ed25519(
                ssh_agent_lib::ssh_key::private::Ed25519Keypair::from_seed(
                    &[7u8; 32],
                )
                .public,
            ),
        )
        .to_bytes()
        .unwrap();
        assert_eq!(
            bound().target(
                &login(SESSION_ID, "git", Some(&other_host)),
                Some("ssh")
            ),
            (Some(unknown_server.clone()), false)
        );
        assert_eq!(
            bound().target(
                &login(SESSION_ID, "git", Some(b"not a key")),
                Some("ssh")
            ),
            (Some(unknown_server.clone()), false)
        );

        // forwarded and unbound connections
        let mut forwarded = dummy_session();
        forwarded
            .handle_session_bind(&make_session_bind_extension(true, false));
        assert_eq!(
            forwarded.target(&login(SESSION_ID, "git", None), Some("ssh")),
            (Some(unknown_server.clone()), false)
        );
        assert_eq!(
            dummy_session()
                .target(&login(SESSION_ID, "git", None), Some("ssh")),
            (Some(unknown_server), false)
        );

        // anything else says nothing
        assert_eq!(
            dummy_session().target(b"data", Some("ssh")),
            (None, false)
        );

        // a relay of the socket passes on a session-bind from the far end
        // that says it isn't forwarded: a login is kept only when the
        // program that connected is ssh
        let to_server = Target::Login {
            user: "git".to_string(),
            host_key: Some(fingerprint(&host_key_blob()).unwrap()),
        };
        for asking in [
            Some("socat"),
            Some("node"),
            Some("sshd"),
            Some("ssh-keygen"),
            Some("sshx"),
            None,
        ] {
            assert_eq!(
                bound().target(&login(SESSION_ID, "git", None), asking),
                (Some(to_server.clone()), false),
                "{asking:?}"
            );
        }
    }

    // A connection whose program exited, and whose pid then went to another
    // program, is asked about as an unknown program, and is never covered
    // by an approval.
    #[tokio::test]
    async fn a_reused_pid_is_an_unknown_program() {
        let (a, _b) = tokio::net::UnixStream::pair().unwrap();
        let peer = crate::peer::peer(&a).unwrap();
        let own = crate::peer::describe_chain(Some(peer));
        assert_ne!(own.ids(), Vec::new());

        let pid = peer.pid();
        let mut session = dummy_session();
        session.peer = Some(crate::peer::Peer::new(pid, Some(u64::MAX)));
        assert_eq!(session.ensure_chain().ids(), Vec::new());
        assert_eq!(session.ensure_chain().asking_kernel_name(), None);
        let (text, shown) = prompt_text(
            session.ensure_chain(),
            &action_text("work", None),
            PromptStyle::Pinentry,
            Some(std::time::Duration::from_secs(60)),
            false,
            PINENTRY_BUDGET,
        );
        assert_eq!(
            text,
            "Allow an unknown program to sign with the SSH key \"work\"?"
        );
        assert_eq!(shown, 0);

        // the same for a program that had exited before it was accepted
        let mut session = dummy_session();
        session.peer = Some(crate::peer::Peer::new(pid, None));
        assert_eq!(session.ensure_chain().ids(), Vec::new());
    }

    // Only the programs the prompt lists are covered, and a dialog that
    // may not show a long text lists fewer.
    #[test]
    fn an_approval_covers_only_the_programs_listed() {
        let chain = crate::peer::Chain::of(&[
            "ssh", "git", "bash", "codex", "node", "uv", "python3",
        ]);
        let ttl = Some(std::time::Duration::from_secs(60));
        let action = action_text("work", None);
        let (text, shown) = prompt_text(
            &chain,
            &action,
            PromptStyle::Pinentry,
            ttl,
            false,
            PINENTRY_BUDGET,
        );
        assert_eq!(shown, 7, "{text}");
        let (text, shown) = prompt_text(
            &chain,
            &action,
            PromptStyle::Macos,
            ttl,
            false,
            PromptBudget {
                assuan_len: Some(rbw::pinentry::MAX_ASSUAN_ARGUMENT),
                programs: 5,
            },
        );
        assert_eq!(shown, 5, "{text}");
        assert!(text.contains("node (pid 14)"), "{text}");
        assert!(!text.contains("uv"), "{text}");
    }

    // ssh-keygen -Y sign never sends session-bind, so a signature by it is
    // kept when the connection is unbound and the program that connected is
    // ssh-keygen.
    #[tokio::test]
    async fn an_approval_for_ssh_keygen_is_kept_for_its_namespace() {
        use crate::signed::tests::sshsig;
        use crate::signed::Target;

        let git = Some(Target::Sshsig {
            namespace: "git".to_string(),
        });
        assert_eq!(
            dummy_session().target(&sshsig("git"), Some("ssh-keygen")),
            (git.clone(), true)
        );
        // a namespace that the prompt cuts or changes reads like others,
        // so it is asked about every time
        let long = "n".repeat(MAX_PROMPT_NAME_CHARS + 1);
        for namespace in [long.as_str(), "a\"b", "a\u{202e}b", "a  b"] {
            assert_eq!(
                dummy_session()
                    .target(&sshsig(namespace), Some("ssh-keygen")),
                (
                    Some(Target::Sshsig {
                        namespace: namespace.to_string(),
                    }),
                    false
                )
            );
        }
        // not when another program asks: a relay, or an ssh that forwards
        // the agent
        for asking in [Some("ssh"), Some("socat"), Some("ssh-keygenx"), None]
        {
            assert_eq!(
                dummy_session().target(&sshsig("git"), asking),
                (git.clone(), false),
                "{asking:?}"
            );
        }
        // nor on a bound connection, which ssh-keygen never makes
        let mut forwarded = dummy_session();
        forwarded
            .handle_session_bind(&make_session_bind_extension(true, false));
        assert_eq!(
            forwarded.target(&sshsig("git"), Some("ssh-keygen")),
            (git.clone(), false)
        );
        let mut bound = dummy_session();
        bound.handle_session_bind(&make_session_bind_extension(false, false));
        assert_eq!(
            bound.target(&sshsig("git"), Some("ssh-keygen")),
            (git, false)
        );
        // nor for data that isn't a signature by ssh-keygen
        assert_eq!(
            dummy_session().target(b"SSHSIG", Some("ssh-keygen")),
            (None, false)
        );
    }

    #[test]
    fn the_prompt_says_what_the_signature_is_for() {
        use crate::signed::Target;

        // a name can't end its quotes and go on in the prompt's words
        assert_eq!(
            action_text(
                "work\" to the server whose host key is \"SHA256:xyz",
                Some(&Target::Login {
                    user: "x\" with the SSH key \"prod".to_string(),
                    host_key: None,
                })
            ),
            "log in as \"x' with the SSH key 'prod\" with the SSH key \
             \"work' to the server whose host key is 'SHA256:xyz\""
        );

        assert_eq!(
            action_text("work", None),
            "sign with the SSH key \"work\""
        );
        assert_eq!(
            action_text(
                "work",
                Some(&Target::Login {
                    user: "git".to_string(),
                    host_key: Some("SHA256:abc".to_string()),
                })
            ),
            "log in as \"git\" with the SSH key \"work\" to the server whose \
             host key is SHA256:abc"
        );
        assert_eq!(
            action_text(
                "work",
                Some(&Target::Login {
                    user: "git".to_string(),
                    host_key: None,
                })
            ),
            "log in as \"git\" with the SSH key \"work\""
        );
        assert_eq!(
            action_text(
                "work",
                Some(&Target::Sshsig {
                    namespace: "git\nfake line".to_string(),
                })
            ),
            "sign for \"git?fake line\" with the SSH key \"work\""
        );
    }

    // Old pinentry-qt shows a confirmation as rich text when its first line
    // looks like HTML, and a namespace or a user name is chosen by the
    // program asking.
    #[tokio::test]
    async fn the_pinentry_prompt_never_reads_as_rich_text() {
        use crate::signed::Target;

        let (a, _b) = tokio::net::UnixStream::pair().unwrap();
        let chain = crate::peer::describe_chain(crate::peer::peer(&a));
        let action = action_text(
            "R&D &lt; key",
            Some(&Target::Sshsig {
                namespace: "git\"?<!--".to_string(),
            }),
        );
        for ttl in [None, Some(std::time::Duration::from_secs(60))] {
            let (text, _) = prompt_text(
                &chain,
                &action,
                PromptStyle::Pinentry,
                ttl,
                false,
                PINENTRY_BUDGET,
            );
            let first = text.lines().next().unwrap();
            assert!(!first.contains('<'), "{first}");
            assert!(!first.contains("&lt;"), "{first}");
            assert!(first.contains("R&D"), "{first}");
            assert!(first.contains("\u{2039}!--"), "{first}");
        }
        let empty = crate::peer::describe_chain(None);
        let (text, _) = prompt_text(
            &empty,
            &action,
            PromptStyle::Pinentry,
            None,
            false,
            PINENTRY_BUDGET,
        );
        assert!(!text.contains('<') && !text.contains("&lt;"), "{text}");
        // macOS's own dialog shows plain text
        let (text, _) = prompt_text(
            &chain,
            &action,
            PromptStyle::Macos,
            None,
            false,
            MACOS_BUDGET,
        );
        assert!(text.lines().next().unwrap().contains("<!--"), "{text}");
    }

    #[test]
    fn approval_window_formats_durations() {
        assert_eq!(
            approval_window(std::time::Duration::from_secs(8 * 3600)),
            "8 hours"
        );
        assert_eq!(
            approval_window(std::time::Duration::from_secs(3600)),
            "1 hour"
        );
        assert_eq!(
            approval_window(std::time::Duration::from_secs(5400)),
            "1 hour 30 minutes"
        );
        assert_eq!(
            approval_window(std::time::Duration::from_secs(300)),
            "5 minutes"
        );
        assert_eq!(
            approval_window(std::time::Duration::from_secs(60)),
            "1 minute"
        );
        assert_eq!(
            approval_window(std::time::Duration::from_secs(45)),
            "45 seconds"
        );
        assert_eq!(
            approval_window(std::time::Duration::from_secs(1)),
            "1 second"
        );
    }

    // The prompt is one line of text in the system dialog, so the chain has
    // to be one program per line.
    #[test]
    fn the_prompt_names_a_program_that_no_approval_covers() {
        let chain = crate::peer::Chain::uncovered("bash", "xterm");
        let ttl = std::time::Duration::from_secs(600);
        for cache_ttl in [Some(ttl), None] {
            let (text, kept) = prompt_text(
                &chain,
                &action_text("work", None),
                PromptStyle::Pinentry,
                cache_ttl,
                false,
                PINENTRY_BUDGET,
            );
            assert_eq!(
                text,
                "Allow this program to sign with the SSH key \"work\"?\n  \
                 bash (pid 10)\n(inside xterm)"
            );
            assert_eq!(kept, 0);
            let (text, kept) = prompt_text(
                &chain,
                &action_text("work", None),
                PromptStyle::Macos,
                cache_ttl,
                false,
                MACOS_BUDGET,
            );
            assert_eq!(
                text,
                "sign with the SSH key \"work\" for:\n  bash (pid 10)\n\
                 (inside xterm)"
            );
            assert_eq!(kept, 0);
        }
    }

    #[tokio::test]
    async fn the_prompt_lists_the_programs_one_under_another() {
        let (a, _b) = tokio::net::UnixStream::pair().unwrap();
        let chain = crate::peer::describe_chain(crate::peer::peer(&a));
        let ttl = std::time::Duration::from_secs(8 * 3600);
        let pid = std::process::id();

        // macOS cached prompt
        let (text, shown) = prompt_text(
            &chain,
            &action_text("yzd-first", None),
            PromptStyle::Macos,
            Some(ttl),
            false,
            MACOS_BUDGET,
        );
        assert_eq!(
            text.lines().next(),
            Some(
                "sign with the SSH key \"yzd-first\" for these programs (and \
                 any they start):"
            )
        );
        assert_eq!(
            text.lines().nth(1),
            Some("(no prompt for 8 hours, or until the vault locks)")
        );
        let first = text.lines().nth(2).unwrap();
        assert!(first.starts_with("  "), "{first}");
        assert!(first.ends_with(&format!("pid {pid})")), "{first}");
        assert!(shown >= 1, "{shown}");

        // macOS uncached (ask every time) prompt omits the cache line
        let (text, shown) = prompt_text(
            &chain,
            &action_text("yzd-first", None),
            PromptStyle::Macos,
            None,
            false,
            MACOS_BUDGET,
        );
        assert_eq!(
            text.lines().next(),
            Some("sign with the SSH key \"yzd-first\" for:")
        );
        assert!(!text.contains("no prompt for"), "{text}");
        assert_eq!(shown, 0);

        // Pinentry (Linux) gets a full question
        let (text, shown) = prompt_text(
            &chain,
            &action_text("yzd-first", None),
            PromptStyle::Pinentry,
            Some(ttl),
            false,
            PINENTRY_BUDGET,
        );
        assert_eq!(
            text.lines().next(),
            Some(
                "Allow these programs (and any they start) to sign with the \
                 SSH key \"yzd-first\"?"
            )
        );
        assert_eq!(
            text.lines().nth(1),
            Some("(no prompt for 8 hours, or until the vault locks)")
        );
        assert!(
            rbw::pinentry::assuan_escaped_len(&text)
                <= rbw::pinentry::MAX_ASSUAN_ARGUMENT
        );
        assert!(shown >= 1, "{shown}");

        // Pinentry uncached forwarded prompt
        let (text, shown) = prompt_text(
            &chain,
            &action_text("yzd-first", None),
            PromptStyle::Pinentry,
            None,
            true,
            PINENTRY_BUDGET,
        );
        assert_eq!(
            text.lines().next(),
            Some(
                "Allow a forwarded SSH connection to sign with the SSH key \
                 \"yzd-first\"?"
            )
        );
        assert!(!text.contains("no prompt for"), "{text}");
        assert_eq!(shown, 0);
    }

    fn random_key(
        algorithm: ssh_agent_lib::ssh_key::Algorithm,
    ) -> ssh_agent_lib::ssh_key::PrivateKey {
        ssh_agent_lib::ssh_key::PrivateKey::random(
            &mut rand_8::rngs::OsRng,
            algorithm,
        )
        .unwrap()
    }

    #[test]
    fn ecdsa_keys_with_a_short_scalar_sign() {
        use signature::Verifier as _;

        // keys whose scalar OpenSSH writes shorter than the curve's size
        // (see rbw::ssh), as find_ssh_private_key reads them
        for private in [
            include_str!("../../testdata/ssh/ecdsa-p256-short"),
            include_str!("../../testdata/ssh/ecdsa-p384-short"),
            include_str!("../../testdata/ssh/ecdsa-p521-short"),
        ] {
            let key = rbw::ssh::private_key_from_openssh(private).unwrap();
            let signed = signature(&key, "Deploy key", b"data", 0).unwrap();
            key.public_key()
                .key_data()
                .verify(b"data", &signed)
                .unwrap();
        }
    }

    #[test]
    fn ecdsa_keys_sign_with_the_hash_of_their_curve() {
        use signature::Verifier as _;
        use ssh_agent_lib::ssh_key::{Algorithm, EcdsaCurve};

        for curve in [
            EcdsaCurve::NistP256,
            EcdsaCurve::NistP384,
            EcdsaCurve::NistP521,
        ] {
            let key = random_key(Algorithm::Ecdsa { curve });
            assert_eq!(refusal(key.public_key().key_data(), 0), None);
            let signed = signature(&key, "Deploy key", b"data", 0).unwrap();
            assert_eq!(signed.algorithm(), Algorithm::Ecdsa { curve });
            key.public_key()
                .key_data()
                .verify(b"data", &signed)
                .unwrap();
        }
    }

    #[test]
    fn rsa_keys_sign_only_with_sha2() {
        use signature::Verifier as _;
        use ssh_agent_lib::ssh_key::{Algorithm, HashAlg};

        // the smallest size ssh-key makes, which is quicker to make
        let key = ssh_agent_lib::ssh_key::PrivateKey::from(
            ssh_agent_lib::ssh_key::private::RsaKeypair::random(
                &mut rand_8::rngs::OsRng,
                2048,
            )
            .unwrap(),
        );
        let public = key.public_key().key_data();
        assert!(refusal(public, 0).unwrap().contains("SHA-1"));
        for (flags, hash) in [
            (SSH_AGENT_RSA_SHA2_256, HashAlg::Sha256),
            (SSH_AGENT_RSA_SHA2_512, HashAlg::Sha512),
        ] {
            assert_eq!(refusal(public, flags), None);
            let signed =
                signature(&key, "Old server", b"data", flags).unwrap();
            assert_eq!(
                signed.algorithm(),
                Algorithm::Rsa { hash: Some(hash) }
            );
            key.public_key()
                .key_data()
                .verify(b"data", &signed)
                .unwrap();
        }
    }

    #[test]
    fn security_keys_are_left_to_their_authenticator() {
        use ssh_agent_lib::ssh_key::public::{
            Ed25519PublicKey, KeyData, SkEd25519,
        };

        let key = KeyData::SkEd25519(SkEd25519::new(
            Ed25519PublicKey([7; 32]),
            "ssh:".to_string(),
        ));
        let why = unusable_key(&key).unwrap();
        assert!(why.contains("security key"), "{why}");
        assert_eq!(refusal(&key, SSH_AGENT_RSA_SHA2_512), Some(why));
        let ed25519 = random_key(ssh_agent_lib::ssh_key::Algorithm::Ed25519);
        assert_eq!(unusable_key(ed25519.public_key().key_data()), None);
    }
}
