// YOLO is a lease on signing, not on the vault. Only the selected SSH
// private keys outlive an idle lock. They never cross the control socket.
use std::fmt::Write as _;
use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};

use anyhow::ensure;
use rbw::db::Entry;
use rbw::protocol::{
    Environment, ErrorCode, Response, YoloKey, YoloPolicy, YOLO_MAX_SECONDS,
};
use ssh_agent_lib::proto::Identity;
use ssh_agent_lib::ssh_key::{public::KeyData, PrivateKey};
use tokio::sync::Mutex;

use super::{Deadline, State};
use crate::actions::yolo::{keys, Candidate};

#[derive(Default)]
pub struct Yolo {
    offered: Vec<YoloKey>,
    generation: u64,
    grant: Option<Grant>,
}

struct Grant {
    allow_forwarded: bool,
    keys: Vec<(YoloKey, PrivateKey)>,
    identities: Vec<Identity>,
    until: Deadline,
    cleanup: tokio::task::JoinHandle<()>,
}

impl Drop for Grant {
    fn drop(&mut self) {
        self.cleanup.abort();
    }
}

impl Yolo {
    pub fn off(&mut self) {
        self.grant = None;
        self.cancel_pending();
    }

    pub fn cancel_pending(&mut self) {
        self.generation = self.generation.wrapping_add(1);
        self.offered.clear();
    }

    fn current(&mut self) -> Option<&Grant> {
        if self.grant.as_ref().is_some_and(|g| g.until.passed()) {
            self.grant = None;
        }
        self.grant.as_ref()
    }

    pub fn allows_forwarded(&self) -> bool {
        self.grant
            .as_ref()
            .is_some_and(|grant| grant.allow_forwarded)
    }

    pub fn signer(&mut self, key: &KeyData) -> Option<&PrivateKey> {
        self.current()?.keys.iter().find_map(|(_, private)| {
            (private.public_key().key_data() == key).then_some(private)
        })
    }

    pub fn identities(&mut self, locked: bool) -> Option<Vec<Identity>> {
        let grant = self.current()?;
        Some(
            grant
                .identities
                .iter()
                .filter(|id| {
                    !locked
                        || grant.keys.iter().any(|(_, key)| {
                            key.public_key().key_data() == &id.pubkey
                        })
                })
                .cloned()
                .collect(),
        )
    }

    pub fn status(&mut self) -> Response {
        let Some(grant) = self.current() else {
            return Response::YoloStatus {
                keys: vec![],
                expires_at: None,
                allow_forwarded: false,
            };
        };
        let expiry = grant.until.time + grant.until.length;
        Response::YoloStatus {
            keys: grant.keys.iter().map(|(info, _)| info.clone()).collect(),
            allow_forwarded: grant.allow_forwarded,
            expires_at: Some(
                expiry
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs(),
            ),
        }
    }

    pub fn install(
        &mut self,
        state: &Arc<Mutex<State>>,
        candidates: Vec<Candidate>,
        duration: Duration,
        allow_forwarded: bool,
    ) {
        let mut selected = Vec::new();
        let mut identities = Vec::with_capacity(candidates.len());
        for candidate in candidates {
            if let Some(private) = candidate.private {
                selected.push((candidate.info, private));
            }
            identities.push(candidate.identity);
        }
        let until = Deadline::after(duration);
        let weak = Arc::downgrade(state);
        let cleanup = tokio::spawn(async move {
            crate::timeout::expiry(duration, Some(until.time + duration))
                .await;
            if let Some(state) = weak.upgrade() {
                // Check the live deadline: a replacement may have won the race.
                state.lock().await.yolo.current();
            }
        });
        self.grant = Some(Grant {
            allow_forwarded,
            keys: selected,
            identities,
            until,
            cleanup,
        });
        self.cancel_pending();
    }
}

fn unlocked(state: &mut State) -> anyhow::Result<&mut Yolo> {
    state.lock_if_expired();
    if state.needs_unlock() {
        return Err(rbw::error::coded(
            ErrorCode::Locked,
            "the vault locked before authorization; unlock and choose the SSH keys again",
        ));
    }
    Ok(&mut state.yolo)
}

fn snapshot(state: &State) -> anyhow::Result<Vec<Entry>> {
    state.known.as_ref().and_then(|known| known.ssh_entries.clone()).ok_or_else(|| {
        anyhow::anyhow!("could not verify the local vault; use `rbw ssh-agent yolo --sync` to refresh it")
    })
}

pub async fn list(
    state: &Arc<Mutex<State>>,
    environment: &Environment,
    sync: bool,
) -> anyhow::Result<Vec<YoloKey>> {
    ensure!(
        !environment.is_noninteractive(),
        "SSH YOLO requires an interactive terminal"
    );
    if sync {
        unlocked(&mut *state.lock().await)?;
        crate::actions::sync(None, state.clone()).await?;
    }
    let (entries, generation) = {
        let mut locked = state.lock().await;
        unlocked(&mut locked)?;
        // Unlike learn_known, don't start a sync behind the user's back.
        if locked.known.is_none() {
            locked.trust_known(&crate::actions::load_db().await?);
        }
        (snapshot(&locked)?, locked.yolo.generation)
    };
    let choices: Vec<_> = keys(state, environment, &[], entries)
        .await?
        .into_iter()
        .map(|c| c.info)
        .collect();
    let mut locked = state.lock().await;
    let yolo = unlocked(&mut locked)?;
    ensure!(generation == yolo.generation, changed());
    yolo.offered.clone_from(&choices);
    Ok(choices)
}

fn changed() -> anyhow::Error {
    anyhow::anyhow!(
        "SSH YOLO selection changed or was revoked; choose the keys again"
    )
}

// Build the system prompt here, not in the caller. Never silently truncate
// the set of keys, or take names, eligibility or duration labels on trust.
fn reason(
    offered: &[YoloKey],
    fingerprints: &[String],
    seconds: u64,
    legacy: bool,
    allow_forwarded: bool,
) -> anyhow::Result<String> {
    ensure!(
        (1..=YOLO_MAX_SECONDS).contains(&seconds),
        "SSH YOLO needs a positive duration of at most 24h"
    );
    ensure!(
        !fingerprints.is_empty() && fingerprints.len() <= offered.len(),
        "select eligible SSH keys first"
    );
    let duration = if seconds.is_multiple_of(3600) {
        format!("{}h", seconds / 3600)
    } else if seconds.is_multiple_of(60) {
        format!("{}m", seconds / 60)
    } else {
        format!("{seconds}s")
    };
    let scope = if allow_forwarded {
        "locally and through one OpenSSH forwarding hop (any host)"
    } else {
        "locally only"
    };
    let mut text = format!("allow unattended SSH signing {scope} for {duration} even while the vault is locked (YOLO). Selected keys: {}", fingerprints.len());
    if legacy {
        text.push_str(". Older local copy: check each key fingerprint before approving.");
    }
    for (i, fingerprint) in fingerprints.iter().enumerate() {
        let key = offered
            .iter()
            .find(|k| {
                k.policy == YoloPolicy::Enabled
                    && k.fingerprint == *fingerprint
            })
            .ok_or_else(changed)?;
        ensure!(
            !fingerprints[..i].contains(fingerprint),
            "duplicate SSH key"
        );
        let name = crate::peer::printable(&key.name, 32).replace('"', "'");
        write!(text, "\n\"{name}\" {fingerprint}")?;
        ensure!(
            rbw::pinentry::assuan_escaped_len(&text)
                <= rbw::pinentry::MAX_ASSUAN_ARGUMENT,
            "too many SSH keys to display safely; select fewer keys"
        );
    }
    Ok(text)
}

pub async fn start(
    state: &Arc<Mutex<State>>,
    environment: &Environment,
    client: &crate::sock::Sock,
    fingerprints: &[String],
    seconds: u64,
    allow_forwarded: bool,
) -> anyhow::Result<Response> {
    ensure!(
        !environment.is_noninteractive(),
        "SSH YOLO requires an interactive terminal"
    );
    let (prompt, generation) = {
        let mut locked = state.lock().await;
        // Keep the prompt for this selection while it waits its turn. A
        // sync of identical entries can only leave an extra reminder to
        // check fingerprints; different entries cancel the selection.
        let legacy =
            locked.known.as_ref().is_some_and(|known| known.legacy_ssh);
        let yolo = unlocked(&mut locked)?;
        (
            reason(
                &yolo.offered,
                fingerprints,
                seconds,
                legacy,
                allow_forwarded,
            )?,
            yolo.generation,
        )
    };
    tokio::select! {
        biased;
        () = client.closed() => Err(rbw::error::Error::ClientHungUp.into()),
        result = async {
            let _guard = crate::ssh_agent::PROMPT_LOCK.lock().await;
            ensure!(state.lock().await.yolo.generation == generation, changed());
            #[cfg(target_os = "macos")]
            crate::presence::confirm(&prompt).await?;
            #[cfg(not(target_os = "macos"))]
            crate::actions::approve_yolo(state, environment, client, &prompt).await?;
            let entries = {
                let mut locked = state.lock().await;
                let yolo = unlocked(&mut locked)?;
                ensure!(generation == yolo.generation, changed());
                snapshot(&locked)?
            };
            let candidates = keys(state, environment, fingerprints, entries).await?;
            ensure!(candidates.iter().filter(|c| c.private.is_some()).count() == fingerprints.len(), changed());
            let mut locked = state.lock().await;
            let yolo = unlocked(&mut locked)?;
            ensure!(generation == yolo.generation, changed());
            yolo.install(state, candidates, Duration::from_secs(seconds), allow_forwarded);
            Ok(yolo.status())
        } => result,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ssh_agent_lib::ssh_key::{private::Ed25519Keypair, HashAlg};

    fn candidate() -> Candidate {
        let key = PrivateKey::from(Ed25519Keypair::from_seed(&[7; 32]));
        Candidate {
            info: YoloKey {
                name: "dev\n\"prod\"".into(),
                fingerprint: key.fingerprint(HashAlg::Sha256).to_string(),
                algorithm: "ssh-ed25519".into(),
                policy: YoloPolicy::Enabled,
            },
            identity: Identity {
                pubkey: key.public_key().key_data().clone(),
                comment: "dev".into(),
            },
            private: Some(key),
        }
    }

    #[test]
    fn prompt_checks_the_selection_and_duration_in_the_agent() {
        let mut offered = [candidate().info];
        let fp = offered[0].fingerprint.clone();
        let selected = std::slice::from_ref(&fp);
        let text = reason(&offered, selected, 28800, false, false).unwrap();
        assert!(text.contains("locally only"));
        assert!(text.contains("8h"));
        assert!(text.contains(&fp));
        assert_eq!(text.lines().count(), 2);
        let legacy = reason(&offered, selected, 28800, true, true).unwrap();
        assert!(legacy.contains("one OpenSSH forwarding hop (any host)"));
        assert!(legacy.contains("check each key fingerprint"));
        assert!(legacy.contains(&fp));
        assert!(reason(&offered, &[], 1, false, true).is_err());
        assert!(reason(&offered, &["bogus".into()], 1, false, true).is_err());
        assert!(reason(&offered, selected, 0, false, true).is_err());
        assert!(reason(&offered, selected, 86401, false, true).is_err());
        assert!(reason(&offered, selected, 86400, false, true)
            .unwrap()
            .contains("24h"));
        offered[0].policy = YoloPolicy::Disabled;
        assert!(reason(&offered, selected, 1, true, true).is_err());
    }

    #[tokio::test]
    async fn either_clock_expires_a_grant_and_off_revokes_immediately() {
        let state = Arc::new(Mutex::new(State::unlocked_for_test(
            rbw::locked::Keys::generate(rbw::locked::KeyKind::AesCbcHmac),
        )));
        let mut locked = state.lock().await;
        let yolo = &mut locked.yolo;
        let pubkey = candidate().identity.pubkey;
        let lifetime = Duration::from_secs(60);
        for wall in [true, false] {
            yolo.install(&state, vec![candidate()], lifetime, true);
            let deadline = &mut yolo.grant.as_mut().unwrap().until;
            if wall {
                deadline.time -= lifetime;
            } else {
                deadline.instant -= lifetime;
            }
            assert!(yolo.signer(&pubkey).is_none());
            assert!(matches!(
                yolo.status(),
                Response::YoloStatus {
                    expires_at: None,
                    ..
                }
            ));
        }
        yolo.install(&state, vec![candidate()], lifetime, true);
        assert!(matches!(
            yolo.status(),
            Response::YoloStatus {
                allow_forwarded: true,
                ..
            }
        ));
        yolo.install(&state, vec![candidate()], lifetime, false);
        assert!(!yolo.allows_forwarded());
        let before = yolo.generation;
        yolo.off();
        assert_ne!(before, yolo.generation);
        assert!(yolo.signer(&pubkey).is_none());
    }
}
