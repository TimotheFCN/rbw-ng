// How long an entry with master password reprompt stays open after it was
// unlocked or last read. The official clients ask again each time such an
// entry is opened and keep it open while it is shown; a program that shows
// one keeps reading it, at least to refresh its code every period.
const ENTRY_UNLOCK_IDLE: std::time::Duration =
    std::time::Duration::from_secs(120);

// A moment measured on both clocks, so that neither a sleep (which the
// monotonic clock skips) nor a clock change (which the wall clock follows)
// keeps an approval longer than asked.
#[derive(Clone, Copy)]
struct Deadline {
    instant: std::time::Instant,
    time: std::time::SystemTime,
    length: std::time::Duration,
}

impl Deadline {
    fn after(length: std::time::Duration) -> Self {
        Self {
            instant: std::time::Instant::now(),
            time: std::time::SystemTime::now(),
            length,
        }
    }

    fn passed(self) -> bool {
        self.instant.elapsed() >= self.length
            || self
                .time
                .elapsed()
                .map_or(true, |elapsed| elapsed >= self.length)
    }
}

// A signature the person approved: the key it was for, what it was for
// (the server logged in to, or the namespace signed for), the programs that
// asked, and when the approval runs out.
struct SshApproval {
    key: String,
    target: crate::signed::Target,
    programs: Vec<crate::peer::Id>,
    until: Deadline,
}

// The approvals the person gave for SSH signatures, so that a program that
// signs over and over isn't asked every time.
#[derive(Default)]
pub struct SshApprovals {
    given: Vec<SshApproval>,
    // counted up whenever the approvals are dropped, so that a prompt that
    // was already up cannot put one back: what it approves is a moment that
    // has passed
    generation: u64,
}

impl SshApprovals {
    // Whether a signature with this key, for this target, was approved
    // recently enough for one of the programs that is asking now.
    pub fn allows(
        &mut self,
        key: &str,
        target: &crate::signed::Target,
        programs: &[crate::peer::Id],
    ) -> bool {
        self.forget_passed();
        self.given.iter().any(|approval| {
            approval.key == key
                && approval.target == *target
                && programs.iter().any(|id| approval.programs.contains(id))
        })
    }

    // For a prompt: what the approvals are at the moment it is shown.
    pub fn generation(&self) -> u64 {
        self.generation
    }

    // Remembers that the person approved a signature with this key for these
    // programs, unless the approvals were dropped since the prompt went up.
    // Returns whether it was kept.
    pub fn add(
        &mut self,
        generation: u64,
        key: &str,
        target: &crate::signed::Target,
        programs: &[crate::peer::Id],
        ttl: std::time::Duration,
    ) -> bool {
        if generation != self.generation
            || ttl.is_zero()
            || programs.is_empty()
        {
            return false;
        }
        self.add_for(key, target, programs, ttl);
        true
    }

    fn add_for(
        &mut self,
        key: &str,
        target: &crate::signed::Target,
        programs: &[crate::peer::Id],
        length: std::time::Duration,
    ) {
        self.forget_passed();
        self.given.push(SshApproval {
            key: key.to_string(),
            target: target.clone(),
            programs: programs.to_vec(),
            until: Deadline::after(length),
        });
    }

    // An approval that ran out says nothing about a later request.
    fn forget_passed(&mut self) {
        self.given.retain(|approval| !approval.until.passed());
    }

    // The vault locked, so there is nothing left to sign with, and a prompt
    // that is up now has nothing left to approve.
    pub fn clear(&mut self) {
        self.given.clear();
        self.generation = self.generation.wrapping_add(1);
    }

    pub fn is_empty(&self) -> bool {
        self.given.is_empty()
    }
}

// A use measured on both clocks, so that neither a sleep (which the
// monotonic clock skips) nor a clock change (which the wall clock follows)
// keeps an entry open longer.
#[derive(Clone, Copy)]
pub struct LastUse {
    instant: std::time::Instant,
    time: std::time::SystemTime,
}

impl LastUse {
    fn now() -> Self {
        Self {
            instant: std::time::Instant::now(),
            time: std::time::SystemTime::now(),
        }
    }

    fn expired(self) -> bool {
        self.instant.elapsed() >= ENTRY_UNLOCK_IDLE
            || self
                .time
                .elapsed()
                .map_or(true, |elapsed| elapsed >= ENTRY_UNLOCK_IDLE)
    }
}

// Runs one sync at a time, and spares a caller that waited for one its own
// sync when one that started after the caller asked has succeeded since:
// that one is at least as fresh. A sync that started before the caller
// asked may miss a change the caller just made, so the caller doesn't take
// its result.
#[derive(Default)]
pub struct SyncFlight {
    running: tokio::sync::Mutex<()>,
    // syncs started, numbered from 1
    started: std::sync::atomic::AtomicU64,
    // the number of the last one that succeeded
    succeeded: std::sync::atomic::AtomicU64,
}

impl SyncFlight {
    pub async fn run<F>(&self, sync: F) -> anyhow::Result<()>
    where
        F: std::future::Future<Output = anyhow::Result<()>>,
    {
        use std::sync::atomic::Ordering;

        let asked = self.started.load(Ordering::SeqCst);
        let _running = self.running.lock().await;
        if self.succeeded.load(Ordering::SeqCst) > asked {
            return Ok(());
        }
        let number = self.started.fetch_add(1, Ordering::SeqCst) + 1;
        sync.await?;
        self.succeeded.store(number, Ordering::SeqCst);
        Ok(())
    }
}

pub struct State {
    pub priv_key: Option<rbw::locked::Keys>,
    pub org_keys:
        Option<std::collections::HashMap<String, rbw::locked::Keys>>,
    // the version of the account's signed security state, once unlocked
    // (see rbw::actions::Unlocked)
    pub security_version: u64,
    // the views of sealed items handed out since the unlock (see views.rs)
    pub views: Option<crate::views::Views>,
    pub timeout: crate::timeout::Timeout,
    pub timeout_duration: std::time::Duration,
    pub sync_timeout: crate::timeout::Timeout,
    pub sync_timeout_duration: std::time::Duration,
    pub notifications_handler: crate::notifications::Handler,
    // the values that need the master password again (see reprompt.rs),
    // or None until the agent knows them from a sync or from a local copy
    // of the vault that carries its MAC
    pub master_password_reprompt: Option<crate::reprompt::Protected>,
    // entries that rbw item unlock opened, by id, with when they were
    // last read
    pub unlocked_entries: std::collections::HashMap<String, LastUse>,
    // signatures the person approved, for the programs that asked
    pub ssh_approvals: SshApprovals,
    pub unlock_lock: std::sync::Arc<tokio::sync::Mutex<()>>,
    // the device approval in flight, which unlock requests share
    pub device_approval: crate::device_approval::Slot,
    pub sync_flight: std::sync::Arc<SyncFlight>,
    #[cfg(target_os = "macos")]
    // Read at startup and when `rbw config` changes it, so that a password
    // unlock doesn't reread the config.
    pub touch_id_unlock: bool,
    // Ask before every SSH signature, kept the same way.
    pub ssh_confirm: bool,
    // How long an approved SSH signature lasts (zero means ask every time).
    pub ssh_confirm_ttl: std::time::Duration,
    pub ssh_unlock_with_device: bool,
    // the SSH requests that wait for a device approval
    pub ssh_waiters: crate::device_approval::SshWaiters,
    // the macOS service's socket, when the agent serves SSH there too while
    // the service waits for it to stop
    pub service_socket: Option<ServiceSocket>,
    #[cfg(target_os = "macos")]
    pub biometric_unlock: Option<std::sync::Arc<crate::biometric::Session>>,

    // this is stored here specifically for the use of the ssh agent, because
    // requests made to the ssh agent don't include an environment, and so we
    // can't properly initialize the pinentry process. we work around this by
    // just reusing the last environment we saw being sent to the main agent
    // (there should be at least one in most cases because you need to start
    // the rbw agent in order to make it start serving on the ssh agent
    // socket, and that initial request should come with an environment).
    //
    // we should not use this for any requests on the main agent, those
    // should all send their own environment over.
    pub last_environment: rbw::protocol::Environment,

    #[cfg(feature = "clipboard")]
    pub clipboard: Option<arboard::Clipboard>,
}

impl State {
    pub fn key(&self, org_id: Option<&str>) -> Option<&rbw::locked::Keys> {
        org_id.map_or(self.priv_key.as_ref(), |id| {
            self.org_keys.as_ref().and_then(|h| h.get(id))
        })
    }

    pub fn needs_unlock(&self) -> bool {
        self.priv_key.is_none() || self.org_keys.is_none()
    }

    pub fn set_unlocked(&mut self, unlocked: rbw::actions::Unlocked) {
        // Whoever waits for a device approval has what they wanted.
        self.device_approval.unlocked();
        self.priv_key = Some(unlocked.keys);
        self.org_keys = Some(unlocked.org_keys);
        self.security_version = unlocked.security_version;
        self.views = Some(crate::views::Views::new());
    }

    pub fn set_timeout(&self) {
        self.timeout.set(self.timeout_duration);
    }

    // The lock timer only notices a wake from sleep after a few seconds, so
    // check its deadline before serving a request.
    pub fn lock_if_expired(&mut self) {
        if self.timeout.expired() {
            self.clear();
        }
    }

    pub fn clear(&mut self) {
        self.device_approval.cancel();
        self.priv_key = None;
        self.org_keys = None;
        self.security_version = 1;
        self.views = None;
        self.unlocked_entries.clear();
        if !self.ssh_approvals.is_empty() {
            // otherwise the next signature looks like one that was never
            // approved, rather than one whose approval the lock took
            log::info!(
                "dropped the approvals to sign with ssh keys: the vault \
                 locked"
            );
        }
        self.ssh_approvals.clear();
        self.timeout.clear();
    }

    pub fn unlock_entry(&mut self, id: &str) {
        self.unlocked_entries
            .insert(id.to_ascii_lowercase(), LastUse::now());
    }

    // Whether rbw item unlock opened the entry and it is still open; reading
    // it keeps it open.
    pub fn use_unlocked_entry(&mut self, id: &str) -> bool {
        let id = id.to_ascii_lowercase();
        match self.unlocked_entries.get(&id) {
            Some(last_use) if !last_use.expired() => {
                self.unlocked_entries.insert(id, LastUse::now());
                true
            }
            Some(_) => {
                self.unlocked_entries.remove(&id);
                false
            }
            None => false,
        }
    }

    pub fn clear_all(&mut self) {
        self.clear();
        #[cfg(target_os = "macos")]
        {
            self.biometric_unlock = None;
        }
    }

    pub fn set_sync_timeout(&self) {
        self.sync_timeout.set(self.sync_timeout_duration);
    }

    // Learns which values need the master password again from entries the
    // agent synced from the server.
    pub fn set_master_password_reprompt(
        &mut self,
        entries: &[rbw::db::Entry],
    ) {
        self.master_password_reprompt =
            Some(crate::reprompt::protected(entries));
    }

    // Learns them from the local copy of the vault, if it carries the
    // agent's MAC of them under the vault key, so that no other program
    // changed them.
    pub fn trust_master_password_reprompt(&mut self, db: &rbw::db::Db) {
        let (Some(keys), Some(mac)) = (&self.priv_key, &db.reprompt_mac)
        else {
            return;
        };
        let protected = crate::reprompt::protected(&db.entries);
        if crate::reprompt::verify(keys, &protected, mac) {
            self.master_password_reprompt = Some(protected);
        }
    }

    // The MAC that lets a later agent trust the local copy of the vault,
    // when the vault is unlocked and the agent knows the protected values.
    pub fn master_password_reprompt_mac(&self) -> Option<String> {
        Some(crate::reprompt::mac(
            self.priv_key.as_ref()?,
            self.master_password_reprompt.as_ref()?,
        ))
    }

    pub fn last_environment(&self) -> &rbw::protocol::Environment {
        &self.last_environment
    }

    pub fn set_last_environment(
        &mut self,
        environment: rbw::protocol::Environment,
    ) {
        self.last_environment = environment;
    }
}

// A socket the agent bound at the service's path. Something else can remove
// or replace the file while the agent goes on, as can an rbw ssh-agent
// uninstall older than this agent: the file it bound tells whether it still
// serves the path.
pub struct ServiceSocket {
    // the file's device and inode
    pub file: (u64, u64),
    pub task: tokio::task::AbortHandle,
}

impl ServiceSocket {
    // Whether the path still leads to the socket this agent listens on.
    pub fn is_at(&self, path: &std::path::Path) -> bool {
        file_id(path) == Some(self.file)
    }
}

pub fn file_id(path: &std::path::Path) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt as _;

    std::fs::symlink_metadata(path)
        .ok()
        .map(|metadata| (metadata.dev(), metadata.ino()))
}

impl Drop for ServiceSocket {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[cfg(test)]
mod test {

    #[tokio::test]
    async fn a_service_socket_knows_when_its_file_is_gone_or_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ssh-agent-socket");
        let _listener = tokio::net::UnixListener::bind(&path).unwrap();
        let socket = ServiceSocket {
            file: file_id(&path).unwrap(),
            task: tokio::spawn(async {}).abort_handle(),
        };
        assert!(socket.is_at(&path));

        // as rbw ssh-agent uninstall leaves it
        std::fs::remove_file(&path).unwrap();
        assert!(!socket.is_at(&path));

        // another listener at the same path
        let _other = tokio::net::UnixListener::bind(&path).unwrap();
        assert!(!socket.is_at(&path));
    }

    use super::*;
    use crate::peer::Id;
    use crate::signed::Target;

    fn github() -> Target {
        Target::Login {
            user: "git".to_string(),
            host_key: Some("SHA256:github".to_string()),
        }
    }

    #[tokio::test]
    async fn waiting_syncs_share_the_next_one() {
        let flight = std::sync::Arc::new(SyncFlight::default());
        let runs = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0));
        let (release, released) = tokio::sync::oneshot::channel::<()>();

        // a first sync, held until released
        let first = tokio::spawn({
            let (flight, runs) = (flight.clone(), runs.clone());
            async move {
                flight
                    .run(async {
                        runs.fetch_add(
                            1,
                            std::sync::atomic::Ordering::SeqCst,
                        );
                        released.await.unwrap();
                        Ok(())
                    })
                    .await
            }
        });
        while runs.load(std::sync::atomic::Ordering::SeqCst) == 0 {
            tokio::task::yield_now().await;
        }
        // asked while it runs: they may miss what it fetched already, so
        // they need a sync of their own, and share one
        let waiting: Vec<_> = (0..3)
            .map(|_| {
                let (flight, runs) = (flight.clone(), runs.clone());
                tokio::spawn(async move {
                    flight
                        .run(async {
                            runs.fetch_add(
                                1,
                                std::sync::atomic::Ordering::SeqCst,
                            );
                            Ok(())
                        })
                        .await
                })
            })
            .collect();
        tokio::task::yield_now().await;
        release.send(()).unwrap();
        first.await.unwrap().unwrap();
        for sync in waiting {
            sync.await.unwrap().unwrap();
        }
        assert_eq!(runs.load(std::sync::atomic::Ordering::SeqCst), 2);

        // a failed sync is no result to share
        assert!(flight
            .run(async { Err(anyhow::anyhow!("offline")) })
            .await
            .is_err());
        flight.run(async { Ok(()) }).await.unwrap();
    }

    #[test]
    fn an_approval_holds_for_the_programs_that_asked() {
        let (ssh, shell, agent) =
            (Id::new(10, 1), Id::new(9, 1), Id::new(8, 1));
        let key = "yzd-first";
        let mut approvals = SshApprovals::default();
        assert!(!approvals.allows(key, &github(), &[ssh, shell, agent]));

        let ttl = std::time::Duration::from_secs(60);
        approvals.add(
            approvals.generation(),
            key,
            &github(),
            &[ssh, shell, agent],
            ttl,
        );
        assert!(approvals.allows(key, &github(), &[ssh, shell, agent]));
        // the next connection, from the same programs, is the point of it
        assert!(approvals.allows(
            key,
            &github(),
            &[Id::new(11, 1), shell, agent]
        ));
        // another key was not approved
        assert!(!approvals.allows(
            "yzd-other",
            &github(),
            &[ssh, shell, agent]
        ));
        // nor were other programs
        assert!(!approvals.allows(
            key,
            &github(),
            &[Id::new(12, 1), Id::new(13, 1)]
        ));

        // the vault locked, so nothing is left to sign with
        approvals.clear();
        assert!(!approvals.allows(key, &github(), &[ssh, shell, agent]));
    }

    #[test]
    fn an_approval_holds_for_what_was_signed() {
        let programs = [Id::new(10, 1)];
        let key = "yzd-first";
        let ttl = std::time::Duration::from_secs(60);
        let mut approvals = SshApprovals::default();
        approvals.add(approvals.generation(), key, &github(), &programs, ttl);
        let git = Target::Sshsig {
            namespace: "git".to_string(),
        };
        approvals.add(approvals.generation(), key, &git, &programs, ttl);
        assert!(approvals.allows(key, &github(), &programs));
        assert!(approvals.allows(key, &git, &programs));

        // a fetch from one server approves nothing for another, nor for
        // another user on it
        let prod = Target::Login {
            user: "git".to_string(),
            host_key: Some("SHA256:prod".to_string()),
        };
        assert!(!approvals.allows(key, &prod, &programs));
        let root = Target::Login {
            user: "root".to_string(),
            host_key: Some("SHA256:github".to_string()),
        };
        assert!(!approvals.allows(key, &root, &programs));
        // a commit signature approves nothing for a file signature
        let file = Target::Sshsig {
            namespace: "file".to_string(),
        };
        assert!(!approvals.allows(key, &file, &programs));
    }

    #[test]
    fn an_approval_given_before_the_drop_is_not_kept() {
        let key = "yzd-first";
        let programs = [Id::new(10, 1)];
        let mut approvals = SshApprovals::default();
        let asked_at = approvals.generation();

        // the vault locked, or ssh_confirm went off and on, while the
        // prompt was up
        let ttl = std::time::Duration::from_secs(60);
        approvals.clear();
        assert!(!approvals.add(asked_at, key, &github(), &programs, ttl));
        assert!(!approvals.allows(key, &github(), &programs));
        // zero ttl or empty programs is not kept
        assert!(!approvals.add(
            approvals.generation(),
            key,
            &github(),
            &programs,
            std::time::Duration::ZERO
        ));
        assert!(!approvals.add(
            approvals.generation(),
            key,
            &github(),
            &[],
            ttl
        ));
    }

    #[test]
    fn an_approval_runs_out() {
        let key = "yzd-first";
        let programs = [Id::new(10, 1)];
        let mut approvals = SshApprovals::default();
        approvals.add_for(
            key,
            &github(),
            &programs,
            std::time::Duration::ZERO,
        );
        assert!(!approvals.allows(key, &github(), &programs));
    }

    #[test]
    fn an_unlocked_entry_closes_once_unread_on_either_clock() {
        assert!(!LastUse::now().expired());
        let now = LastUse::now();
        let slept = LastUse {
            time: now.time - ENTRY_UNLOCK_IDLE,
            ..now
        };
        assert!(slept.expired());
        let clock_set_back = LastUse {
            time: now.time + ENTRY_UNLOCK_IDLE,
            ..now
        };
        assert!(clock_set_back.expired());
        if let Some(instant) = now.instant.checked_sub(ENTRY_UNLOCK_IDLE) {
            assert!(LastUse { instant, ..now }.expired());
        }
    }
}
