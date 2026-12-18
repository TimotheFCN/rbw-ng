// How long an entry with master password reprompt stays open after it was
// unlocked or last read. The official clients ask again each time such an
// entry is opened and keep it open while it is shown; a program that shows
// one keeps reading it, at least to refresh its code every period.
const ENTRY_UNLOCK_IDLE: std::time::Duration =
    std::time::Duration::from_secs(120);

// How long a value the agent encrypted can be sealed into an item (see
// Minted). rbw seals an entry right after it
// encrypts its values.
const MINTED_FOR: std::time::Duration = std::time::Duration::from_secs(300);

// As many as a few hundred entries' worth of values encrypted at once.
const MINTED_MAX: usize = 10_000;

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
        self.older_than(ENTRY_UNLOCK_IDLE)
    }

    fn older_than(self, age: std::time::Duration) -> bool {
        self.instant.elapsed() >= age
            || self.time.elapsed().map_or(true, |elapsed| elapsed >= age)
    }
}

// The values that the agent encrypted for a caller lately, by fingerprint.
// SealEntry decrypts the values of the entry it seals, and those of a new
// or edited entry are values that rbw had the agent encrypt just before:
// not yet in the vault, so the agent couldn't place them (see reprompt.rs).
// A caller knows what it had encrypted, so sealing such a value reveals
// nothing; Decrypt and DecryptMany don't take them. A value counts until
// an item is sealed with it, until a sync finds it in the vault, which then
// says whether it needs the master password, or for a few minutes, and
// none once the vault locks. That a value counts once only bounds what a
// caller that wrote an entry leaves behind; it stops no program, which can
// have the agent encrypt the value again.
#[derive(Default)]
pub struct Minted {
    values: std::collections::HashMap<[u8; 32], LastUse>,
}

impl Minted {
    pub fn add(&mut self, fingerprint: [u8; 32]) {
        self.values.retain(|_, made| !made.older_than(MINTED_FOR));
        if self.values.len() >= MINTED_MAX {
            // the oldest goes, so that a program that has many values
            // encrypted doesn't keep rbw's from counting. A program that
            // has as many encrypted in a burst can push out those of an
            // rbw add between its Encrypt and its SealEntry, which then
            // fails with stale_value and writes nothing; the program gains
            // nothing it couldn't have by stopping rbw.
            if let Some(oldest) = self
                .values
                .iter()
                .min_by_key(|(_, made)| made.instant)
                .map(|(fingerprint, _)| *fingerprint)
            {
                self.values.remove(&oldest);
            }
        }
        self.values.insert(fingerprint, LastUse::now());
    }

    pub fn contains(&self, fingerprint: &[u8; 32]) -> bool {
        self.values
            .get(fingerprint)
            .is_some_and(|made| !made.older_than(MINTED_FOR))
    }

    pub fn remove(&mut self, fingerprint: &[u8; 32]) {
        self.values.remove(fingerprint);
    }

    // Once in the vault, a value goes by what the vault says of it.
    pub fn forget_known(&mut self, known: &crate::reprompt::Known) {
        self.values
            .retain(|fingerprint, _| !known.contains(fingerprint));
    }

    pub fn clear(&mut self) {
        self.values.clear();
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
    // what the agent knows of the vault, which tells the values that open
    // without the master password (see reprompt.rs), or None until it
    // knows from a sync or from a local copy of the vault that carries its
    // MAC
    pub known: Option<crate::reprompt::Known>,
    // the values it encrypted lately (see Minted)
    pub minted: Minted,
    // entries that rbw item unlock opened, by id, with when they were
    // last read
    pub unlocked_entries: std::collections::HashMap<String, LastUse>,
    pub unlock_lock: std::sync::Arc<tokio::sync::Mutex<()>>,
    pub device_approval_lock: std::sync::Arc<tokio::sync::Mutex<()>>,
    pub device_approval_revoked: tokio::sync::watch::Sender<()>,
    pub sync_flight: std::sync::Arc<SyncFlight>,
    #[cfg(target_os = "macos")]
    // Read at startup and when `rbw config` changes it, so that a password
    // unlock doesn't reread the config.
    pub touch_id_unlock: bool,
    // Ask before every SSH signature, kept the same way.
    pub ssh_confirm: bool,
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
        // A different unlock method may have finished during device approval.
        self.device_approval_revoked.send_replace(());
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
        self.device_approval_revoked.send_replace(());
        self.priv_key = None;
        self.org_keys = None;
        self.security_version = 1;
        self.views = None;
        self.unlocked_entries.clear();
        self.minted.clear();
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

    // Learns the vault (see reprompt.rs) from what the agent synced from
    // the server.
    pub fn set_known(&mut self, known: crate::reprompt::Known) {
        self.minted.forget_known(&known);
        self.known = Some(known);
    }

    // Learns it from the local copy of the vault, if it carries the agent's
    // MAC of it under the vault key, so that no other program changed it.
    pub fn trust_known(&mut self, db: &rbw::db::Db) {
        if let Some(known) = self
            .priv_key
            .as_ref()
            .and_then(|keys| crate::reprompt::trusted(keys, db))
        {
            self.known = Some(known);
        }
    }

    // The MACs that let a later agent trust the local copy of the vault,
    // when the vault is unlocked and the agent knows the vault.
    pub fn known_macs(&self) -> Option<crate::reprompt::Macs> {
        self.macs_of(self.known.as_ref()?)
    }

    // The same for a vault the agent is about to learn, when the vault is
    // unlocked.
    pub fn macs_of(
        &self,
        known: &crate::reprompt::Known,
    ) -> Option<crate::reprompt::Macs> {
        Some(crate::reprompt::macs(self.priv_key.as_ref()?, known))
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
impl State {
    // An agent unlocked with these keys, that knows nothing of the vault
    // yet.
    pub fn unlocked_for_test(keys: rbw::locked::Keys) -> Self {
        let (timeout, _) = crate::timeout::Timeout::new();
        let (sync_timeout, _) = crate::timeout::Timeout::new();
        Self {
            priv_key: Some(keys),
            org_keys: Some(std::collections::HashMap::new()),
            security_version: 1,
            views: Some(crate::views::Views::new()),
            timeout,
            timeout_duration: std::time::Duration::from_secs(3600),
            sync_timeout,
            sync_timeout_duration: std::time::Duration::ZERO,
            notifications_handler: crate::notifications::Handler::new(),
            known: None,
            minted: Minted::default(),
            unlocked_entries: std::collections::HashMap::new(),
            unlock_lock: std::sync::Arc::default(),
            device_approval_lock: std::sync::Arc::default(),
            device_approval_revoked: tokio::sync::watch::Sender::new(()),
            sync_flight: std::sync::Arc::default(),
            #[cfg(target_os = "macos")]
            touch_id_unlock: false,
            ssh_confirm: false,
            service_socket: None,
            #[cfg(target_os = "macos")]
            biometric_unlock: None,
            last_environment: rbw::protocol::Environment::new(None, vec![]),
            #[cfg(feature = "clipboard")]
            clipboard: None,
        }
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
    fn values_the_agent_encrypted_count_until_sealed_synced_or_old() {
        let mut minted = Minted::default();
        minted.add([1; 32]);
        minted.add([2; 32]);
        minted.add([3; 32]);
        assert!(minted.contains(&[1; 32]));
        assert!(!minted.contains(&[4; 32]));

        // sealed into an item
        minted.remove(&[1; 32]);
        assert!(!minted.contains(&[1; 32]));

        // found in the vault by a sync
        let mut keys = rbw::locked::Vec::new();
        keys.extend(0..64);
        let keys = rbw::locked::Keys::new(keys);
        let cipherstring =
            rbw::cipherstring::CipherString::encrypt_symmetric(&keys, b"x")
                .unwrap();
        minted.add(cipherstring.fingerprint());
        let known = crate::reprompt::Known::new(
            &[],
            &[rbw::db::Folder {
                id: "f1".to_string(),
                name: cipherstring.to_string(),
            }],
            &[],
        );
        minted.forget_known(&known);
        assert!(!minted.contains(&cipherstring.fingerprint()));
        assert!(minted.contains(&[2; 32]));

        // a few minutes old, on either clock
        let made = minted.values[&[2; 32]];
        minted.values.insert(
            [2; 32],
            LastUse {
                time: made.time - MINTED_FOR,
                ..made
            },
        );
        assert!(!minted.contains(&[2; 32]));
        assert!(minted.contains(&[3; 32]));

        // the oldest goes first when there are too many
        minted.values.clear();
        let now = LastUse::now();
        for i in 1..MINTED_MAX {
            let mut fingerprint = [0; 32];
            fingerprint[..8].copy_from_slice(&i.to_be_bytes());
            minted.values.insert(fingerprint, now);
        }
        if let Some(instant) =
            now.instant.checked_sub(std::time::Duration::from_secs(1))
        {
            minted.values.insert([0; 32], LastUse { instant, ..now });
        }
        assert!(minted.contains(&[0; 32]));
        minted.add([0xff; 32]);
        assert!(!minted.contains(&[0; 32]));
        assert!(minted.contains(&[0xff; 32]));
        assert_eq!(minted.values.len(), MINTED_MAX);

        minted.clear();
        assert!(!minted.contains(&[3; 32]));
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
