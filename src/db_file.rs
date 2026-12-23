// Changing the local copy of a vault.
//
// The agent and any number of rbw commands change the file: each reads it,
// changes a part, such as the tokens, and writes the whole back. Two that do
// so at once would lose the change of the one that writes first, and a lost
// refresh token logs the profile out. So each holds the file meanwhile, and
// Held is the only way to write it.
//
// What is locked is a file of its own next to the copy, as each write
// replaces the copy. The lock is flock's: the system lets go of it when the
// process ends, however it does, and it keeps out other tasks of the same
// process like other processes. Reading the copy takes no lock: a reader
// finds the old file or the new one, both whole.

use crate::prelude::*;

use std::io::Write as _;
use std::os::unix::fs::OpenOptionsExt as _;

// How long to wait for whoever holds the file, who needs a few milliseconds.
// Only a process that was suspended just then, or a disk that hangs, takes
// this long, and neither is a reason to never write again: after this, the
// change is made without the lock, as rbw-ng up to 1.23 made all of them.
const PATIENCE: std::time::Duration = std::time::Duration::from_secs(10);

// How long to wait before looking again.
pub const RETRY: std::time::Duration = std::time::Duration::from_millis(5);

// The local copy of a vault, held for a change. Nothing that can take long,
// such as a request to the server or a prompt, belongs between holding it
// and saving.
#[must_use]
pub struct Held {
    file: std::path::PathBuf,
    // None if the change goes on without the lock
    lock: Option<std::fs::File>,
}

impl Held {
    // Waits for whoever holds the file. Always ends with the file, if need
    // be without the lock (see PATIENCE).
    pub fn wait(file: std::path::PathBuf) -> Self {
        Self::wait_at_most(&file, PATIENCE)
            .unwrap_or_else(|| Self::without_lock(file))
    }

    // None if someone else holds the file all that time.
    pub fn wait_at_most(
        file: &std::path::Path,
        patience: std::time::Duration,
    ) -> Option<Self> {
        let deadline = std::time::Instant::now() + patience;
        loop {
            if let Some(held) = Self::now(file) {
                return Some(held);
            }
            if std::time::Instant::now() >= deadline {
                return None;
            }
            std::thread::sleep(RETRY);
        }
    }

    // None if someone else holds the file.
    pub fn now(file: &std::path::Path) -> Option<Self> {
        let lock = match try_lock(&lock_file(file)) {
            Ok(Some(lock)) => Some(lock),
            Ok(None) => return None,
            // no folder, so no copy to change yet
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            // some network file systems have no locks
            Err(e) => {
                log::warn!("changing {} without a lock: {e}", file.display());
                None
            }
        };
        Some(Self {
            file: file.to_path_buf(),
            lock,
        })
    }

    // For whoever waited long enough (see PATIENCE).
    pub fn without_lock(file: std::path::PathBuf) -> Self {
        log::warn!(
            "another rbw process has held {} for too long: going on without \
             waiting for it",
            file.display()
        );
        Self { file, lock: None }
    }

    // Whether a wait that began then has lasted long enough.
    pub fn waited_enough(waited: std::time::Duration) -> bool {
        waited >= PATIENCE
    }

    // The copy as it is now, to change and save.
    pub fn load(&self) -> Result<crate::db::Db> {
        crate::db::Db::load_from(&self.file)
    }

    // The same, away from the event loop.
    pub async fn load_async(&self) -> Result<crate::db::Db> {
        let file = self.file.clone();
        tokio::task::spawn_blocking(move || crate::db::Db::load_from(&file))
            .await
            .unwrap_or_else(|e| {
                Err(Error::LoadDb {
                    source: e.into(),
                    file: self.file.clone(),
                })
            })
    }

    // Writes to a temporary file next to the copy and renames it into
    // place, so that nobody ever reads a partly written file.
    pub fn save(self, db: &crate::db::Db) -> Result<()> {
        let json = self.to_json(db)?;
        self.write(&json)
    }

    // The same, away from the event loop. Once it began, it goes through
    // with the file held, also when the task that waits for it is dropped.
    pub async fn save_async(self, db: &crate::db::Db) -> Result<()> {
        let json = self.to_json(db)?;
        let file = self.file.clone();
        tokio::task::spawn_blocking(move || self.write(&json))
            .await
            .unwrap_or_else(|e| {
                Err(Error::SaveDb {
                    source: e.into(),
                    file,
                })
            })
    }

    // Removes the copy and what is left of saving it.
    pub fn remove(self) -> Result<()> {
        crate::db::remove_with_temp_files(&self.file).map_err(|source| {
            Error::RemoveDb {
                source,
                file: self.file.clone(),
            }
        })
    }

    fn to_json(&self, db: &crate::db::Db) -> Result<String> {
        serde_json::to_string(db).map_err(|source| Error::SaveDbJson {
            source,
            file: self.file.clone(),
        })
    }

    fn write(self, json: &str) -> Result<()> {
        let failed = |source| Error::SaveDb {
            source,
            file: self.file.clone(),
        };
        // unwrap is safe here because the file is explicitly constructed as
        // a file in a folder
        std::fs::create_dir_all(self.file.parent().unwrap())
            .map_err(failed)?;
        let temp = crate::db::temp_file(&self.file);
        let res = (|| {
            let mut fh = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&temp)?;
            fh.write_all(json.as_bytes())?;
            fh.sync_all()?;
            std::fs::rename(&temp, &self.file)
        })();
        if res.is_err() {
            let _ = std::fs::remove_file(&temp);
        }
        res.map_err(failed)
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        let Some(lock) = &self.lock else {
            return;
        };
        // The lock's name has the account's address: it goes with the copy.
        // Whoever waits for it finds that it did (see try_lock).
        let path = lock_file(&self.file);
        if matches!(self.file.try_exists(), Ok(false))
            && matches!(is_at(lock, &path), Ok(true))
        {
            let _ = std::fs::remove_file(&path);
        }
        // closing it isn't enough while a child that is being started still
        // has a copy
        let _ = rustix::fs::flock(lock, rustix::fs::FlockOperation::Unlock);
    }
}

fn lock_file(file: &std::path::Path) -> std::path::PathBuf {
    let mut name = file.as_os_str().to_os_string();
    name.push(".lock");
    name.into()
}

// None if someone else has the lock, or removed the file it was on before
// this one got it, which nobody else would then find locked.
fn try_lock(
    path: &std::path::Path,
) -> std::io::Result<Option<std::fs::File>> {
    // open for writing, which NFS wants for an exclusive lock
    let lock = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(path)?;
    match rustix::fs::flock(
        &lock,
        rustix::fs::FlockOperation::NonBlockingLockExclusive,
    ) {
        Ok(()) => Ok(is_at(&lock, path)?.then_some(lock)),
        Err(rustix::io::Errno::WOULDBLOCK | rustix::io::Errno::INTR) => {
            Ok(None)
        }
        Err(e) => Err(e.into()),
    }
}

// Whether the open file is still the one at the path.
fn is_at(
    file: &std::fs::File,
    path: &std::path::Path,
) -> std::io::Result<bool> {
    use std::os::unix::fs::MetadataExt as _;

    let open = file.metadata()?;
    match std::fs::metadata(path) {
        Ok(there) => {
            Ok(open.dev() == there.dev() && open.ino() == there.ino())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Folder(tempfile::TempDir);

    impl Folder {
        // with a copy of a vault that is logged in
        fn new() -> Self {
            let folder = Self(tempfile::tempdir().unwrap());
            Held::wait(folder.file())
                .save(&crate::db::Db {
                    refresh_token: Some("0".to_string()),
                    ..crate::db::Db::new()
                })
                .unwrap();
            folder
        }

        fn file(&self) -> std::path::PathBuf {
            self.0.path().join("server:me@example.com.json")
        }

        fn names(&self) -> Vec<String> {
            let mut names: Vec<_> = std::fs::read_dir(self.0.path())
                .unwrap()
                .map(|it| it.unwrap().file_name().into_string().unwrap())
                .collect();
            names.sort();
            names
        }
    }

    #[test]
    fn no_change_is_lost_to_another() {
        let folder = Folder::new();
        std::thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| {
                    for _ in 0..25 {
                        let held = Held::wait(folder.file());
                        let mut db = held.load().unwrap();
                        let count: u32 =
                            db.refresh_token.unwrap().parse().unwrap();
                        db.refresh_token = Some((count + 1).to_string());
                        held.save(&db).unwrap();
                    }
                });
            }
        });
        let db = crate::db::Db::load_from(&folder.file()).unwrap();
        assert_eq!(db.refresh_token.as_deref(), Some("200"));
        assert_eq!(
            folder.names(),
            [
                "server:me@example.com.json",
                "server:me@example.com.json.lock"
            ]
        );
    }

    #[test]
    fn a_removed_copy_stays_removed() {
        let folder = Folder::new();
        let file = folder.file();
        // purges and changes in any order
        std::thread::scope(|scope| {
            for i in 0..16 {
                let file = file.clone();
                scope.spawn(move || {
                    let held = Held::wait(file);
                    if i == 8 {
                        held.remove().unwrap();
                    } else if let Ok(db) = held.load() {
                        held.save(&db).unwrap();
                    }
                });
            }
        });
        // nor does a change that comes later leave the lock
        assert!(Held::wait(file.clone()).load().is_err());
        assert_eq!(folder.names(), Vec::<String>::new());
        // or make the folder again, as after a purge --all
        std::fs::remove_dir(folder.0.path()).unwrap();
        assert!(Held::wait(file).load().is_err());
        assert!(!folder.0.path().exists());
    }

    #[test]
    fn a_wait_for_a_stuck_process_ends() {
        let folder = Folder::new();
        let file = folder.file();
        let stuck = Held::now(&file).unwrap();
        assert!(Held::now(&file).is_none());
        let patience = std::time::Duration::from_millis(30);
        let start = std::time::Instant::now();
        assert!(Held::wait_at_most(&file, patience).is_none());
        assert!(start.elapsed() >= patience);

        // whoever goes on without the lock leaves it to the one that has it
        let held = Held::without_lock(file.clone());
        held.save(&crate::db::Db::new()).unwrap();
        assert!(Held::now(&file).is_none());
        Held::without_lock(file.clone()).remove().unwrap();
        assert!(Held::now(&file).is_none());
        drop(stuck);
        assert!(Held::now(&file).is_some());
    }

    #[test]
    fn a_process_that_dies_lets_go() {
        use std::os::fd::AsRawFd as _;

        let folder = Folder::new();
        let file = folder.file();
        let held = Held::now(&file).unwrap();
        // a child that has the lock, too, and that nothing makes let go
        let fd = held.lock.as_ref().unwrap().as_raw_fd();
        let mut child = {
            use std::os::unix::process::CommandExt as _;

            let mut command = std::process::Command::new("sleep");
            command.arg("60");
            // SAFETY: dup is safe between fork and exec, and gives a file
            // that exec leaves open
            unsafe {
                command.pre_exec(move || {
                    if libc::dup(fd) == -1 {
                        return Err(std::io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
            command.spawn().unwrap()
        };
        // as if this process died: closed, not unlocked
        let mut held = std::mem::ManuallyDrop::new(held);
        drop(held.lock.take());
        assert!(Held::now(&file).is_none());
        child.kill().unwrap();
        child.wait().unwrap();
        assert!(Held::now(&file).is_some());
    }

    #[test]
    fn a_lock_whose_file_was_replaced_doesnt_count() {
        let folder = Folder::new();
        let file = folder.file();
        let path = lock_file(&file);
        let old = Held::now(&file).unwrap();
        std::fs::remove_file(&path).unwrap();
        let new = Held::now(&file).unwrap();
        assert!(!is_at(old.lock.as_ref().unwrap(), &path).unwrap());
        // the old one leaves the new one's file in place
        std::fs::remove_file(&file).unwrap();
        drop(old);
        assert!(path.exists());
        drop(new);
        assert!(!path.exists());
    }
}
