// A file that appears whole or not at all, for the contents of an
// attachment: they go to a file with a random name next to the destination,
// which only the user can read, and which takes the destination's name once
// it is complete. A failure removes it, and so does a signal that ends rbw,
// such as Ctrl-C (see remove_on_signal); only a kill that no program can act
// on, or a power cut, leaves it, under its random name.
//
// Nothing at the destination is written through: a file there is an error,
// unless the caller says to replace it, and then a symlink to one is replaced
// itself, wherever it leads. Anything else than a file is never replaced:
// /dev/stdout is a symlink that every program of the system uses.

use std::io::Write as _;
use std::path::{Path, PathBuf};

use anyhow::Context as _;
use rbw::error::coded;
use rbw::protocol::ErrorCode;

const PREFIX: &str = ".rbw-";

// Where the file goes, checked before the work of making its contents.
#[derive(Debug, Clone)]
pub struct Destination {
    path: PathBuf,
    dir: PathBuf,
    replace: bool,
}

impl Destination {
    pub fn new(path: &Path, replace: bool) -> anyhow::Result<Self> {
        use std::os::unix::ffi::OsStrExt as _;

        let invalid = |message: String| {
            Err(coded(
                ErrorCode::InvalidInput,
                format!("{}: {message}", path.display()),
            ))
        };
        if path == Path::new("-") {
            return invalid("use --stdout to write to stdout".to_string());
        }
        // Path leaves these out of the last component
        let bytes = path.as_os_str().as_bytes();
        if path.file_name().is_none()
            || bytes.ends_with(b"/")
            || bytes.ends_with(b"/.")
            || path.is_dir()
        {
            return invalid(
                "give the path of the file to write, not of a directory"
                    .to_string(),
            );
        }
        if stands_for_something_else(path)
            || path.metadata().is_ok_and(|there| !there.is_file())
        {
            return invalid(
                "it isn't a file, nor a link to one; use --stdout to write \
                 to stdout"
                    .to_string(),
            );
        }
        match path.symlink_metadata() {
            Ok(_) if !replace => {
                return invalid(
                    "there is a file already, which --force replaces"
                        .to_string(),
                );
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return invalid(e.to_string()),
        }
        let dir = match path.parent() {
            Some(dir) if dir != Path::new("") => dir,
            _ => Path::new("."),
        };
        if !dir.is_dir() {
            return invalid("its directory doesn't exist".to_string());
        }
        Ok(Self {
            path: path.to_path_buf(),
            dir: dir.to_path_buf(),
            replace,
        })
    }

    // A file without a name where the file goes, which is gone once rbw
    // ends, however it does.
    pub fn scratch(&self) -> anyhow::Result<std::fs::File> {
        tempfile::tempfile_in(&self.dir).with_context(|| {
            format!("failed to create a file in {}", self.dir.display())
        })
    }

    // Has `write` write the contents, then puts the file in place.
    pub fn write(
        &self,
        write: impl FnOnce(&mut std::fs::File) -> anyhow::Result<()>,
    ) -> anyhow::Result<()> {
        // creates it with mode 0600
        let mut file = {
            let mut unfinished = unfinished();
            let file = tempfile::Builder::new()
                .prefix(PREFIX)
                .tempfile_in(&self.dir)
                .with_context(|| {
                    format!(
                        "failed to create a file in {}",
                        self.dir.display()
                    )
                })?;
            *unfinished = Some(file.path().to_path_buf());
            file
        };
        let written = write(file.as_file_mut()).and_then(|()| {
            file.flush()
                .and_then(|()| file.as_file().sync_all())
                .context("failed to write the file")
        });
        // a signal waits from here on, and finds the file in place or gone
        let mut unfinished = unfinished();
        let placed = written.and_then(|()| {
            if self.replace {
                file.persist(&self.path)
            } else {
                file.persist_noclobber(&self.path)
            }
            .map(|_| ())
            .map_err(|e| {
                let exists =
                    e.error.kind() == std::io::ErrorKind::AlreadyExists;
                let message = format!(
                    "failed to put the file at {}",
                    self.path.display()
                );
                if exists {
                    coded(
                        ErrorCode::InvalidInput,
                        format!("{message}: there is a file already"),
                    )
                } else {
                    anyhow::Error::new(e.error).context(message)
                }
            })
        });
        *unfinished = None;
        placed
    }
}

// Whether the path is, or leads through a symlink to, a device or what a
// process has open, as /dev/stdout, /dev/fd/3 and /proc/self/fd/1 do. What
// these lead to can well be a file, when stdout is one.
fn stands_for_something_else(path: &Path) -> bool {
    let mut path = path.to_path_buf();
    // as many as Linux follows
    for _ in 0..40 {
        let dir = match path.parent() {
            Some(dir) if dir != Path::new("") => dir,
            _ => Path::new("."),
        };
        let Ok(dir) = dir.canonicalize() else {
            return false;
        };
        if dir.starts_with("/proc")
            || dir == Path::new("/dev")
            || dir == Path::new("/dev/fd")
        {
            return true;
        }
        let Ok(target) = path.read_link() else {
            return false;
        };
        path = dir.join(target);
    }
    true
}

// The path of the file that isn't in place yet.
static UNFINISHED: std::sync::Mutex<Option<PathBuf>> =
    std::sync::Mutex::new(None);

fn unfinished() -> std::sync::MutexGuard<'static, Option<PathBuf>> {
    UNFINISHED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

// The signals that end a program a person or a system gives up on.
const SIGNALS: [libc::c_int; 4] =
    [libc::SIGINT, libc::SIGTERM, libc::SIGHUP, libc::SIGQUIT];

// From now on, a signal that ends rbw removes the unfinished file first. Call
// it before this process starts threads, which inherit that they leave these
// signals to the one that waits for them here, and after it started others
// (the agent), which would inherit it too.
pub fn remove_on_signal() -> anyhow::Result<()> {
    static STARTED: std::sync::Once = std::sync::Once::new();
    let mut result = Ok(());
    STARTED.call_once(|| result = start_waiting());
    result.context("failed to wait for signals")
}

fn start_waiting() -> std::io::Result<()> {
    // SAFETY: sigemptyset initializes the set, which the other calls then
    // only read, and SIGNALS holds valid signals.
    let signals = unsafe {
        let mut signals = std::mem::MaybeUninit::uninit();
        libc::sigemptyset(signals.as_mut_ptr());
        let mut signals = signals.assume_init();
        for signal in SIGNALS {
            // one that whoever started rbw ignores, as nohup does, stays
            // ignored
            let mut action =
                std::mem::MaybeUninit::<libc::sigaction>::zeroed();
            if libc::sigaction(signal, std::ptr::null(), action.as_mut_ptr())
                == 0
                && action.assume_init().sa_sigaction == libc::SIG_IGN
            {
                continue;
            }
            libc::sigaddset(&raw mut signals, signal);
        }
        let error = libc::pthread_sigmask(
            libc::SIG_BLOCK,
            &raw const signals,
            std::ptr::null_mut(),
        );
        if error != 0 {
            return Err(std::io::Error::from_raw_os_error(error));
        }
        signals
    };
    std::thread::Builder::new()
        .name("signals".to_string())
        .spawn(move || {
            let mut signal = 0;
            // SAFETY: both point to values that live through the call.
            while unsafe {
                libc::sigwait(&raw const signals, &raw mut signal)
            } != 0
            {}
            // held until the process ends, so that nothing puts a file in
            // place or makes another
            let unfinished = unfinished();
            if let Some(path) = &*unfinished {
                let _ = std::fs::remove_file(path);
            }
            // SAFETY: the signal's action is the default, which ends the
            // process as the signal would have.
            unsafe {
                libc::pthread_sigmask(
                    libc::SIG_UNBLOCK,
                    &raw const signals,
                    std::ptr::null_mut(),
                );
                libc::raise(signal);
            }
            std::process::exit(128 + signal);
        })
        .map(|_| ())
}

#[cfg(test)]
mod test {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt as _};

    fn names(dir: &Path) -> Vec<String> {
        let mut names: Vec<_> = std::fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    fn write(
        path: &Path,
        replace: bool,
        contents: &[u8],
    ) -> anyhow::Result<()> {
        Destination::new(path, replace)?
            .write(|file| Ok(file.write_all(contents)?))
    }

    #[test]
    fn a_new_file_is_for_the_user_only() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a.pdf");
        write(&path, false, b"contents").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"contents");
        let mode = path.metadata().unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        assert_eq!(names(dir.path()), ["a.pdf"]);
    }

    #[test]
    fn a_file_is_replaced_only_when_asked() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a");
        std::fs::write(&path, "old").unwrap();
        let error = write(&path, false, b"new").unwrap_err();
        assert_eq!(rbw::error::code(&error), ErrorCode::InvalidInput);
        assert_eq!(std::fs::read(&path).unwrap(), b"old");
        write(&path, true, b"new").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"new");
        let mode = path.metadata().unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        assert_eq!(names(dir.path()), ["a"]);
    }

    // one made there while the contents were on their way
    #[test]
    fn a_file_that_came_meanwhile_stays() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a");
        let destination = Destination::new(&path, false).unwrap();
        let error = destination
            .write(|file| {
                std::fs::write(&path, "old").unwrap();
                Ok(file.write_all(b"new")?)
            })
            .unwrap_err();
        assert_eq!(rbw::error::code(&error), ErrorCode::InvalidInput);
        assert_eq!(std::fs::read(&path).unwrap(), b"old");
        assert_eq!(names(dir.path()), ["a"]);
    }

    #[test]
    fn a_symlink_isnt_followed() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target");
        let link = dir.path().join("link");
        for there in [false, true] {
            if there {
                std::fs::write(&target, "old").unwrap();
            }
            symlink(&target, &link).unwrap();
            assert!(write(&link, false, b"new").is_err());
            assert_eq!(target.exists(), there);
            write(&link, true, b"new").unwrap();
            assert!(!link.is_symlink());
            assert_eq!(std::fs::read(&link).unwrap(), b"new");
            assert_eq!(target.exists(), there);
            std::fs::remove_file(&link).unwrap();
        }
        assert_eq!(std::fs::read(&target).unwrap(), b"old");
    }

    #[test]
    fn only_a_file_or_a_link_to_one_is_replaced() {
        use std::os::fd::AsRawFd as _;

        let dir = tempfile::tempdir().unwrap();
        let sub = dir.path().join("sub");
        std::fs::create_dir(&sub).unwrap();
        // as /dev/stdout when stdout is a file
        let open = std::fs::File::create(dir.path().join("open")).unwrap();
        let open = PathBuf::from(format!("/dev/fd/{}", open.as_raw_fd()));
        let link = dir.path().join("link");
        let link_to_link = dir.path().join("link to link");
        symlink("link", &link_to_link).unwrap();
        for target in [
            sub.as_path(),
            &open,
            Path::new("/dev/null"),
            Path::new("/dev/stdout"),
            Path::new("/dev/fd/1"),
        ] {
            symlink(target, &link).unwrap();
            for path in [target, &link, &link_to_link] {
                for replace in [false, true] {
                    let error = Destination::new(path, replace).unwrap_err();
                    assert_eq!(
                        rbw::error::code(&error),
                        ErrorCode::InvalidInput
                    );
                    let error = error.to_string();
                    assert!(!error.contains("--force"), "{error}");
                    assert_eq!(
                        error.contains("--stdout"),
                        target != sub,
                        "{error}"
                    );
                }
            }
            std::fs::remove_file(&link).unwrap();
        }
        // one that leads nowhere is replaced
        Destination::new(&link_to_link, true).unwrap();
    }

    #[test]
    fn a_failure_leaves_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a");
        for replace in [false, true] {
            Destination::new(&path, replace)
                .unwrap()
                .write(|file| {
                    file.write_all(b"half")?;
                    anyhow::bail!("failed")
                })
                .unwrap_err();
            assert_eq!(names(dir.path()).len(), 0);
        }
    }

    #[test]
    fn only_a_file_in_a_directory_that_exists_is_a_destination() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path();
        std::fs::create_dir(path.join("sub")).unwrap();
        for wrong in [
            path.to_path_buf(),
            path.join("sub"),
            path.join("sub/"),
            path.join("new/"),
            path.join("sub/."),
            path.join("sub/.."),
            path.join("missing/file"),
            PathBuf::from("/"),
            PathBuf::from("-"),
            PathBuf::from(""),
            PathBuf::from("/dev/null"),
        ] {
            let error = Destination::new(&wrong, true).unwrap_err();
            assert_eq!(
                rbw::error::code(&error),
                ErrorCode::InvalidInput,
                "{}",
                wrong.display()
            );
        }
        assert_eq!(names(path), ["sub"]);
    }
}
