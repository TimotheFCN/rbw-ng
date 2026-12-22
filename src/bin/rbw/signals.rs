// What rbw does before a signal such as Ctrl-C ends it: it removes the file
// it hasn't finished (see new_file.rs), and takes back what it hasn't finished
// on the server (see hold). Only a kill that no program can act on, or a power
// cut, leaves either.

use std::path::PathBuf;

use anyhow::Context as _;

// The signals that end a program a person or a system gives up on.
const SIGNALS: [libc::c_int; 4] =
    [libc::SIGINT, libc::SIGTERM, libc::SIGHUP, libc::SIGQUIT];

pub struct State {
    // the path of the file that isn't in place yet
    pub unfinished: Option<PathBuf>,
    // what to say when a signal is held, while they are
    held: Option<&'static str>,
    caught: Option<libc::c_int>,
}

static STATE: std::sync::Mutex<State> = std::sync::Mutex::new(State {
    unfinished: None,
    held: None,
    caught: None,
});

// The signals that handle() leaves to its thread, once it did.
static WAITED_FOR: std::sync::OnceLock<libc::sigset_t> =
    std::sync::OnceLock::new();

// A signal waits while this is locked.
pub fn state() -> std::sync::MutexGuard<'static, State> {
    STATE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

// From now on, a signal doesn't end rbw at once: rbw sees that it came (see
// caught), and ends by it once finish() is called. A second signal ends rbw
// without waiting. `message` tells the person what rbw does once a signal
// came. Returns whether one came already, while another message held them:
// this one is then never shown. Call handle() before.
pub fn hold(message: &'static str) -> bool {
    let mut state = state();
    state.held = Some(message);
    state.caught.is_some()
}

// Whether a signal came while they were held.
pub fn caught() -> bool {
    state().caught.is_some()
}

// Ends rbw by the signal that was held, if one was, and holds no more. For
// when the command's result or error is printed.
pub fn finish() {
    let mut state = state();
    state.held = None;
    if let Some(signal) = state.caught {
        end(&state, signal);
    }
}

// Runs a program for the person, such as an editor, so that the signals reach
// it: a program inherits which ones this thread leaves to the one that waits
// for them, and would never get them. Not while they are held.
pub fn let_through<T>(run: impl FnOnce() -> T) -> T {
    let Some(signals) = WAITED_FOR.get() else {
        return run();
    };
    let mask = |how| {
        // SAFETY: the set is initialized, and is only read.
        unsafe {
            libc::pthread_sigmask(how, signals, std::ptr::null_mut());
        }
    };
    mask(libc::SIG_UNBLOCK);
    let result = run();
    mask(libc::SIG_BLOCK);
    result
}

// From now on, a signal that ends rbw does what this file says first. Call
// it before this process starts threads, which inherit that they leave these
// signals to the one that waits for them here, and after it started others
// (the agent), which would inherit it too.
pub fn handle() -> anyhow::Result<()> {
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
    let _ = WAITED_FOR.set(signals);
    std::thread::Builder::new()
        .name("signals".to_string())
        .spawn(move || loop {
            let mut signal = 0;
            // SAFETY: both point to values that live through the call.
            while unsafe {
                libc::sigwait(&raw const signals, &raw mut signal)
            } != 0
            {}
            let mut state = state();
            match (state.held, state.caught) {
                (Some(message), None) => {
                    state.caught = Some(signal);
                    drop(state);
                    // a thread of its own: writing to a terminal that is
                    // stopped waits, and this one waits for a second signal
                    let _ = std::thread::Builder::new()
                        .spawn(move || crate::text::warn(message));
                }
                // locked until the process ends, so that nothing puts a file
                // in place or makes another
                _ => end(&state, signal),
            }
        })
        .map(|_| ())
}

fn end(state: &State, signal: libc::c_int) -> ! {
    if let Some(path) = &state.unfinished {
        let _ = std::fs::remove_file(path);
    }
    // SAFETY: the set is initialized before it is read, and the signal's
    // action is the default, which ends the process as the signal would
    // have.
    unsafe {
        let mut signals = std::mem::MaybeUninit::uninit();
        libc::sigemptyset(signals.as_mut_ptr());
        libc::sigaddset(signals.as_mut_ptr(), signal);
        libc::pthread_sigmask(
            libc::SIG_UNBLOCK,
            signals.as_ptr(),
            std::ptr::null_mut(),
        );
        libc::raise(signal);
    }
    std::process::exit(128 + signal);
}
