// Names the programs on the other end of an ssh agent connection, for the
// prompt that approves a signature, and identifies the ones an approval
// covers.
//
// A program can give itself any name, so the names are a hint for the
// person approving, not proof of who is asking. They are cleaned up before
// they are shown: control, non-space whitespace, and invisible formatting
// characters are replaced, and names are cut to a bounded length.

// Process names are at most 15 bytes on Linux and 32 on macOS. Anything
// longer did not come from the kernel.
const MAX_NAME_CHARS: usize = 64;

// The most steps back from the asking program that an approval covers.
const MAX_CHAIN_LEN: usize = 16;

// The most programs the prompt shows, and so the most an approval covers.
const MAX_COVERED_STEPS: usize = 12;

pub fn peer_pid(socket: &tokio::net::UnixStream) -> Option<libc::pid_t> {
    socket.peer_cred().ok().and_then(|cred| cred.pid())
}

// The program on the other end of a connection, as it was when the agent
// accepted the connection: its pid, and when the process behind that pid
// started. A request can come long after the connection was made, by when
// the program may have exited (or handed the connection to another one) and
// its pid may belong to another process. The start time tells them apart, so
// that a request is never put down to programs that did not make it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Peer {
    pid: libc::pid_t,
    // None when the agent can't tell, such as when the program had already
    // exited
    started: Option<u64>,
}

impl Peer {
    pub fn pid(&self) -> libc::pid_t {
        self.pid
    }
}

#[cfg(test)]
impl Peer {
    pub fn new(pid: libc::pid_t, started: Option<u64>) -> Self {
        Self { pid, started }
    }
}

// Who connected, taken when the connection is accepted. This only reads
// when the process started; the programs above it are read when a
// signature needs them.
pub fn peer(socket: &tokio::net::UnixStream) -> Option<Peer> {
    let pid = peer_pid(socket)?;
    Some(Peer {
        pid,
        started: connected_started(socket, pid),
    })
}

// When the process that connected started. The pid the kernel gives is the
// one it had when it connected, which by now may be another process's.
// Linux 6.5 and later also give a pidfd for the process that connected:
// while that process is still there its pid can't be reused, so a start
// time read before checking that it is still there is its own. Without a
// pidfd, the start time is what the pid has now, which leaves the short time
// between the connection and its acceptance.
#[cfg(target_os = "linux")]
fn connected_started(
    socket: &tokio::net::UnixStream,
    pid: libc::pid_t,
) -> Option<u64> {
    match peer_pidfd(socket) {
        Ok(pidfd) => {
            let started = process_started(pid)?;
            is_running(&pidfd).then_some(started)
        }
        Err(e) if kernel_lacks_peer_pidfd(&e) => process_started(pid),
        // the program that connected has exited
        Err(_) => None,
    }
}

// Whether the kernel has no SO_PEERPIDFD to ask for (before Linux 6.5),
// which it says with ENOPROTOOPT like for any option it doesn't know. Any
// other error comes from a kernel that has it and has no pidfd to give for
// this connection, because the program that connected was reaped: EINVAL
// from 6.5 on (later kernels give a pidfd of the exited process instead).
// Taking that for a kernel without the option would read the start time of
// whatever process has the pid now, in the very case the pidfd is for.
#[cfg(target_os = "linux")]
fn kernel_lacks_peer_pidfd(error: &std::io::Error) -> bool {
    error.raw_os_error() == Some(libc::ENOPROTOOPT)
}

#[cfg(target_os = "macos")]
fn connected_started(
    _socket: &tokio::net::UnixStream,
    pid: libc::pid_t,
) -> Option<u64> {
    process_started(pid)
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn connected_started(
    _socket: &tokio::net::UnixStream,
    _pid: libc::pid_t,
) -> Option<u64> {
    None
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn process_started(pid: libc::pid_t) -> Option<u64> {
    process_info(pid, current_uid()).map(|info| info.started)
}

// SO_PEERPIDFD from the kernel's asm-generic/socket.h, which libc doesn't
// export. SPARC numbers its socket options differently.
#[cfg(all(
    target_os = "linux",
    not(any(target_arch = "sparc", target_arch = "sparc64"))
))]
const SO_PEERPIDFD: libc::c_int = 77;
#[cfg(all(
    target_os = "linux",
    any(target_arch = "sparc", target_arch = "sparc64")
))]
const SO_PEERPIDFD: libc::c_int = 0x56;

// A pidfd for the process that connected the socket (Linux 6.5 and later).
#[cfg(target_os = "linux")]
fn peer_pidfd(
    socket: &tokio::net::UnixStream,
) -> std::io::Result<std::os::fd::OwnedFd> {
    use std::os::fd::{AsRawFd as _, FromRawFd as _};

    let mut fd: libc::c_int = -1;
    let mut len =
        libc::socklen_t::try_from(std::mem::size_of::<libc::c_int>())
            .map_err(std::io::Error::other)?;
    // SAFETY: fd is one c_int, as len says.
    let read = unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            SO_PEERPIDFD,
            (&raw mut fd).cast(),
            &raw mut len,
        )
    };
    if read != 0 {
        return Err(std::io::Error::last_os_error());
    }
    if fd < 0 {
        return Err(std::io::Error::from_raw_os_error(libc::ESRCH));
    }
    // SAFETY: the kernel gave this descriptor to the agent, which owns it
    // from now on.
    Ok(unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) })
}

// Whether the process a pidfd is for is still there, so that its pid is
// still its own (a process that exited but wasn't waited for still holds
// it).
#[cfg(target_os = "linux")]
fn is_running(pidfd: &std::os::fd::OwnedFd) -> bool {
    use std::os::fd::AsRawFd as _;

    // SAFETY: signal 0 checks that the process is there and sends nothing;
    // the info pointer may be null.
    let sent = unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            pidfd.as_raw_fd(),
            0,
            std::ptr::null::<libc::siginfo_t>(),
            0,
        )
    };
    // EPERM: there, but another user's
    sent == 0
        || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

// The terminal of the program that connected, to show it a device
// approval's fingerprint. Everything is read through one open /proc/<pid>
// directory, which stays with the process it was opened for: a pid that
// went to another program before the open shows another start time, and
// one that goes after it fails every read. So the terminal is never another
// program's.
#[cfg(target_os = "linux")]
pub fn terminal(peer: Peer) -> Option<std::fs::File> {
    use std::io::Read as _;
    use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};

    let started = peer.started?;
    let dir = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY)
        .open(format!("/proc/{}", peer.pid))
        .ok()?;
    let mut stat = String::new();
    open_at(&dir, c"stat", libc::O_RDONLY)?
        .read_to_string(&mut stat)
        .ok()?;
    let stat = parse_proc_stat(&stat)?;
    if stat.started != started {
        return None;
    }
    let device = libc::dev_t::from(stat.tty?);
    let major = libc::major(device);
    let minor = libc::minor(device);
    // through the process's own root, which a container changes
    let path = match (major, minor) {
        (136..=143, _) => {
            format!("root/dev/pts/{}", (major - 136) * 256 + minor)
        }
        (4, 1..=63) => format!("root/dev/tty{minor}"),
        _ => return None,
    };
    let tty = open_at(
        &dir,
        &std::ffi::CString::new(path).ok()?,
        libc::O_WRONLY | libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_NOFOLLOW,
    )?;
    let metadata = tty.metadata().ok()?;
    (metadata.rdev() == device
        && metadata.uid() == current_uid()
        && rustix::termios::isatty(&tty))
    .then_some(tty)
}

#[cfg(target_os = "linux")]
fn open_at(
    dir: &std::fs::File,
    path: &std::ffi::CStr,
    flags: libc::c_int,
) -> Option<std::fs::File> {
    use std::os::fd::{AsRawFd as _, FromRawFd as _};

    // SAFETY: path is NUL terminated, and dir is open for the call.
    let fd = unsafe {
        libc::openat(dir.as_raw_fd(), path.as_ptr(), flags | libc::O_CLOEXEC)
    };
    // SAFETY: the kernel gave this descriptor to the agent, which owns it
    // from now on.
    (fd >= 0).then(|| unsafe { std::fs::File::from_raw_fd(fd) })
}

// Lightweight description of the connecting process alone, without walking
// its parents or reading process arguments.
pub fn describe_pid(pid: Option<libc::pid_t>) -> String {
    let Some(pid) = pid else {
        return "an unknown program".to_string();
    };
    process_name(pid).map_or_else(
        || format!("pid {pid}"),
        |name| format!("{} ({pid})", printable(&name, MAX_NAME_CHARS)),
    )
}

// A program in a chain, as the prompt names it.
pub struct Step {
    // What the program was run as (argv[0] or script name), falling back to
    // the kernel's process name.
    pub name: String,
    // The kernel's own name for the process (comm / pbi_name).
    pub kernel_name: String,
    pub pid: libc::pid_t,
    // Session id of the process, when known.
    sid: Option<libc::pid_t>,
    // Whether it is a shell that reads commands from a person, rather than
    // one that runs a command or a script (`sh -c ...`, `bash script.sh`).
    interactive_shell: bool,
    // What an approval would cover this program by, when the kernel answers
    // and the process belongs to the agent's own user.
    id: Option<Id>,
}

impl Step {
    fn is_session_leader(&self) -> bool {
        self.sid == Some(self.pid)
    }

    // A shell that a person types into, which is where a session starts.
    fn is_interactive_shell(&self) -> bool {
        self.interactive_shell
    }

    // Formats the program for a prompt line, showing the kernel name when it
    // differs from what the program was run as.
    pub fn prompt_label(&self, max_chars: usize) -> String {
        let name = printable(&self.name, max_chars);
        let kernel = printable(&self.kernel_name, max_chars);
        if name == kernel || kernel.is_empty() {
            format!("{name} (pid {})", self.pid)
        } else {
            format!("{name} ({kernel}, pid {})", self.pid)
        }
    }

    fn log_label(&self) -> String {
        if self.name == self.kernel_name || self.kernel_name.is_empty() {
            format!("{} ({})", self.name, self.pid)
        } else {
            format!("{} [{}] ({})", self.name, self.kernel_name, self.pid)
        }
    }
}

// The programs behind a sign request: the ones a prompt lists, from the one
// that asked up, how many of them an approval covers, and where the request
// came from when the kernel lets the agent name a program above them, such
// as the terminal that started the session.
//
// A prompt lists the programs an approval covers. When it covers none, as
// for a program of another user (sudo ssh) or one that goes by a shell's
// name, the prompt still names the program that asked, and never only the
// one at the top, which is a terminal or the init system whatever asked.
pub struct Chain {
    shown: Vec<Step>,
    // how many of `shown` an approval covers, from the first
    covered: usize,
    started_from: Option<String>,
}

impl Chain {
    // The programs a prompt lists.
    pub fn shown(&self) -> &[Step] {
        &self.shown
    }

    // Those of them that an approval covers.
    pub fn covered(&self) -> &[Step] {
        &self.shown[..self.covered]
    }

    pub fn started_from(&self) -> Option<&str> {
        self.started_from.as_deref()
    }

    // The kernel's name for the program that connected, when an approval
    // can cover it.
    pub fn asking_kernel_name(&self) -> Option<&str> {
        self.covered().first().map(|step| step.kernel_name.as_str())
    }

    // What an approval for this request covers.
    pub fn ids(&self) -> Vec<Id> {
        self.covered().iter().filter_map(|step| step.id).collect()
    }

    // For the log: the same chain on one line.
    pub fn one_line(&self) -> String {
        let mut out = self
            .shown
            .iter()
            .map(Step::log_label)
            .collect::<Vec<_>>()
            .join(" <- ");
        if let Some(started_from) = &self.started_from {
            if !out.is_empty() {
                out.push_str(", inside ");
            }
            out.push_str(started_from);
        }
        if out.is_empty() {
            out.push_str("an unknown program");
        }
        out
    }
}

#[cfg(test)]
impl Chain {
    // A program that asked and that no approval covers, inside another.
    pub fn uncovered(name: &str, inside: &str) -> Self {
        let mut chain = Self::of(&[name]);
        chain.covered = 0;
        chain.started_from = Some(inside.to_string());
        chain
    }

    // Programs of the agent's own user, from the one that asked up, each
    // covered by an approval.
    pub fn of(names: &[&str]) -> Self {
        let covered = names
            .iter()
            .zip(10..)
            .map(|(name, pid)| Step {
                name: (*name).to_string(),
                kernel_name: (*name).to_string(),
                pid,
                sid: None,
                interactive_shell: false,
                id: Some(Id::new(pid, 1)),
            })
            .collect::<Vec<_>>();
        Self {
            covered: covered.len(),
            shown: covered,
            started_from: None,
        }
    }
}

// Identifies a running process beyond the kernel reusing its pid, by the
// pid together with when the process started.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Id {
    pid: libc::pid_t,
    started: u64,
}

#[cfg(test)]
impl Id {
    pub fn new(pid: libc::pid_t, started: u64) -> Self {
        Self { pid, started }
    }
}

// The chain a prompt shows, for the processes behind a request. It is empty,
// and so names "an unknown program" and covers nothing, when the process
// behind the peer's pid is no longer the one that connected.
pub fn describe_chain(peer: Option<Peer>) -> Chain {
    let Some(peer) = peer else {
        return chain_from(Vec::new());
    };
    let Some(started) = peer.started else {
        log::warn!(
            "the program that connected (pid {}) had exited by the time the \
             connection was accepted",
            peer.pid
        );
        return chain_from(Vec::new());
    };
    let steps = walk(peer.pid, started);
    if steps.is_empty() {
        log::warn!(
            "the program that connected (pid {}) has exited, or its pid now \
             belongs to another program",
            peer.pid
        );
    }
    chain_from(steps)
}

// The chain of the programs behind a request, from the one that asked up.
fn chain_from(mut steps: Vec<Step>) -> Chain {
    // what the agent can identify (owned by the same user, with a start
    // time) is what an approval can cover
    let identifiable =
        steps.iter().take_while(|step| step.id.is_some()).count();
    // the prompt can only show so much, and what it can't show is not
    // covered either: what the person approves is what they see
    let covered = covered_len(&steps, identifiable).min(MAX_COVERED_STEPS);
    // the program that asked is shown even when no approval covers it
    let shown = covered.max(1).min(steps.len());
    // the programs above them started the line: name the one at the top,
    // which is the program the person started
    let started_from = steps
        .get(shown..)
        .and_then(<[Step]>::last)
        .map(|step| step.name.clone());
    steps.truncate(shown);
    Chain {
        shown: steps,
        covered,
        started_from,
    }
}

// Where an approval stops: how many of the first `identifiable` programs it
// covers. A session's shell outlives every command run in it, and whatever
// started it -- a terminal, a multiplexer, a desktop -- keeps more than one
// session, so an approval covers the programs that ran under that shell and
// stops at it. That shell is the nearest interactive one: a shell started
// with neither `-c` nor a script, so not one that a program runs a command
// through (`bash -c` under an agent), and not one further up that started a
// whole desktop (`sway` run from the login shell of a text console), whose
// approval would cover every terminal on it. A program that keeps several
// sessions (a multiplexer, a display server or a compositor) stops the
// search too.
//
// Matching uses the kernel's process name rather than argv[0] so a renamed
// process (or `tmux: server` / `SCREEN`) is still recognised. When no
// interactive shell is found, fail closed: cover at most the asking program
// and its immediate parent, never the top identifiable program (unless it is
// the only one or a multiplexer sits above it) and never a session leader.
fn covered_len(steps: &[Step], identifiable: usize) -> usize {
    let identifiable = identifiable.min(steps.len());
    let scope = &steps[..identifiable];
    if scope.is_empty() {
        return 0;
    }
    let hosting = scope
        .iter()
        .position(|step| is_multiplexer(&step.kernel_name));
    let search_end = hosting.unwrap_or(scope.len());
    if let Some(shell) = scope[..search_end]
        .iter()
        .position(Step::is_interactive_shell)
    {
        return shell;
    }
    let max_without_shell = if hosting.is_some() {
        search_end.min(2)
    } else {
        search_end.saturating_sub(1).max(search_end.min(1)).min(2)
    };
    if max_without_shell == 2 && scope[1].is_session_leader() {
        1
    } else {
        max_without_shell
    }
}

// The shells a session runs in, matched against the kernel's process name.
fn is_shell(name: &str) -> bool {
    matches!(
        name.trim_start_matches('-'),
        "ash"
            | "bash"
            | "csh"
            | "dash"
            | "elvish"
            | "fish"
            | "ksh"
            | "ksh93"
            | "mksh"
            | "nu"
            | "oksh"
            | "pdksh"
            | "pwsh"
            | "sh"
            | "tcsh"
            | "xonsh"
            | "yash"
            | "zsh"
    )
}

// The programs that keep several sessions at once, matched against the
// kernel's process name (which Linux cuts to 15 bytes): terminal
// multiplexers, and what a desktop started from a text console runs in, so
// that an approval for one terminal never covers the desktop around it.
fn is_multiplexer(name: &str) -> bool {
    let lower = name.trim_start_matches('-').to_ascii_lowercase();
    lower == "tmux"
        || lower.starts_with("tmux:")
        || lower.starts_with("startplasma")
        || matches!(
            lower.as_str(),
            "abduco"
                | "dtach"
                | "dvtm"
                | "screen"
                | "zellij"
                // display servers and session starters
                | "dbus-run-sessio"
                | "dbus-run-session"
                | "gnome-session"
                | "gnome-session-b"
                | "startx"
                | "x"
                | "xinit"
                | "xorg"
                | "xwayland"
                // compositors and window managers
                | "awesome"
                | "bspwm"
                | "cage"
                | "dwl"
                | "dwm"
                | "fluxbox"
                | "gnome-shell"
                | "herbstluftwm"
                | "hyprland"
                | "i3"
                | "icewm"
                | "kwin_wayland"
                | "kwin_x11"
                | "labwc"
                | "mutter"
                | "niri"
                | "openbox"
                | "qtile"
                | "river"
                | "sway"
                | "wayfire"
                | "weston"
                | "xfwm4"
        )
}

// Whether a process is a shell that a person types into: a shell by the
// kernel's name for it, or a shell that is itself a script (xonsh) run by an
// interpreter, started with neither a command nor a script.
#[cfg(any(target_os = "macos", target_os = "linux", test))]
fn is_interactive_shell(kernel_name: &str, args: &[String]) -> bool {
    shell_args(kernel_name, args)
        .is_some_and(|(shell, args)| !runs_command(&shell, args))
}

// The shell a process is, and its own arguments, from argv[0] on. A shell
// that is a script, such as xonsh, is run as its interpreter, then the
// options of its #! line, then the script, followed by the shell's own
// arguments. The kernel names it after the script when the #! line names the
// interpreter (`#!/usr/bin/python3`), and after the interpreter when it goes
// through env (`#!/usr/bin/env python3`).
#[cfg(any(target_os = "macos", target_os = "linux", test))]
fn shell_args<'a>(
    kernel_name: &str,
    args: &'a [String],
) -> Option<(String, &'a [String])> {
    let kernel = kernel_name.trim_start_matches('-');
    let is_named = |arg: &String, name: &str| {
        file_name(arg)
            .is_some_and(|file| file.trim_start_matches('-') == name)
    };
    if is_shell(kernel) {
        let run_by_interpreter = args.first().is_some_and(|first| {
            !is_named(first, kernel)
                && file_name(first).is_some_and(|name| is_interpreter(&name))
        });
        if run_by_interpreter {
            if let Some(at) = script_position(args) {
                if is_named(&args[at], kernel) {
                    return Some((kernel.to_string(), &args[at..]));
                }
            }
        }
        return Some((kernel.to_string(), args));
    }
    if is_interpreter(kernel) {
        let at = script_position(args)?;
        let script = file_name(&args[at])?;
        if is_shell(&script) {
            return Some((script, &args[at..]));
        }
    }
    None
}

// Where the script is in an interpreter's arguments: the first one after
// the interpreter that isn't an option.
#[cfg(any(target_os = "macos", target_os = "linux", test))]
fn script_position(args: &[String]) -> Option<usize> {
    args.iter()
        .skip(1)
        .position(|arg| !arg.starts_with('-'))
        .map(|at| at + 1)
}

// Whether a shell was started to run a command or a script rather than to
// read commands from a person: `sh -c ...`, `bash -lc ...`, `bash
// script.sh`, `fish --command ...`. Only says so when its arguments show it.
// An option it doesn't know may take the next argument, which would then
// look like a script, so it says no then, and the shell is taken as the
// session's own, which makes an approval cover less, not more. So does an
// option that runs a command and then reads more from a person (`nu -e`,
// `pwsh -NoExit -Command`).
#[cfg(any(target_os = "macos", target_os = "linux", test))]
fn runs_command(shell: &str, args: &[String]) -> bool {
    let shell = shell.trim_start_matches('-');
    let mut rest = args.iter().skip(1);
    // these take whole words after a single '-', so the letters of an
    // option say nothing: only the options that run code are known
    if matches!(shell, "elvish" | "pwsh") {
        // pwsh reads its parameters case-blind, with one or two dashes, and
        // takes any unique start of a name: -NoExit, -noe
        let words: Vec<String> = rest
            .map(|arg| arg.trim_start_matches('-').to_ascii_lowercase())
            .collect();
        if shell == "pwsh" && words.iter().any(|word| word.starts_with("noe"))
        {
            return false;
        }
        // the first argument that isn't an option is a script
        if args.get(1).is_some_and(|arg| !arg.starts_with('-')) {
            return true;
        }
        return args.iter().skip(1).zip(&words).any(|(arg, word)| {
            arg.starts_with('-')
                && !arg.starts_with("--")
                && matches!(
                    word.as_str(),
                    "c" | "command"
                        | "commandwithargs"
                        | "cwa"
                        | "e"
                        | "ec"
                        | "encodedcommand"
                        | "f"
                        | "file"
                )
        });
    }
    // the short options known to take no value, and those that take the
    // next argument as their value; 'c' and 's' are handled on their own
    let (flags, takes_value): (&[char], &[char]) = match shell {
        "fish" => (
            &['h', 'i', 'l', 'n', 'N', 'P', 'v'],
            &['C', 'd', 'D', 'f', 'o', 'p'],
        ),
        "nu" => (&['h', 'i', 'l', 'n', 'v'], &['I', 'm', 't']),
        _ => (
            &[
                'a', 'b', 'e', 'f', 'h', 'i', 'k', 'l', 'm', 'n', 'p', 'r',
                't', 'u', 'v', 'x', 'B', 'C', 'E', 'H', 'P', 'T',
            ],
            &['o', 'O'],
        ),
    };
    while let Some(arg) = rest.next() {
        if arg == "--" || arg == "-" {
            // the end of the options: what follows is a script
            return rest.next().is_some();
        }
        if let Some(long) = arg.strip_prefix("--") {
            let (name, has_value) = long
                .split_once('=')
                .map_or((long, false), |(name, _)| (name, true));
            // nu runs these and then reads commands from a person
            if shell == "nu" && name == "execute" {
                return false;
            }
            if matches!(name, "command" | "commands") {
                return true;
            }
            if has_value
                || matches!(
                    name,
                    "debugger"
                        | "interactive"
                        | "login"
                        | "no-config"
                        | "no-execute"
                        | "no-rc"
                        | "noediting"
                        | "noprofile"
                        | "norc"
                        | "posix"
                        | "private"
                        | "restricted"
                        | "verbose"
                )
            {
                continue;
            }
            return false;
        }
        let letters = arg.strip_prefix('-').or_else(|| arg.strip_prefix('+'));
        if let Some(letters) = letters {
            if shell == "nu" && letters == "e" {
                return false;
            }
            // an option this doesn't know may take a value, which would
            // then look like a script
            let known = letters.chars().all(|c| {
                c == 'c'
                    || c == 's'
                    || flags.contains(&c)
                    || takes_value.contains(&c)
            });
            if letters.is_empty() || !known {
                return false;
            }
            // and so may a value that isn't the last letter: what follows
            // it is its value, not more options
            if letters.char_indices().any(|(at, c)| {
                takes_value.contains(&c) && at + 1 < letters.len()
            }) {
                return false;
            }
            if arg.starts_with('-') && letters.contains('c') {
                return true;
            }
            // commands come from standard input, and what follows are
            // their parameters
            if letters.contains('s') {
                return false;
            }
            if letters.ends_with(takes_value) {
                rest.next();
            }
            continue;
        }
        // the first argument that isn't an option is a script
        return true;
    }
    false
}

struct StepData {
    name: String,
    kernel_name: String,
    parent: Option<libc::pid_t>,
    sid: Option<libc::pid_t>,
    interactive_shell: bool,
    started: Option<u64>,
    id: Option<Id>,
}

// Walks up from the process that connected, which must still be the one
// that started at `started`, while it can still name each parent. Only
// processes of the agent's own user carry an Id; another user's process
// (such as the root-owned `login` a macOS terminal keeps between itself and
// the shell) is display-only. Stops if a parent started later than its
// child, which means the parent pid was reused. Returns nothing when the
// first process isn't the one that connected.
fn walk(pid: libc::pid_t, started: u64) -> Vec<Step> {
    #[cfg(target_os = "macos")]
    let mut procargs_buf = Vec::new();
    let own_uid = current_uid();
    walk_with(pid, started, |current_pid| {
        #[cfg(target_os = "macos")]
        {
            step_info(current_pid, own_uid, &mut procargs_buf)
        }
        #[cfg(not(target_os = "macos"))]
        {
            step_info(current_pid, own_uid)
        }
    })
}

fn walk_with(
    pid: libc::pid_t,
    started: u64,
    mut lookup: impl FnMut(libc::pid_t) -> Option<StepData>,
) -> Vec<Step> {
    let mut steps = Vec::new();
    let mut next = Some(pid);
    let mut earliest_started: Option<u64> = None;
    while let Some(pid) = next {
        // a line of parents this long did not come from one person's session
        if steps.len() == MAX_CHAIN_LEN
            || steps.iter().any(|step: &Step| step.pid == pid)
        {
            break;
        }
        let Some(data) = lookup(pid) else {
            break;
        };
        // the pid of the program that connected now belongs to another
        if steps.is_empty() && data.started != Some(started) {
            break;
        }
        if let (Some(child_started), Some(parent_started)) =
            (earliest_started, data.started)
        {
            if parent_started > child_started {
                // parent pid was reused after the child started
                break;
            }
        }
        if let Some(started) = data.started {
            earliest_started = Some(
                earliest_started
                    .map_or(started, |earliest| earliest.min(started)),
            );
        }
        next = data.parent;
        steps.push(Step {
            name: printable(&data.name, MAX_NAME_CHARS),
            kernel_name: printable(&data.kernel_name, MAX_NAME_CHARS),
            pid,
            sid: data.sid,
            interactive_shell: data.interactive_shell,
            id: data.id,
        });
    }
    steps
}

fn current_uid() -> u32 {
    rustix::process::geteuid().as_raw()
}

// The name of a running process, as the kernel has it.
pub fn process_name(pid: libc::pid_t) -> Option<String> {
    process_info(pid, current_uid()).map(|info| info.name)
}

struct Info {
    id: Option<Id>,
    started: u64,
    name: String,
    parent: Option<libc::pid_t>,
    sid: Option<libc::pid_t>,
}

// Text from outside rbw (a process or entry name) made safe to show in a
// prompt: control characters, non-space whitespace (including U+2028/U+2029),
// and invisible formatting characters become '?', runs of spaces become one
// (a dialog that wraps a long run could start what looks like a line of its
// own), and text over max_chars characters is cut and ends with "...".
pub fn printable(text: &str, max_chars: usize) -> String {
    let mut out = String::new();
    let mut kept = 0;
    let mut after_space = false;
    for c in text.chars() {
        let c = if c.is_control()
            || (c.is_whitespace() && c != ' ')
            || is_invisible(c)
        {
            '?'
        } else {
            c
        };
        if c == ' ' && after_space {
            continue;
        }
        if kept == max_chars {
            out.push_str("...");
            break;
        }
        out.push(c);
        kept += 1;
        after_space = c == ' ';
    }
    out
}

// Zero-width, format, tag, and bidirectional characters that can reorder,
// hide, or forge prompt lines.
fn is_invisible(c: char) -> bool {
    matches!(
        c,
        '\u{00ad}'
            | '\u{034f}'
            | '\u{061c}'
            | '\u{115f}'..='\u{1160}'
            | '\u{17b4}'..='\u{17b5}'
            | '\u{180b}'..='\u{180e}'
            | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}'
            | '\u{2800}'
            | '\u{3164}'
            | '\u{fe00}'..='\u{fe0f}'
            | '\u{feff}'
            | '\u{ffa0}'
            | '\u{fff0}'..='\u{ffff}'
            | '\u{e0000}'..='\u{e007f}'
            | '\u{e0100}'..='\u{e01ef}'
    )
}

#[cfg(target_os = "macos")]
fn session_id(pid: libc::pid_t) -> Option<libc::pid_t> {
    // SAFETY: getsid only reads the session id for pid.
    let sid = unsafe { libc::getsid(pid) };
    (sid > 0).then_some(sid)
}

// Returns the process's identity and name, and its parent pid.
#[cfg(target_os = "macos")]
fn process_info(pid: libc::pid_t, own_uid: u32) -> Option<Info> {
    let mut info = std::mem::MaybeUninit::<libc::proc_bsdinfo>::zeroed();
    let size =
        libc::c_int::try_from(std::mem::size_of::<libc::proc_bsdinfo>())
            .ok()?;
    // SAFETY: the buffer is exactly one proc_bsdinfo, as its size says.
    let written = unsafe {
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDTBSDINFO,
            0,
            info.as_mut_ptr().cast(),
            size,
        )
    };
    if written != size {
        return None;
    }
    // SAFETY: proc_pidinfo filled the whole struct.
    let info = unsafe { info.assume_init() };

    let name = c_chars_to_string(&info.pbi_name)
        .filter(|name| !name.is_empty())
        .or_else(|| c_chars_to_string(&info.pbi_comm))?;
    let parent = libc::pid_t::try_from(info.pbi_ppid)
        .ok()
        .filter(|&ppid| ppid > 1);
    let started = info
        .pbi_start_tvsec
        .saturating_mul(1_000_000)
        .saturating_add(info.pbi_start_tvusec);
    let same_user = info.pbi_uid == own_uid && info.pbi_ruid == own_uid;
    let id = same_user.then_some(Id { pid, started });
    let sid = session_id(pid);
    Some(Info {
        id,
        started,
        name,
        parent,
        sid,
    })
}

#[cfg(target_os = "macos")]
fn c_chars_to_string(chars: &[libc::c_char]) -> Option<String> {
    let bytes: Vec<u8> = chars
        .iter()
        .take_while(|&&c| c != 0)
        .map(|&c| c.to_ne_bytes()[0])
        .collect();
    String::from_utf8(bytes).ok()
}

// What the program was run as, which is what a person recognises, and the
// script when it was run through an interpreter: a CLI that is JavaScript
// and one that is Python are both named after their interpreter otherwise.
#[cfg(any(target_os = "macos", target_os = "linux", test))]
fn program_name_from_args(args: &[String]) -> Option<String> {
    let mut args = args.iter();
    // a first entry that reads as an environment assignment means the
    // arguments came back one place off, and the kernel's own name for the
    // program is better than a name taken from the environment
    let first = args.next().filter(|arg| !arg.contains('='))?;
    let name = file_name(first)?;
    if !is_interpreter(&name) {
        return Some(name);
    }
    // the script the interpreter was run with, when its first argument is
    // one: after `-c` or `-e` comes code, not a name
    args.next()
        .filter(|arg| !arg.starts_with('-'))
        .and_then(|arg| file_name(arg))
        .or(Some(name))
}

// Programs that run a script named on the command line.
#[cfg(any(target_os = "macos", target_os = "linux", test))]
fn is_interpreter(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.starts_with("python")
        || matches!(
            lower.as_str(),
            "bun"
                | "deno"
                | "java"
                | "node"
                | "osascript"
                | "perl"
                | "php"
                | "ruby"
        )
}

#[cfg(any(target_os = "macos", target_os = "linux", test))]
fn file_name(arg: &str) -> Option<String> {
    let name = std::path::Path::new(arg).file_name()?;
    let name = name.to_string_lossy();
    let name = name.trim();
    (!name.is_empty()).then(|| name.to_string())
}

// The arguments a process was started with. The kernel answers only for a
// process of the agent's own user, which is every program an approval
// covers. Reuses `buf` across parents to avoid allocating arg_max (~1 MiB)
// per step in the chain.
#[cfg(target_os = "macos")]
fn arguments(pid: libc::pid_t, buf: &mut Vec<u8>) -> Vec<String> {
    const KERN_PROCARGS2: libc::c_int = 49;

    let Some(arg_max) = arg_max() else {
        return Vec::new();
    };
    if buf.len() < arg_max {
        buf.resize(arg_max, 0);
    }
    let mut size = arg_max;
    let mut mib = [libc::CTL_KERN, KERN_PROCARGS2, pid];
    // SAFETY: mib holds three names, and buf has at least arg_max bytes, the
    // largest set of arguments and environment the kernel keeps for a
    // process.
    let written = unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            3,
            buf.as_mut_ptr().cast(),
            &raw mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    if written != 0 {
        return Vec::new();
    }
    parse_procargs(&buf[..size.min(buf.len())])
}

#[cfg(target_os = "macos")]
fn arg_max() -> Option<usize> {
    const KERN_ARGMAX: libc::c_int = 8;

    static ARG_MAX: std::sync::OnceLock<Option<usize>> =
        std::sync::OnceLock::new();
    *ARG_MAX.get_or_init(|| {
        let mut arg_max: libc::c_int = 0;
        let mut size = std::mem::size_of::<libc::c_int>();
        let mut mib = [libc::CTL_KERN, KERN_ARGMAX];
        // SAFETY: mib holds two names, and arg_max is one c_int, as size
        // says.
        let read = unsafe {
            libc::sysctl(
                mib.as_mut_ptr(),
                2,
                (&raw mut arg_max).cast(),
                &raw mut size,
                std::ptr::null_mut(),
                0,
            )
        };
        if read != 0 {
            return None;
        }
        usize::try_from(arg_max).ok()
    })
}

// The arguments out of what KERN_PROCARGS2 returns: a count, the path the
// program was executed from, then that many arguments, each ending in a NUL.
// What follows is the environment, which this leaves alone. That is why the
// count is taken as it is: an empty argument is an argument, and skipping it
// would read an environment entry as the last one.
#[cfg(any(target_os = "macos", test))]
fn parse_procargs(buf: &[u8]) -> Vec<String> {
    let Some((count, rest)) = buf.split_at_checked(4) else {
        return Vec::new();
    };
    let count = i32::from_ne_bytes(count.try_into().unwrap_or_default());
    let Ok(count) = usize::try_from(count) else {
        return Vec::new();
    };
    // the path first, then the padding that takes it to a multiple of eight
    // bytes. Only that much: an empty argument is one more NUL, and skipping
    // every NUL would lose it and read the environment as an argument.
    let Some(exec_path) = rest.iter().position(|&byte| byte == 0) else {
        return Vec::new();
    };
    let padding = (8 - (exec_path + 1) % 8) % 8;
    rest.get(exec_path + 1 + padding..)
        .unwrap_or_default()
        .split(|&byte| byte == 0)
        .take(count)
        .map(|arg| String::from_utf8_lossy(arg).into_owned())
        .collect()
}

// The process's name and its parent pid, for a process of any user.
#[cfg(target_os = "macos")]
fn short_info(pid: libc::pid_t) -> Option<(String, Option<libc::pid_t>)> {
    let mut info = std::mem::MaybeUninit::<libc::proc_bsdshortinfo>::zeroed();
    let size =
        libc::c_int::try_from(std::mem::size_of::<libc::proc_bsdshortinfo>())
            .ok()?;
    // SAFETY: the buffer is exactly one proc_bsdshortinfo, which is the size
    // proc_pidinfo checks before it fills the struct.
    let written = unsafe {
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDT_SHORTBSDINFO,
            0,
            info.as_mut_ptr().cast(),
            size,
        )
    };
    if written != size {
        return None;
    }
    // SAFETY: proc_pidinfo filled the whole struct.
    let info = unsafe { info.assume_init() };

    let name =
        c_chars_to_string(&info.pbsi_comm).filter(|name| !name.is_empty())?;
    let parent = libc::pid_t::try_from(info.pbsi_ppid)
        .ok()
        .filter(|&ppid| ppid > 1);
    Some((name, parent))
}

// Returns the process's identity and name, and its parent pid.
#[cfg(target_os = "linux")]
fn process_info(pid: libc::pid_t, own_uid: u32) -> Option<Info> {
    use std::io::Read as _;
    use std::os::unix::fs::MetadataExt as _;

    // everything comes from one open file, so metadata and contents describe
    // the same process even if the pid is reused meanwhile
    let mut file = std::fs::File::open(format!("/proc/{pid}/stat")).ok()?;
    let same_user = file.metadata().is_ok_and(|meta| meta.uid() == own_uid);
    let mut stat = Vec::new();
    file.read_to_end(&mut stat).ok()?;
    let parsed = parse_proc_stat(&String::from_utf8_lossy(&stat))?;
    let id = same_user.then_some(Id {
        pid,
        started: parsed.started,
    });
    Some(Info {
        id,
        started: parsed.started,
        name: parsed.name,
        parent: parsed.parent,
        sid: parsed.sid,
    })
}

#[cfg(any(target_os = "linux", test))]
#[derive(Debug, PartialEq, Eq)]
struct ProcStat {
    name: String,
    parent: Option<libc::pid_t>,
    sid: Option<libc::pid_t>,
    // the controlling terminal, as the kernel encodes its device number
    tty: Option<u32>,
    started: u64,
}

// Parses /proc/<pid>/stat:
// "<pid> (<comm>) <state> <ppid> <pgrp> <session> <tty_nr> ... <starttime>
// ...".
// The name can itself hold spaces and parentheses, so it ends at the last ')'.
#[cfg(any(target_os = "linux", test))]
fn parse_proc_stat(stat: &str) -> Option<ProcStat> {
    let open = stat.find('(')?;
    let close = stat.rfind(')')?;
    let name = stat.get(open + 1..close)?.to_string();
    let mut fields = stat.get(close + 1..)?.split_ascii_whitespace();
    let _state = fields.next()?;
    // pid 1 (init) and pid 0 (the kernel) start everything, and naming them
    // would tell nothing
    let parent = fields
        .next()?
        .parse::<libc::pid_t>()
        .ok()
        .filter(|&ppid| ppid > 1);
    let _pgrp = fields.next()?;
    let sid = fields
        .next()?
        .parse::<libc::pid_t>()
        .ok()
        .filter(|&sid| sid > 0);
    let tty = fields
        .next()?
        .parse::<i32>()
        .ok()
        .filter(|&tty| tty != 0)
        .map(|tty| u32::from_ne_bytes(tty.to_ne_bytes()));
    // starttime is the 22nd field of the file, counting from 1; fields
    // 3..=7 were consumed above, so skip fields 8..=21 (14 fields).
    let started = fields.nth(14)?.parse().ok()?;
    Some(ProcStat {
        name,
        parent,
        sid,
        tty,
        started,
    })
}

// The arguments a process was started with, from /proc/<pid>/cmdline, which
// holds them NUL separated.
#[cfg(target_os = "linux")]
fn arguments(pid: libc::pid_t) -> Vec<String> {
    let cmdline = std::fs::read(format!("/proc/{pid}/cmdline"));
    cmdline
        .unwrap_or_default()
        .split(|&byte| byte == 0)
        .filter(|arg| !arg.is_empty())
        .map(|arg| String::from_utf8_lossy(arg).into_owned())
        .collect()
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn process_info(_pid: libc::pid_t, _own_uid: u32) -> Option<Info> {
    None
}

// The name, the parent and, when the kernel says, the identity of a
// process. macOS only answers the long form, which carries the identity,
// for a process of the agent's own user.
#[cfg(target_os = "macos")]
fn step_info(
    pid: libc::pid_t,
    own_uid: u32,
    procargs_buf: &mut Vec<u8>,
) -> Option<StepData> {
    if let Some(info) = process_info(pid, own_uid) {
        // the kernel's name is the executable, which says little about a
        // program that runs on an interpreter
        let (name, interactive_shell) = if info.id.is_some() {
            let args = arguments(pid, procargs_buf);
            (
                program_name_from_args(&args)
                    .unwrap_or_else(|| info.name.clone()),
                is_interactive_shell(&info.name, &args),
            )
        } else {
            (info.name.clone(), is_shell(&info.name))
        };
        return Some(StepData {
            name,
            kernel_name: info.name,
            parent: info.parent,
            sid: info.sid,
            interactive_shell,
            started: Some(info.started),
            id: info.id,
        });
    }
    let (kernel_name, parent) = short_info(pid)?;
    Some(StepData {
        name: kernel_name.clone(),
        interactive_shell: is_shell(&kernel_name),
        kernel_name,
        parent,
        sid: session_id(pid),
        started: None,
        id: None,
    })
}

#[cfg(target_os = "linux")]
fn step_info(pid: libc::pid_t, own_uid: u32) -> Option<StepData> {
    let info = process_info(pid, own_uid)?;
    let args = arguments(pid);
    let name =
        program_name_from_args(&args).unwrap_or_else(|| info.name.clone());
    let interactive_shell = is_interactive_shell(&info.name, &args);
    Some(StepData {
        name,
        kernel_name: info.name,
        parent: info.parent,
        sid: info.sid,
        interactive_shell,
        started: Some(info.started),
        id: info.id,
    })
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn step_info(_pid: libc::pid_t, _own_uid: u32) -> Option<StepData> {
    None
}

#[cfg(test)]
mod tests {
    #[cfg(target_os = "macos")]
    #[test]
    fn c_chars_stop_at_nul() {
        let chars: Vec<libc::c_char> = b"ssh\0junk"
            .iter()
            .map(|&b| libc::c_char::from_ne_bytes([b]))
            .collect();
        assert_eq!(super::c_chars_to_string(&chars).as_deref(), Some("ssh"));
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn own_process_is_described() {
        let pid = libc::pid_t::try_from(std::process::id()).unwrap();
        // the parent isn't checked: it is left out for pid 1, which the
        // tests can be in a container
        let info = super::process_info(pid, super::current_uid()).unwrap();
        assert_ne!(info.name, "");
        assert!(info.id.is_some());
        // another user's uid never produces an approval id
        let other =
            super::process_info(pid, super::current_uid() ^ 1).unwrap();
        assert!(other.id.is_none());
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn the_chain_of_a_process_starts_with_it_and_walks_up() {
        // a child of this test, so that there is a parent to walk to
        let mut child = {
            let _guard = crate::SPAWN_LOCK.blocking_lock();
            std::process::Command::new("sleep")
                .arg("30")
                .spawn()
                .unwrap()
        };
        let child_pid = libc::pid_t::try_from(child.id()).unwrap();
        let own_pid = libc::pid_t::try_from(std::process::id()).unwrap();
        let child_started = super::process_started(child_pid).unwrap();
        let chain = super::walk(child_pid, child_started);
        let own_uid = super::current_uid();
        let child_id =
            super::process_info(child_pid, own_uid).and_then(|info| info.id);
        let own_id =
            super::process_info(own_pid, own_uid).and_then(|info| info.id);
        let _ = child.kill();
        let _ = child.wait();

        assert_eq!(chain.first().map(|step| step.pid), Some(child_pid));
        let ids: Vec<_> = chain.iter().filter_map(|step| step.id).collect();
        assert!(ids.contains(&child_id.unwrap()), "{ids:?}");
        assert!(ids.contains(&own_id.unwrap()), "{ids:?}");
    }

    // The terminal is that of the process that connected, or none: never
    // that of another process that has its pid now.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_terminal_is_only_looked_up_for_the_process_that_connected() {
        let pid = libc::pid_t::try_from(std::process::id()).unwrap();
        assert!(
            super::terminal(super::Peer::new(pid, Some(u64::MAX))).is_none()
        );
        assert!(super::terminal(super::Peer::new(pid, None)).is_none());
        assert!(super::terminal(super::Peer::new(libc::pid_t::MAX, Some(1)))
            .is_none());
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[tokio::test]
    async fn a_socket_knows_the_programs_that_asked() {
        let (a, _b) = tokio::net::UnixStream::pair().unwrap();
        let pid = libc::pid_t::try_from(std::process::id()).unwrap();
        let own_id = super::process_info(pid, super::current_uid())
            .unwrap()
            .id
            .unwrap();
        assert_eq!(
            super::describe_chain(super::peer(&a))
                .ids()
                .first()
                .copied(),
            Some(own_id)
        );
    }

    #[test]
    fn a_process_that_is_not_running_has_no_chain() {
        assert_eq!(super::walk(libc::pid_t::MAX, 0).len(), 0);
    }

    // A process behind the pid that started at another time than the one
    // that connected is another process, so the chain is not walked.
    #[test]
    fn walk_stops_when_the_pid_belongs_to_another_process() {
        let lookup = |pid| match pid {
            10 => Some(super::StepData {
                name: "python3".to_string(),
                kernel_name: "python3".to_string(),
                parent: Some(20),
                sid: Some(1),
                interactive_shell: false,
                started: Some(300),
                id: Some(super::Id::new(10, 300)),
            }),
            20 => Some(super::StepData {
                name: "git".to_string(),
                kernel_name: "git".to_string(),
                parent: None,
                sid: Some(1),
                interactive_shell: false,
                started: Some(200),
                id: Some(super::Id::new(20, 200)),
            }),
            _ => None,
        };
        assert_eq!(super::walk_with(10, 300, lookup).len(), 2);
        // the program that connected started at 100: pid 10 is now another
        assert_eq!(super::walk_with(10, 100, lookup).len(), 0);
        // a first process whose start time can't be read is not known to be
        // the one that connected
        let unknown_start = |pid| {
            lookup(pid).map(|data| super::StepData {
                started: None,
                ..data
            })
        };
        assert_eq!(super::walk_with(10, 300, unknown_start).len(), 0);
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn a_peer_that_is_not_the_one_that_connected_has_no_chain() {
        let pid = libc::pid_t::try_from(std::process::id()).unwrap();
        let started = super::process_started(pid).unwrap();
        let chain = super::describe_chain(Some(super::Peer {
            pid,
            started: Some(started),
        }));
        assert_eq!(chain.covered().first().map(|step| step.pid), Some(pid));
        for started in [Some(started.wrapping_add(1)), None] {
            let chain =
                super::describe_chain(Some(super::Peer { pid, started }));
            assert!(chain.covered().is_empty());
            assert_eq!(chain.ids(), Vec::new());
            assert_eq!(chain.started_from(), None);
            assert_eq!(chain.asking_kernel_name(), None);
            assert_eq!(chain.one_line(), "an unknown program");
        }
    }

    // What kernels from 6.5 on say when the program that connected was
    // reaped isn't what a kernel without peer pidfds says: only that one
    // leaves the start time of whatever has the pid now to go by.
    #[cfg(target_os = "linux")]
    #[test]
    fn only_a_kernel_without_peer_pidfds_goes_by_the_pid_alone() {
        let errno = std::io::Error::from_raw_os_error;
        assert!(super::kernel_lacks_peer_pidfd(&errno(libc::ENOPROTOOPT)));
        for reaped in [libc::EINVAL, libc::ESRCH] {
            assert!(!super::kernel_lacks_peer_pidfd(&errno(reaped)));
        }
    }

    // A program that connects and exits before the agent looks at it: its
    // pid can't be put down to whatever has it later.
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[tokio::test]
    async fn a_peer_that_exited_is_unknown() {
        use std::os::unix::ffi::OsStrExt as _;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("s");
        let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        // built before the fork: the child only makes system calls
        // SAFETY: sockaddr_un is plain data, for which zeroes are valid.
        let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
        addr.sun_family = libc::sa_family_t::try_from(libc::AF_UNIX).unwrap();
        for (to, &from) in
            addr.sun_path.iter_mut().zip(path.as_os_str().as_bytes())
        {
            *to = libc::c_char::from_ne_bytes([from]);
        }
        let addr_len = libc::socklen_t::try_from(std::mem::size_of::<
            libc::sockaddr_un,
        >())
        .unwrap();
        let _guard = crate::SPAWN_LOCK.lock().await;
        // SAFETY: the child only calls socket, connect and _exit, which are
        // async-signal-safe.
        let child = unsafe { libc::fork() };
        assert!(child >= 0);
        if child == 0 {
            // SAFETY: as above; addr outlives the call.
            unsafe {
                let fd = libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0);
                let connected =
                    libc::connect(fd, (&raw const addr).cast(), addr_len);
                libc::_exit(i32::from(connected != 0));
            }
        }
        let mut status = 0;
        // SAFETY: waits for the child forked above.
        assert_eq!(
            unsafe { libc::waitpid(child, &raw mut status, 0) },
            child
        );
        assert_eq!(status, 0);
        let (stream, _) = listener.accept().unwrap();
        stream.set_nonblocking(true).unwrap();
        let stream = tokio::net::UnixStream::from_std(stream).unwrap();
        let peer = super::peer(&stream);
        #[cfg(target_os = "linux")]
        {
            let peer = peer.unwrap();
            assert_eq!(peer.pid(), child);
            assert_eq!(peer.started, None);
        }
        // macOS doesn't give the pid of a peer that has exited at all
        #[cfg(target_os = "macos")]
        assert_eq!(peer, None);
        assert!(super::describe_chain(peer).covered().is_empty());
    }

    #[test]
    fn walk_stops_when_parent_started_after_child() {
        let steps = super::walk_with(10, 100, |pid| match pid {
            10 => Some(super::StepData {
                name: "ssh".to_string(),
                kernel_name: "ssh".to_string(),
                parent: Some(20),
                sid: Some(1),
                interactive_shell: false,
                started: Some(100),
                id: Some(super::Id::new(10, 100)),
            }),
            20 => Some(super::StepData {
                name: "reused".to_string(),
                kernel_name: "reused".to_string(),
                parent: Some(30),
                sid: Some(1),
                interactive_shell: false,
                // started AFTER child 10: pid was reused
                started: Some(101),
                id: Some(super::Id::new(20, 101)),
            }),
            30 => Some(super::StepData {
                name: "grandparent".to_string(),
                kernel_name: "grandparent".to_string(),
                parent: None,
                sid: Some(1),
                interactive_shell: false,
                started: Some(50),
                id: Some(super::Id::new(30, 50)),
            }),
            _ => None,
        });
        let pids: Vec<_> = steps.iter().map(|s| s.pid).collect();
        assert_eq!(pids, vec![10]);
    }

    #[test]
    fn walk_stops_when_grandparent_started_after_child_across_unknown_parent()
    {
        let steps = super::walk_with(10, 100, |pid| match pid {
            10 => Some(super::StepData {
                name: "ssh".to_string(),
                kernel_name: "ssh".to_string(),
                parent: Some(20),
                sid: Some(20),
                interactive_shell: false,
                started: Some(100),
                id: Some(super::Id::new(10, 100)),
            }),
            // root-owned login: short_info has no start time
            20 => Some(super::StepData {
                name: "login".to_string(),
                kernel_name: "login".to_string(),
                parent: Some(30),
                sid: Some(20),
                interactive_shell: false,
                started: None,
                id: None,
            }),
            30 => Some(super::StepData {
                name: "reused-term".to_string(),
                kernel_name: "reused-term".to_string(),
                parent: None,
                sid: Some(1),
                interactive_shell: false,
                started: Some(150),
                id: Some(super::Id::new(30, 150)),
            }),
            _ => None,
        });
        let pids: Vec<_> = steps.iter().map(|s| s.pid).collect();
        assert_eq!(pids, vec![10, 20]);
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn own_process_description_names_the_parent() {
        let pid = libc::pid_t::try_from(std::process::id()).unwrap();
        let steps = super::walk(pid, super::process_started(pid).unwrap());
        assert_eq!(steps.first().map(|step| step.pid), Some(pid));
        if super::process_info(pid, super::current_uid())
            .unwrap()
            .parent
            .is_none()
        {
            // run directly under pid 1, so there is no parent to name
            return;
        }
        assert!(steps.len() > 1);
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[tokio::test]
    async fn a_socket_names_the_programs_that_asked() {
        let (a, _b) = tokio::net::UnixStream::pair().unwrap();
        let pid = std::process::id();
        let chain = super::describe_chain(super::peer(&a));
        let one_line = chain.one_line();
        let asking = one_line.split(" <- ").next().unwrap();
        assert!(asking.ends_with(&format!("({pid})")), "{one_line}");
    }

    // A chain from the asking program up, by (command line, kernel_name,
    // is_leader). The command line is split on spaces into the arguments.
    fn chain_of_full(specs: &[(&str, &str, bool)]) -> Vec<super::Step> {
        specs
            .iter()
            .enumerate()
            .map(|(i, &(cmdline, kernel_name, is_leader))| {
                let pid = libc::pid_t::try_from(i + 10).unwrap();
                super::Step {
                    name: cmdline.to_string(),
                    kernel_name: kernel_name.to_string(),
                    pid,
                    sid: Some(if is_leader { pid } else { 1 }),
                    interactive_shell: super::is_interactive_shell(
                        kernel_name,
                        &args(cmdline),
                    ),
                    id: None,
                }
            })
            .collect()
    }

    fn args(cmdline: &str) -> Vec<String> {
        cmdline.split(' ').map(str::to_string).collect()
    }

    // The kernel's name for a command line: the file name of the program,
    // without the '-' a login shell's argv[0] starts with.
    fn kernel_name(cmdline: &str) -> &str {
        if cmdline.starts_with("tmux: ") {
            return cmdline;
        }
        let program = cmdline.split(' ').next().unwrap();
        let program = program.rsplit('/').next().unwrap();
        program.trim_start_matches('-')
    }

    fn chain_of(cmdlines: &[&str]) -> Vec<super::Step> {
        let specs: Vec<_> = cmdlines
            .iter()
            .map(|&cmdline| (cmdline, kernel_name(cmdline), false))
            .collect();
        chain_of_full(&specs)
    }

    fn covered(cmdlines: &[&str]) -> Vec<String> {
        let steps = chain_of(cmdlines);
        let len = super::covered_len(&steps, steps.len());
        steps[..len].iter().map(|step| step.name.clone()).collect()
    }

    // Before, a prompt for a request that no approval covers named the
    // program at the top alone: "Allow systemd to log in...".
    #[test]
    fn a_prompt_names_the_program_that_asked_when_nothing_is_covered() {
        let with_ids = |mut steps: Vec<super::Step>, identifiable: usize| {
            for step in steps.iter_mut().take(identifiable) {
                step.id = Some(super::Id::new(step.pid, 1));
            }
            steps
        };
        // a program that goes by a shell's name, and one of another user
        // (sudo ssh), which the agent can't identify
        for (steps, asked) in [
            (with_ids(chain_of(&["bash", "xterm", "systemd"]), 3), "bash"),
            (with_ids(chain_of(&["ssh", "sudo", "fish"]), 0), "ssh"),
        ] {
            let top = steps.last().unwrap().name.clone();
            let chain = super::chain_from(steps);
            assert!(chain.covered().is_empty());
            assert_eq!(chain.ids(), Vec::new());
            assert_eq!(chain.asking_kernel_name(), None);
            let shown: Vec<_> =
                chain.shown().iter().map(|step| &step.name).collect();
            assert_eq!(shown, [asked]);
            assert_eq!(chain.started_from(), Some(top.as_str()));
            assert!(chain.one_line().starts_with(asked));
        }
        // what an approval covers is what the prompt lists
        let chain = super::chain_from(with_ids(
            chain_of(&["ssh", "git", "fish", "xterm"]),
            4,
        ));
        assert_eq!(chain.covered().len(), 2);
        assert_eq!(chain.shown().len(), 2);
        assert_eq!(chain.started_from(), Some("xterm"));
        // and a program that is gone has no chain
        let chain = super::chain_from(vec![]);
        assert!(chain.shown().is_empty());
        assert_eq!(chain.one_line(), "an unknown program");
    }

    #[test]
    fn an_approval_stops_at_the_session_shell() {
        // the shell an agent runs commands through is covered, and the
        // session's own shell, which a person types into, is not
        assert_eq!(
            covered(&["ssh", "git", "bash -c", "codex", "fish"]),
            ["ssh", "git", "bash -c", "codex"]
        );
        assert_eq!(
            covered(&["ssh", "gates.py", "uv", "bash -lc", "codex", "-fish"]),
            ["ssh", "gates.py", "uv", "bash -lc", "codex"]
        );
        assert_eq!(
            covered(&[
                "ssh",
                "git",
                "/bin/bash -o pipefail -c",
                "codex",
                "zsh -l"
            ]),
            ["ssh", "git", "/bin/bash -o pipefail -c", "codex"]
        );
        // scripts are run, not typed into
        assert_eq!(
            covered(&[
                "ssh",
                "git",
                "sh -c",
                "make",
                "bash ./release.sh",
                "zsh"
            ]),
            ["ssh", "git", "sh -c", "make", "bash ./release.sh"]
        );
        // git run straight from the session's shell
        assert_eq!(covered(&["ssh", "git", "-zsh"]), ["ssh", "git"]);
        assert_eq!(covered(&["ssh", "zsh"]), ["ssh"]);
    }

    // A desktop started from the login shell of a text console, without
    // `exec`: the console's shell is above the desktop, and an approval that
    // reached it would cover every terminal on that desktop.
    #[test]
    fn an_approval_never_covers_a_desktop_started_from_a_shell() {
        assert_eq!(
            covered(&["ssh", "git", "zsh", "foot", "sway", "-zsh"]),
            ["ssh", "git"]
        );
        assert_eq!(
            covered(&["ssh", "git", "zsh", "kitty", "Hyprland", "-bash"]),
            ["ssh", "git"]
        );
        // startx, with an .xinitrc that sh runs and that doesn't exec
        assert_eq!(
            covered(&[
                "ssh",
                "git",
                "bash",
                "xterm",
                "openbox",
                "sh /home/u/.xinitrc",
                "xinit /home/u/.xinitrc -- /usr/bin/X",
                "/bin/sh /usr/bin/startx",
                "-zsh"
            ]),
            ["ssh", "git"]
        );
        // an agent in a terminal on that desktop
        assert_eq!(
            covered(&[
                "ssh", "git", "bash -c", "my-agent", "zsh", "foot", "sway",
                "-zsh"
            ]),
            ["ssh", "git", "bash -c", "my-agent"]
        );
        // git started by an editor the desktop started, with no terminal:
        // the desktop stops the search, and the fallback covers ssh and its
        // parent at most
        assert_eq!(
            covered(&["ssh", "git", "code", "sway", "-zsh"]),
            ["ssh", "git"]
        );
        assert_eq!(
            covered(&[
                "ssh", "git", "bash -c", "code", "dwm", "xinit", "-zsh"
            ]),
            ["ssh", "git"]
        );
    }

    #[test]
    fn a_shell_runs_a_command_when_its_arguments_say_so() {
        let runs = |cmdline: &str| {
            super::runs_command(kernel_name(cmdline), &args(cmdline))
        };
        for cmdline in [
            "sh -c",
            "bash -lc",
            "bash -ec",
            "-bash -c",
            "zsh -i -c",
            "bash -o pipefail -c",
            "bash -euo pipefail -c",
            "bash +o history -c",
            "bash --norc --noprofile -c",
            "bash ./deploy.sh",
            "/bin/sh -e /usr/bin/startx",
            "bash -- script",
            "fish --command",
            "fish --command=ls",
            "fish -c",
            "fish script.fish",
            "fish -d all script.fish",
            "nu -c",
            "nu --commands",
            "nu build.nu",
            "tcsh -f script.csh",
            "pwsh -NoProfile -Command",
            "pwsh -c",
            "pwsh ./build.ps1",
            "elvish -c",
            "elvish script.elv",
            "bash -xc",
            "bash -x -o errexit script.sh",
            "nu -n -c",
            "nu -t 4 build.nu",
            "pwsh -NonInteractive -Command",
            "pwsh -File build.ps1",
        ] {
            assert!(runs(cmdline), "{cmdline}");
        }
        for cmdline in [
            "bash",
            "-zsh",
            "zsh -l",
            "bash --login",
            "bash -i",
            "bash -o vi",
            "bash -O extglob",
            "bash --",
            "bash --rcfile /tmp/rc",
            "bash --init-file=/tmp/rc",
            "bash -s",
            "bash -s arg",
            "sh -",
            "fish -C init",
            "fish --init-command init",
            "fish -l",
            "fish -p /tmp/profile",
            "nu --config /tmp/config.nu",
            "pwsh -NoLogo",
            "pwsh",
            "elvish -norc",
            "zsh -1",
            "",
            // these run a command, then read more from a person
            "nu -e ls",
            "nu --execute ls",
            "nu --execute=ls",
            "nu -n -e ls",
            "pwsh -NoExit -Command . ~/.vscode/shellIntegration.ps1",
            "pwsh -noe -c x",
            "pwsh --NoExit -File x.ps1",
            "pwsh -NOEXIT ./x.ps1",
            // an option this doesn't know may take a value
            "ksh -R db",
            "zsh -g x",
            "bash -D x",
            "tcsh -X x",
            "nu -Z x",
            "fish -Z x",
            // nor one that takes a value with more letters after it
            "bash -oc pipefail",
            "+",
        ] {
            assert!(!runs(cmdline), "{cmdline}");
        }
    }

    // A shell that is a script, such as xonsh, is run by an interpreter,
    // whose arguments come first.
    #[test]
    fn a_shell_that_is_a_script_is_still_a_shell() {
        let interactive = |kernel_name: &str, cmdline: &str| {
            super::is_interactive_shell(kernel_name, &args(cmdline))
        };
        // `#!/usr/bin/python3`: the kernel names it after the script
        assert!(interactive("xonsh", "/usr/bin/python3 /usr/bin/xonsh"));
        assert!(interactive("xonsh", "/usr/bin/python3 -u /usr/bin/xonsh"));
        assert!(interactive("xonsh", "/usr/bin/python3 /usr/bin/xonsh -i"));
        assert!(!interactive(
            "xonsh",
            "/usr/bin/python3 /usr/bin/xonsh -c ls"
        ));
        assert!(!interactive(
            "xonsh",
            "/usr/bin/python3 /usr/bin/xonsh script.xsh"
        ));
        // `#!/usr/bin/env python3`: the kernel names the interpreter
        assert!(interactive("python3", "python3 /home/u/.local/bin/xonsh"));
        assert!(!interactive(
            "python3",
            "python3 /home/u/.local/bin/xonsh -c ls"
        ));
        // an interpreter running anything else is not a shell
        assert!(!interactive("python3", "python3 /usr/bin/git-helper"));
        assert!(!interactive("python3", "python3"));
        assert!(!interactive("node", "node /opt/bin/pi"));
        // shells run as themselves
        assert!(interactive("bash", "bash"));
        assert!(interactive("zsh", "-zsh"));
        assert!(!interactive("bash", "bash ./xonsh"));
        assert!(!interactive("git", "git"));

        // in a chain: the terminal's xonsh is where the session starts
        let steps = chain_of_full(&[
            ("ssh", "ssh", false),
            ("git", "git", false),
            ("/usr/bin/python3 /usr/bin/xonsh", "xonsh", false),
            ("foot", "foot", false),
        ]);
        assert_eq!(super::covered_len(&steps, steps.len()), 2);
    }

    #[test]
    fn an_approval_stops_below_the_program_that_keeps_the_sessions() {
        // one tmux, started by a shell of its own, with the session's shell
        // under it: the programs above the session's shell are another
        // session's, and sharing them must not share the approval
        assert_eq!(
            covered(&[
                "ssh", "git", "bash -c", "codex", "fish", "tmux", "bash"
            ]),
            ["ssh", "git", "bash -c", "codex"]
        );
        // tmux: server and SCREEN as kernel names
        assert_eq!(
            covered(&[
                "ssh",
                "git",
                "bash -c",
                "codex",
                "fish",
                "tmux: server",
                "bash"
            ]),
            ["ssh", "git", "bash -c", "codex"]
        );
        assert_eq!(
            covered(&["ssh", "git", "codex", "fish", "SCREEN", "bash"]),
            ["ssh", "git", "codex"]
        );
        // a request made straight from the session's shell has nothing long
        // lived under it to approve
        assert_eq!(covered(&["ssh", "fish", "tmux", "bash"]), ["ssh"]);
    }

    #[test]
    fn matching_uses_kernel_name_not_argv0() {
        // a shell whose argv[0] was spoofed is still recognised as a shell
        let steps = chain_of_full(&[
            ("ssh", "ssh", false),
            ("git", "git", false),
            ("not-a-shell", "bash", false),
            ("xterm", "xterm", false),
        ]);
        let len = super::covered_len(&steps, steps.len());
        let names: Vec<_> =
            steps[..len].iter().map(|s| s.name.as_str()).collect();
        assert_eq!(names, ["ssh", "git"]);

        // a multiplexer whose argv[0] is "tmux: server" or "SCREEN"
        let steps = chain_of_full(&[
            ("ssh", "ssh", false),
            ("git", "git", false),
            ("my-tmux", "tmux: server", false),
            ("bash", "bash", false),
        ]);
        let len = super::covered_len(&steps, steps.len());
        let names: Vec<_> =
            steps[..len].iter().map(|s| s.name.as_str()).collect();
        assert_eq!(names, ["ssh", "git"]);
    }

    #[test]
    fn an_approval_leaves_out_a_multiplexer_with_no_shell_under_it() {
        // a request made by a program the multiplexer started itself: the
        // multiplexer is what the other sessions share, so it is not covered
        assert_eq!(covered(&["ssh", "git", "tmux", "bash"]), ["ssh", "git"]);
        assert_eq!(covered(&["ssh", "tmux", "bash"]), ["ssh"]);
        // without a shell under the multiplexer, still fails closed to at
        // most ssh and its parent
        assert_eq!(
            covered(&["ssh", "git", "codex", "customsh", "tmux", "bash"]),
            ["ssh", "git"]
        );
    }

    #[test]
    fn fails_closed_without_a_clear_session_boundary() {
        // git run from an editor (no shell): editor is never covered
        assert_eq!(covered(&["ssh", "git", "VS Code"]), ["ssh", "git"]);
        assert_eq!(
            covered(&["ssh", "git", "code", "openbox"]),
            ["ssh", "git"]
        );
        // ssh run directly from an editor: editor is top, so only ssh
        assert_eq!(covered(&["ssh", "VS Code"]), ["ssh"]);
        // unrecognised shell in a desktop session: neither the shell nor the
        // terminal or window manager is covered
        assert_eq!(
            covered(&["ssh", "git", "customsh", "xterm", "openbox"]),
            ["ssh", "git"]
        );
        // unrecognised shell that is a session leader directly above ssh:
        // only ssh is covered
        let steps = chain_of_full(&[
            ("ssh", "ssh", false),
            ("customsh", "customsh", true),
            ("xterm", "xterm", false),
        ]);
        assert_eq!(super::covered_len(&steps, steps.len()), 1);
        // nothing to leave out
        assert_eq!(covered(&["ssh"]), ["ssh"]);
    }

    #[test]
    fn a_shell_is_not_a_program_to_approve() {
        for shell in ["sh", "bash", "fish", "zsh", "-fish", "-bash", "oksh"] {
            assert!(super::is_shell(shell), "{shell}");
        }
        for program in ["ssh", "git", "codex", "pi", "python3.14"] {
            assert!(!super::is_shell(program), "{program}");
        }
        for multiplexer in [
            "tmux",
            "tmux: server",
            "screen",
            "SCREEN",
            "zellij",
            "-tmux",
            "sway",
            "Hyprland",
            "xinit",
            "Xorg",
            "startx",
        ] {
            assert!(super::is_multiplexer(multiplexer), "{multiplexer}");
            assert!(!super::is_shell(multiplexer), "{multiplexer}");
        }
    }

    #[test]
    fn a_program_that_runs_a_script_is_named_after_the_script() {
        assert!(super::is_interpreter("node"));
        assert!(super::is_interpreter("python3.14"));
        assert!(super::is_interpreter("Python"));
        assert!(!super::is_interpreter("bash"));
        assert!(!super::is_interpreter("codex"));
        assert_eq!(super::file_name("/a/b/codex").as_deref(), Some("codex"));
        assert_eq!(super::file_name("pi").as_deref(), Some("pi"));
        assert_eq!(super::file_name("").as_deref(), None);
        assert_eq!(
            super::program_name_from_args(&[
                "/usr/bin/node".to_string(),
                "/opt/bin/pi".to_string(),
            ])
            .as_deref(),
            Some("pi")
        );
        assert_eq!(
            super::program_name_from_args(&["SECRET=1".to_string()]),
            None
        );
    }

    #[test]
    fn prompt_label_shows_kernel_name_when_different() {
        let same = super::Step {
            name: "ssh".to_string(),
            kernel_name: "ssh".to_string(),
            pid: 42,
            sid: None,
            interactive_shell: false,
            id: None,
        };
        assert_eq!(same.prompt_label(32), "ssh (pid 42)");

        let script = super::Step {
            name: "pi".to_string(),
            kernel_name: "node".to_string(),
            pid: 43,
            sid: None,
            interactive_shell: false,
            id: None,
        };
        assert_eq!(script.prompt_label(32), "pi (node, pid 43)");

        let spoofed = super::Step {
            name: "git".to_string(),
            kernel_name: "evil".to_string(),
            pid: 44,
            sid: None,
            interactive_shell: false,
            id: None,
        };
        assert_eq!(spoofed.prompt_label(32), "git (evil, pid 44)");
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn a_program_is_named_as_it_was_run() {
        let pid = libc::pid_t::try_from(std::process::id()).unwrap();
        #[cfg(target_os = "macos")]
        let args = {
            let mut buf = Vec::new();
            super::arguments(pid, &mut buf)
        };
        #[cfg(target_os = "linux")]
        let args = super::arguments(pid);
        // the test binary's own arguments, whatever they are
        let name = super::program_name_from_args(&args).unwrap();
        assert!(!name.is_empty(), "{name}");
        assert!(!name.contains('/'), "{name}");
    }

    #[cfg(any(target_os = "macos", test))]
    #[test]
    fn the_arguments_are_read_up_to_the_environment() {
        // a path of seven bytes takes no padding: 7 + 1 is a multiple of 8
        let mut buf = Vec::new();
        buf.extend_from_slice(&2i32.to_ne_bytes());
        buf.extend_from_slice(b"/bin/sh\0");
        buf.extend_from_slice(b"sh\0-c\0SECRET=leak\0");
        assert_eq!(
            super::parse_procargs(&buf),
            vec!["sh".to_string(), "-c".to_string()]
        );

        // ten bytes of path take five bytes of padding, and an empty
        // argument after them is still an argument, not padding: the
        // environment must not be read as the second one
        let mut buf = Vec::new();
        buf.extend_from_slice(&2i32.to_ne_bytes());
        buf.extend_from_slice(b"/bin/sleep\0\0\0\0\0\0");
        buf.extend_from_slice(b"\0\0AWS_SECRET_ACCESS_KEY=leak\0");
        assert_eq!(
            super::parse_procargs(&buf),
            vec![String::new(), String::new()]
        );

        // nothing to read
        assert_eq!(super::parse_procargs(b""), Vec::<String>::new());
        assert_eq!(
            super::parse_procargs(&1i32.to_ne_bytes()),
            Vec::<String>::new()
        );
    }

    // A /proc/<pid>/stat line from the fields this reads, with filler for
    // the ones it skips and a start time.
    fn stat_line(fields: &str, started: u64) -> String {
        let filler = ["0"; 15].join(" ");
        format!("{fields} {filler} {started} 0")
    }

    #[test]
    fn proc_stat_is_parsed() {
        assert_eq!(
            super::parse_proc_stat(&stat_line(
                "4242 (ssh) S 4200 4242 4100",
                77
            )),
            Some(super::ProcStat {
                name: "ssh".to_string(),
                parent: Some(4200),
                sid: Some(4100),
                tty: None,
                started: 77,
            })
        );
        // names with spaces and parentheses
        assert_eq!(
            super::parse_proc_stat(&stat_line("7 (a) b (c) R 1234 7 7", 78)),
            Some(super::ProcStat {
                name: "a) b (c".to_string(),
                parent: Some(1234),
                sid: Some(7),
                tty: None,
                started: 78,
            })
        );
        assert_eq!(
            super::parse_proc_stat(&stat_line("7 () R 1234 7 7", 79)),
            Some(super::ProcStat {
                name: String::new(),
                parent: Some(1234),
                sid: Some(7),
                tty: None,
                started: 79,
            })
        );
        // a name that looks like more fields
        assert_eq!(
            super::parse_proc_stat(&stat_line(
                "7 (x) S 1 ) Z 666) S 99 7 99",
                80
            )),
            Some(super::ProcStat {
                name: "x) S 1 ) Z 666".to_string(),
                parent: Some(99),
                sid: Some(99),
                tty: None,
                started: 80,
            })
        );
        // started by init or the kernel: no parent worth naming
        assert_eq!(
            super::parse_proc_stat(&stat_line("7 (sshd) S 1 7 7", 81)),
            Some(super::ProcStat {
                name: "sshd".to_string(),
                parent: None,
                sid: Some(7),
                tty: None,
                started: 81,
            })
        );
        assert_eq!(
            super::parse_proc_stat(&stat_line("2 (kthreadd) S 0 0 0", 82)),
            Some(super::ProcStat {
                name: "kthreadd".to_string(),
                parent: None,
                sid: None,
                tty: None,
                started: 82,
            })
        );
        // the controlling terminal: /dev/pts/3 is 136:3
        let filler = ["0"; 14].join(" ");
        assert_eq!(
            super::parse_proc_stat(&format!(
                "4242 (ssh) S 4200 4242 4100 34819 {filler} 83 0"
            )),
            Some(super::ProcStat {
                name: "ssh".to_string(),
                parent: Some(4200),
                sid: Some(4100),
                tty: Some(34819),
                started: 83,
            })
        );
        // malformed
        assert_eq!(super::parse_proc_stat(""), None);
        assert_eq!(super::parse_proc_stat("7 (ssh"), None);
        assert_eq!(super::parse_proc_stat("7 ssh) S 3"), None);
        assert_eq!(super::parse_proc_stat("7 (ssh) S"), None);
        // a parent that isn't a number, and no start time
        assert_eq!(super::parse_proc_stat("7 (ssh) S nope"), None);
        assert_eq!(super::parse_proc_stat("7 (ssh) S 3 0 0 0"), None);
    }

    #[test]
    fn names_are_made_printable() {
        assert_eq!(super::printable("git", 64), "git");
        assert_eq!(super::printable("Orca Agents", 64), "Orca Agents");
        assert_eq!(super::printable("caf\u{e9}", 64), "caf\u{e9}");
        assert_eq!(
            super::printable("ssh\nGETPIN\r\0\u{1b}[2J", 64),
            "ssh?GETPIN???[2J"
        );
        // line/paragraph separators and other non-space whitespace
        assert_eq!(
            super::printable(
                "ssh\u{2028}fake\u{2029}line\u{0085}x\u{00a0}y",
                64
            ),
            "ssh?fake?line?x?y"
        );
        // right-to-left override, bidi isolate, arabic letter mark, zero width space
        assert_eq!(
            super::printable(
                "\u{202e}hss\u{200b}x\u{feff}\u{061c}\u{2066}\u{e0001}",
                64
            ),
            "?hss?x????"
        );
        // runs of spaces, which a dialog could wrap into a line of their own
        assert_eq!(
            super::printable(&format!("git{}fake line", " ".repeat(80)), 64),
            "git fake line"
        );
        assert_eq!(super::printable("a \t  b", 64), "a ? b");
        assert_eq!(super::printable("ab     cdef", 4), "ab c...");
        assert_eq!(super::printable("abcdef", 3), "abc...");
        assert_eq!(super::printable("abc", 3), "abc");
        assert_eq!(
            super::printable(&"\u{e9}".repeat(100), 64),
            "\u{e9}".repeat(64) + "..."
        );
    }
}
