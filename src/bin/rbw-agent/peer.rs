// Names the programs on the other end of an ssh agent connection, for the
// prompt that approves a signature, and identifies the ones an approval
// covers.
//
// A program can give itself any name, so the names are a hint for the
// person approving, not proof of who is asking. They are cleaned up before
// they are shown: control and invisible formatting characters are replaced,
// and names are cut to a bounded length.

// Process names are at most 15 bytes on Linux and 32 on macOS. Anything
// longer did not come from the kernel.
const MAX_NAME_CHARS: usize = 64;

// The most steps back from the asking program that an approval covers.
const MAX_CHAIN_LEN: usize = 16;

// The most programs the prompt shows, and so the most an approval covers.
const MAX_COVERED_STEPS: usize = 12;

fn peer_pid(socket: &tokio::net::UnixStream) -> Option<libc::pid_t> {
    socket.peer_cred().ok().and_then(|cred| cred.pid())
}

// A program in a chain, as the prompt names it.
pub struct Step {
    pub name: String,
    pub pid: libc::pid_t,
    // what an approval would cover this program by, when the kernel says:
    // it answers with an identity only for a process of the agent's own user
    id: Option<Id>,
}

// The programs behind a sign request: the ones an approval covers, and
// where the request came from when the kernel lets the agent name a program
// above them, such as the terminal that started the session.
pub struct Chain {
    covered: Vec<Step>,
    started_from: Option<String>,
}

impl Chain {
    pub fn covered(&self) -> &[Step] {
        &self.covered
    }

    pub fn started_from(&self) -> Option<&str> {
        self.started_from.as_deref()
    }

    // What an approval for this request covers.
    pub fn ids(&self) -> Vec<Id> {
        self.covered.iter().filter_map(|step| step.id).collect()
    }

    // For the log: the same chain on one line.
    pub fn one_line(&self) -> String {
        let mut out = self
            .covered
            .iter()
            .map(|step| format!("{} ({})", step.name, step.pid))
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

// The chain a prompt shows, for the processes behind a request.
pub fn describe_chain(socket: &tokio::net::UnixStream) -> Chain {
    let Some(pid) = peer_pid(socket) else {
        return Chain {
            covered: Vec::new(),
            started_from: None,
        };
    };
    let mut steps = walk(pid);
    // what the agent can identify is what an approval can cover
    let identifiable =
        steps.iter().take_while(|step| step.id.is_some()).count();
    let mut covered_len = covered_len(&steps, identifiable);
    // the prompt can only show so much, and what it can't show is not
    // covered either: what the person approves is what they see
    covered_len = covered_len.min(MAX_COVERED_STEPS);
    // the programs above them started the line: name the one at the top,
    // which is the program the person started
    let started_from = steps
        .get(covered_len..)
        .and_then(<[Step]>::last)
        .map(|step| step.name.clone());
    steps.truncate(covered_len);
    Chain {
        covered: steps,
        started_from,
    }
}

// Where an approval stops: how many of the first `identifiable` programs it
// covers. A session's shell outlives every command run in it, and whatever
// started it -- a terminal, a multiplexer, a service -- keeps more than one
// session, so an approval covers the programs that ran under that shell and
// stops at it. Which shell that is: the nearest one below the multiplexer
// that keeps the sessions, when there is one, since a multiplexer is often
// started by a shell of its own, and otherwise the highest shell, since a
// shell that a program runs a command through is below that program and the
// session's own is above it. When nothing in the chain says where the
// session starts, the program at the top is left out too: it may be one that
// other sessions share.
fn covered_len(steps: &[Step], identifiable: usize) -> usize {
    let identifiable = identifiable.min(steps.len());
    let hosting = steps[..identifiable]
        .iter()
        .position(|step| is_multiplexer(&step.name));
    if let Some(host) = hosting {
        // the multiplexer itself is not covered either, since the other
        // sessions it keeps would then share the approval
        return steps[..host]
            .iter()
            .rposition(|step| is_shell(&step.name))
            .unwrap_or(host);
    }
    // nothing in the chain says where the session starts, so the program at
    // the top -- the one other sessions could share -- is left out too,
    // unless it is the only one there is
    steps[..identifiable]
        .iter()
        .rposition(|step| is_shell(&step.name))
        .unwrap_or_else(|| {
            identifiable.saturating_sub(1).max(identifiable.min(1))
        })
}

// The shells a session runs in.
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
            | "mksh"
            | "nu"
            | "pwsh"
            | "sh"
            | "tcsh"
            | "xonsh"
            | "yash"
            | "zsh"
    )
}

// The programs that keep several sessions at once.
fn is_multiplexer(name: &str) -> bool {
    matches!(
        name.trim_start_matches('-'),
        "abduco" | "dtach" | "dvtm" | "screen" | "tmux" | "zellij"
    )
}

// Walks up while it can still name each parent. The long form of the
// process info carries the identity an approval needs, and only a process
// of the agent's own user is answered with it; the short form is answered
// for any process, so the chain keeps going across the root-owned process a
// terminal keeps between itself and the shell, and reaches the terminal.
fn walk(pid: libc::pid_t) -> Vec<Step> {
    let mut steps = Vec::new();
    let mut next = Some(pid);
    while let Some(pid) = next {
        // a line of parents this long did not come from one person's session
        if steps.len() == MAX_CHAIN_LEN {
            break;
        }
        let Some((name, parent, id)) = step_info(pid) else {
            break;
        };
        next = parent;
        steps.push(Step {
            name: printable(&name, MAX_NAME_CHARS),
            pid,
            id,
        });
    }
    steps
}

// The name of a running process, as the kernel has it.
pub fn process_name(pid: libc::pid_t) -> Option<String> {
    process_info(pid).map(|info| info.name)
}

struct Info {
    id: Id,
    name: String,
    parent: Option<libc::pid_t>,
}

// Text from outside rbw (a process or entry name) made safe to show in a
// prompt: control characters, and the Unicode characters that reorder or
// hide text, become '?', and text over max_chars characters is cut and ends
// with "...".
pub fn printable(text: &str, max_chars: usize) -> String {
    let mut out: String = text
        .chars()
        .take(max_chars)
        .map(|c| {
            if c.is_control() || is_invisible(c) {
                '?'
            } else {
                c
            }
        })
        .collect();
    if text.chars().nth(max_chars).is_some() {
        out.push_str("...");
    }
    out
}

// Zero width characters and bidirectional overrides, which can make a name
// read as something else.
fn is_invisible(c: char) -> bool {
    matches!(
        c,
        '\u{200b}'..='\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2060}'..='\u{2069}'
            | '\u{feff}'
    )
}

// Returns the process's identity and name, and its parent pid.
#[cfg(target_os = "macos")]
fn process_info(pid: libc::pid_t) -> Option<Info> {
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
    let id = Id {
        pid,
        started: info
            .pbi_start_tvsec
            .saturating_mul(1_000_000)
            .saturating_add(info.pbi_start_tvusec),
    };
    Some(Info { id, name, parent })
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
fn program_name(pid: libc::pid_t) -> Option<String> {
    let args = arguments(pid);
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

fn file_name(arg: &str) -> Option<String> {
    let name = std::path::Path::new(arg).file_name()?;
    let name = name.to_string_lossy();
    let name = name.trim();
    (!name.is_empty()).then(|| name.to_string())
}

// The arguments a process was started with. The kernel answers only for a
// process of the agent's own user, which is every program an approval
// covers.
#[cfg(target_os = "macos")]
fn arguments(pid: libc::pid_t) -> Vec<String> {
    const KERN_PROCARGS2: libc::c_int = 49;

    let Some(arg_max) = arg_max() else {
        return Vec::new();
    };
    let mut buf = vec![0u8; arg_max];
    let mut size = arg_max;
    let mut mib = [libc::CTL_KERN, KERN_PROCARGS2, pid];
    // SAFETY: mib holds three names, and buf is arg_max bytes, the largest
    // set of arguments and environment the kernel keeps for a process.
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
    buf.truncate(size);
    parse_procargs(&buf)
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
fn process_info(pid: libc::pid_t) -> Option<Info> {
    // everything comes from one read of one file, so it describes the same
    // process even if the pid is reused meanwhile
    let stat = std::fs::read(format!("/proc/{pid}/stat")).ok()?;
    let (name, parent, started) =
        parse_proc_stat(&String::from_utf8_lossy(&stat))?;
    Some(Info {
        id: Id { pid, started },
        name,
        parent,
    })
}

// Parses /proc/<pid>/stat: "<pid> (<comm>) <state> <ppid> ... <starttime>
// ...", the last two being the fields this wants. The name can itself hold
// spaces and parentheses, so it ends at the last ')'.
#[cfg(any(target_os = "linux", test))]
fn parse_proc_stat(stat: &str) -> Option<(String, Option<libc::pid_t>, u64)> {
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
    // starttime is the 22nd field of the file, counting from 1
    let started = fields.nth(17)?.parse().ok()?;
    Some((name, parent, started))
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
fn arguments(_pid: libc::pid_t) -> Vec<String> {
    Vec::new()
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn process_info(_pid: libc::pid_t) -> Option<Info> {
    None
}

// The name, the parent and, when the kernel says, the identity of a
// process. macOS only answers the long form, which carries the identity,
// for a process of the agent's own user.
#[cfg(target_os = "macos")]
fn step_info(
    pid: libc::pid_t,
) -> Option<(String, Option<libc::pid_t>, Option<Id>)> {
    if let Some(info) = process_info(pid) {
        // the kernel's name is the executable, which says little about a
        // program that runs on an interpreter
        let name = program_name(pid).unwrap_or(info.name);
        return Some((name, info.parent, Some(info.id)));
    }
    let (name, parent) = short_info(pid)?;
    Some((program_name(pid).unwrap_or(name), parent, None))
}

#[cfg(target_os = "linux")]
fn step_info(
    pid: libc::pid_t,
) -> Option<(String, Option<libc::pid_t>, Option<Id>)> {
    let info = process_info(pid)?;
    let name = program_name(pid).unwrap_or(info.name);
    Some((name, info.parent, Some(info.id)))
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn step_info(
    _pid: libc::pid_t,
) -> Option<(String, Option<libc::pid_t>, Option<Id>)> {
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
        let info = super::process_info(pid).unwrap();
        assert_ne!(info.name, "");
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn the_chain_of_a_process_starts_with_it_and_walks_up() {
        // a child of this test, so that there is a parent to walk to
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let child_pid = libc::pid_t::try_from(child.id()).unwrap();
        let own_pid = libc::pid_t::try_from(std::process::id()).unwrap();
        let chain = super::walk(child_pid);
        let child_id = super::process_info(child_pid).map(|info| info.id);
        let own_id = super::process_info(own_pid).map(|info| info.id);
        let _ = child.kill();
        let _ = child.wait();

        assert_eq!(chain.first().map(|step| step.pid), Some(child_pid));
        let ids: Vec<_> = chain.iter().filter_map(|step| step.id).collect();
        assert!(ids.contains(&child_id.unwrap()), "{ids:?}");
        assert!(ids.contains(&own_id.unwrap()), "{ids:?}");
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[tokio::test]
    async fn a_socket_knows_the_programs_that_asked() {
        let (a, _b) = tokio::net::UnixStream::pair().unwrap();
        let pid = libc::pid_t::try_from(std::process::id()).unwrap();
        let own_id = super::process_info(pid).unwrap().id;
        assert_eq!(
            super::describe_chain(&a).ids().first().copied(),
            Some(own_id)
        );
    }

    #[test]
    fn a_process_that_is_not_running_has_no_chain() {
        assert!(super::walk(libc::pid_t::MAX).is_empty());
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn own_process_description_names_the_parent() {
        let pid = libc::pid_t::try_from(std::process::id()).unwrap();
        let steps = super::walk(pid);
        assert_eq!(steps.first().map(|step| step.pid), Some(pid));
        if super::process_info(pid).unwrap().parent.is_none() {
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
        let chain = super::describe_chain(&a);
        let one_line = chain.one_line();
        let asking = one_line.split(" <- ").next().unwrap();
        assert!(asking.ends_with(&format!("({pid})")), "{one_line}");
    }

    // A chain from the asking program up, by name; only the names matter to
    // the rule.
    fn chain_of(names: &[&str]) -> Vec<super::Step> {
        names
            .iter()
            .map(|name| super::Step {
                name: (*name).to_string(),
                pid: 1,
                id: None,
            })
            .collect()
    }

    fn covered(names: &[&str]) -> Vec<String> {
        let steps = chain_of(names);
        let len = super::covered_len(&steps, steps.len());
        steps[..len].iter().map(|step| step.name.clone()).collect()
    }

    #[test]
    fn an_approval_stops_at_the_session_shell() {
        // a session's own shell is the one at the top of the chain
        assert_eq!(
            covered(&["ssh", "git", "bash", "codex", "fish"]),
            ["ssh", "git", "bash", "codex"]
        );
        // a shell a program runs a command through is below that program
        assert_eq!(
            covered(&["ssh", "gates.py", "uv", "bash", "codex", "fish"]),
            ["ssh", "gates.py", "uv", "bash", "codex"]
        );
    }

    #[test]
    fn an_approval_stops_below_the_program_that_keeps_the_sessions() {
        // one tmux, started by a shell of its own, with the session's shell
        // under it: the programs above the session's shell are another
        // session's, and sharing them must not share the approval
        assert_eq!(
            covered(&["ssh", "git", "bash", "codex", "fish", "tmux", "bash"]),
            ["ssh", "git", "bash", "codex"]
        );
        // a request made straight from the session's shell has nothing long
        // lived under it to approve
        assert_eq!(covered(&["ssh", "fish", "tmux", "bash"]), ["ssh"]);
    }

    #[test]
    fn an_approval_leaves_out_a_multiplexer_with_no_shell_under_it() {
        // a request made by a program the multiplexer started itself: the
        // multiplexer is what the other sessions share, so it is not covered
        assert_eq!(covered(&["ssh", "git", "tmux", "bash"]), ["ssh", "git"]);
        assert_eq!(covered(&["ssh", "tmux", "bash"]), ["ssh"]);
    }

    #[test]
    fn an_approval_leaves_out_a_top_it_cannot_place() {
        // a program that ran the request directly: the one above it is shown
        // and not approved, since other sessions may share it
        assert_eq!(covered(&["ssh", "git", "bash"]), ["ssh", "git"]);
        assert_eq!(
            covered(&["ssh", "git", "codex", "Orca Agents"]),
            ["ssh", "git", "codex"]
        );
        // nothing to leave out
        assert_eq!(covered(&["ssh"]), ["ssh"]);
    }

    #[test]
    fn a_shell_is_not_a_program_to_approve() {
        for shell in ["sh", "bash", "fish", "zsh", "-fish", "-bash"] {
            assert!(super::is_shell(shell), "{shell}");
        }
        for program in ["ssh", "git", "codex", "pi", "python3.14"] {
            assert!(!super::is_shell(program), "{program}");
        }
        for multiplexer in ["tmux", "screen", "zellij", "-tmux"] {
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
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn a_program_is_named_as_it_was_run() {
        let pid = libc::pid_t::try_from(std::process::id()).unwrap();
        // the test binary's own arguments, whatever they are
        let name = super::program_name(pid).unwrap();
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
        assert!(super::parse_procargs(b"").is_empty());
        assert!(super::parse_procargs(&1i32.to_ne_bytes()).is_empty());
    }

    // A /proc/<pid>/stat line from the fields this reads, with filler for
    // the ones it skips and a start time.
    // A /proc/<pid>/stat line from the fields this reads, with filler for
    // the ones it skips and a start time.
    fn stat_line(fields: &str, started: u64) -> String {
        let filler = ["0"; 17].join(" ");
        format!("{fields} {filler} {started} 0")
    }

    #[test]
    fn proc_stat_is_parsed() {
        assert_eq!(
            super::parse_proc_stat(&stat_line("4242 (ssh) S 4200", 77)),
            Some(("ssh".to_string(), Some(4200), 77))
        );
        // names with spaces and parentheses
        assert_eq!(
            super::parse_proc_stat(&stat_line("7 (a) b (c) R 1234", 78)),
            Some(("a) b (c".to_string(), Some(1234), 78))
        );
        assert_eq!(
            super::parse_proc_stat(&stat_line("7 () R 1234", 79)),
            Some((String::new(), Some(1234), 79))
        );
        // a name that looks like more fields
        assert_eq!(
            super::parse_proc_stat(&stat_line("7 (x) S 1 ) Z 666) S 99", 80)),
            Some(("x) S 1 ) Z 666".to_string(), Some(99), 80))
        );
        // started by init or the kernel: no parent worth naming
        assert_eq!(
            super::parse_proc_stat(&stat_line("7 (sshd) S 1", 81)),
            Some(("sshd".to_string(), None, 81))
        );
        assert_eq!(
            super::parse_proc_stat(&stat_line("2 (kthreadd) S 0", 82)),
            Some(("kthreadd".to_string(), None, 82))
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
        assert_eq!(super::printable("caf\u{e9}", 64), "caf\u{e9}");
        assert_eq!(
            super::printable("ssh\nGETPIN\r\0\u{1b}[2J", 64),
            "ssh?GETPIN???[2J"
        );
        // right-to-left override and zero width space
        assert_eq!(
            super::printable("\u{202e}hss\u{200b}x\u{feff}", 64),
            "?hss?x?"
        );
        assert_eq!(super::printable("abcdef", 3), "abc...");
        assert_eq!(super::printable("abc", 3), "abc");
        assert_eq!(
            super::printable(&"\u{e9}".repeat(100), 64),
            "\u{e9}".repeat(64) + "..."
        );
    }
}
