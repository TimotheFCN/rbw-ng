// The man pages, made from the command line definitions so that they say
// what --help says: rbw.1, a page for each command and subcommand, named
// the way git and cargo name theirs (rbw-get.1, rbw-item-get.1, so that
// `man rbw-get` works), and rbw-agent.1.

use anyhow::Context as _;
use clap_mangen::roff::{bold, roman, Roff};

const WIKI: &str = "https://github.com/TimotheFCN/rbw-ng/wiki";
const SCRIPTING: &str =
    "https://github.com/TimotheFCN/rbw-ng/blob/main/docs/scripting.md";

// Writes every page into dir, which is created if missing.
pub fn write(
    cmd: clap::Command,
    dir: &std::path::Path,
) -> anyhow::Result<()> {
    std::fs::create_dir_all(dir)
        .with_context(|| format!("failed to create {}", dir.display()))?;
    // the package is rbw-ng, the command rbw
    let mut cmd = cmd
        .bin_name("rbw")
        .display_name("rbw")
        .disable_help_subcommand(true)
        // only for the page: rbw --help stays short
        .long_about(
            "rbw is an unofficial command line client for Bitwarden and \
             Vaultwarden. A background agent, rbw-agent, keeps the vault \
             unlocked between commands, the way ssh-agent keeps SSH keys, \
             until it locks again. Commands log in and unlock on their own \
             when they need to, and ask for the master password through \
             pinentry.\n\n\
             Each command has a page of its own, such as rbw-get(1) for \
             rbw get, and rbw COMMAND --help describes it too.",
        );
    cmd.build();
    write_tree(&cmd, &[], dir)?;
    write_page(dir, "rbw-agent", &agent_page()?)
}

fn write_tree(
    cmd: &clap::Command,
    parents: &[&str],
    dir: &std::path::Path,
) -> anyhow::Result<()> {
    let name = page_name(cmd);
    let mut extra = Roff::new();
    if parents.is_empty() {
        examples(&mut extra);
        see_also(
            &mut extra,
            &["rbw-agent"],
            &[
                ("The documentation", WIKI),
                ("Driving rbw from other programs", SCRIPTING),
            ],
        );
    } else {
        see_also(&mut extra, parents, &[]);
    }
    write_page(dir, name, &page(cmd, &extra)?)?;

    let mut parents = parents.to_vec();
    parents.push(name);
    for sub in cmd.get_subcommands().filter(|sub| !sub.is_hide_set()) {
        write_tree(sub, &parents, dir)?;
    }
    Ok(())
}

fn page_name(cmd: &clap::Command) -> &str {
    cmd.get_display_name().unwrap_or_else(|| cmd.get_name())
}

fn write_page(
    dir: &std::path::Path,
    name: &str,
    page: &[u8],
) -> anyhow::Result<()> {
    let path = dir.join(format!("{name}.1"));
    std::fs::write(&path, page)
        .with_context(|| format!("failed to write {}", path.display()))
}

// clap_mangen's sections, with the aliases after the description and the
// extra sections before the version.
fn page(cmd: &clap::Command, extra: &Roff) -> anyhow::Result<Vec<u8>> {
    let mut cmd = cmd.clone();
    // the usage that --help prints: clap_mangen's own lists every option,
    // without the values they take
    if cmd.get_overridden_usage().is_none() {
        let usage = cmd.render_usage().to_string();
        let usage =
            usage.strip_prefix("Usage: ").unwrap_or(&usage).to_owned();
        cmd = cmd.override_usage(usage);
    }
    // a long help starts with the short one, which NAME already says
    if let (Some(about), Some(long)) = (cmd.get_about(), cmd.get_long_about())
    {
        let (about, long) = (about.to_string(), long.to_string());
        if let Some(rest) = long
            .strip_prefix(&about)
            .and_then(|rest| rest.strip_prefix("\n\n"))
        {
            cmd = cmd.long_about(rest.to_owned());
        }
    }
    let man = clap_mangen::Man::new(cmd.clone())
        .source(format!("rbw-ng {}", env!("CARGO_PKG_VERSION")));
    // each part starts with the same definitions, which the page needs once
    let preamble = Roff::new().render();
    let mut out = preamble.clone().into_bytes();
    let mut part = |render: &dyn Fn(&mut Vec<u8>) -> std::io::Result<()>| {
        let mut buf = vec![];
        render(&mut buf)?;
        out.extend_from_slice(
            buf.strip_prefix(preamble.as_bytes()).unwrap_or(&buf),
        );
        std::io::Result::Ok(())
    };

    part(&|w| man.render_title(w))?;
    // no hyphenation, so that options, commands and links stay whole and
    // can be copied
    part(&|w| Roff::new().control("nh", []).to_writer(w))?;
    part(&|w| man.render_name_section(w))?;
    part(&|w| man.render_synopsis_section(w))?;
    part(&|w| man.render_description_section(w))?;
    part(&|w| aliases(&cmd).to_writer(w))?;
    if cmd.get_arguments().any(|arg| !arg.is_hide_set()) {
        part(&|w| man.render_options_section(w))?;
    }
    if cmd.get_subcommands().any(|sub| !sub.is_hide_set()) {
        part(&|w| man.render_subcommands_section(w))?;
    }
    part(&|w| extra.to_writer(w))?;
    if cmd.get_version().is_some() {
        part(&|w| man.render_version_section(w))?;
    }
    Ok(out)
}

fn aliases(cmd: &clap::Command) -> Roff {
    let mut roff = Roff::new();
    let prefix = cmd
        .get_bin_name()
        .and_then(|name| name.rsplit_once(' '))
        .map_or("", |(parent, _)| parent);
    for alias in cmd.get_visible_aliases() {
        roff.control("PP", []);
        roff.text([
            roman("Also run as "),
            bold(format!("{prefix} {alias}")),
            roman("."),
        ]);
    }
    roff
}

fn see_also(roff: &mut Roff, pages: &[&str], links: &[(&str, &str)]) {
    roff.control("SH", ["SEE ALSO"]);
    let mut line = vec![];
    for (i, page) in pages.iter().enumerate() {
        if i > 0 {
            line.push(roman(", "));
        }
        line.push(bold(*page));
        line.push(roman("(1)"));
    }
    roff.text(line);
    for (what, url) in links {
        roff.control("PP", []);
        roff.text([roman(format!("{what}:"))]);
        // a line of its own, which no line break cuts
        verbatim(roff, &[url]);
    }
}

fn verbatim(roff: &mut Roff, lines: &[&str]) {
    roff.control("PP", []);
    roff.control("RS", ["4"]);
    roff.control("nf", []);
    for line in lines {
        roff.text([roman(*line)]);
    }
    roff.control("fi", []);
    roff.control("RE", []);
}

// Only what the README and docs/scripting.md say.
fn examples(roff: &mut Roff) {
    #[cfg(feature = "clipboard")]
    let code = (
        "Copy the current authenticator code of an entry to the clipboard:",
        "rbw code github --clipboard",
    );
    #[cfg(not(feature = "clipboard"))]
    let code = (
        "Print the current authenticator code of an entry:",
        "rbw code github",
    );
    let examples: [(&str, &[&str]); 5] = [
        (
            "Set up the account and log in. base_url is only for a \
             self-hosted server or Vaultwarden. The official server at \
             bitwarden.com asks for rbw register, with the account's \
             personal API key, once per device before the first login:",
            &[
                "rbw config set email you@example.com",
                "rbw config set base_url https://vault.example.com",
                "rbw login",
            ],
        ),
        (
            "Unlock the vault. Commands that need it unlocked also unlock \
             it on their own, and rbw lock locks it again:",
            &["rbw unlock"],
        ),
        (
            "Print the password of an entry, then its username:",
            &["rbw get github", "rbw get github --field username"],
        ),
        (code.0, &[code.1]),
        (
            "In a script, read the master password from a file and keep \
             the session key that the last line of output prints. A later \
             command unlocks the vault with it, instead of asking, and \
             prints its errors as one line of JSON:",
            &[
                "session=$(rbw unlock --password-stdin --session < password \
                 | tail -n 1)",
                "RBW_SESSION=$session RBW_NONINTERACTIVE=1 \\",
                "    RBW_ERROR_FORMAT=json rbw get github",
            ],
        ),
    ];

    roff.control("SH", ["EXAMPLES"]);
    for (i, (what, lines)) in examples.iter().enumerate() {
        if i > 0 {
            roff.control("PP", []);
        }
        roff.text([roman(*what)]);
        verbatim(roff, lines);
    }
}

// rbw-agent reads its arguments by hand, and starts an agent when given
// one it doesn't know, --help included, so its page is described here. Keep
// the options in step with Mode::from_args in src/bin/rbw-agent/daemon.rs.
fn agent_page() -> anyhow::Result<Vec<u8>> {
    let cmd = clap::Command::new("rbw-agent")
        .about("the background agent of rbw")
        .long_about(
            "rbw-agent holds the keys of the unlocked vault in memory, \
             the way ssh-agent and gpg-agent do, so that rbw commands \
             read the vault without asking for the master password each \
             time. It locks the vault after lock_timeout seconds without \
             use, syncs the local copy of the vault every sync_interval \
             seconds, and serves the SSH keys stored in the vault as an \
             SSH agent (see rbw ssh-agent).\n\n\
             rbw starts the agent when a command needs it, and \
             rbw stop-agent stops it, so there is rarely a reason to run \
             it by hand. rbw starts the rbw-agent installed beside it, or \
             the one RBW_AGENT names. Each profile (RBW_PROFILE) has an \
             agent of its own.\n\n\
             Without an option, rbw-agent becomes a daemon, which logs to \
             agent.err in the profile's data folder \
             (~/.local/share/rbw/agent.err on Linux). It exits with status \
             23 when an agent of the profile already runs.",
        )
        .override_usage("rbw-agent [--no-daemonize | --service]")
        .disable_help_flag(true)
        .disable_version_flag(true)
        .arg(
            clap::Arg::new("no-daemonize")
                .long("no-daemonize")
                .action(clap::ArgAction::SetTrue)
                .help("Stay in the foreground and log to stderr"),
        )
        .arg(
            clap::Arg::new("service")
                .long("service")
                .action(clap::ArgAction::SetTrue)
                .help(
                    "Run as the login service that rbw ssh-agent install \
                     sets up, with the sockets that systemd or launchd \
                     opened for it",
                ),
        );
    let mut extra = Roff::new();
    see_also(&mut extra, &["rbw", "rbw-stop-agent", "rbw-ssh-agent"], &[]);
    page(&cmd, &extra)
}

#[cfg(test)]
mod test {
    use clap::CommandFactory as _;

    #[test]
    fn a_page_for_each_command() {
        let dir = tempfile::tempdir().unwrap();
        super::write(crate::Opt::command(), dir.path()).unwrap();
        let read = |name: &str| {
            std::fs::read_to_string(dir.path().join(format!("{name}.1")))
                .unwrap()
        };

        let top = read("rbw");
        assert!(top.starts_with(".ie \\n(.g .ds Aq \\(aq\n"));
        assert_eq!(top.matches(".ds Aq").count(), 2, "one preamble");
        assert!(top.contains(".TH rbw 1  \"rbw-ng "));
        assert!(top.contains(".SH EXAMPLES"));
        assert!(top.contains("rbw\\-item(1)"));
        assert!(read("rbw-item").contains("rbw\\-item\\-get(1)"));
        assert!(read("rbw-item-get").contains(
            ".SH \"SEE ALSO\"\n\\fBrbw\\fR(1), \\fBrbw\\-item\\fR(1)"
        ));
        assert!(read("rbw-list").contains("Also run as \\fBrbw ls\\fR."));
        assert!(read("rbw-agent").contains(
            "\\fBrbw\\-agent\\fR [\\-\\-no\\-daemonize | \\-\\-service]"
        ));

        // the long help without the short help it starts with
        let add = read("rbw-add");
        let description = &add[add.find(".SH DESCRIPTION\n").unwrap()..];
        assert!(description.starts_with(".SH DESCRIPTION\nThis command"));

        // no page for clap's help subcommands
        let mut names = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect::<Vec<_>>();
        names.sort();
        assert!(names.iter().all(|name| !name.contains("help")));
        assert!(names.contains(&"rbw-ssh-agent-install.1".to_string()));
    }
}
