# rbw-ng

`rbw-ng` is a maintained continuation of [`rbw`](https://github.com/doy/rbw),
the unofficial command line client for [Bitwarden](https://bitwarden.com/) and
[Vaultwarden](https://github.com/dani-garcia/vaultwarden). It is a drop-in
replacement. The commands are still `rbw` and `rbw-agent`, and it reads the
same configuration and local database, so switching needs no setup.

The official Bitwarden CLI is stateless. You unlock it, then pass a session key
around in an environment variable for every command. `rbw` runs a background
agent that holds the keys in memory instead, the way `ssh-agent` and
`gpg-agent` do, so `rbw get github` just works until the agent locks again.

`rbw` has had no commits since its 1.15.0 release in December 2025, while
Bitwarden and Vaultwarden kept changing (see the [maintainership
discussion](https://github.com/doy/rbw/issues/338)). `rbw-ng` merges the
pending pull requests that hold up to review, fixes what is still broken and
keeps up with server changes. Contributors' commits keep their authorship.

Documentation lives in the [wiki](https://github.com/TimotheFCN/rbw-ng/wiki).

Prefer a window? [Fastwarden](https://github.com/TimotheFCN/rbw-desktop) is a
desktop app for macOS and Linux built on rbw-ng. It comes with its own `rbw`
and `rbw-agent` and can put that `rbw` on your `PATH`, so it replaces a
separate install of rbw-ng.

## Features

* A background agent that keeps the vault unlocked between commands, locks
  after a timeout and syncs on its own.
* Read logins, secure notes, custom fields, TOTP codes and password history.
  Output as text or JSON, or copy to the clipboard.
* Add and edit entries from the editor or stdin, down to a single field with
  `rbw edit --field`.
* A password generator, including diceware passphrases from the EFF word list.
* A built-in SSH agent that serves the SSH keys stored in your vault, and can
  ask before each signature, showing what it is for and which programs ask,
  or remember an approval for a while (`ssh_confirm_ttl`). On a locked
  vault, it can wait for an approval from another Bitwarden device
  (`ssh_unlock_with_device`).
* Touch ID unlock on macOS, backed by a Secure Enclave key that never leaves
  the chip.
* Self-hosted servers and Vaultwarden, SSO login, email, authenticator app,
  YubiKey OTP and security key (FIDO2/U2F) two-factor, client certificates and
  extra HTTP headers for servers behind Cloudflare Access or another proxy.
* Post-quantum key exchange (X25519MLKEM768) with servers and proxies that
  know it.
* Servers with a certificate of a private authority or of their own
  ([docs/scripting.md](docs/scripting.md#certificates)).
* HTTP and SOCKS5 proxies, from `HTTPS_PROXY`, `ALL_PROXY` and `NO_PROXY`
  ([docs/scripting.md](docs/scripting.md#proxies)).
* Profiles, to use several accounts side by side.
* An interface for other programs: logging in and unlocking without a
  terminal, sessions, and entries as JSON in Bitwarden's item format
  ([docs/scripting.md](docs/scripting.md)).

What changed since `rbw` 1.15.0 is in the [changelog](CHANGELOG.md).

## Getting started

### Install

| Platform | Command |
| --- | --- |
| macOS, Linux (Homebrew) | `brew install timothefcn/tap/rbw-ng` |
| Debian, Ubuntu | download the `.deb` from the [latest release](https://github.com/TimotheFCN/rbw-ng/releases/latest), then `sudo apt install ./rbw-ng_*.deb` |
| Any, with Rust 1.88+ | `cargo install --locked rbw-ng` |
| Any, prebuilt | `cargo binstall rbw-ng` |

The [releases page](https://github.com/TimotheFCN/rbw-ng/releases) also has
archives for Linux (x86_64 and arm64, statically linked) and macOS (Intel and
Apple Silicon). The [Installation](https://github.com/TimotheFCN/rbw-ng/wiki/Installation)
page covers each method and building from source.

The packages and archives come with man pages: `man rbw`, and a page for
each command, such as `man rbw-get`. After `cargo install` or
`cargo binstall`, `rbw gen-man ~/.cargo/share/man/man1` writes them where
`man` looks for the commands in `~/.cargo/bin`.

Security keys as the second step of a login need the `fido2` feature. The
macOS archives, and so Homebrew on macOS, have it. The Linux archives and
packages are linked statically and can't, since it needs the system's
libudev: build with `cargo install --locked rbw-ng --features fido2`, with
`libudev-dev` (or your distribution's libudev headers) and `pkg-config`
installed.

Coming from `rbw`? Uninstall it first, since both packages install `rbw` and
`rbw-agent`, then run `rbw stop-agent` so the new agent starts. Your
configuration and vault carry over.

`rbw` asks for your master password through
[pinentry](https://www.gnupg.org/related_software/pinentry/). Most Linux
desktops have one installed. On macOS, install `pinentry-mac` and select it:

```sh
brew install pinentry-mac
rbw config set pinentry pinentry-mac
```

### First run

```sh
rbw config set email you@example.com
# Only for a self-hosted server or Vaultwarden:
rbw config set base_url https://vault.example.com

rbw register   # only for bitwarden.com, see below
rbw sync       # log in and download the vault
rbw ls         # list entries, unlocking the vault if needed
rbw get github
rbw get github --field username
rbw code github   # current TOTP code
rbw attachment list github
rbw attachment get github --name codes.pdf --output codes.pdf
rbw attachment add github --file codes.pdf
```

Commands log in and unlock on their own as needed. `rbw lock` locks the vault
and `rbw purge` logs out. `rbw help <command>` describes each command.

The official server at bitwarden.com tends to block command line clients as
bots. Run `rbw register` once per device before logging in. It asks for your
[personal API key](https://bitwarden.com/help/personal-api-key/).

To go further, see
[Configuration](https://github.com/TimotheFCN/rbw-ng/wiki/Configuration),
[the SSH agent](https://github.com/TimotheFCN/rbw-ng/wiki/SSH-agent) and
[Touch ID](https://github.com/TimotheFCN/rbw-ng/wiki/Touch-ID).

## Development

You need Rust 1.88 or newer, and a pinentry to try commands by hand. On
Linux, `--all-features` includes `fido2`, which needs libudev's headers
(`libudev-dev`) and `pkg-config`.

```sh
git clone https://github.com/TimotheFCN/rbw-ng
cd rbw-ng
cargo build
cargo test
```

The code is in three parts:

* `src/bin/rbw` is the command line client. It parses arguments and talks to
  the agent over a Unix socket.
* `src/bin/rbw-agent` is the agent. It holds the keys, talks to the server,
  syncs, and runs the SSH agent and the Touch ID prompts.
* `src/` holds the library both share: the API client (`api.rs`), the
  encryption (`cipherstring.rs`, `identity.rs`, and for Bitwarden's newer
  account encryption `cose.rs`, `xaes.rs` and `blob.rs`), the local
  database (`db.rs`), the configuration (`config.rs`) and the agent protocol
  (`protocol.rs`).

To try a development build without touching your own vault and agent, use a
separate profile. `rbw` starts the `rbw-agent` beside it, so
`target/debug/rbw` runs the agent you just built (`RBW_AGENT` names
another):

```sh
export RBW_PROFILE=dev
target/debug/rbw config set email you@example.com
target/debug/rbw config set base_url http://localhost:8000
target/debug/rbw sync
```

A local [Vaultwarden](https://github.com/dani-garcia/vaultwarden) container
makes a good test server. The agent logs to `~/.local/share/rbw-dev/agent.err`
on Linux.

CI runs these on Linux and macOS. Run them before opening a pull request:

```sh
cargo fmt --check
cargo clippy --all-targets --all-features -- -Dwarnings
cargo test --all-features
cargo deny check   # needs cargo-deny
tools/check-macos  # the macOS code, linted from Linux
```

[AGENTS.md](AGENTS.md) lists the other checks, among them
`tools/scripting-check` against a real server, and what rbw-desktop relies
on.

Add a line under the next version in [CHANGELOG.md](CHANGELOG.md) for
anything a user would notice. Pull requests first opened against `rbw` are
welcome too, and keep their author.

`tools/release X.Y.Z` prepares a release. Pushing its tag runs
[.github/workflows/release.yaml](.github/workflows/release.yaml), which tests,
builds and drafts the release, then publishes it once approved. The
[Releasing](https://github.com/TimotheFCN/rbw-ng/wiki/Releasing) page lists the
steps.

## License

MIT. See [LICENSE](LICENSE).
