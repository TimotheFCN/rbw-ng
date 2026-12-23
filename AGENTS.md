# Working on rbw-ng

Notes for anyone, person or coding agent, changing this repository. The
[README](README.md) covers the layout of the code and how to run a
development build.

## Downstream: rbw-desktop

[rbw-desktop](https://github.com/TimotheFCN/rbw-desktop) (shipped as
Fastwarden) bundles rbw-ng and drives the `rbw` command line, usually
checked out next to this repository as `../rbw-desktop`. It pins a release
of rbw-ng and its commit in its `packaging/rbw-ng.env`, and also tests
against rbw-ng's `main`. What it relies on:

* Everything [docs/scripting.md](docs/scripting.md) describes: commands,
  flags, environment variables (`RBW_NONINTERACTIVE`, `RBW_ERROR_FORMAT`,
  `RBW_PROFILE`, sessions) and exit statuses.
* The JSON that commands print: field names, types, and which fields are
  there when empty.
* The error codes of `RBW_ERROR_FORMAT=json`. They stay the same from one
  release to the next; add new ones rather than renaming.
* Two functions of [tools/scripting-check](tools/scripting-check), which
  rbw-desktop's `tools/e2e` loads as a Python module to set up its test
  accounts:
  * `register(server, email, password)` creates an account and returns its
    public key (DER).
  * `share_login(server, email, password, public_der)` gives that account an
    organization with shared items, some of which ask for the master
    password again.

  Keep their names and arguments, keep the file importable (no work at
  import time, `main()` only under `if __name__ == "__main__"`), and import
  `cryptography` inside functions, as the file does now.

A change to any of these is a change for rbw-desktop too. Note it in
CHANGELOG.md, update docs/scripting.md, and run rbw-desktop's checks against
your branch (below) before opening the pull request.

## Checks

CI ([.github/workflows/tests.yaml](.github/workflows/tests.yaml)) runs all of
these. Run them before opening a pull request:

```sh
cargo fmt --check
cargo clippy --all-targets --all-features -- -Dwarnings
cargo test --all-features
cargo deny check                  # needs cargo-deny
tools/check-macos                 # the macOS code, linted from Linux
shellcheck packaging/*.sh packaging/*/*.sh tools/check-macos tools/generate_wordlist tools/release
```

`--all-features` includes `fido2`, which on Linux needs `libudev-dev` and
`pkg-config`. CI also runs clippy on the default build, which has stand-ins
for what `fido2` leaves out, and tools/scripting-check on both builds.

The Linux release is a static musl build, without `fido2`. To build it, add
the `x86_64-unknown-linux-musl` target with rustup and install `musl-tools`,
whose `musl-gcc` compiles aws-lc-sys, the C part of the TLS library.

`tools/check-macos` needs the `aarch64-apple-darwin` target (it adds it with
rustup if missing). It type-checks and lints everything behind
`cfg(target_os = "macos")`, but links and runs nothing; the macOS CI job is
the first place that code runs.

`tools/scripting-check` drives `rbw` against a real server. Build first
(`cargo build`; clippy and tests don't refresh `target/debug/rbw`), then
start a throwaway Vaultwarden and run it:

```sh
docker run -d --rm --name rbw-check -p 127.0.0.1:8080:80 \
  -e SIGNUPS_ALLOWED=true -e I_REALLY_WANT_VOLATILE_STORAGE=true \
  -e LOGIN_RATELIMIT_MAX_BURST=1000 -e LOGIN_RATELIMIT_SECONDS=1 \
  -e UNAUTHENTICATED_RATELIMIT_MAX_BURST=1000 -e UNAUTHENTICATED_RATELIMIT_SECONDS=1 \
  vaultwarden/server:1.37.5
tools/scripting-check --server http://127.0.0.1:8080
docker stop rbw-check
```

It needs Python 3.10+ with `cryptography`. `--bin DIR` runs another build,
such as `target/release`. Without the raised rate limits, it fails late with
HTTP 429.

`--mail HOST:PORT` checks two-step codes sent by email, and nothing else.
The check listens there for the server's mail, so it has to be an address
the container reaches, and the server one of its own, as a Vaultwarden
that sends mail wants invitations accepted by mail. Start a second one as
above, on another port, with `-e SMTP_HOST=172.17.0.1 -e SMTP_PORT=8025
-e SMTP_SECURITY=off -e SMTP_FROM=vaultwarden@example.com` (Docker's
gateway, from `docker network inspect bridge`), and pass its `--server`
with `--mail 172.17.0.1:8025`.

`--v2` also checks accounts with Bitwarden's newer ("V2") account
encryption. It needs `vaultwarden/server:testing` (CI pins the digest in
tests.yaml), started as above, and a `cryptography` with ML-DSA, which
distributions' packages may lack:

```sh
python3 -m venv /tmp/rbw-venv && /tmp/rbw-venv/bin/pip install 'cryptography>=51'
/tmp/rbw-venv/bin/python tools/scripting-check --server http://127.0.0.1:8080 --v2
```

The same Python code writes `src/testdata/v2-account.json`, the V2 account
that the unit tests read: `tools/v2-fixtures` makes it again, with new keys,
when the tests need more of it.

When a change touches the command line, its JSON or its error codes, also
run rbw-desktop's checks against your checkout:

```sh
cd ../rbw-desktop
cargo clippy --locked --all-targets -- -D warnings
RBW_NG=../rbw-ng tools/e2e
```

## Pull requests

* `main` takes changes only through pull requests. The one required check is
  `ci-ok`, which passes when every other job in tests.yaml does.
* Add a bullet under `## [Unreleased]` in [CHANGELOG.md](CHANGELOG.md) for
  anything a user would notice, under `### Added`, `### Changed` or
  `### Fixed`. CHANGELOG.md merges with git's union driver
  ([.gitattributes](.gitattributes)), so two pull requests that both add
  bullets don't conflict when you merge `main` into your branch locally.
  GitHub's own conflict check ignores that driver: if it reports a conflict,
  merge `main` locally and push.
* Keep commits focused, with messages that say what changed and why. No
  fixup or work-in-progress commits in a pull request.
* macOS runners are scarce. On a pull request, `ci-ok` lets through a macOS
  job that was cancelled before any runner took it, with a warning that
  macOS wasn't tested. If that happens, re-run the workflow once so that
  macOS is tested before merging. Pushes to `main` and releases always
  require macOS to pass.
* Actions are pinned to full commit hashes with the version in a comment
  (`uses: owner/action@<sha> # vX.Y.Z`). Look the hash up
  (`git ls-remote https://github.com/OWNER/ACTION refs/tags/vX.Y.Z`); never
  write one from memory. Dependabot proposes updates weekly.

## Releases

1. `tools/release X.Y.Z` sets the version in Cargo.toml and Cargo.lock and
   moves the `[Unreleased]` bullets under `## [X.Y.Z] - DATE`. It prints the
   commands that follow: a pull request for the release commit, then, once it
   is merged, the tag.
2. Pushing the tag starts
   [.github/workflows/release.yaml](.github/workflows/release.yaml). It runs
   the whole test suite on the tagged commit, builds and checks the Linux
   archives and .deb packages and both macOS archives, and attaches them to a
   draft release.
3. The `publish` job waits for approval in the `release` environment, then
   publishes the GitHub release, the crate, the Homebrew formula and the AUR
   package. Each channel can be turned off with a repository variable
   (`ENABLE_CRATES_IO`, `ENABLE_HOMEBREW`, `ENABLE_AUR` set to `false`).

To run a release again, `gh workflow run release.yaml --ref X.Y.Z`. A
published release keeps its assets.
