# Changelog

## [Unreleased]

### Added

* Connections to servers now prefer a post-quantum key exchange,
  X25519MLKEM768: what someone records of them today can't be decrypted by a
  quantum computer later. Servers that accept nothing else now work, and those
  that don't know it work as before (original idea: Adrien le Maire,
  doy/rbw#404).
* `rbw config set ca_cert_path PATH` names a PEM file with certificates to
  trust besides the system's: that of a private certificate authority, or a
  server's own. rbw uses it on Linux and macOS, for the server, its
  notifications, the hosts of attachments and `https` proxies. Before, this
  took `SSL_CERT_FILE` in the environment of the agent.

### Changed

* On macOS, macOS itself now checks the servers' certificates. A certificate
  that the Keychain trusts works, and one that macOS knows was revoked doesn't.
  A server's certificate has to be made for servers (`serverAuth`), also when
  it comes from a private authority, and to last for 825 days at most, as for
  Safari.
* On macOS, rbw no longer reads `SSL_CERT_FILE` and `SSL_CERT_DIR`. Use
  `ca_cert_path`, or add the certificate to the Keychain. If they made rbw
  trust your own authority alone, that limit is gone: `ca_cert_path` adds to
  the certificates that macOS trusts, and doesn't replace them.
* On a system without any certificates, such as a small container, the error
  of an `https` request says so. It said `UnknownIssuer`.
* `rbw config set client_cert_path` checks the file: it has to hold a
  certificate and its key, not encrypted. A wrong one was saved, and failed
  each request later. In JSON, the error of a file that can't be used is now
  `invalid_input`, also for a request. It was `other`.
* rbw-ng is no longer built or tested for Android, as nobody is known to use
  it there. It can come back if people ask for it.
* The `clipboard` Cargo feature is gone, since only Android builds turned it
  off. `--clipboard` is always there; leave `clipboard` out of `--features`
  when you build rbw-ng yourself.

### Fixed

* An `https` proxy that asks for a client certificate now also gets it
  (`client_cert_path`) for the notifications of an `http` server, as it did
  for other requests. The agent couldn't listen to them there.
* A relative `client_cert_path` is saved as an absolute one. The agent runs in
  another folder and couldn't find the file. Set yours again if it is
  relative.
* `rbw get --clipboard` and `rbw code --clipboard` fail when nothing could be
  copied. They exited with status 0, so that pasting gave what was copied
  before. In JSON, the error is `unsupported` when `rbw-agent` has no
  clipboard, as over SSH, and `not_found` when the entry doesn't have the
  value.
* `rbw get --full --clipboard` copies all of the entry. It copied line after
  line, which left only the last one, and printed the notes.
* `rbw get --clipboard` with `--raw`, `--list-fields` or
  `--list-editable-fields` copies what these show. It printed it, for `--raw`
  with every secret of the entry.
* `rbw get --field totp` fails when the secret makes no code, as `rbw code`
  does. It printed a warning and exited with status 0. For a value that the
  entry doesn't have, `rbw get --field` now says so on stderr.
* In JSON, the error of `rbw code` for an entry without a TOTP secret is
  `not_found`. It was `other`.
* `rbw get --list-fields` and `--list-editable-fields` say on stderr when a
  line break or a tab in a field's name was shown as `?`.
* rbw-ng builds with Rust 1.88 again, as its README says. A dependency of
  1.24.0 needed 1.89.

## [1.24.0] - 2026-12-23

### Added

* `rbw get --raw` gives each custom field's `linked_id`, which says what a
  linked field shows: Bitwarden's number for it, such as `101` for a login's
  password, and `null` for fields of other types.

### Changed

* `rbw get --field NAME` of a linked custom field prints the value it links
  to, such as the entry's password. It printed an empty line before.

### Fixed

* An `rbw` command and the agent that changed the local copy of the vault at
  the same moment could lose one of the two changes. When that was a refresh
  token the server had just replaced, the next renewal logged the profile
  out. Each change now holds a lock, a file next to the local copy whose name
  ends in `.lock`.
* Commands and syncs that found the login expired at the same moment each
  renewed it. At a server whose refresh tokens work only once, which
  Bitwarden's and Vaultwarden's don't, all but one failed with
  `not_logged_in`. One renews it now and the others wait for that.
* `rbw purge` could be undone by another `rbw` command that was saving a
  renewed login at that moment and put the local copy of the vault back.
* `rbw edit` damaged a password of several lines: it moved the lines after
  the first one to the notes. It refuses such an entry now and says to edit
  one value at a time, with `--field password` or `--field notes`, also when
  the new content is piped to it. In the
  editor, `rbw edit --field NAME` no longer changes the line breaks of a
  value that is saved as it was shown.
* A server error (HTTP 5xx) while rbw waits for a device approval, such as
  that of a proxy whose server restarts, no longer ends the approval. rbw
  asks again until the approval's deadline, as it does after a network error.
* A server that sent its answer a few bytes at a time could hold a login or a
  sync, and every command waiting for it, forever. An answer now has to come
  at 1 KB/s on average after its first minute, and within an hour.
* A connection that fails in the middle of the server's answer is reported as
  `network`. A login said `wrong_server` and other commands `server`, and it
  ended a device approval that was waiting.
* On a terminal, rbw shows more invisible characters of an entry's text as
  `?`, so that fewer names can pass for another: soft hyphens, Hangul
  fillers and others, and variation selectors and zero width joiners after
  characters that they don't change, such as Latin letters. Emoji and scripts
  that need them are shown as before. `rbw-fzf` does the same.
* A long secret without a digit in a server's error message, such as 1 in 200
  API key secrets, is left out of rbw's messages and logs like the others.
* `git-credential-rbw` took a line of an entry's username or notes that
  looked like `Username:` or `URI:` for the entry's own, so whoever shares an
  entry could choose the username that git sends. It reads the entry's JSON
  now, gives git the exact password, and refuses a username or password with
  a line break. It no longer sends the entry's URIs back to git as `host`,
  which has the address already.
* `rbw-rofi` could look up another entry than the one picked when a name or
  username had a `/`, a space or a quote. It picks entries by id now, as
  `rbw-fzf` does, and shows text that a terminal would act on as `?`. It
  needs Perl with JSON::PP, as `rbw-fzf` does.

## [1.23.0] - 2026-12-22

### Added

* SOCKS5 proxies: `ALL_PROXY`, `HTTPS_PROXY` and `HTTP_PROXY` can name one,
  with a user and password if it wants them. With `socks5h://`, the proxy
  looks up the server's name; with `socks5://`, rbw does. Every request
  failed with `unsupported scheme socks5` before.
* Attachments can be listed and downloaded. `rbw attachment list NAME` and
  `rbw attachment get NAME --name FILE --output PATH` find the entry as
  `rbw get` does; `rbw item attachment list ID` and `rbw item attachment
  get ID ATTACHMENT_ID --output PATH` take ids, for programs. Nothing
  is written to `PATH` before the whole file is downloaded and checked, a
  file that is there isn't replaced without `--force`, and `--stdout` writes
  to stdout instead. Attachments of entries that ask for the master password
  again ask for it. Old attachments without a key of their own are listed,
  but have to be upgraded in the web vault ("Fix encryption") before they
  can be downloaded.
* Attachments can be added and removed. `rbw attachment add NAME --file
  PATH` attaches a file, and `rbw attachment remove NAME --name FILE`
  removes one; `rbw item attachment add ID --file PATH` and `rbw item
  attachment delete ID ATTACHMENT_ID` take ids, for programs. `--stdin
  --name FILE` attaches what stdin gives. An attachment that is added never
  replaces one of the same name, and one that is removed is gone for good:
  attachments don't go to the trash. An upload that fails or is interrupted
  leaves nothing attached.
* `rbw item get` and `rbw item list --secrets` give each entry's
  `attachments` (`id`, `fileName`, `size` and `sizeName`), and every entry
  that `rbw item` prints has `hasAttachments`. Both are empty or `false` for
  a local vault from an earlier version until its next sync.
* `rbw item list --with-left-out` prints an object, `{"items":[…],
  "leftOut":[…]}`, so that a program can tell when the list is incomplete:
  `leftOut` has the id, the type and an error code of each entry that rbw
  can't read or whose type it doesn't know, such as passports. A damaged
  entry is there too, rather than fail the whole list. Without the option,
  nothing changes.

### Changed

* When the server refuses a request, the error says why, in the server's
  words, after the status: saving an entry whose notes are too long fails
  with `api request returned error: 400: The field Notes exceeds the maximum
  encrypted value length of 10000 characters.` instead of `api request
  returned error: 400`. So do the `message` of `RBW_ERROR_FORMAT=json` and
  that of `syncError` in `rbw status --json`; the reason doesn't change the
  error's code or the exit status. The server's text is kept to one line of at most
  500 characters, with control characters replaced and without what looks
  like a token, key or encrypted value.
* When `HTTPS_PROXY`, `HTTP_PROXY` or `ALL_PROXY` names a proxy that rbw
  can't use, requests to the servers it is for now fail with an error that
  names the variable. rbw ignored such a value before, and connected directly.
  Set the variable to nothing, or list the server in `NO_PROXY`, to connect
  without a proxy.
* Capitals and surrounding spaces in these variables, such as `SOCKS5H://`,
  no longer make rbw ignore them, and `socks://`, which GNOME sets, now names
  a SOCKS4 proxy, as it does for curl.

### Fixed

* On an account with Bitwarden's newer ("V2") encryption, a file attached
  by another client while rbw edited an item without a key of its own could
  end up unreadable: the edit gave the item a key. This is now much rarer:
  the edit fails with `conflict` instead, and if the file came at the very
  last moment, rbw first puts the item back as it was. Only if that fails
  too, or if another client changed the item since, an error (`local_state`)
  names the attachment that can't be opened anymore, or says that rbw can't
  tell.
* A program could have the agent encrypt values with the own key of an entry
  that asks for the master password again, without that password, and, on an
  account with Bitwarden's newer encryption, by editing the local copy of the
  vault, have it seal a whole item with that key. The agent now wants the
  entry to have been opened since the vault was unlocked. The first edit
  after the update makes it sync once.
* When a login or a token refresh failed in a way rbw doesn't know, the
  agent's log quoted the server's whole response, which could hold control
  characters and tokens. It now has only the server's message, made safe in
  the same way. So are the server's messages about a wrong password or code,
  which prompts show.
* The error of an SSO login that the identity provider ended quoted the
  address that the browser came back with as it was. It is now made safe in
  the same way.
* `rbw purge` during a sync could leave a temporary copy of the vault file
  in the cache folder, with the login's tokens and the encrypted entries,
  which nothing removed later. It now removes such copies, also ones left
  by an earlier purge or crash.
* `rbw purge` and `rbw purge --all` stopped at the first thing they couldn't
  remove, and left the rest: when the agent didn't stop, for example, the
  local vault and the session stayed. They now remove everything they can,
  and then fail with what is left.
* A server, or whoever answered in its place, could fill the computer's
  memory with an answer that never ended. rbw now reads at most 512 MiB of
  one, unpacked, which is room for a vault of over 100,000 entries, and
  says so when there is more.
* With `client_cert_path` set, a redirect of the server's to another one took
  the client certificate there, if that one asked for it. And with
  `extra_headers` set, these went along to another port of the same host, or
  from `https` to `http`. With either set, rbw now follows only redirects
  within the same scheme, host and port, and from `http` to `https` at the
  usual ports.
* The agent's connection to the server's notifications ignored
  `HTTPS_PROXY`, `HTTP_PROXY`, `ALL_PROXY` and `NO_PROXY`, so behind a
  proxy, changes made elsewhere only showed up at the next periodic sync.
  It now goes through the proxy, in a tunnel (`CONNECT`) for an HTTP proxy,
  and also presents the client certificate (`client_cert_path`), so servers
  that ask for one send notifications too.
* A server or proxy that took the connection for the notifications and never
  answered held up the sync that opened it, and every other command with it.
  The agent now connects in the background, and gives up after 30 seconds.
* An entry whose id held `..` or `/` could send a change to another place of
  the server: with a local vault that someone had doctored, or an answer
  changed on its way, `rbw remove` could delete a folder. rbw now refuses
  such an id before it sends anything.
* A new device verification code that bitwarden.com refused was called an
  incorrect two-step login code. The error now says that it is incorrect or
  older than 5 minutes, when these codes expire, and how to get a new one.
* When the sync right after a login failed, because the connection dropped for
  example, logging in again failed with `not logged in` until `rbw sync` had
  worked once. `rbw login` now syncs again instead.
* A name, username or folder with a line break or a tab in it could make a
  line or a column of its own in `rbw list` and `rbw search` when a program
  read them, though not on a terminal. Another member of an organization
  could name an entry so that a script took part of the name for another
  entry. Line breaks and tabs in a field are now printed as `?` in a pipe
  too; the other characters stay as they are there. The same goes for
  `--list-fields`, `--list-editable-fields`, `rbw get --field uris` and
  `--field address`, `rbw history` and `rbw profiles`. In `rbw history`, a
  line break or a tab in an old password is now `?` on a terminal too, where
  the rest of the password took lines of its own before; `rbw get --raw` has
  the exact password. JSON output and single values, such as a password or a
  note, are exact as before.

## [1.22.1] - 2026-12-20

### Fixed

* A lookup by name or address (`rbw get`, `rbw code`, `rbw history`, `rbw
  edit`, `rbw remove`) could find an entry that another member of an
  organization shared instead of your own. When several entries matched, rbw
  took the only one without a username, or the only one in no folder, if
  none was asked for, and it took an entry with the exact name over one
  whose name only held what was typed. Anyone who can write to a collection
  you can read could share an entry with the name or address of one of yours
  and no username, or with the shorter name you type for yours; and a shared
  entry is in no folder until you file it, so it won over one of yours in a
  folder even with your username. `rbw get NAME` then printed a password
  they chose, which a script would log in with, and `rbw edit NAME` saved
  the password you typed into their entry, where they could read it. Now, as
  soon as an organization's entry is among several matches, or is the only
  exact match while a personal entry matches what was typed (name or
  username) in part, the lookup fails as ambiguous (`multiple entries
  found`, code `other`), with `--org` and `--collection` too. The error
  gives each match on a line of its own: its id, `personal` or its
  organization, and its name quoted. Scripts that relied on rbw choosing
  between a personal and a shared entry have to give the whole name, the
  username, `--folder`, `--org`, `--collection` or the id. Among personal
  entries only, a lookup chooses as before; in a vault whose entries are all
  in organizations, it no longer chooses. `git-credential-rbw` now tries a
  looser form of the address only when no entry that rbw can read matched,
  not when several did, rbw can't tell which is meant, or an archived entry
  has the address; on a terminal, it shows rbw's errors with control
  characters replaced, as rbw does.

## [1.22.0] - 2026-12-20

### Added

* `rbw status --json` says why the vault stopped syncing: `syncError` is
  `null` when the last sync succeeded, or holds the error code, message and
  time of the last one that failed, whether the agent synced on its own, a
  notification from the server started it, or it was `rbw sync` or the sync
  after a change. The next sync that succeeds clears it. `rbw profiles --json
  --status` has it for each profile, and `rbw status` adds a line on stderr,
  where a terminal gets the characters it would act on as `?`, as in error
  messages, since the message can quote the server. It is kept in the local
  copy of the vault, so `rbw status` still starts no agent and asks no
  server, and it outlives a restarted agent and a locked vault. A sync that
  finds the login no longer accepted logs the profile out as before, and its
  `not_logged_in` error stays until `rbw login`; `not_logged_in` can also
  come with a profile still logged in, so `status` alone says whether it is
  (original idea: Jie Niu, doy/rbw#397).
* Man pages: `man rbw`, a page for each command (`man rbw-get`,
  `man rbw-item-get`) and `man rbw-agent`, made from the same definitions
  as `--help`. The release archives, the `.deb` packages, Homebrew and the
  AUR package install them. `rbw gen-man DIR` writes them, for an install
  with `cargo install` or `cargo binstall` (original idea: Nadzeya Hutsko,
  doy/rbw#360).
* `--has-totp` on `rbw list` and `rbw search` keeps only the logins that
  have an authenticator (TOTP) key, the ones `rbw item list` marks with
  `login.hasTotp`, without decrypting the keys. It combines with the other
  options, `--archived` included.

### Changed

* `rbw list`, `rbw search`, and the lookup by name or address of `rbw get`,
  `rbw code`, `rbw history`, `rbw edit` and `rbw remove` leave archived
  entries out, as `rbw item list`, the SSH agent and the official clients
  already do. An archived entry with the name or the address of a live one
  no longer makes `rbw get NAME` fail as ambiguous. A name that an archived
  entry matches more closely than any live one (exactly, where live ones
  only hold it) no longer finds it, nor the live entry: the command fails
  as for a name that finds nothing (code `other`), with an error that says
  an archived entry matches. An archived entry is still found by its id, and
  `rbw list --archived` and `rbw search --archived` list the archived
  entries instead of the others.
* `rbw get` and `rbw code` fail when a value they were asked to print
  doesn't decrypt, instead of printing nothing or an empty line and exiting
  with status 0, which a script took for an empty password. The error names
  the value, has the code of the failure with `RBW_ERROR_FORMAT=json`, and
  nothing is printed or copied to the clipboard. `rbw get NAME`,
  `--field` and `rbw code` need only the value they print, `--list-fields`
  the names of the custom fields, and `--full` every value it prints; the
  others get a warning on stderr. `--raw` needs every value of the entry,
  the folder name and the password history included. In turn, a custom
  field or an old password that doesn't decrypt no longer fails every
  `rbw get` of the entry, only those that print it (`rbw history`, for an
  old password). A value that the entry doesn't have, or an empty one, is
  no failure, as before.

### Fixed

* An SSO login (`sso_id` set) no longer waits forever for the browser to
  come back. It gives up after 10 minutes, saying which address the browser
  had to reach, and stops at once when `rbw login` is interrupted, which
  also frees the port it listened on. `rbw login` prints the address of the
  SSO page, so that the login can be finished when no browser opens, as on
  a computer without one, or when one opens on another computer, as under
  WSL; failing to open a browser no longer fails the login.
* Ctrl-C at a pinentry prompt that `rbw` opened, as for `rbw unlock`, `rbw
  login`, a two-step code, a security key's PIN or an entry that asks for
  the master password again, closes the prompt. A terminal pinentry such
  as pinentry-tty used to stay, reading what was typed in the terminal,
  and the agent waited for its answer, so the next command that needed
  the master password hung. The agent interrupts the prompt as Ctrl-C
  typed at it would, so that it puts the terminal back, and kills it if
  it is still there 5 seconds later. The same goes for a program that
  ends the `rbw` process it started.
* `rbw` run inside direnv, or by any program that reads its output through
  a pipe it also passed on to `rbw`, no longer hangs when it has to start
  the agent. The agent inherited every file `rbw` had open besides stdin,
  stdout and stderr, such as the pipe at fd 3 that direnv reads an
  .envrc's exports from, and kept it, so direnv waited until the agent
  stopped. `rbw` no longer passes those files on to the agent it starts.
* A custom field that doesn't decrypt, in any entry, no longer makes
  `rbw search` and every lookup by name or address (`rbw get NAME` and the
  like) fail: it is left out of the search, with one warning for the entry
  on stderr.
* A lookup by name whose exact matches the username or folder didn't
  settle went on to the entries whose name only holds it, and could act
  on one of those: with two `GitHub` logins (alice and bob) and a secure
  note `GitHub recovery codes`, `rbw get GitHub` printed the note and
  `rbw remove GitHub` deleted it, with status 0. Such a lookup now fails as
  ambiguous, naming the exact matches.
* A value in a format `rbw` can't decrypt, such as the AES-CBC format
  without a MAC (cipher string type 0) of very old accounts, in any entry,
  no longer makes `rbw list`, `rbw search`, `rbw item list` and every
  lookup by name or address (`rbw get NAME` and the like) fail with
  `unsupported`. An entry that they can't read for it (its name, or a value
  that `rbw item list` shows) is left out, with one warning line for all
  such entries on stderr and how to fix them once. A folder name in that
  format leaves its entries in a folder `rbw` doesn't know. The entry is
  still read by its id, and fails with `unsupported` where the command
  needs the value, as for any value that doesn't decrypt.
* A lookup by name or address no longer acts on another entry because of
  one it can't read. An entry might be the one meant when its name is in
  a format `rbw` can't decrypt, or when its folder (with `--folder`), its
  username (with a username) or, for an address, one of its addresses
  can't be read; before, such an entry was passed over, and a lookup could
  find another: with an unreadable address on `GitHub`, `rbw get
  https://github.com/login` found an entry for `https://github.com/enterprise`.
  Now, when such an entry might match and the lookup would otherwise find
  an entry, it fails, with the code of what can't be read, naming up to
  five such entries and saying to give the id: with an unreadable `GitHub`
  and a `GitHub Enterprise`, `rbw remove GitHub` removes nothing. When
  nothing that `rbw` can read matches, it fails as before as finding no
  entry, and names them.
* `rbw get --full` shows the custom fields of secure notes, cards and
  identities, as it did for logins and SSH keys. A linked field says which
  value of the entry it shows, as `(linked to password)`, instead of an
  empty value, and a boolean field without a value shows `false`.
* `rbw add --help` no longer breaks a line of its description in two.
* `rbw edit` lost every line of a login's or secure note's notes that
  started with `#`, as Markdown headings written in another Bitwarden
  client do, even when the person changed only the password or changed
  nothing: notes that were only `# Recovery` came back empty. It also saved
  the entry when nothing had changed, giving it a new revision. Now only
  the help text that `rbw` puts in the editor is removed. When the password
  and the notes are unchanged, nothing is sent and `rbw edit` says so and
  exits with status 0, and a value that didn't change is kept exactly as
  the server had it, blank lines, trailing spaces and all. `rbw add` keeps
  `#` lines in a new entry's notes too, and input piped to either command
  follows the same rules.
* The SSH agent signs with ECDSA keys (P-256, P-384 and P-521). It listed
  them, but every signature failed, so `ssh` said "agent refused operation".
  `rbw item create` and the agent also read the ECDSA keys whose private
  value OpenSSH writes shorter than the curve's size, as it does for a
  quarter of P-521 keys and one in 512 of the others: `rbw item create`
  refused them as no OpenSSH private key, and the agent couldn't sign with
  them.
* The SSH agent no longer lists security keys (`sk-ssh-ed25519@openssh.com`,
  `sk-ecdsa-sha2-nistp256@openssh.com`) kept in the vault. It can't sign
  with them, and listing them made `ssh` ask it instead of the security key:
  now `ssh` uses the key from its key file. The agent's log says which
  entries it leaves out, and why (original idea: Aldo Borrero,
  doy/rbw#326).
* The SSH agent says in its log why it refuses an RSA signature with SHA-1
  (`ssh-rsa`), which a server too old for `rsa-sha2-256` asks for, instead
  of `Encoding(Length)`, and refuses it before unlocking the vault or asking
  for confirmation. An entry whose private key can't be read no longer
  stops the agent from signing with another entry that has the same key.

## [1.21.0] - 2026-12-19

### Added

* The `ssh_confirm` prompt says what a signature is for, such as logging in
  as `git` to the server with a given host key, or signing for `git` with
  `ssh-keygen -Y sign`. It lists the programs behind the request, one per
  line under the program that asked, instead of naming only the parent of
  the `ssh` that connected. Each is named by what it was run as, plus the
  kernel's name for it when that differs, so a CLI that runs on node or
  Python is named after its script. Names can't add or hide lines. On Linux,
  pinentry gets a whole question, and the prompt goes away when the
  program that asked hangs up. (m11y, #20)
* `ssh_confirm_ttl`, in seconds, lets `ssh_confirm` remember an approval for
  that long, or until the vault locks. `0`, the default, still asks for
  every signature. An approval holds for one key, one target, and the
  programs the prompt listed and any they start. On macOS, where it isn't
  known how much of a long text the Touch ID dialog shows, the prompt
  lists at most five programs. For a login, the target is the user and the
  server's host key, on a connection that `ssh` made and bound to that
  server with `session-bind@openssh.com`. For `ssh-keygen -Y sign`, as git
  uses to sign commits, it is the namespace, on a connection that
  `ssh-keygen` made. An agent forwarded by OpenSSH (`ssh -A`, 8.9 or
  later), and anything else the agent can't tie to a target, is asked
  every time. A relay of the agent's socket (socat, `ssh -R` onto it, a
  container's socket service) isn't known to be forwarded: a login through
  one is kept only when the relay itself is `ssh`. The programs
  covered stop below the nearest interactive shell (one started without
  `-c` or a script), or below a known multiplexer, display server or
  compositor. They never include another user's process. Without such a
  shell, at most the program that asked and its parent are covered.
  Programs are matched by pid and start time, and shells by the kernel's
  name for them. A connection is tied to the process that made it when the
  agent accepts it (with a pidfd on Linux 6.5 and later): if that process
  has exited by the time a signature needs its programs, or its pid has
  gone to another, the request is asked about as coming from an unknown
  program and is never covered. Changing `ssh_confirm_ttl` applies to a
  running agent without locking the vault, and drops the approvals given
  so far. `rbw config show` lists it. (m11y, #20)
* `rbw unlock --device` lets an already logged-in profile unlock after
  approval in another Bitwarden app. Compare the request fingerprint shown
  in the terminal before approving. The command can refresh an expired
  login, works without a local GUI or master password prompt, and reports
  separate scripting errors for denied, expired, and canceled requests.
  Commands that wait at once share one request, and unlocking with the
  master password while they wait lets them succeed. The approval polling
  interval is configurable (20 seconds by default) (Bjørn Polat-Snoen, #27).
* `RBW_UNLOCK=device` makes any command that finds the vault locked, such
  as `rbw get`, unlock it with device approval first, for programs that run
  one command and can't show pinentry. The fingerprint and progress go to
  stderr, so stdout holds only the value. `RBW_SESSION` still comes first,
  and the command waits for the approval even with `RBW_NONINTERACTIVE`
  (Bjørn Polat-Snoen, #36).
* `rbw config set ssh_unlock_with_device true` lets SSH key listing and
  signing requests on a locked vault wait for device approval, including on
  headless systems, and go on once it is approved. They share the request
  with `rbw unlock --device`, and an unlock with the master password
  meanwhile lets them go on. On Linux, the fingerprint and the programs
  that asked appear in the requesting terminal; `rbw ssh-agent approval`
  prints the fingerprint for a tool to relay, or with `--json` the programs
  too, and fails with `ssh_approval_not_pending` when no request waits. A
  connection that OpenSSH forwarded (`ssh -A`) never starts an approval,
  and after a denial or a timeout, SSH requests start none for a minute,
  or for 30 seconds after every request for one stopped waiting
  (Bjørn Polat-Snoen, #33).

* Security keys (FIDO2, or U2F for older keys) as the second step of a
  login, for accounts that have one. In a terminal, `rbw` asks to touch the
  key, and for its PIN through pinentry when the key wants one; an account
  with an authenticator app or YubiKey OTP too still asks for that code
  first, and one with email too goes on with an emailed code when no key is
  touched in time or the person cancels. Programs log in with `--method 7`,
  with the PIN, if any, in `RBW_CODE`; new error codes say when the key
  wants its PIN, the PIN is wrong or blocked, the key isn't the account's or
  nobody touched one in time (see [docs/scripting.md](docs/scripting.md)).
  With the feature, `methods` in `two_step_required` can list `7`, which a
  program that doesn't handle it should leave out. The key only signs for
  the web vault's own host and origin, whatever the server asks. It needs
  the new `fido2` feature, which the macOS archives have; the static Linux
  archives and packages can't, as it links libudev, so on Linux build with
  `cargo install --locked rbw-ng --features fido2` (Frederik Schwan,
  doy/rbw#383).
* `rbw list` and `rbw search` show the organization and collections of
  each entry with `--fields org,collection`, and `rbw get --raw` adds `org`
  and `collections`. `--org` and `--collection` find entries in an
  organization or collection on `get`, `code`, `edit`, `remove`, `history`
  and `search`, which tells apart entries of the same name. Both take a
  name or an id. A name that two organizations or collections share finds
  the entries of both, and when that is more than one entry, `rbw` fails
  and lists them, as for any ambiguous name; their ids tell them apart. A
  collection whose name can't be decrypted shows as its id
  (Arthur Andersen, doy/rbw#379; Lars Karlslund proposed the same in
  doy/rbw#390).
* Entries in `rbw item` JSON have `collectionIds`, as in Bitwarden's
  format, and `rbw organization list` and `rbw collection list` list the
  organizations and collections as JSON, each collection with the
  account's `readOnly`, `hidePasswords` and `manage`, for programs that
  show or pick them.
* Entries can be created in an organization: `rbw add` and `rbw generate`
  take `--org` with one `--collection` or more, and `rbw item create` an
  item with `organizationId` and `collectionIds`. The entry is encrypted
  with the organization's key. It must go in one collection at least, and
  `rbw` refuses a collection that the account can only read, as well as a
  name that more than one organization or collection of the organization
  has; their ids tell them apart (Arthur Andersen, doy/rbw#379; Lars
  Karlslund proposed the same in doy/rbw#390).
* The collections of an entry in an organization can be changed:
  `rbw edit --set-collection`, once for each collection, and
  `rbw item collections ID COLLECTION_ID...`. The entry only goes in or
  leaves collections the account can write in, and the change fails with a
  conflict if the entry's collections changed elsewhere since the last
  sync (Arthur Andersen, doy/rbw#379).
* Accounts with Bitwarden's newer ("V2") account encryption, which every
  account created since November 2026 has and to which the official
  clients move older ones, are read and written like the others, with
  every way of logging in and unlocking. Their entries were unreadable
  ("unimplemented cipherstring type: 7", or a JSON error at sync). Unlocking
  checks the signatures over the account's keys and fails if they don't
  hold, or if they are older than those the account had before, and so
  does a sync that brings such keys; a sync that brings newer keys, or
  the keys of an organization joined since, gives them to an unlocked
  agent without another unlock. If the account was deleted and made again
  under the same address, run `rbw purge` and log in again. On such an
  account, `rbw` seals the personal entries it creates or edits as the
  official clients do, so older versions of rbw-ng can't read them: update
  every copy of `rbw` that reads the account. Bank accounts,
  passports and driver's licences are still left out, as are other types
  `rbw` doesn't know (RoryCL, #35; see
  [docs/scripting.md](docs/scripting.md)).

* A new error code, `stale_value`: the agent doesn't decrypt the value,
  because it isn't one of the vault as the agent last synced it. Most often
  a program read the local copy of the vault just before a sync changed the
  entry, and reading the local copy again gives the current value. `rbw`
  does that by itself, once and after a sync, for the commands that only
  read (`get`, `list`, `search`, `code`, `history`, `item get`,
  `item list`, `item code` and the `list` commands of folders,
  organizations and collections). An edit whose entry a sync changed while
  it ran fails with `conflict`, as when the server refuses it, and
  `rbw edit` offers the edit again (see
  [docs/scripting.md](docs/scripting.md)).

### Changed

* `rbw generate` with a name prints the password once the server has saved
  the entry, instead of before anything else, so that a password that
  wasn't saved is never shown.

### Fixed

* `rbw` tells Bitwarden it is version 2026.11.1 of a client instead of
  2024.12.0. Bitwarden refuses to log in accounts with its newer ("V2")
  account encryption, which every account created since November 2026
  has, from older clients, and answered "Please update your app to
  continue using Bitwarden" (RoryCL, #35). Servers leave it to a client
  this recent to ask for a two-step code sent by email, which `rbw` now
  does at every such login, not only after SSO.
* A wrong or expired two-step code sent by email fails with
  `incorrect_code` on Vaultwarden, as a wrong authenticator code does,
  instead of `server` and HTTP 400.
* A login no longer fails with a bare HTTP 400 when the account has a
  two-step method `rbw` doesn't know next to ones it does.
* `rbw edit` and `rbw remove` refuse an entry in a collection the account
  can only read with `forbidden`, before the editor opens, instead of
  failing afterwards with `server` and HTTP 400.
* `rbw sync` on a profile that isn't logged in fails with `not_logged_in`
  under `RBW_NONINTERACTIVE`, not `other`, and a value in a cipherstring
  of a type `rbw` can't decrypt fails with `unsupported`.
* The SSH agent keeps running when accepting a connection fails (out of
  file descriptors, for example) instead of exiting and taking the socket
  with it, and it closes a connection that announces a message of more
  than 256 KiB instead of reading it into memory.
* A wrapped key longer than the agent's locked memory holds makes
  unlocking fail with an error instead of a panic.
* `rbw get` on an entry that asks for the master password again printed
  nothing and exited 0, with or without `RBW_NONINTERACTIVE`, so a program
  read an empty password as a success; `rbw code` failed with `other`. Like
  `rbw item get`, they now ask for the master password through pinentry in a
  terminal, and with `RBW_NONINTERACTIVE` fail with `reprompt_required` and
  print nothing, as do `--field`, `--full`, `--raw`, `--clipboard`,
  `rbw history`, `rbw edit` and `rbw remove`. `rbw get --field` still reads
  the values that `rbw item list` shows, such as the username, without
  asking.
* On macOS, `rbw` finds the agent from a shell that sets a `TMPDIR` of its
  own. The agent's socket was under `TMPDIR`, so `rbw` started a second agent
  there, which asked for the master password again and kept running after
  the shell closed. The socket is now under the per-user temporary folder
  that launchd gives the login (mulatta, #25).
* An older copy of an entry, such as one in a backup of the local copy of
  the vault, no longer opens through the agent. The agent recognized only
  the values of entries with master password re-prompt, as they were at the
  last sync, so a program could send it a copy of such an entry from before
  the entry was last saved, which holds the entry's current secrets when
  they didn't change, and read it. The agent now decrypts only what it can
  place in the vault as it last synced it, in every account, and fails with
  the new `stale_value` for anything else, master password or not. A
  program that writes to the server with the access token of the local copy
  can still bring an older copy back into the vault, as it could already
  turn the re-prompt off there (see [docs/scripting.md](docs/scripting.md)).
  The local copy of the vault carries the agent's MAC of all of it, in a
  new `known_mac`, so that an agent started later trusts it without syncing
  first. A local copy written by an earlier version has none: the first
  agent after the upgrade syncs before it decrypts anything, so offline,
  every command that reads the vault fails until a sync succeeds. `rbw add`
  and `rbw generate` with `--folder` sync first and find the folder among
  those the agent synced, rather than fetching the folders themselves.
* Text that rbw prints to a terminal can no longer be turned into terminal
  commands by the vault's contents. A name, username, folder, URI, note or
  field name that holds control characters (an escape sequence written by
  another member of an organization, for example), or invisible and
  bidirectional characters that make it read as something else, is printed
  with `?` in their place, so `rbw list`, `rbw search`, `rbw get`,
  `rbw history`, `rbw get --list-fields`, `rbw get --list-editable-fields`
  and `rbw item get --field` can't set the clipboard or rewrite the screen
  when their output goes to a terminal, and the same goes for an error
  message or a warning that quotes one of them. A field that holds one line, such as a
  username, a URI or a custom field, also can't print a line break that
  would make it pass for another field. When a value on the screen lost
  characters this way, rbw says so on stderr, since copying it from there
  would give something else. Output to a pipe or a file, `--raw`,
  `rbw item`'s JSON, `--clipboard` and `RBW_ERROR_FORMAT=json` keep the
  exact bytes (m11y, #24).
* `rbw-fzf` looks the selected entry up by its id and makes the text it shows
  printable, so a name that holds a control character, a tab or a quote can't
  select another entry. It now needs Perl's JSON::PP module, which Fedora
  and RHEL package as `perl-JSON-PP` (m11y, #24).

## [1.20.0] - 2026-12-01

### Added

* `rbw edit` no longer overwrites a change that another client saved while
  the editor was open. The server refuses the edit, and the editor opens
  again with the text that wasn't saved (for `--field`, the field value) and
  a line to delete: nothing is written unless that line is removed. If the
  entry changes once more, nothing is saved. Piped input fails with
  `conflict` instead, since it can't be read again. `rbw edit` and
  `rbw item edit` refuse to write when `rbw` has no revision date for the
  entry, since they couldn't detect a concurrent change; the error code is
  `missing_revision`.
* `rbw edit` refuses empty piped input instead of clearing the password and
  notes, which is how a closed stdin lost an entry (doy/rbw#377). A single
  newline still means an explicitly empty password.
* `rbw get --list-editable-fields` lists the fields `rbw edit --field`
  accepts for an entry: the builtin fields for its type and its custom
  fields, without linked fields, names that collide with a builtin one, or
  names shared by two custom fields.
  For an entry that asks for the master password again, custom field names
  are listed only when the entry has already been opened in this agent
  session; otherwise they are left out and completion doesn't prompt for
  the password.

### Changed

* The macOS release archives need macOS 12 or later. Both are now built on
  one Apple Silicon runner; until now the Intel build ran on macOS 10.12 and
  later, the Apple Silicon one on macOS 11 and later.

### Fixed

* A write that the server accepted but whose following local work failed now
  exits with status 3 and says not to retry the write, so a script can tell
  it apart from a write that didn't land. Status 2 stays clap's usage error.
  `RBW_ERROR_FORMAT=json` reports the same case as `local_state`. Reading the
  body of a successful response is part of this: a connection that drops
  after the server accepted the write no longer looks like a write that
  never landed.
* When the folder auto-created by `rbw add --folder` or `rbw generate
  --folder` can't report its id, the error says the folder was created and
  the entry was not sent, instead of claiming the entry's write landed.
* `rbw ssh-agent install`, run again after `rbw ssh-agent uninstall` while
  the same agent kept running, left SSH with no socket on macOS: the agent
  answered that it served the service's socket, which uninstall had removed.
  It now binds the socket again when its file is gone or replaced.
* `rbw ssh-agent uninstall` on macOS has the agent that runs stop serving
  the service's socket and remove it, instead of keeping it until the
  agent stops.
* `rbw-agent` no longer logs an error for each SSH request it doesn't
  handle, such as the `session-bind@openssh.com` that ssh sends before
  every authentication. When ssh asks for keys and the vault can't be
  unlocked, the agent's log says which program asked and why it failed,
  where ssh says only "agent refused operation".
* With `base_url` set to `https://vault.bitwarden.com` or
  `https://vault.bitwarden.eu`, the agent finds Bitwarden's notifications
  server, and syncs as soon as the vault changes elsewhere.
* `base_url` set to `https://api.bitwarden.com` leads to Bitwarden's US
  servers, as `https://api.bitwarden.eu` does to the EU ones; login failed
  with it.

### Contributors

Thanks to @m11y for contributing `rbw edit` write safety and conflict
handling (#10) and `rbw get --list-editable-fields` (#11).

## [1.19.0] - 2026-11-26

Programs can drive `rbw` without a terminal, the way they would drive
Bitwarden's official CLI: log in, unlock and read or save entries as JSON,
with errors that carry stable codes (see
[docs/scripting.md](docs/scripting.md)). `rbw-agent` can also run as a login
service.

### Added

* Commands for programs that drive `rbw`, such as a desktop app (see
  [docs/scripting.md](docs/scripting.md)):
  * `rbw login --password-stdin` and `rbw unlock --password-stdin` take the
    master password on stdin. `--method` and `--code` finish a two-step or
    new device login, with `--code-env` reading the code from `RBW_CODE`,
    out of sight of other users, and `rbw register --api-key-env` reads the
    API key from the environment.
  * `--session` prints a session key that unlocks the vault again through
    `RBW_SESSION`, even after the agent restarted. The agent keeps only the
    vault key encrypted with it.
  * `RBW_NONINTERACTIVE=1` makes `rbw` fail with a clear error instead of
    opening pinentry.
  * `rbw status [--json]` says whether the account is logged in and
    unlocked, when the vault last synced and whether Touch ID can unlock it.
  * `rbw unlock --touch-id` unlocks with Touch ID only, without falling
    back to the master password.
  * `rbw item list|get|create|edit` read and save entries as JSON in
    Bitwarden's item format, by id. Listing leaves secrets out unless asked.
    `rbw item edit` fails with `conflict` if the entry changed on the server
    since the `revisionDate` it is given, as `rbw item get` printed it.
  * `rbw item create` and `rbw item edit` save cards, identities and SSH
    keys too. An SSH key's public key and fingerprint come from its private
    key. Listing without secrets shows a card's brand, an identity's names
    and an SSH key's public key.
  * `rbw item create` and `rbw item edit` set the favorite flag.
  * `rbw item favorite` and `rbw item move` change an entry's favorite flag
    and folder alone, without its secrets, also for entries in read-only
    collections.
  * `rbw item delete` moves an entry to the trash, as the official clients
    do, instead of deleting it for good like `rbw remove`.
  * `rbw folder list|create` list and add folders as JSON. The local copy
    of the vault now keeps every folder, also the empty ones.
  * `rbw item edit` and `rbw item delete` work on entries shared through
    an organization, and items say with `edit` whether the account may
    change them.
  * `rbw item unlock` opens an entry that asks for the master password
    again, with the password on stdin, for two minutes from its last read.
    Without it, reading the entry's secrets fails with `reprompt_required`
    when `RBW_NONINTERACTIVE` is set, and `rbw item list --secrets` lists
    it without them.
  * `rbw item code` prints a login's current code with its period and when
    it expires, so a program can count it down.
  * `rbw item get --with-code` adds that code to the item as `totpCode`, and
    `rbw item list --type` lists, and decrypts, the entries of one type
    only.
  * `rbw item edit` keeps the entry's organization when the item on stdin
    has no `organizationId`.
  * `RBW_ERROR_FORMAT=json` prints errors as JSON with a stable code, such
    as `locked` or `two_step_required`, so that programs don't depend on
    the wording of messages.
  * A login that the server refuses until the device is registered with
    the account's API key fails with `registration_required`.
* `rbw icon HOST` prints a website's icon from the server's icon service,
  for programs that show entries with their icons.
* `rbw profiles [--json]` lists the profiles on this computer, and
  `rbw purge --all` removes a profile with its configuration and every file
  it keeps. `rbw profiles --json --status` adds each profile's `status`,
  `lastSync` and `touchId`, as `rbw status --json` says them, without
  starting any agent.
* `rbw ssh-agent install` runs `rbw-agent` as a login service of launchd
  (macOS) or systemd (Linux). The service manager holds the agent's sockets
  and starts the agent when a program connects, and `rbw` uses the same
  agent. On Linux, `SSH_AUTH_SOCK` points to it in graphical sessions. On
  macOS, Apple's `ssh-agent` keeps `SSH_AUTH_SOCK`, and SSH reaches
  `rbw-agent` through `IdentityAgent` in `~/.ssh/config`, for all hosts or
  some. `rbw ssh-agent uninstall` removes the service, `status` shows what
  serves SSH, `status --json` says it for programs, and `socket` prints the
  SSH socket's path. Installing leaves an agent that runs, and the vault
  with it, as it is: the agent serves SSH where the service will until it
  stops, and the service takes over then. Uninstalling does too on Linux;
  on macOS it stops the service's agent, which launchd doesn't let outlive
  its service.
* `rbw-agent --service`, the mode the service runs the agent in: in the
  foreground, with the sockets the service manager passes, and replacing an
  agent that `rbw` started before.
* `rbw generate` options, as in Bitwarden's generator (see
  [docs/scripting.md](docs/scripting.md#passwords)):
  * `--no-uppercase`, `--no-lowercase` and `--no-numbers` leave a class of
    characters out, as `--no-symbols` does, and combine with it, so that a
    password can be letters only, or letters and symbols.
  * `--each-class` makes a password hold at least one character of each of
    its classes. The password is drawn uniformly from all the passwords that
    do, so it loses no more randomness than the requirement takes.
  * `--separator`, `--capitalize` and `--include-number` choose what goes
    between the words of a `--diceware` passphrase, begin each word with an
    upper-case letter, and put a digit after one of them.

### Changed

* `rbw` starts the `rbw-agent` beside its executable, following links, and
  looks in `PATH` only when there is none, so that an `rbw` reached through
  a link never starts the agent of another install. `RBW_AGENT` still names
  another. `rbw ssh-agent install` has the service run that same agent, by
  a path in `PATH` that leads to it when there is one, which upgrades
  leave in place.
* `rbw config set` and `unset` no longer stop the agent, and lock the vault,
  for settings that change only what the agent does: `lock_timeout`,
  `sync_interval`, `pinentry`, `pinentry_timeout`, `touch_id_unlock` and
  `ssh_confirm`. A running agent takes them over at once.
* A master password given to pinentry for an entry with master password
  re-prompt opens the entry for two minutes, as `rbw item unlock` does, so
  that reading its values asks once, not once per value.
* Faster, for programs that poll `rbw` and for large vaults:
  * `rbw status`, `rbw sync` and the unlock check before each command of a
    program read only the beginning of the local copy of the vault, not its
    entries.
  * `rbw-agent` decrypts a batch of values under one lock, decrypts each
    entry's own key once per batch, and hashes values only when an entry
    asks for the master password again. `rbw item list` and `get` collect
    the values to decrypt without building the JSON twice, and buffer it.
  * The server's answers come gzip-compressed. Syncs look folders up by id.
  * `rbw-agent` keeps one HTTP client, with its connections to the server,
    from one sync to the next, and syncs asked for at once share one
    request. It runs two worker threads rather than one per CPU core.
  * `rbw icon` sets up a second HTTP client only for a redirect off the
    server.
* Requests to the server give up after 15 seconds without a connection, and
  after 60 seconds without an answer.

### Fixed

* Master password re-prompt held back less than it should, and other
  programs of the same user could get past it:
  * An entry with re-prompt now keeps closed everything but what lists show
    of it: its name, a login's username and addresses, a card's brand, an
    identity's title and names, an SSH key's public key and fingerprint. Its
    notes, custom fields (also text ones), password history and the rest of
    a card or an identity were readable without the password. `rbw search`
    and `rbw get NAME` no longer look into the notes and fields of such an
    entry.
  * `rbw-agent` decrypts no cipherstring without its MAC. Without one, a
    program could strip the MAC from a protected value, which the agent then
    didn't recognize and decrypted.
  * The agent takes the entries' re-prompt flags from the server, or from a
    local copy of the vault that carries its MAC of them. It used to trust
    the local copy when it started, which any program can edit. The local
    copy gets the MAC at the first sync or unlock after the upgrade; until
    then, the agent syncs before it decrypts anything.
  * The re-prompt checks the master password against the key of the
    unlocked vault. It checked it against the keys in the local copy of the
    vault, which a program could replace with keys that its own password
    opens.
  * `rbw item edit` needs every kind of entry with re-prompt open, not only
    logins, and `rbw item delete` needs it open too.
* `rbw register` with a wrong API key on Vaultwarden says the key is
  incorrect instead of reporting a server error.
* Logging in or registering with a server address that leads to no Bitwarden
  server says so, instead of failing to parse JSON or, with
  `RBW_ERROR_FORMAT=json`, reporting `not_found`.
* An agent started while another one answers on rbw's socket now leaves it
  alone instead of taking over its path.
* A program that polls `rbw` with `RBW_NONINTERACTIVE`, such as `rbw status`
  every few seconds, no longer takes the place of the terminal or display
  that the SSH agent asks for the master password and confirmations on.
  `rbw status`, `rbw unlocked` and version checks no longer take it either.
* The SSH agent offers no key of an archived entry, and an entry whose public
  key can't be decrypted, for example of an organization whose key is
  missing, no longer stops it from finding the requested key.
* `rbw-agent` no longer exits when it can't lock more memory against
  swapping, as it could with many organization keys: the secrets that don't
  fit stay unlocked, and it says so once in `agent.err`.
* Argon2 settings from the server that are missing or out of range fail the
  unlock instead of making `rbw-agent` exit, and more than 2 GiB of memory
  is refused so that a server can't make the agent run out of memory.
* `rbw-agent` wipes the secrets it answers with from its memory, as it does
  for the ones it is sent, and `rbw item create` and `edit` wipe the item
  read from stdin.
* `rbw config set` writes the configuration to a new file and renames it into
  place, so a crash never leaves half a configuration. A new configuration
  folder is private. Two session saves at once no longer write into the same
  temporary file.
* The agent no longer exits when the server's notifications can't be
  subscribed to, follows them on `http://` servers too, and logs no access
  token when it can't reach them.
* `rbw` and `rbw-agent` refuse an `RBW_PROFILE` that contains `/` or isn't
  UTF-8. Such a profile kept its files outside its own folders, so that
  `RBW_PROFILE=x/../.. rbw purge --all` removed the home folder, and one that
  wasn't UTF-8 used the default profile.
* With `RBW_ERROR_FORMAT=json`, wrong arguments, such as an unknown option,
  fail with `invalid_input` in JSON and exit status 1, like any other error,
  instead of a text message and status 2.
* `rbw-agent` no longer quotes a request it can't read, in its log and in its
  answer, only names the request's action: a request from a newer `rbw` can
  carry the master password.

## [1.18.1] - 2026-11-23

First packaged release. `rbw-ng` now installs with Homebrew, Cargo or a
`.deb`, or from prebuilt archives. The commands themselves are unchanged from
1.18.0.

### Added

* Release packages: prebuilt archives for Linux (x86_64 and aarch64, static
  musl builds) and macOS (Intel and Apple Silicon), `.deb` packages for amd64
  and arm64, a Homebrew formula (`brew install timothefcn/tap/rbw-ng`), and
  the `rbw-ng` crate on crates.io, which `cargo binstall` can install from the
  prebuilt archives.
* The documentation moved to the [wiki](https://github.com/TimotheFCN/rbw-ng/wiki).

## [1.18.0] - 2026-11-23

## Added

* `rbw add --secure-note` creates a secure note, with the editor contents or
  stdin as the note (Edgar Albalate, doy/rbw#381).
* `rbw add --field NAME=VALUE` and `--hidden-field NAME=VALUE` add text and
  hidden custom fields to the new entry (Andrew Gazelka, doy/rbw#384).
* `rbw edit --field` changes a single field: the name, notes, a login's
  username, password, TOTP secret or URIs, or a custom field. The value comes
  from stdin, or from the editor when stdin is a terminal, and `--create` adds
  a missing custom field (shan and Edgar Albalate, doy/rbw#367; the checks for
  linked and boolean fields follow wangjunwei's doy/rbw#372).
* `extra_headers` sends extra HTTP headers with every request to the server,
  including the notifications websocket, for servers behind Cloudflare Access
  or another proxy that authenticates with a header (Ohad Lutzky,
  doy/rbw#310). Set them with `rbw config set extra_headers.NAME VALUE`.
  Invalid headers and the ones `rbw` sets itself are refused with an error.
* `ssh_confirm` makes the SSH agent ask before every signature, on every
  platform: Touch ID on macOS, as `touch_id_ssh` did, and a pinentry Allow/Deny
  dialog elsewhere (Francesco Pompò, doy/rbw#335). The prompt names the key
  and the program asking, now also on Linux. Only an explicit approval signs;
  a cancel, a timeout or a pinentry that can't be shown refuses.

## Fixed

* `rbw edit` no longer resets what `rbw` doesn't store locally: it kept
  unmarking favorites, turning off the master password reprompt, unarchiving
  entries and dropping passkeys, the password revision date, the autofill
  setting and an identity's company. It also dropped the URI checksums, after
  which the official clients hid the URIs of entries that have their own key.
* `rbw edit` no longer adds the password to the history when it didn't change.
* `rbw edit` syncs before opening the editor, so it no longer overwrites
  changes made in another client since the last sync.
* `rbw code` and `rbw get --field totp` report an error for an `otpauth://`
  URI with `digits` outside 1 to 9 or a `period` of 0, and for a `steam:` URI
  without a secret, instead of crashing or printing a wrong code.
* Text sent to pinentry is escaped, so a `%` or a newline in a prompt, such
  as an error message from the server, no longer garbles it or cuts the
  conversation with pinentry short.
* `rbw edit` refuses to edit a password, notes or a field it couldn't
  decrypt (for example after cancelling a master password reprompt), instead
  of showing it empty and erasing it on save.
* The client now restarts the running agent after every upgrade. The protocol
  version it compares gave some releases the same number (1.17.1 and 1.18.0,
  for example), so the old agent kept running.

## Changed

* `touch_id_ssh` is deprecated in favour of `ssh_confirm`. Configs that set it
  keep asking, and `rbw config set touch_id_ssh` now sets `ssh_confirm`. A
  config with `touch_id_ssh` set by hand on Linux, which 1.17.0 ignored, now
  turns on the pinentry prompt there.
* New config files are readable only by their owner.
* `rbw get`, `list`, `search`, `code`, `edit`, `history` and `remove`, and
  `add`/`generate` with `--folder`, send one or two batched requests to the
  agent instead of one request per field of every entry, which took
  over a second with a few hundred entries on macOS (Christoph, doy/rbw#359;
  the same approach was proposed by Benedikt Bartscher in doy/rbw#344).
  Cancelling a master password reprompt now also skips the remaining prompts
  for that command.
* TOTP codes are generated with totp-rs 6 (Michel Lind, doy/rbw#375). The
  codes are unchanged, and tests now check them against the RFC 6238 vectors
  and Steam codes. Building `rbw-ng` now needs Rust 1.88 or newer.

## [1.17.0] - 2026-11-23

First release of `rbw-ng`, a maintained continuation of `rbw`. It also
includes the changes listed under 1.16.0. The commands, configuration and
local database are unchanged from `rbw`.

## Added

* Login answers Bitwarden's new device verification: accounts without
  two-step login are asked for the code Bitwarden emails when rbw logs in from
  a new device (Hans, doy/rbw#319, fixes doy/rbw#318).
* `pinentry_timeout` sets how long an unanswered pinentry prompt stays open.
  Defaults to 120 seconds; `0` waits forever, as before. Prompts for a code
  sent by email stay open for at least 10 minutes.

## Fixed

* Logging in to recent Vaultwarden versions, which list recovery codes among
  the two-step methods, no longer fails (Andreas Reischuck, doy/rbw#329).
* The lock timeout now counts time the computer spends asleep, so a vault left
  unlocked when closing a laptop is locked when it wakes (Peter Oettig,
  doy/rbw#207).
* Refresh tokens that the server rotates are saved, which fixes repeated login
  failures against Vaultwarden behind an SSO provider. A refresh token the
  server rejects is forgotten, so `rbw login` works again instead of every
  sync failing (Fredrik Ekre, doy/rbw#378, and shan, doy/rbw#362).
* The local database is written atomically, so the agent and a command
  running at the same time can no longer read a partly written file, and new
  database files are readable only by their owner.
* pinentry no longer hangs forever, using a full CPU core, when an SSH request
  arrives while the vault is locked and the last terminal has been closed
  (Tin Lai, doy/rbw#348). The SSH agent can also prompt before any rbw command
  has run (leiserfg, doy/rbw#388).
* `ssh-add -l` shows the key comment, or the entry name for keys without one
  (Christoph Blüm, doy/rbw#313). A malformed SSH key entry no longer hides
  every other key.
* The agent no longer exits, locking the vault, when accepting a connection
  fails, and no longer panics when a client disconnects before receiving an
  error (yoyo930021, doy/rbw#332).

## Changed

* `client_cert_path` is documented (zandivx, doy/rbw#340).

## [1.16.0] - Not released separately

These changes were first released in 1.17.0.

## Added

* Touch ID unlock on macOS (`touch_id_unlock`), backed by a non-exportable
  Secure Enclave key that lives only as long as the agent (m11y, doy/rbw#374).
* Touch ID approval before each SSH signature on macOS (`touch_id_ssh`). The
  prompt names the key and the requesting program and its parent.

## Fixed

* `rbw edit` no longer corrupts items that have their own encryption key
  (Jörg Thalheim, doy/rbw#368, fixes doy/rbw#364).
* `rbw add` and `rbw edit` send `encryptedFor`, which Vaultwarden 1.37
  requires (Junmo Kim, doy/rbw#386).
* Every request now sends a current `Bitwarden-Client-Version`, so the server
  no longer refuses edits as coming from an outdated client (Chad Sharp,
  doy/rbw#328). The add, edit, remove and folder requests also send the user
  agent and the client certificate from `client_cert_path`, which they ignored.

## Changed

* Dependencies updated to clear the open RustSec advisories, including in
  rustls, rustls-webpki, url and tokio (Michel Lind, doy/rbw#376). `humantime`,
  now unmaintained, is no longer a dependency.
* Lint fixes for current Rust toolchains (m11y, doy/rbw#373).

## [1.15.0] - 2025-12-31

## Added

* Added support for `rbw get --field=private_key` for ssh key entries (#291).
* Added support for `rbw list --field=type` (Antoine Carnec, #283).
* `rbw list --raw` and `rbw search --raw` now also include entry uris (#279).

## Changed

* `rbw search` no longer searches hidden fields (#303).
* `ptrace` and core dumps are now also disabled on macos (Antoine Carnec,
  #300).
* Adjusted metadata to allow installation via `cargo binstall` (GideonBear, #275).
* More accurate shell completion for the `--field` option (Tin Lai, #287).

## Fixed

* `rbw list` and `rbw search` no longer trigger master password reprompt on
  entries with hidden fields (#303).
* `rbw unlocked` now ensures that the agent it is talking to is the correct
  version, even though it doesn't launch a new one (#276).
* A few improvements around pinentry protocol error parsing, to make logs
  more readable.

## [1.14.1] - 2025-09-01

## Added

* Basic shell completion for powershell, elvish, nushell, and fig (#271,
  jasonxue)

## Fixed

* TOTP entries with weak keys are supported again (#272, Maksim Karelov)
* Master password reprompt is no longer triggered for unrelated entries.
  (#268)
* Master password reprompt is always triggered even if no sync has happened.
* `rbw get` with a URL query can now return entries with multiple different
  URLs configured.

## [1.14.0] - 2025-08-24

## Added

* Steam Guard TOTP secrets are now supported. (#250, nikp123)
* SSH Key vault entries are now supported. (#252, Peter Kaplan)
* Master Password Reprompt is now supported.
* `rbw list` and `rbw search` now have a `--raw` option similar to `rbw get`.
* Shell completion now allows autocompleting of entry names, usernames, and
  folders. (#245, Patrick Lenihan)
* Added functionality to allow `rbw` to also act as an SSH agent by setting
  `SSH_AUTH_SOCK` appropriately. (#262, Peter Kaplan)

## Changed

* The `--clipboard` option now has a short alias of `-c`. (#258, Kedap)
* Sped up `rbw list` and `rbw search` by only decrypting fields that will
  actually be displayed.
* `rbw search` now displays results in the same format as `rbw list`, for
  consistency and easier parsing.

## Fixed

* We now automatically remove spaces from TOTP secrets, to handle different
  formatting or copy/pasting issues. (#247, foudil)
* If we create a new directory (for cache, sockets, etc), we now always
  ensure that its permissions are set correctly.
* `git-credential-rbw` now supports git's `credential.useHttpPath`. (#244,
   FoxAmes)
* `identity_url`, `ui_url`, and `notifications_url` are now set properly when
  configuring the `base_url` to be `https://api.bitwarden.eu`.
* `rbw search` now also searches configured URIs in entries.
* All subcommands which select a single entry are now consistent in how they
  allow the entry to be specified.
* Fixed some inconsistencies in how entries are selected when they have the
  same name but some entries have no username specified.
* Always write a pidfile for the agent even if it is not being daemonized, to
  allow running the agent manually during debugging.
* `rbw get` and `rbw search` now correctly return entries whose names are
  UUIDs.
* Email 2FA on the official Bitwarden server should now work again.

## [1.13.2] - 2025-01-06

## Fixed

* Try another clipboard backend to try to fix cross platform issues. (Mag
  Mell, #226)
* `rbw unlocked` no longer starts the agent if it isn't running. (#223)
* The cardholder_name field is now correctly populated for card entries.
  (#204)
* Fix ip address url matching when using the domain match type. (#211)
* Make the behavior of matching urls with no paths when using the exact match
  type more consistent. (#211)

## [1.13.1] - 2024-12-27

### Fixed

* Moved clipboard support to a (default-enabled) feature, since not all
  platforms support it (disabling this feature should allow Android builds to
  work again).

## [1.13.0] - 2024-12-26

### Fixed

* Fix preventing the password type selectors in `rbw generate` from being
  used together. (antecrescent, #198)
* Fix `--clipboard` on Wayland (Maksim Karelov, #192)
* Fix parsing vaults with entries that have non-null field types (Tin Lai, #212)
* Fix lock timeout being reset when checking version (aeber, #216)
* Update API request headers to pass new stricter validation on the official bitwarden.com server (Davide Laezza, #219)
* Make it possible to start the rbw agent process from a graphical session and then access it over SSH (Wim de With, #221)

## [1.12.1] - 2024-07-28

### Fixed

* Fix decrypting folder names of entries with individual item encryption keys.

## [1.12.0] - 2024-07-28

*NOTE: If you were affected by issue #163 (getting messages like `failed to
decrypt encrypted secret: invalid mac` when doing any operations on your
vault), you will need to `rbw sync` after upgrading in order to update your
local vault with the necessary new data.*

### Fixed

* Support decrypting entries encrypted with invididual item encryption keys,
  which are now generated by default from the official Bitwarden clients.
  (#163)
* Correctly handle lowercased and padded base32 TOTP secrets. (owl, #189)
* Make locking agent memory to RAM optional, since it appears to not always
  be available. (#143)

## [1.11.1] - 2024-06-26

### Fixed

* Updated the prelogin API endpoint to use the identity API instead of the
  base API, to correspond with upcoming changes to the official Bitwarden
  server (see https://github.com/bitwarden/server/pull/4206)

## [1.11.0] - 2024-06-20

### Added

* Support SSO login. (dezeroku, #174)
* Added `rbw search`, which finds and displays the name of entries matching a
  given search term.
* Added `--ignorecase` as an option to several subcommands. (Maximilian
  Götsch, #164)
* The JSON output given by `--raw` now also includes the field type.

### Fixed

* Fixed the client id used when logging in, which was causing problems with
  the official Bitwarden server. (Merlin Marek, #186)
* Reworked `rbw-pinentry-keyring` to support passwords with spaces and 2fa
  codes. (Henk van Maanen, #178)
* Try less hard to parse input as a url (so that using `rbw get` on an entry
  name containing a `:` works as expected).

## [1.10.2] - 2024-05-20

### Fixed

* Fix logging into the official Bitwarden server due to changes on their end
  (Gabriel Górski, #175)

## [1.10.1] - 2024-05-08

### Added

* `rbw code` supports TOTP codes which use a SHA256 or SHA512 hash (Jonas, #172)

### Fixed

* Fix `rbw code` searching by UUID (Robert Günzler, #169)

## [1.10.0] - 2024-04-20

### Added

* `rbw get` now supports searching by URL as well (proxict, #132)
* `rbw code` now supports `--clipboard`, and has an alias of `rbw totp` (#127)

### Changed

* Set a user agent for all API calls, not just logging in (#165)

### Fixed

* Also create runtime directories when running with `--no-daemonize` (Wim de With, #155)
* Fix builds on NetBSD (#105)
* Fix logging in when the configured email address differs in case from the email address used when registering (#158)
* Fix editing passwords inadvertently clearing custom field values (#142)

## [1.9.0] - 2024-01-01

### Added

* Secure notes can now be edited (Tin Lai, #137)
* Piping passwords to `rbw edit` is now possible (Tin Lai, #138)

### Fixed

* More consistent behavior from `rbw get --field`, and fix some panics (Jörg Thalheim, #131)
* Fix handling of pinentry EOF (Jörg Thalheim, #140)
* Pass a user agent header to fix logging into the official bitwarden server (Maksim Karelov, #151)
* Support the official bitwarden.eu server (Edvin Åkerfeldt, #152)

## [1.8.3] - 2023-07-20

### Fixed

* Fixed running on linux without an X11 context available. (Benjamin Jacobs,
  #126)

## [1.8.2] - 2023-07-19

### Fixed

* Fixed several issues with notification-based background syncing, it should
  be much more reliable now.

## [1.8.1] - 2023-07-18

### Fixed

* `rbw config set notifications_url` now actually works

## [1.8.0] - 2023-07-18

### Added

* `rbw get --clipboard` to copy the result to the clipboard instead of
  displaying it on stdout. (eatradish, #120)
* Background syncing now additionally happens when the server notifies the
  agent of password updates, instead of needing to wait for the 
  `sync_interval` timer. (Bernd Schoolman, #115)
* New helper script `rbw-pinentry-keyring` which can be used as an alternate
  pinentry program (via `rbw config set pinentry rbw-pinentry-keyring`) to
  automatically read the master password from the system keyring. Currently
  only supports the Gnome keyring via `secret-tool`. (Kai Frische, #122)
* Yubikeys in OTP mode are now supported for logging into a Bitwarden server.
  (troyready, #123)

### Fixed

* Better error reporting when `rbw login` or `rbw register` fail.

## [1.7.1] - 2023-03-27

### Fixed

* argon2 actually works now (#113, Bernd Schoolmann)

## [1.7.0] - 2023-03-25

### Added

* `rbw` now automatically syncs the database from the server at a specified
  interval while it is running. This defaults to once an hour, but is
  configurable via the `sync_interval` option
* Email 2FA is now supported (#111, René 'Necoro' Neumann)
* argon2 KDF is now supported (#109, Bernd Schoolmann)

### Fixed

* `rbw --version` now works again

## [1.6.0] - 2023-03-09

### Added

* `rbw get` now supports a `--raw` option to display the entire contents of
  the entry in JSON format (#97, classabbyamp)

## [1.5.0] - 2023-02-18

### Added

* Support for authenticating to self-hosted Bitwarden servers using client
  certificates (#92, Filipe Pina)
* Support multiple independent profiles via the `RBW_PROFILE` environment
  variable (#93, Skia)
* Add `rbw get --field` (#95, Jericho Keyne)

### Fixed

* Don't panic when not all stdout is read (#82, witcher)
* Fixed duplicated alias names in help output (#46)

## [1.4.3] - 2022-02-10

### Fixed

* Restored packaged scripts to the crate bundle, since they are used by some
  downstream packages (no functional changes) (#81)

## [1.4.2] - 2022-02-10

### Changed

* Device id is now stored in a separate file in the local data directory
  instead of as part of the config (#74)

### Fixed

* Fix api renaming in official bitwarden server (#80)

## [1.4.1] - 2021-10-28

### Added

* `bin/git-credential-rbw` to be used as a
  [git credential helper](https://git-scm.com/docs/gitcredentials#_custom_helpers)
  (#41, xPMo)

### Changed

* Also disable swap and viminfo files when using `EDITOR=nvim` (#70, Dophin2009)

### Fixed

* Properly handle a couple folder name edge cases in `bin/rbw-fzf` (#66,
  mattalexx)
* Support passing command line arguments via `EDITOR`/`VISUAL` (#61, xPMo)

## [1.4.0] - 2021-10-27

### Fixed

* Add `rbw register` to allow `rbw` to work with the official Bitwarden server
  again - see the README for details (#71)

## [1.3.0] - 2021-07-05

### Changed

* Use the system's native TLS certificate store when making HTTP requests.

### Fixed

* Correctly handle TOTP secret strings that copy with spaces (#56, TamasBarta, niki-on-github)

## [1.2.0] - 2021-04-18

### Added

* Shell completion for bash, zsh, and fish (#18)

### Changed

* Prebuilt binaries are now statically linked using musl, to prevent glibc
  version issues once and for all (#47)
* Standardize on RustCrypto in preference to ring or openssl

### Fixed

* `rbw generate` can now choose the same character more than once (#54, rjc)
* Improved handling of password history for entries with no password (#51/#53,
  simias)
* Fix configuring base_url with a trailing slash when using a self-hosted
  version of the official bitwarden server (#49, phylor)

## [1.1.2] - 2021-03-06

### Fixed

* Send warnings about failure to disable PTRACE_ATTACH to the agent logs rather
  than stderr

## [1.1.1] - 2021-03-05

### Fixed

* Fix non-Linux platforms (#44, rjc)

## [1.1.0] - 2021-03-02

### Added

* You can now `rbw config set pinentry pinentry-curses` to change the pinentry
  program used by `rbw` (#39, djmattyg007)

### Changed

* On Linux, the `rbw-agent` process can no longer be attached to by debuggers,
  and no longer produces core dumps (#42, oranenj)
* Suggest rotating the user's encryption key if we see an old cipherstring type
  (#40, rjc)
* Prefer the value of `$VISUAL` when trying to find an editor to run, before
  falling back to `$EDITOR` (#43, rjc)

## [1.0.0] - 2021-02-21

### Added

* Clarified the maintenance policy for this project in the README

### Fixed

* Stop hardcoding /tmp when using the fallback runtime directory (#37, pschmitt)
* Fix `rbw edit` clearing the match detection setting for websites associated
  with the edited password (#34, AdmiralNemo)
  * Note that you will need to `rbw sync` after upgrading and before running
    `rbw edit` in order to correctly update the local database.

## [0.5.2] - 2020-12-02

### Fixed

* `rbw` should once again be usable on systems with glibc-2.28 (such as Debian
  stable).

## [0.5.1] - 2020-12-02

### Fixed

* `rbw code` now always displays the correct number of digits. (#25, Tyilo)
* TOTP secrets can now also be supplied as `otpauth` urls.
* Logging into bitwarden.com with 2fa enabled now works again.

## [0.5.0] - 2020-10-12

### Added

* Add support for cipherstring type 6 (fixes some vaults using an older format
  for organizations data). (Jake Swenson)
* `rbw get --full` now displays URIs, TOTP secrets, and custom fields.
* Add `rbw code` for generating TOTP codes based on secrets stored in
  Bitwarden.
* Add `rbw unlocked` which will exit with success if the agent is unlocked and
  failure if the agent is locked.

### Fixed

* Don't display deleted items (#22, GnunuX)

## [0.4.6] - 2020-07-11

### Fixed

* Login passwords containing a `%` now work properly (albakham).

## [0.4.5] - 2020-07-11

### Fixed

* The pinentry window now no longer times out.

## [0.4.4] - 2020-06-23

### Fixed

* Fix regression in `rbw get` when not specifying a folder.

## [0.4.3] - 2020-06-23

### Added

* `rbw get` now accepts a `--folder` option to pick the folder to search in.

### Changed

* `rbw get --full` now also includes the username. (Jarkko Oranen)

### Fixed

* `rbw` should now be usable on systems with glibc-2.28 (such as Debian
  stable). (incredible-machine)

## [0.4.2] - 2020-05-30

### Fixed

* `rbw` now no longer requires the `XDG_RUNTIME_DIR` environment variable to be
  set.

## [0.4.1] - 2020-05-28

### Fixed

* More improved error messages.

## [0.4.0] - 2020-05-28

### Added

* Authenticator-based two-step login is now supported.

### Fixed

* Correctly handle password retries when entering an invalid password on the
  official Bitwarden server.
* Fix hang when giving an empty string to pinentry.
* The error message from the server is now shown when logging in fails.

## [0.3.5] - 2020-05-25

### Fixed

* Terminal-based pinentry methods should now work correctly (Glandos).
* Further error message improvements.

## [0.3.4] - 2020-05-24

### Fixed

* Handle edge case where a URI entry is set for a cipher but that entry has a
  null URI string (Adrien CLERC).

## [0.3.3] - 2020-05-23

### Fixed

* Set the correct default lock timeout when first creating the config file.
* Add a more useful error when `rbw` is run without being configured first.
* Don't throw an error when attempting to configure the base url before
  configuring the email.
* More improvements to error output.

## [0.3.2] - 2020-05-23

### Fixed

* Improve warning and error output a bit.

## [0.3.1] - 2020-05-23

### Fixed

* Fix option parsing for `rbw list --fields` and `rbw <add|generate> --uri`
  which was inadvertently broken in the previous release.

## [0.3.0] - 2020-05-22

### Fixed

* Better error message if the agent fails to start after daemonizing.
* Always automatically upgrade rbw-agent on new releases.
* Changing configuration now automatically drops in-memory keys (this should
  avoid errors when switching between different servers or accounts).
* Disallow setting `lock_timeout` to `0`, since this will cause the agent to
  immediately drop the decrypted keys before they can be used for decryption,
  even within a single run of the `rbw` client.

## [0.2.2] - 2020-05-17

### Fixed

* Fix syncing from the official Bitwarden server (thanks the_fdw).

### Added

* Added a couple example scripts to the repository for searching using fzf and
  rofi. Contributions and improvements welcome!

## [0.2.1] - 2020-05-03

### Fixed

* Properly maintain folder and URIs when editing an entry.

## [0.2.0] - 2020-05-03

### Added

* Multi-server support - you can now switch between multiple different
  bitwarden servers with `rbw config set base_url` without needing to
  redownload the password database each time.
* `rbw config unset` to reset configuration items back to the default
* `rbw list` and `rbw get` now support card, identity, and secure note entry
  types

### Fixed

* `rbw` is now able to decrypt secrets from organizations you are a member of.
* `rbw stop-agent` now waits for the agent to exit before returning.

### Changed

* Move to the `ring` crate for a bunch of the cryptographic functionality.
* The agent protocol is now versioned, to allow for seamless updates.

## [0.1.1] - 2020-05-01

### Fixed

* Some packaging changes.

## [0.1.0] - 2020-04-20

### Added

* Initial release
