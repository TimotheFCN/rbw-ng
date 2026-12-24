# Driving rbw from other programs

A program can drive `rbw` the way it would drive Bitwarden's official CLI. It
can log in and unlock without a terminal, read and save entries as JSON in
Bitwarden's item format, and keep a session that unlocks the vault again
without the master password. Each call is a short-lived `rbw` process, but the
vault stays unlocked in `rbw-agent` between calls, so a call costs a request to
the agent instead of a key derivation or a fresh decryption of the vault.

`tools/scripting-check` exercises the scripting interface against a real server.

## Without a terminal

`RBW_NONINTERACTIVE=1` makes `rbw` fail instead of asking. Without it, `rbw`
opens pinentry, which a program can't answer.

| When | Code |
| --- | --- |
| The account isn't logged in | `not_logged_in` |
| The vault is locked, with no session and no `RBW_UNLOCK=device` | `locked` |
| Anything else would ask | `input_required` |

Without `RBW_NONINTERACTIVE`, a command that asks waits for the answer.
Ending the `rbw` process closes the prompt it opened, and the agent goes on
with the next command.

A program that can't show pinentry, but whose user can approve on another
Bitwarden device, can set `RBW_UNLOCK=device` instead (see
[Unlocking any command with device approval](#unlocking-any-command-with-device-approval)).

## Errors

With `RBW_ERROR_FORMAT=json`, a command that fails prints its error on
stderr as one line of JSON, with a code that stays the same from one release
to the next, and exits with status 1. Wrong arguments exit with status 2;
with `RBW_ERROR_FORMAT=json` they exit 1 and `invalid_input`. A write the
server accepted but whose local follow-up failed exits with status 3 and
`local_state`; run `rbw sync` instead of retrying the write. A normal error
looks like this:

```json
{"code":"locked","message":"rbw item list: the vault is locked"}
```

The message is for people and can change. When the server refuses a request,
the message ends with the HTTP status and the reason the server gives, if any,
in the server's language and words:

```json
{"code":"server","message":"rbw item create: api request returned error: 400: The field Notes exceeds the maximum encrypted value length of 10000 characters.","status":400}
```

The reason is one line of at most 500 characters, with `?` for control
characters and `[redacted]` for what looks like a token, key or encrypted
value. Some codes carry more:

| Code | Meaning |
| --- | --- |
| `not_logged_in` | the profile isn't logged in, or the server no longer accepts its login |
| `locked` | the vault is locked |
| `input_required` | `rbw` would have to ask, and `RBW_NONINTERACTIVE` is set |
| `incorrect_password` | the master password (or API key) is wrong |
| `two_step_required` | the login needs a two-step code; `methods` lists the method ids |
| `two_step_code_sent` | the server emailed a two-step code |
| `new_device_code_required` | the login needs the code the server emailed to verify this device |
| `registration_required` | the server wants this device registered with the account's API key first |
| `incorrect_code` | the two-step or new device code is wrong |
| `two_step_unsupported` | none of the account's two-step methods are supported |
| `session_invalid` | `RBW_SESSION` no longer unlocks the vault |
| `device_approval_denied` | the other device denied the request, or the server no longer has it and does not say why |
| `device_approval_expired` | the device approval request timed out |
| `device_approval_canceled` | the request was canceled locally, for example by `rbw lock` or a profile change |
| `device_approval_session_invalid` | the server rejected the cached login and it could not be refreshed; run `rbw login` |
| `ssh_approval_not_pending` | `rbw ssh-agent approval` found no SSH agent request waiting for device approval |
| `touch_id_canceled` | the person canceled Touch ID |
| `touch_id_unavailable` | Touch ID can't unlock the vault now |
| `security_key_pin_required` | the security key asks for its PIN |
| `security_key_pin_incorrect` | the security key's PIN is wrong; `retries` is how many tries the key has left, or `null` |
| `security_key_blocked` | the security key takes no more PINs, until it is plugged in again or for good |
| `security_key_not_registered` | the security key that was touched isn't one of the account's |
| `security_key_timeout` | no security key was touched in time, or none that `rbw-agent` can open is plugged in |
| `security_key_canceled` | the person declined on the security key |
| `reprompt_required` | the entry asks for the master password again; open it with `rbw item unlock` (see [Entries that ask for the master password again](#entries-that-ask-for-the-master-password-again)) |
| `stale_value` | the value isn't one of the vault as the agent last synced it, most often because it was read from the local copy of the vault just before a sync changed the entry: read the local copy again. No master password opens it (see [Values the agent can't place](#values-the-agent-cant-place)) |
| `not_found` | no entry or folder with this id, or the entry has no such field or attachment |
| `conflict` | the entry changed on the server since the last sync |
| `missing_revision` | `rbw` has no revision date for the entry, so it can't tell whether the entry changed; run `rbw sync` and try again |
| `local_state` | the server accepted the change, but the local follow-up failed (refresh, read-back, or output); run `rbw sync` and do not retry the write |
| `forbidden` | the server refused, for example an entry in a read-only collection |
| `unsupported` | `rbw` can't do this yet, for example decrypt a value encrypted with an algorithm it doesn't support |
| `invalid_input` | the input or the arguments are wrong |
| `network` | the server can't be reached, or the connection failed before its whole answer came |
| `wrong_server` | the server's address leads to something that isn't a Bitwarden server, such as a web site or a wrong path |
| `server` | the server answered with an error; `status` is its HTTP status, if any |
| `agent` | `rbw-agent` can't be started or reached |
| `other` | anything else |

Use a profile of your own (`RBW_PROFILE=myapp`) so that your program never
shares, or signs out, the account someone uses in a terminal. Each profile has
its own configuration, local vault and agent, so a program can keep several
accounts side by side by giving each one a profile. A profile's name can't
contain `/`.

`rbw profiles --json` lists the profiles on this computer, as
`[{"profile":"work","userEmail":"you@example.com","serverUrl":null}]`, with a
`null` profile for the default one. With `--status`, each profile also has
`status`, `lastSync`, `touchId` and `syncError`, as `rbw status --json`
says them (see [Status](#status)), so that one command polls every account;
it starts no agent, and a profile whose agent doesn't run is `locked`. `rbw purge --all` removes the profile
`RBW_PROFILE` selects: its local vault, its configuration, every other file
it keeps and its SSH agent service.

## Logging in

Set the server and the account first:

```sh
rbw config set base_url https://vault.example.com   # unset for bitwarden.com
rbw config set email you@example.com
```

Then log in with the master password on stdin. The final line break is
dropped.

```sh
rbw login --password-stdin [--session] < password
```

When the server asks for more, the login fails with one of these errors:

| Code | Next step |
| --- | --- |
| `two_step_required` | ask for a code from one of the `methods`, then run `rbw login --password-stdin --method ID --code-env` with the code in `RBW_CODE` |
| `two_step_code_sent` | the answer to `--method 1 --code ""`: Bitwarden emailed the code |
| `new_device_code_required` | run `--code-env` without `--method`, with the code Bitwarden emailed in `RBW_CODE`. It works for 5 minutes, and only for this profile |
| `registration_required` | run `rbw register --api-key-env` (see below), then log in again |
| `incorrect_password` | ask again |
| `incorrect_code` | ask for the code again. After `new_device_code_required`, it can also have expired: a login without a code has a new one emailed, which replaces the old one |

The method ids are Bitwarden's: `0` authenticator app, `1` email, `3` YubiKey
OTP, `7` security key (see below). A login that succeeds also unlocks.
`--code CODE` works too, but every user of the computer can see a program's
arguments, and only the same user its environment.

### SSO

An account with `sso_id` set logs in through its organization's single
sign-on, in a browser: `rbw-agent` opens the server's SSO page and waits for
the browser to come back to `http://localhost:PORT`, a port from 8065 to
8069 on the computer the agent runs on. `rbw login` prints the page's
address, to open by hand when no browser opens or one opens on another
computer; that browser has to reach the port (over SSH, forward it with
`ssh -L`). The login fails after 10 minutes without the browser, and stops
waiting when the `rbw` process ends.

`RBW_NONINTERACTIVE` doesn't prevent the browser: the person answers there,
not at a prompt, as with a security key. `rbw login --password-stdin` opens
it as `rbw login` does, and prints the address on stderr, before its result.
A program that can't wait that long ends the `rbw` process; the agent then
stops waiting and frees the port. (`rbw login` without `--password-stdin`
fails first, with `input_required`, as it would ask for the master
password.)

### Security keys

With method `7`, the person touches a security key (FIDO2, or U2F for older
keys, over USB) instead of typing a code. `RBW_CODE` holds the key's PIN, or
nothing:

```sh
RBW_CODE= rbw login --password-stdin --method 7 --code-env < password
```

The command returns once a key was touched, failed or the time ran out: the
server's timeout (one minute on Bitwarden and Vaultwarden), within 30 seconds
and 2 minutes. Tell the person to touch their key while it runs. This is the
person's answer, not a prompt, so `RBW_NONINTERACTIVE` doesn't prevent it;
nothing opens pinentry, and nothing is printed while it waits. To cancel, end
the `rbw` process: the agent then stops asking the key.

| Code | Next step |
| --- | --- |
| `security_key_pin_required` | ask for the key's PIN, then log in again with it in `RBW_CODE` |
| `security_key_pin_incorrect` | ask again, saying how many `retries` are left: the key blocks its PIN after the last |
| `security_key_blocked` | ask the person to unplug the key and plug it in again; a key blocked for good has to be reset |
| `security_key_not_registered` | ask for another key |
| `security_key_timeout` | ask whether the key is plugged in, then log in again |
| `security_key_canceled` | the person declined on the key |
| `incorrect_code` | the server refused the key's answer; log in again |

Each try is a new login, with a new challenge to sign. Bitwarden and
Vaultwarden ask the key for no PIN, so a key asks for one only when it is set
to always.

Security keys need an `rbw` built with the `fido2` feature, which the macOS
release archives have and the Linux ones don't. Without it, `methods` never
lists `7`, an account whose only second step is a security key fails with
`two_step_unsupported`, and `--method 7` with `unsupported`. A server that
offers a security key without a challenge to sign fails with `unsupported`
too.

The key signs for the web vault, at `ui_url`: `base_url` unless set, or
Bitwarden's web vault. A browser makes sure that a page only asks a key to
sign for its own site; `rbw` does the same with the web vault's address. It
refuses a challenge whose relying party isn't the web vault's host, or whose
U2F AppID is outside its origin, before it asks the key, so that a server
can't have the key sign in to another site. The web vault must be on
`https`, or `http://localhost`. When it has another address than `base_url`,
set it with `rbw config set ui_url`, to the address you open the web vault
at: never to the one that such an error names, as a server that names
another site may be standing in for it.

On Linux, `rbw-agent` opens the key through `/dev/hidraw*`. systemd 244 and
later let the person logged in at the computer open security keys; on other
systems, install the udev rules of libfido2. A key that the agent can't open
counts as no key.

Bitwarden servers from before mid-2025 may refuse a password login from a
device they don't know by asking for a captcha, which `rbw` can't show: the
login fails with `registration_required`. Register the device once with the
account's personal API key, from the web vault's security settings:

```sh
RBW_CLIENT_ID=user.... RBW_CLIENT_SECRET=... rbw register --api-key-env
```

then log in again. A wrong key fails with `incorrect_password`. Current
servers ask for an emailed code instead (`new_device_code_required`), and
registering first works there too: the API key login makes the device known,
so the password login that follows needs no code.

## Unlocking and sessions

```sh
rbw unlock --password-stdin [--session] < password
```

With `--session`, `login` and `unlock` print a session key on their last line
of output. Pass it back in `RBW_SESSION` to any later command: when the vault
is locked, `rbw` unlocks it with the session instead of asking. This works
even after the agent stopped, its lock timeout passed or the computer
restarted.

On a Mac with `touch_id_unlock` on, `rbw unlock --touch-id` unlocks with
Touch ID only. It fails with `touch_id_unavailable` when Touch ID can't
unlock, because the vault wasn't unlocked with the master password since the
agent started, and with `touch_id_canceled` when the person cancels.

### Device approval

```sh
rbw unlock --device
```

This uses the Bitwarden and Vaultwarden Log in with Device API. Start with a
normally logged-in, synced rbw profile and an official Bitwarden app that can
approve requests for the same account. Compare the fingerprint on stderr with
the one on the approving device before approving. If you can't see the
fingerprint where the request came from, deny the request on your device:
anyone who knows the account's email can send one, and approving it gives
the requester the key to the vault. The requesting machine can be headless. Vaultwarden needs its Bitwarden push relay configured for mobile
push; where supported, you can also open pending requests in the approving
app directly.

The command uses the existing login and refreshes it if the access token has
expired. It cannot log in from scratch. `--device` works with
`RBW_NONINTERACTIVE=1`, prints progress to stderr, and produces no stdout or
session key. If JSON errors are enabled, the last line on stderr after any
progress is the JSON error. It checks for approval every 20 seconds by
default and retries rate limits, server errors (HTTP 5xx) and temporary
network failures until its 15-minute deadline. To change the interval for a profile, run
`rbw config set device_approval_poll_interval SECONDS` with a positive
integer shorter than the approval deadline. Shorter intervals can hit
Vaultwarden's rate limit. Several `rbw unlock --device` that run at once
share one request: they show the same fingerprint, and one approval unlocks
for all of them. Password unlock remains available while it waits; once the
vault is unlocked any way, the waiting commands succeed. A change to
`lock_timeout` or another setting that applies at once leaves the request
waiting. To cancel, end every waiting `rbw unlock --device` process or run
`rbw lock`. Entries that ask for the master password still require it.

#### SSH agent and Git signing

Enable device approval for the SSH agent of the current profile:

```sh
rbw config set ssh_unlock_with_device true
```

Unless [SSH YOLO](#ssh-yolo) answers the request without unlocking the
vault, listing keys or asking the agent to sign on a locked vault starts a
device approval request and waits for it, or waits for the one in flight:
SSH requests and `rbw unlock --device` that wait at once share one request.
On Linux the agent writes the fingerprint, and the programs that asked, to
the terminal of the program that connected, if it has one. The agent's log
has them too. Compare the fingerprint with the one on your other device
before approving, and deny a request whose fingerprint you can't see.

A tool that runs Git without a terminal can relay the fingerprint to the
person approving:

```sh
rbw ssh-agent approval --json
```

```json
{"fingerprint":"alpha-bravo-charlie-delta-echo","program":"ssh-keygen (4242) <- git (4200), inside bash"}
```

It waits up to one minute for an SSH request to wait for a device approval,
and answers as soon as one does: `fingerprint` is the phrase to compare,
and `program` names the programs behind the request, for a person to read
(the format can change), or `an unknown program`. When several requests
wait, it answers about the one that has waited longest. Without `--json`,
it prints the fingerprint alone, on one line. It exits with status 0 when
it printed one. When no request waited within the minute, it exits with
status 1 and `ssh_approval_not_pending`, and with `agent` when no agent
runs: it starts neither the agent nor a request.

No local GUI or terminal prompt is needed to unlock. A denial, disconnect or
timeout fails the waiting request. After a denial or a timeout, an SSH
request starts no new device approval for a minute, and fails at once
instead, so that a program that retries on its own doesn't send the
approving device one request after another. The same holds for 30 seconds
after every request that waited for an approval stopped waiting once its
fingerprint was shown, such as a client that gave up: the approving device
still shows that request. An approval that `rbw lock` ended, or that an
unlock some other way ended, holds nothing back. An SSH request still
waits for an approval that `rbw unlock --device` started, which these
delays don't hold back. The existing cached-session requirements still
apply, and approval leaves `ssh_confirm` and item reprompts in effect.

An approval can take longer than a server waits for a login: `sshd` closes
a connection that hasn't authenticated after its `LoginGraceTime`, two
minutes by default. A login that waits longer fails even once the approval
unlocks the vault; run it again, or unlock first with
`rbw unlock --device`.

A connection that OpenSSH forwarded (`ssh -A`, which binds it as
forwarded with `session-bind@openssh.com`) never starts a device approval:
a host you log in to could otherwise send approval requests to your phone.
Neither does a connection whose `session-bind@openssh.com` is malformed or
badly signed, which OpenSSH never sends. Such a connection gets the usual
unlock prompt instead, and the agent's log says why.
`ssh-add` and `ssh-keygen` don't bind their connections, so an unbound
connection can still ask. A relay of the agent's socket (socat, `ssh -R`
onto the socket, a container's socket service) arrives unbound too, so
whoever can reach a relayed socket can start a request: only enable this
on an agent socket you trust. Run `rbw config unset ssh_unlock_with_device`
to restore the default unlock prompt.

### SSH YOLO

Run `rbw ssh-agent yolo init` in a terminal to set up keys for unattended
work such as signing Git commits. It always syncs first and offers only SSH keys
missing the `rbw.ssh.yolo` **Checkbox** (Boolean) custom field. Nothing
starts checked. Space checks a key to make it eligible. Enter reviews all
changes, including any organization items. Only after confirmation does
rbw add the field in Bitwarden: checked on selected keys, unchecked on
the rest. This does not authorize signing. The next run leaves existing
choices alone and offers new keys. Writes are per item, not atomic. If one
fails, run `init` again to see what remains.

To change an existing choice, edit the checkbox in Bitwarden. Read-only
items and conflicting fields are left alone. A text field with the value `true`
doesn't count. Leave it unchecked or absent on other keys. The checkbox
allows selection, not signing. Archived keys, keys with a master password
re-prompt, duplicate checkboxes and keys listed more than once aren't
eligible.

```sh
rbw ssh-agent yolo       # choose keys and time (8 hours by default)
rbw ssh-agent yolo 30m   # choose keys for half an hour
rbw ssh-agent yolo 8h --sync  # refresh the vault before choosing keys
rbw ssh-agent yolo 8h --allow-forwarded  # also sign one forwarding hop away
rbw ssh-agent yolo status
rbw ssh-agent yolo off
```

Starting requires an interactive terminal and an unlocked vault. By default
YOLO lists SSH keys from the local vault without requesting a sync, even
on the first run after upgrading. Older copies authenticate individual
values but not which checkbox belongs to which key. Check the fingerprints
in the approval prompt. A failed integrity check stops selection.

If a key is missing or you changed a checkbox elsewhere, use `--sync`
to refresh the list. `init` and `--sync` show elapsed time while syncing
and stop if the sync fails. If you need to log in first, the login's own
sync counts as the refresh. To leave the terminal to the password prompt,
rbw shows the elapsed time for a new login only when it finishes. The
agent's regular background sync is unchanged.

Type to filter the list, move with the arrow keys and toggle with
Space. All eligible keys start selected. Filtering doesn't deselect hidden
keys. Enter reviews the selection; Escape cancels. Give a positive whole
number of seconds (`s`), minutes (`m`) or hours (`h`), at most 24 hours.
Check the keys and time before approving. Even with an unlocked vault the
agent asks for a fresh approval on macOS (Touch ID, Apple Watch or login
password), or for the master password through pinentry elsewhere.
`RBW_NONINTERACTIVE` can't start YOLO. Until approval finishes, an idle
lock cancels the selection: unlock and choose again. The agent never
extends the vault's idle timer to wait for a decision.

**Any program that can reach your SSH agent socket can use these keys to
sign, including to log in to any host that accepts them.** Use separate
keys for separate environments. By default YOLO doesn't sign through
OpenSSH agent forwarding. `--allow-forwarded` extends this authorization
only to the first forwarding hop, on **any** host you forward to. You can
pull or push over SSH on a jump host, or log in from there to another
server. The login itself isn't another forwarding hop. If you forward the
agent again, requests on that server follow the ordinary unlock and
confirmation policy, as do requests with invalid session bindings.

The limit counts forwarding binds reported by cooperating OpenSSH clients,
not physical machines or network hops. A socket relay can look local or
hide further hops. Only forward to hosts you trust. This option doesn't
turn on forwarding in SSH or restrict the destinations a key can access.

A new authorization replaces the previous selection. The selected SSH
private keys stay in agent memory until the authorization ends. Changing
`ssh_confirm` or `ssh_confirm_ttl` affects ordinary requests, not an
explicit YOLO authorization; use `off` to end it. The vault still locks
on its idle timer. Listing keys and signing with YOLO extend neither timer.
While locked, the agent lists only the selected keys. Other signing
requests follow the ordinary unlock and confirmation policy. `status`
shows the scope, selected keys and time left; `off` ends the authorization
without locking the vault. Neither needs an unlock. `rbw lock`, logout, stopping
the agent or reaching the deadline (including sleep) also ends it.
Changing an SSH item, including unchecking its checkbox, ends the whole
authorization when the agent syncs the change. Use `off` for immediate
revocation, including while offline.

### Unlocking any command with device approval

```sh
RBW_UNLOCK=device rbw get NAME
```

With `RBW_UNLOCK=device`, a command that finds the vault locked unlocks it
with device approval, as `rbw unlock --device` does, then goes on: `get`,
`code`, `list`, `search`, `item get` and every other command that needs an
unlocked vault. This suits a program that runs one command for a password,
with its stdin and stdout piped and no terminal for pinentry. The
fingerprint and progress go to stderr; stdout holds only what the command
prints, and nothing when it fails. A program must show stderr to the person
as it comes, not once the command ends, so that they can compare the
fingerprint before they approve. A program that only collects stderr can
send it to the terminal instead, for example with `2>/dev/tty`.

Before a command, `rbw` unlocks a locked vault with the first of these that
applies:

1. `RBW_SESSION`, which unlocks without asking anyone. If the session no
   longer works, the command fails with `session_invalid` and doesn't fall
   back to device approval.
2. `RBW_UNLOCK=device`: device approval.
3. `RBW_NONINTERACTIVE=1`: the command fails with `locked`.
4. pinentry, for the master password.

An unlocked vault needs none of them, and the command doesn't wait.
`RBW_UNLOCK=device` waits for the approval even with
`RBW_NONINTERACTIVE=1`, since the person answers on another device, not
here: up to 15 minutes, until the request is approved, denied or canceled.
Commands that wait at once share one request, and an unlock with the master
password meanwhile lets them go on, as with `rbw unlock --device`.

Device approval only unlocks; it can't log in. A profile that isn't logged
in fails with `not_logged_in`, as without `RBW_UNLOCK`. Nor does it open
[entries that ask for the master password again](#entries-that-ask-for-the-master-password-again):
reading their closed values still asks through pinentry, or fails with
`reprompt_required` under `RBW_NONINTERACTIVE`. The command fails
with the codes of `rbw unlock --device`: `device_approval_denied`,
`device_approval_expired`, `device_approval_canceled` (for example after
`rbw lock`) and `device_approval_session_invalid`. Ending the command
withdraws it from the request, which goes on while other commands wait for
it. An empty `RBW_UNLOCK` is the same as none. Any other value makes every
command that needs an unlocked vault fail with `invalid_input`, even when
the vault is unlocked, so that a value a later release adds never quietly
means pinentry.

### Session keys

A session works like `BW_SESSION`, but neither half opens the vault alone.
The agent encrypts the vault key with the random session key and keeps only
that encrypted copy, in the profile's data folder. Your program keeps the
session key, for example behind Touch ID. `RBW_SESSION` is only read while the
vault is locked.

A session ends when:

* `rbw lock` or `rbw purge` runs;
* a new `--session` replaces it;
* the master password changes.

After that, a command with the old key fails with `session_invalid`.

## Settings

`rbw config show` prints the profile's settings as JSON, and
`rbw config set KEY VALUE` changes one. A change to `lock_timeout` (in
seconds), `sync_interval`, `pinentry`, `pinentry_timeout`,
`device_approval_poll_interval`, `touch_id_unlock`, `ssh_confirm`,
`ssh_confirm_ttl` or `ssh_unlock_with_device` applies to a running agent at
once, without locking the vault; any other change stops the agent.

With `client_cert_path` or `extra_headers` set, a redirect from the server is
followed only within its scheme, host and port, or from `http` to `https` on
the same host at the usual ports, so that the certificate and the headers go
to no other server. Any other redirect is an error that says so.

### Proxies

`rbw` and the agent send their requests through the proxy that
`HTTPS_PROXY` (for an `https` server), `HTTP_PROXY` (for an `http` server)
or `ALL_PROXY` names, in upper or lower case, except to the hosts that
`NO_PROXY` lists. A server on this computer or its network goes through the
proxy too, unless `NO_PROXY` names it (`NO_PROXY=localhost,192.168.0.0/16`).

The variable's scheme says what the proxy speaks:

* `http://` or `https://`: an HTTP proxy, reached without or with TLS. rbw
  asks it for a tunnel (`CONNECT`) to an `https` server, and sends it the
  requests themselves for an `http` one. An address without a scheme means
  `http://`.
* `socks5h://`: a SOCKS5 proxy, which also looks up the server's name. Use
  this one when only the proxy knows the name, or when your DNS server
  shouldn't see it.
* `socks5://`: a SOCKS5 proxy, for which rbw looks up the name itself. It
  gives the proxy the first address it finds, so this fails when that is an
  IPv6 address and the proxy only has IPv4.
* `socks4a://` and `socks4://`: the same two for a SOCKS4 proxy, without a
  user or password. `socks4://` only reaches servers with an IPv4 address.
* `socks://`, which GNOME sets, means `socks4://`, as for curl. If the proxy
  speaks SOCKS5 only, or is to look up the name, say `socks5h://` instead.

Capitals in the scheme and spaces around the value don't matter. The port of
a SOCKS proxy is 1080 unless the value names one.

A user and password go before the address, with special characters
percent-encoded: `socks5h://user:p%40ss@proxy.example.com:1080`. rbw's
errors and logs leave them out.

An `https://` proxy that asks for a client certificate gets the one that
`client_cert_path` sets for the server, as rbw can't keep one for each. With
that setting, only use such a proxy if it may see the certificate, or reach
it with one of the other schemes.

`HTTPS_PROXY` and `HTTP_PROXY` go before `ALL_PROXY`, and a name in upper case
goes before the same one in lower case. A value that rbw can't use, such as
one with another scheme or with a space in the password, gives way to the next
of these variables that is set. If none has a value that works, the request
fails with `network`, and the error names the variable, without its value: rbw
doesn't connect directly, except to the hosts that `NO_PROXY` lists. A
variable set to nothing names no proxy, whatever the same one in lower case
says.

The agent logs in, syncs and listens to the server's notifications, with the
variables it had when it started, while `rbw` makes the changes to entries
and folders, fetches icons (`rbw icon`), and downloads and uploads
attachments, with its own, also when their files are at another host than
the server. After a change of proxy, run `rbw stop-agent`, which locks the
vault, so that the next command starts an agent with the new variables. An
agent that runs as a service (`rbw ssh-agent install`) takes them from the
service manager instead: set them with `systemctl --user set-environment`
(and in
`~/.config/environment.d` for the next login) or `launchctl setenv`, then
run `rbw stop-agent`.

The notifications, which tell the agent of changes made elsewhere, are a
websocket. The agent asks an HTTP proxy for a tunnel for it, to an `http`
server too: its address holds the login's access token, which the proxy
could log otherwise. Some proxies only allow tunnels to port 443. Where the
agent can't open the websocket, it logs why in `agent.err`, syncs every
`sync_interval` seconds instead, and tries again after each sync.

## Status

```sh
rbw status --json
```

```json
{"status":"unlocked","serverUrl":"https://vault.example.com","userEmail":"you@example.com","lastSync":"2026-11-24T09:41:07Z","touchId":false}
```

`status` is `unauthenticated`, `locked` or `unlocked`, and `serverUrl` is
`null` for bitwarden.com. `rbw status` never starts the agent; a stopped agent
means a locked vault.

`lastSync` is when the local copy of the vault last synced with the server,
also when the agent synced on its own; when it changes, the entries may have
changed. `touchId` says whether `rbw unlock --touch-id` can unlock the vault
now.

`syncError` is `null` when the most recent sync succeeded, or when none was
made. When it failed, the entries are as of `lastSync`, and `syncError` says
why:

```json
{"status":"unlocked","serverUrl":"https://vault.example.com","userEmail":"you@example.com","lastSync":"2026-11-24T09:41:07Z","touchId":false,"syncError":{"code":"network","message":"failed to sync database from server: error making api request: error sending request for url (https://vault.example.com/api/sync): client error (Connect): tcp connect error: Connection refused (os error 111)","at":"2026-11-24T10:41:07Z"}}
```

Its `code` is the one `RBW_ERROR_FORMAT=json` gives for that failure (see
[Errors](#errors)), with the same extra fields, such as `status` for
`server`; `message` is for people, and leaves out the login's tokens and
the credentials and query of addresses; `at` is when the sync failed, in the
format of `lastSync`. Any sync counts: the agent's own, every
`sync_interval` and on the server's notifications, `rbw sync`, and the sync
after a change. The next one that succeeds sets `syncError` back to `null`;
nothing retries a failed sync sooner than it would have run anyway.

It is kept with the local copy of the vault, so `rbw status` reads it
without the agent: it stays after the agent restarts, while the vault is
locked, and for profiles other than the current one.

Read `status` for whether the profile is logged in, never the code. A sync
that fails with `not_logged_in` most often found that the server no longer
accepts the login: rbw then forgets the login, `status` is
`unauthenticated`, and `syncError` stays until `rbw login`. But the server
can also refuse a sync while the login stays, so `not_logged_in` comes with
`locked` or `unlocked` too. An `unauthenticated` profile has no sync error
but `not_logged_in`, and none at all after `rbw purge`.

Without `--json`, `rbw status` prints the status alone on stdout, and when
the last sync failed, a line on stderr that says when and why.

`rbw status --json` takes a few milliseconds, so a program can poll it every
second or two to notice when the vault locks, unlocks or syncs.

## Entries

`rbw item` reads and writes entries in Bitwarden's item format, the format of
`bw get item` and of Bitwarden's JSON export. It finds entries by id only,
never by name.

| Command | Prints |
| --- | --- |
| `rbw item list` | every entry, without secrets |
| `rbw item list --secrets` | every entry, with passwords, codes' secrets, notes, custom fields and password history |
| `rbw item list --type login\|note\|card\|identity\|ssh-key` | the entries of one type only, with or without `--secrets` |
| `rbw item list --with-left-out` | an object with the entries in `items`, and in `leftOut` those that `rbw` can't show (see below); with or without the options above |
| `rbw item get ID` | one entry, with its secrets |
| `rbw item get ID --with-code` | the same, with a login's current code in `totpCode`, as `rbw item code` prints it |
| `rbw item get ID --field username\|password\|totp\|notes` | one value; for `totp`, the current code |
| `rbw item code ID` | the current code as `{"code":"123456","period":30,"expiresAt":1795000000}`, with `expiresAt` in Unix seconds |
| `rbw item unlock ID [--password-stdin]` | opens an entry that asks for the master password again (see below) |
| `rbw item create` | adds the entry on stdin and prints it as saved |
| `rbw item edit ID` | replaces the entry with the one on stdin and prints it as saved |
| `rbw item delete ID` | moves the entry to the trash, where the official clients can restore it |
| `rbw item favorite ID true\|false` | marks or unmarks the entry as a favorite and prints it as saved |
| `rbw item move ID [FOLDER_ID]` | moves the entry into a folder, or out of any folder without one, and prints it as saved |
| `rbw item attachment list ID` | the entry's attachments (see [Attachments](#attachments)) |
| `rbw item attachment get ID ATTACHMENT_ID --output PATH` | nothing; downloads an attachment to a file |
| `rbw item attachment add ID --file PATH [--name NAME]` | attaches a file to the entry and prints the new attachment |
| `rbw item attachment add ID --stdin --name NAME` | the same, with what stdin gives |
| `rbw item attachment delete ID ATTACHMENT_ID` | nothing; removes an attachment for good, as attachments don't go to the trash |
| `rbw item collections ID COLLECTION_ID...` | puts an entry of an organization in these collections instead of its own, and prints it as saved |

Without secrets, an entry has no `notes`, `fields`, `passwordHistory` or
`attachments`. `hasAttachments`, on every entry and not part of Bitwarden's
format, says whether it has attachments, for a program that marks those
entries in a list. A login has its username and addresses, and `login.hasTotp`, which isn't part
of Bitwarden's format, says whether it has a code. A card has only its
`brand`, an identity its `title` and names, and an SSH key its `publicKey`
and `keyFingerprint`. Listing without secrets is also faster, since only
these values are decrypted.

`edit`, from Bitwarden's sync data, is `false` for an entry in a collection
that the account can only read: editing or deleting it fails with
`forbidden`.

`collectionIds` lists the collections of an entry in an organization (see
[Organizations and collections](#organizations-and-collections)), and is
empty for the others. A local vault from before rbw-ng 1.21 has no
collections until its next sync.

The folder and the favorite flag belong to the account, not to the entry.
`rbw item favorite` and `rbw item move` change only them, with Bitwarden's
partial update: they don't decrypt or send the entry's secrets, and they work
on entries in read-only collections too. An unknown folder fails with
`not_found`.

Archived entries are left out of `rbw item list`. `--type` decrypts only the
entries of that type, which is faster than filtering the whole list. An
unknown id, or a field the entry doesn't have, fails with `not_found`.

An entry with a value in a format `rbw` can't decrypt, such as the AES-CBC
format without a MAC (cipher string type 0) of very old accounts that
never rotated their encryption key, is left out of `rbw item list`,
`rbw list` and `rbw search`, with a warning on stderr that names it (one
line for all such entries). A lookup by name that it might be meant by
fails rather than find another entry (see
[`rbw get`, `rbw list` and `rbw search`](#rbw-get-rbw-list-and-rbw-search)).
Reading that entry, with `rbw item get` or `rbw get` and its id, fails with
`unsupported`. Rotating the account's encryption key in the web vault
re-encrypts it in the current format.

`rbw item list --with-left-out` says which entries are missing from the list,
for a program that shows it:

```json
{"items":[],"leftOut":[{"code":"unsupported","id":"5b0f…","type":1}]}
```

* `items` is the array that `rbw item list` prints without the option, with
  the same `--secrets` and `--type`.
* `leftOut` is always there, and empty when nothing is missing. Each has the
  entry's `id`, its `type` as Bitwarden numbers them (`null` if the server
  sent none), and a `code`, one of those under [Errors](#errors). It never
  has a name or another value of the entry.
* These entries are in `leftOut`:
  * with the code `unsupported`, one with a value in a format that `rbw` can't
    decrypt, as above, or sealed in a format that it doesn't know (see
    [Accounts with Bitwarden's newer
    encryption](#accounts-with-bitwardens-newer-encryption)). So is one of a
    type that `rbw` doesn't know, such as a passport (any `type` but 1 to 5),
    and one that the server sent without its values;
  * with the code `other`, a damaged one: a value, the entry's key or a sealed
    entry that doesn't decrypt with the vault's keys, or that isn't valid.
    Without the option, one that isn't sealed fails the whole command.
* Only the values that the list would show count. An entry with a damaged
  password is in `items` without `--secrets`, and in `leftOut` with it. The
  name of an attachment that doesn't decrypt doesn't leave the entry out: its
  `fileName` is `null`, with a warning on stderr.
* If not one value of the list decrypts, the command fails (`other`), as the
  vault may be the reason rather than its entries: another program may have
  locked it at that moment. Any failure that isn't an entry's own, such as
  `locked` or `network`, fails the command too.
* Entries that are archived or in the trash, and those that `--type` leaves
  out, aren't in it. With `--type`, an entry of a type that `rbw` doesn't know
  never is.
* An entry that asks for the master password again is in `items` without its
  secrets, as without the option, and only in `leftOut` when `rbw` can't read
  what it would show of it.
* There is no warning on stderr about the entries in `leftOut`, nor about
  those that would be in it if they weren't archived or left out by `--type`.
* `rbw item get ID` gives the reason in words for an entry that isn't sealed,
  in its error. For a sealed one, it fails with `not_found`, and the reason is
  in a warning on stderr. It also fails with `not_found`, without a reason,
  for an entry of a type that `rbw` doesn't know or without its values.
* A local vault from before rbw-ng 1.23 doesn't tell whether there are entries
  of types that `rbw` doesn't know. `rbw` then syncs first, and the command
  fails if that does, with `network` for one, rather than say that nothing is
  missing.
* `leftOut` is as good as the local copy of the vault, which is a file of the
  same user. It says what the last sync brought that `rbw` can't show, not
  whether another program took entries out of that file since.

`--with-code` spares a program that shows a login with its code a second
command. A login without a TOTP secret, or with one that isn't a valid secret,
gets no `totpCode`, and `get` still prints it.

`create` and `edit` take JSON or base64 JSON (what `bw encode` makes) on stdin.
They print the entry as the server saved it, without secrets. They save:

* logins, secure notes, cards, identities and SSH keys;
* the name, notes, folder and favorite flag;
* a login's username, password, TOTP secret and addresses with their match
  types;
* every value of a card and of an identity;
* an SSH key's private key, in OpenSSH format and without a passphrase. The
  public key and the fingerprint are taken from it;
* custom fields.

Other keys, such as `id` or `object`, are ignored, and so is
`collectionIds`, except when `create` makes an entry in an organization
(below). `edit` does read `id`, to refuse (`invalid_input`) an item that
isn't the one named on the command line. `edit` replaces each of the values above, so send the whole entry: a
missing password removes it, except for `favorite`, which stays as it is when
it is left out.
An edit that changes the password moves the old one into the history, as the
official clients do. It keeps what `rbw` doesn't save, such as passkeys and
attachments. If the entry changed on the server since the `revisionDate` of
the entry on stdin, as `rbw item get` printed it, the edit fails with
`conflict` instead of overwriting the change; without a `revisionDate`, it
fails if the entry changed since the last sync. If `rbw` has no revision date
for the entry either, which happens with a db from before rbw-ng 1.19 until
the next sync, the edit fails with `missing_revision`; run `rbw sync` and try
again.

Entries shared through an organization are read, edited and deleted like the
others; an edit keeps the entry's `organizationId`, also when the item on stdin
leaves the key out. An `organizationId` that is there, `null` included, must be
the entry's.

`create` makes an entry in an organization when the item has its
`organizationId`, and puts it in the collections of `collectionIds`, ids from
`rbw collection list`. Its values are encrypted with the organization's key.
As in the official clients, it must go in one collection at least, which
fails with `invalid_input` otherwise. An organization or a collection that
`rbw` doesn't know, or a collection of another organization, fails with
`not_found`, and a collection that is `readOnly` for the account with
`forbidden`. An organization or collection made since the last sync is
known after `rbw sync`.

`rbw item collections` changes the collections of an entry in an
organization, and nothing else; the entry stays in its organization. It takes
the ids of every collection the entry is to be in, which must be collections
of its organization, one at least. Like the official clients, `rbw` lets an
account change the collections of an entry it can edit and see the password
of, or of an entry in a collection it manages, and only put it in or take it
out of collections that aren't `readOnly`; the entry stays in its read-only
collections, so give their ids too. It fails with `forbidden` otherwise,
`not_found` for an unknown collection or one of another organization, and
`invalid_input` for a personal entry or no collection. If the entry's
collections changed on the server since the last sync, it fails with
`conflict`: run `rbw sync`, look at `collectionIds` again, and retry. A
server that doesn't say which collections the entry is in fails with
`server`, as the change couldn't be checked.

These aren't supported yet:

* moving an entry into or out of an organization;
* saving passkeys (`login.fido2Credentials`).

### Attachments

`rbw item get` and `rbw item list --secrets` give an entry's `attachments`,
and `rbw item attachment list ID` prints them alone, an empty array when
there are none:

```json
[{"id":"9d3b...","fileName":"recovery codes.pdf","size":"48213","sizeName":"47.08 KB"}]
```

This is Bitwarden's item format, without the `url`, which would open the
encrypted file to whoever has it. `size` is a string, the size in bytes of
the encrypted file: 50 to 65 bytes more than the file itself. The
`fileName` is `null`, with a warning on stderr, when it doesn't decrypt. Someone
else may have chosen it, such as another member of an organization: never
use it as a path. Keep only its last component, refuse an empty one, `.` and
`..`, and replace control characters before showing it.

```sh
rbw item attachment get ID ATTACHMENT_ID --output PATH
```

downloads one attachment. Nothing is at `PATH` until all of the file is
downloaded, checked and decrypted; it then gets there in one step, readable
and writable by its user only. If the download fails or is interrupted,
nothing is there. A file, a directory or a symlink that is there already
makes it fail with `invalid_input`; `--force` replaces a file, or a symlink
to one, itself rather than what it leads to. Nothing replaces a directory, a
device or a symlink to either, `/dev/stdout` included: use `--stdout`. The name of the attachment is never
used: `PATH` names the file. While it runs, `rbw` keeps a temporary file,
`.rbw-*`, in the directory of `PATH`, which only a crash of the computer or
`SIGKILL` can leave behind.

`--stdout` instead of `--output` writes the file to stdout, also only after
all of it is checked, and fails with `invalid_input` when stdout is a
terminal. The encrypted file is in the system's temporary directory
meanwhile.

The memory that a download takes doesn't depend on the size of the file, and
nothing of the file goes through the agent, which only gives `rbw` the key
of that one attachment. There is no progress on stderr. A download has no
time limit, but fails with `network` after a minute without any data. To
cancel it, end the `rbw` process.

| Code | Why a download fails |
| --- | --- |
| `not_found` | no entry with this id, or no attachment of it with this one |
| `reprompt_required` | the entry asks for the master password again (see [below](#entries-that-ask-for-the-master-password-again)) |
| `unsupported` | the attachment has no key of its own, as old ones may; choose "Fix encryption" next to it in the web vault, which uploads it again. Or the file is encrypted in a way that `rbw` doesn't know |
| `invalid_input` | there is something at `PATH`, its directory doesn't exist, or stdout is a terminal |
| `server` | the server refused, with its reason; the file is more than 1 MiB larger than its `size`; or its address is one `rbw` doesn't follow (below) |
| `network` | the server, or the storage the file is on, can't be reached or stopped answering |
| `other` | what came was changed, cut short or isn't an encrypted attachment, such as a web page; or the file can't be written |

`rbw` asks the server for a link to the file, which works for a short time
(a minute on Vaultwarden), and for a new one once if it no longer does. The
link may lead to another host: bitwarden.com keeps files on Azure. Only
requests to the server itself, with the same scheme, host and port, carry
the extra headers and the client certificate, and none carries the access
token. The same holds at every redirect. `rbw` follows a link only to an
`https` address, or an `http` one if the server's own address is `http`,
and not to an address on this computer or a private network unless the
server itself is there, by its address or by where its name leads on this
computer. The same goes for where the name in the link leads: `rbw` connects
only to those of its addresses that it would follow a link to. Behind a proxy
that looks up names itself (any but `socks5://`, `socks4://` and `socks://`),
`rbw` looks up neither name, and can't tell where they lead: it then follows
a link with a name, even if the proxy finds it on a private network, and
refuses one with such an address. It follows none to a link-local address, such as
`169.254.169.254`, but the server's own. A Vaultwarden makes links with its
`DOMAIN` setting: when `rbw` doesn't follow them, set it to the address
that `base_url` has. Errors and logs never hold a link.

A local vault from before rbw-ng 1.23 doesn't know which entries have
attachments until its next sync: `hasAttachments` is `false` and
`attachments` empty. The attachment commands sync first then, and fail if
that doesn't tell either.

#### Adding and removing attachments

```sh
rbw item attachment add ID --file PATH [--name NAME]
rbw item attachment add ID --stdin --name NAME
```

attaches a file and prints the new attachment, one object as above. It is
named as the file, unless `--name` gives another name, which can't be
empty, `.` or `..`, nor have a `/` or control characters in it. Attachments
of an entry can share a name: adding one never replaces another. `PATH` is
a file, or a symlink to one. A directory, a device or a pipe fails with
`invalid_input`; `--stdin` attaches what a pipe gives, once it ends.

`rbw` first encrypts the whole file into a temporary one, as the server
wants to know its size, and then uploads that. The temporary file has no
name, is readable by its user only, and is gone when `rbw` ends, however it
does. It is in `TMPDIR`, or in `/var/tmp` if that isn't set, and takes as
much space as the file. The contents are never on the disk unencrypted, and
don't go through the agent, which makes the attachment's key and encrypts
that key and the name. The memory this takes doesn't depend on the size of
the file. A file that changes while it is read isn't attached (`other`), nor is
one with more or less in it than its size says, as files of `/sys` have.
Files that say they are empty, as those of `/proc` do, are read to their end.
If the disk is full, the command fails with `other`, and the message names
the folder of the temporary file.

The server decides how large a file can be: 500 MB on bitwarden.com, and 525
on Vaultwarden, unless what is left of the account's storage is less.
`rbw` sends a file in one request. Bitwarden's storage takes up to 5000 MiB
that way, and `rbw` doesn't read a larger file at all.

An upload has no time limit, but fails with `network` after a minute in
which nothing could be sent, or five without an answer once all of it is.
What counts is what the server confirms, so a slow connection isn't cut off.
Through a proxy, `rbw` only sees what the proxy takes, which can be the whole
file at once, to pass on slowly. The answer then has a second more for every
16 KiB of the file, and a server that doesn't answer is noticed that much
later. There is no progress on stderr. `rbw` never uploads a file a second
time by itself.

The server knows of an attachment before it has its file. When the upload
fails, or `SIGINT`, `SIGTERM`, `SIGHUP` or `SIGQUIT` interrupts it, `rbw`
deletes the attachment again before it ends, so that nothing is attached; a
second signal ends it without waiting for that. If the server can't be
reached for it, or `SIGKILL` ends `rbw`, an attachment can stay, most often
without its file. Except after `SIGKILL` or a second signal, the error says
that there is one or may be, and gives the commands that remove it. An
attachment without its file, which other clients can leave too, is listed
and removed like the others; only its download fails.

A signal that comes once the file is attached doesn't take it back: `rbw`
prints the attachment, or the `local_state` error if the sync fails, and
then ends by the signal. So look at stdout before you add a file again after
a signal ended `rbw`.

`rbw` checks before and after the upload that the entry still has the key
that it encrypted the attachment with. If another client gave the entry
another key meanwhile, nobody could open the attachment: `rbw` deletes it
and fails with `conflict`. An edit elsewhere that keeps the key doesn't
matter, even where the server has the key encrypted anew, as some clients do
on every edit: the agent compares the keys themselves.

After the upload, `rbw` deletes the attachment only if it is certain that
the key is another one. If it can't tell, for example because the vault was
locked during a long upload, it keeps the attachment, prints none and fails
with `local_state`. The message says so, and gives the command that removes
the attachment: first try to download it.

```sh
rbw item attachment delete ID ATTACHMENT_ID
```

removes an attachment, for good and without asking: it doesn't go to the
trash. Programs should ask the person first.

After either, the local vault is synced, as after an edit, and `item get`
and `item attachment` know the change. If only that sync fails, the command
fails with `local_state` and exit status 3: the change is made, so don't run
it again.

| Code | Why adding or removing fails |
| --- | --- |
| `not_found` | no entry with this id, or no attachment of it with this one, in the local vault or on the server anymore |
| `reprompt_required` | the entry asks for the master password again, and has to be open to be changed, as for an edit (see [below](#entries-that-ask-for-the-master-password-again)) |
| `forbidden` | the entry is in a collection that this account can only read |
| `invalid_input` | there is no file at `PATH` that `rbw` can read, the name can't be an attachment's, or the file is larger than 5000 MiB |
| `conflict` | the entry changed on the server since the last sync, and nothing was attached: run `rbw sync` and try again. On Vaultwarden, only another key for the entry counts, or one that `rbw` can't compare |
| `missing_revision` | the local vault doesn't have the entry's revision date; run `rbw sync` |
| `server` | the server refused, with its reason, such as an account without premium, a file that is too large or no storage left; or the storage that it names refused the file, or is one `rbw` doesn't send it to (below) |
| `unsupported` | the storage takes less in one request than the file has |
| `network` | the server or the storage can't be reached, or stopped taking the file. A server that refuses a file and closes the connection at once, before it has all of it, can show as this rather than as `server` |
| `local_state` | it is done, but the sync after it failed, or `rbw` can't tell whether the attachment can be opened (above) |
| `other` | the file changed while it was read, its size isn't what the system says, or the temporary file can't be written |

A self-hosted server takes the file itself. bitwarden.com names an address
at Azure instead, which `rbw` uploads to by the rules for links above: it
gets neither the access token nor, unless it has the server's own scheme,
host and port, the extra headers and the client certificate. A redirect
isn't followed, but fails with `server`.

For people, `rbw attachment list NAME`, `rbw attachment get NAME --name
FILE --output PATH`, `rbw attachment add NAME --file PATH [--name FILE]` and
`rbw attachment remove NAME --name FILE` do the same, and find the entry as
`rbw get` does (see below), with the same options. To download or remove,
`--name` takes the attachment's name or its id. When several attachments have
that name, the command fails (`other`) and lists their ids. `rbw attachment
add` prints nothing. `rbw attachment list` prints the id, the size and the name
of each attachment, with tabs between them, or with `--raw` the JSON above.
Line breaks and tabs in a name show as `?` there, as in `rbw list` (see
below); the JSON has the name as it is.

### `rbw get`, `rbw list` and `rbw search`

The commands meant for people find entries by name, by address or by id:
`rbw get`, `rbw code`, `rbw history`, `rbw attachment`, `rbw edit` and
`rbw remove` take a name, a URI or an id, and `rbw list` and `rbw search`
list entries.

Archived entries are left out of these, as they are of `rbw item list`, of
the SSH agent and of the official clients. A name or an address never finds
one, so an archived entry with the name or the address of a live one
doesn't make `rbw get NAME` ambiguous, and its retired password isn't
handed out. Its id still finds it, in every command that takes one.
`rbw list --archived` and `rbw search --archived` list the archived entries,
and only them: `rbw list --archived --fields id,name` gives their ids.

A lookup by name tries exact names first, then names that hold what was
typed; an address is matched the same way at both steps. The first step
that matches any entry decides: it finds the one entry that matches, or,
when all the matches are personal entries, the one without a username (or
the one in no folder) when none was asked for, and otherwise fails as
ambiguous (`multiple entries found`, code `other`), naming the matches. It
never goes on to the next step, where another entry could be found: with
two `GitHub` logins and a note `GitHub recovery codes`, `rbw remove GitHub`
fails.

Another member of an organization who can write to one of its collections
chooses the name, the username and the addresses of an entry there, and a
shared entry is in no folder until it is filed. So that such an entry isn't
found in place of one's own, a lookup fails as ambiguous:

* when an organization's entry is among several matches at a step, with
  `--org` or `--collection` too: with a personal `GitHub` login and a shared
  one without a username, `rbw get GitHub` fails rather than print the
  shared password, and `rbw edit GitHub` rather than save a new one in the
  shared entry;
* when the only entry that matches at the first step is an organization's,
  and a personal entry matches at the next: with a personal `GitHub Work`
  and a shared `GitHub`, `rbw get GitHub` fails, and so it does with a
  shared `GitHub` and a personal note `GitHub recovery codes`. A username
  asked for counts too, for an address as well, as the first step matches
  it exactly and the next in part: with a personal login with the username
  `alice@corp` and a shared one with `alice`, for the same address,
  `rbw get https://github.com alice` fails.

The error then gives each match on a line of its own: its id, `personal` or
the organization it is in, and its name (with the username) quoted, with
`\"`, `\n` and the like escaped. The whole name, a username, `--folder`,
`--org` or `--collection` that only one of them matches finds it, and so
does its id. In a vault whose entries are all in organizations, a lookup
never chooses among several matches.

When an archived entry matches at a step where no live one does, the
lookup stops there and fails with an error that says an archived entry
matches, rather than going on to a live entry that matches less closely:
with an archived `foo` and a live `foobar`, `rbw get foo`, `rbw edit foo`
and `rbw remove foo` fail instead of acting on `foobar`. The error's code
stays `other`, as for any name that finds no entry.

`rbw list` and `rbw search` print a line for each entry, with tabs between
the fields of `--fields`. Another member of an organization can choose what
an entry there is called, so a line break or a tab inside a field is printed
as `?`, in a pipe too: a name can't make a line or a column of its own that
reads as another entry. Every character that Python's `str.splitlines` takes
for a line break counts as one, not only LF and CR. The other characters are
as in the vault in a pipe, and on a terminal, those it would act on are `?`
too. The same goes for the other output with a line for each thing:
`--list-fields` and `--list-editable-fields`, `rbw get --field uris` and
`--field address`, `rbw history`, `rbw attachment list` and `rbw profiles`.
When that changes an address or an old password, a note on stderr says so. The
exact values are in the JSON of `--raw` and `rbw item`. Any other value that
`rbw get` prints is exact in a pipe, line breaks included. So are the values
of `rbw get --full`, where a line can then be part of the value before it:
read `--raw` in a program.

`rbw list --has-totp` and `rbw search --has-totp` keep only the logins that
have an authenticator (TOTP) key, those to which `rbw item list` gives
`login.hasTotp`, and don't decrypt the keys to tell. The option combines with
the others, `--archived` included.

`rbw get` and `rbw code` fail, with status 1, when a value they were asked
to print doesn't decrypt, instead of printing nothing or an empty line. That
is the value `rbw get NAME` prints (a login's password, a card's number, an
identity's name, a note's text, an SSH key's public key), the field of
`--field`, a login's TOTP secret for `rbw code`, the names of the custom
fields for `--list-fields`, every value that `--full` prints (all but the
folder name, the password history and an SSH key's private key), and every
value for `--raw`. The error names the value and keeps the code of the
failure, such as `unsupported` for a value encrypted in a way `rbw` doesn't
decrypt, or `other`; nothing is printed on stdout or copied to the
clipboard. A value of the entry that doesn't decrypt but isn't printed only
gets a warning on stderr. `rbw history` fails the same way when the password
history doesn't decrypt, `rbw edit` when what it edits doesn't (the password
and notes in the editor, or the field of `--field`), and `rbw remove` only
warns. A value that the entry doesn't have is no failure: `rbw get` prints
nothing, says so on stderr and exits 0, and an empty value prints an empty
line.

`rbw list` and `rbw search` go on past a username, an address, notes or a
custom field that doesn't decrypt: it is left out, so it matches nothing,
with a warning on stderr. An entry whose name is in a format `rbw` can't
decrypt (`unsupported`) is left out of them, with one warning line for all
such entries and how to fix them once, and a folder name in such a format
leaves its entries in a folder `rbw` doesn't know: `rbw list --fields
folder` shows none, and `rbw search --folder` doesn't find them. Any other
failure to decrypt a name or a folder name fails these commands, and
lookups.

A lookup by name or address never acts on an entry because of what it
can't read. An entry might be the one meant, though `rbw` can't tell, when
its name is in a format `rbw` can't decrypt, when its folder can't be read
and `--folder` was given, when its username can't be read and a username
was given, or, in a lookup by address, when one of its addresses can't be
read. Then:

* When no entry that `rbw` can read matches, the lookup fails as for a
  name that finds no entry, with code `other`, and the error names the
  entries it couldn't read.
* When no entry matches the name exactly and one in scope (archived ones
  included) has a name `rbw` can't read, a lookup that would find an entry
  whose name only holds what was typed fails instead: with an unreadable
  `GitHub` and a `GitHub Enterprise`, `rbw remove GitHub` fails and removes
  nothing. An exact name still finds the entry `rbw` can read.
* An entry that matches but for a folder or a username `rbw` can't read,
  or, in a lookup by address, an entry with a name or an address it can't
  read, makes the lookup fail at that step and the next, even when an entry
  that `rbw` can read matches too.
* Without `--folder`, an entry whose folder `rbw` can't read isn't taken for
  one in no folder (nor, without a username, for one without a username).

These errors name five of the entries at most, say to give the entry's id
(or its exact name, where that settles it), and have the code of the value
`rbw` couldn't read: `unsupported` for the old format, which rotating the account's
encryption key in the web vault rewrites, and `other` for a value that
doesn't decrypt. The id of an entry always finds it.

`rbw get --full` lists the custom fields of every kind of entry, one
`name: value` line each. A linked field, which has no value of its own,
says which value of the entry it shows, as in `alias: (linked to password)`,
and a boolean field without a value is `false`. In `rbw get --raw`, each
custom field has its `type`: `text`, `hidden`, `boolean` or `linked`, and
its `linked_id`: Bitwarden's number for the value a linked field shows, such
as `101` for a login's password, and `null` for the others.

`rbw get --field NAME` of a linked field prints the value it shows, and an
empty line if the entry doesn't have that value.

### Entries that ask for the master password again

An entry with Bitwarden's master password re-prompt has `"reprompt": 1`.
While the vault is unlocked, everything of it stays closed but its name and
what `rbw item list` shows: a login's username and addresses, a card's brand,
an identity's title and names, an SSH key's public key and fingerprint. Its
notes, custom fields and password history stay closed too, and so do the
names of its attachments and the attachments themselves; `hasAttachments`
still says that it has some. With
`RBW_NONINTERACTIVE`, reading a closed value fails with `reprompt_required`,
and `rbw item list --secrets` lists the entry as `rbw item list` does; in a
terminal, pinentry asks for the master password. The same goes for
`rbw get` (with `--field`, `--full`, `--raw` or `--clipboard` too),
`rbw code`, `rbw history`, `rbw attachment`, `rbw edit` and `rbw remove`:
without the master
password they fail and print nothing, rather than show the entry without
its closed values. `rbw get --field` still reads what `rbw item list`
shows without asking: a login's `username` and `uris`, a card's `brand`, an
identity's `name`, an SSH key's `public_key` and `fingerprint`. Searches by
name (`rbw search`, `rbw get NAME`) don't look into its notes and fields.

Ask the person for the master password and pass it to
`rbw item unlock ID --password-stdin`. The agent checks that it opens the
vault that is unlocked, and fails with `incorrect_password` if it doesn't.
The entry is then open: its values read, and it can be edited, until it goes
unread for two minutes or the vault locks. Each read keeps it open, so a
program that shows the entry and refreshes its code every period keeps it
open while it is shown. This follows the official clients, which ask again
each time such an entry is opened and not while it stays open. Without
`--password-stdin`, `rbw item unlock` asks through pinentry, and a password
given to pinentry when a value is read opens the entry the same way.

Editing or deleting such an entry needs it open too, whatever its kind:
otherwise `edit` and `delete` fail with `reprompt_required`.

The agent, not `rbw`, keeps these values closed: it decrypts none of them
without the master password, whatever program asks. Nor does it encrypt
anything with such an entry's own key before the entry was opened once
since the vault was unlocked. It knows the vault from
the server, and from a local copy of the vault that carries its MAC of it,
which needs the vault key. A local copy that another program edited makes
the agent sync before it decrypts anything.

An older copy of such an entry, such as one in a backup of the local copy,
can hold what the entry holds now. The agent doesn't decrypt it at all (see
[Values the agent can't place](#values-the-agent-cant-place)).

As in the official clients, the re-prompt is a safeguard against someone at
an unlocked computer, not more encryption: such an entry is encrypted with
the same key as the rest of the vault. A program that runs as the same user
can still:

* read every entry without the re-prompt, through the agent, while the
  vault is unlocked;
* read an entry while it is open;
* turn the re-prompt off on the server with the access token in the local
  copy of the vault, then have the agent sync. The change shows on the
  server and in the other clients;
* overwrite such an entry without opening it: the agent encrypts with the
  account's key for any program, though not with the key of a closed entry,
  and with the same access token the program can save the entry with values
  of its own and without that key. It doesn't learn what the entry held;
* bring an older copy of a value back into the vault through the server,
  with the same access token: as the name of a new folder, or as a value of
  a new entry without the re-prompt. The next sync places it, and the agent
  then decrypts it; the program can delete the folder or entry afterwards.
  This too shows on the server and in the other clients while it lasts;
* stop the agent and put back an older local copy of the vault that the
  agent wrote, with its MAC. The agent started next trusts it, older
  secrets and re-prompt flags included, until it syncs. Neither the access
  token in the local copy nor the server's address in the configuration is
  covered by the MAC, so the program can also keep that agent from syncing,
  for as long as it likes. It takes a new agent, which the person has to
  unlock;
* trick the person into typing the master password, for example with
  `rbw config set pinentry` or a prompt of its own.

### Values the agent can't place

The agent decrypts only the values of the vault as it last synced it, its
sealed items, the names and keys of its attachments, and the names of its
folders and collections, in every account. Anything else fails with `stale_value`, in a terminal too, and
neither the master password nor `rbw item unlock` opens it:

* most often, a value that a program read from the local copy of the vault
  just before a sync changed the entry. Read the local copy again (`rbw`
  commands read it each time they run) and try again. The agent writes the
  local copy before it refuses the older values, so the copy read next has
  the current ones;
* an older copy of an entry, such as one in a backup of the local copy;
* anything else that the vault key would decrypt.

`rbw` handles the first case by itself for the commands that only read:
`get`, `list`, `search`, `code`, `history`, `item get`, `item list`,
`item code`, `attachment list` and `attachment get` (under `item`
too), `folder list`, `collection list` and `organization list`. On
`stale_value`, such a command has the agent sync, reads the local copy
again and runs once more; it fails with `stale_value` only if that fails
too. Other commands fail with `stale_value` before they change anything;
run them again. An edit (`rbw edit`, `rbw item edit`) of an entry that a
sync changed while it ran fails with `conflict`, as when the server
refuses the edit: `rbw edit` in a terminal offers it again on top of the
entry as it is now.

The values that `rbw` has the agent encrypt for a new or edited entry
aren't in the vault yet either. The agent seals them into the entry it
writes, once and for five minutes at most, and decrypts them for no one.

The local copy of the vault carries the agent's MAC of all it knows of the
vault (`known_mac`), so that an agent started later knows without syncing
first. A local copy written by rbw-ng 1.20 or earlier has none: the first
agent after the upgrade syncs before it decrypts anything, and fails while
the server can't be reached.

### Accounts with Bitwarden's newer encryption

Accounts created since November 2026, and older ones that an official
client has moved over, use Bitwarden's newer ("V2") account encryption.
`rbw` reads and writes them as it does the others: the commands, the JSON
and the error codes are the same, and so is every way of unlocking.

* Unlocking checks the signatures over the account's keys, as the official
  clients do, and fails if they don't hold, with the code `other` and a
  message that says the keys may have been tampered with on the server.
* The same goes for keys that are older than those the account unlocked
  with before on this computer, such as the keys it had before it moved
  over: signatures don't expire, so a server could otherwise serve them
  again. A sync that brings such keys fails the same way and keeps the
  local copy as it was. Nothing the server sends lifts this, as the server
  is what it guards against: for an account that was deleted and made
  again under the same address, `rbw purge` forgets the local copy, and
  logging in starts again. The version is kept in the local copy of the
  vault, so a computer that never unlocked the account, or whose local
  copy was removed, takes the keys the server sends first.
* An agent that is unlocked when a sync brings other keys for the account
  checks them the same way with the account key it holds. It goes on with
  the organizations the account is in now, and locks when its key isn't
  the account's any more, as after another client moved the account over.
* The personal entries of such an account are sealed whole, rather than
  value by value. The agent opens them, and keeps the values of an entry
  that asks for the master password again closed as it does for the others.
* Attachments stay outside the sealed entry, and are read, added and
  removed as in the other accounts.
* An edit gives an entry without a key of its own a new one, unless it has
  attachments, which the new key wouldn't open. One that got its first
  attachment while the edit ran fails with `conflict`, and stays or is put
  back as it was. A signal waits for that. If it can't be put back, or
  another client changed the entry since, which `rbw` leaves as it is, the
  edit fails with `local_state`: the message names the attachments that
  can't be opened anymore, or says that `rbw` can't tell. Try to download
  them before you remove any.
* `create` and `edit` seal the personal entries of such an account, as the
  official clients do. An edit keeps what `rbw` doesn't save of a sealed
  entry, values of a newer format included. Editing an entry saved before
  the account moved over seals it too, unless it has a value `rbw` doesn't
  know, which it then keeps in the older format, as before. Entries of an
  organization keep the older format, as in the official clients.
* rbw-ng 1.20 and earlier can't read sealed entries: update every copy of
  `rbw` that reads such an account.
* An entry that can't be opened, for example one sealed in a format newer
  than `rbw` knows, is left out, with a warning on stderr, and the rest of
  the vault reads.
* Bank accounts, passports and driver's licences, which Bitwarden added
  at the same time, are left out, as every type `rbw` doesn't know is.

A value encrypted with an algorithm `rbw` doesn't support fails with
`unsupported`.

## Folders

| Command | Prints |
| --- | --- |
| `rbw folder list` | every folder, also the empty ones |
| `rbw folder create NAME` | adds a folder and prints it |

A folder is `{"object":"folder","id":"...","name":"..."}`, as in Bitwarden's
format. An entry's `folderId` puts it in a folder.

## Organizations and collections

| Command | Prints |
| --- | --- |
| `rbw organization list` | every organization the account is in |
| `rbw collection list` | every collection of them that the account can see |

An organization is `{"object":"organization","id":"...","name":"..."}`, and
a collection is:

```json
{"object":"collection","id":"...","organizationId":"...","name":"Shared","readOnly":false,"hidePasswords":false,"manage":false}
```

`readOnly`, `hidePasswords` and `manage` are what the server says the
account may do with the collection's entries. A collection's name is
encrypted with its organization's key; when it can't be decrypted, the
collection is listed with a `null` name. An organization the server sends
without a name has its id as its name.

## Icons

```sh
rbw icon github.com > github.png
```

prints a website's icon from the icon service of the profile's server:
`icons.bitwarden.net` for bitwarden.com, `icons.bitwarden.eu` for
bitwarden.eu, and `/icons` on a self-hosted server. It needs no login. The
image is what the service sends, usually a PNG or an ICO of a few kilobytes,
at most 1 MiB. The request carries the host name and nothing about the
account: no token and no Bitwarden headers, only the extra headers and client
certificate that reaching the server takes. A Vaultwarden server with an
external icon service redirects to it: `rbw` follows such a redirect only to
an `https` address that isn't on this computer or a private network, without
the extra headers and the certificate. It fails with `not_found` when the
service has no icon, or redirects anywhere else, and with `invalid_input`
for anything but a host name, and for `.onion` and `.i2p` sites, whose names
the official clients never send to the icon service.

The official clients show the icon of a login's first website, when it is
an `http` or `https` address or a bare host name with a dot. Cache the icons:
the service may fetch each one from the website.

## Passwords

`rbw generate LENGTH` prints a new password and needs no login. Each
character is drawn uniformly at random from upper-case letters, lower-case
letters, digits and the 32 ASCII symbols, unless options leave some of these
classes out:

| Option | Leaves out |
| --- | --- |
| `--no-uppercase` | upper-case letters |
| `--no-lowercase` | lower-case letters |
| `--no-numbers` | digits |
| `--no-symbols` | symbols |

`--only-numbers` keeps digits alone, and `--nonconfusables` keeps the 24
digits and lower-case letters that can't be mistaken for each other.

With `--each-class`, the password holds at least one character of each class
it is made of. `rbw` draws whole passwords until one does, so the password is
drawn uniformly from all the passwords of that length that hold every class:
none is likelier than another, and none is left out. Its randomness is the
logarithm of their count; with `n` characters in all, of which `n_i` in
class `i`, the count for a length `L` is, by inclusion-exclusion over the
classes left out:

```
sum over every set S of classes: (-1)^|S| * (n - sum of n_i for i in S)^L
```

For 20 characters of all four classes, that is 130.9 bits, 0.2 less than
without `--each-class`. A password shorter than its number of classes, or
without any class, fails with `invalid_input`.

`rbw generate WORDS --diceware` makes a passphrase of words drawn from the
EFF's long list of 7776 words, separated by spaces. `--separator TEXT` puts
`TEXT` between them instead, also nothing, `--capitalize` begins each word
with an upper-case letter, and `--include-number` puts a digit after one
word, which adds the choice of the word and of the digit:
`log2(10 * WORDS)` bits. No word of the list begins another, so a passphrase
reads back into its words whatever the separator, and holds all of that
randomness.

## SSH agent

`rbw ssh-agent install` and `rbw ssh-agent uninstall` need no terminal.
Installing doesn't lock the vault: an agent that runs keeps the vault as it
is, and serves SSH at the service's socket, until it stops. When `rbw` stops
it, for `rbw stop-agent` or a change of settings, the service takes over at
once; when it stops otherwise, the next time `rbw` needs the agent, or at
the next login. On Linux, uninstalling doesn't lock the vault either: the service's agent keeps
running until it stops, and `rbw` starts one itself after that. On macOS,
uninstalling stops the service's agent, which launchd doesn't let outlive
its service, so the vault locks.

`rbw ssh-agent status --json` describes the setup of the profile:

```json
{"supported":true,"installed":true,"otherProfiles":[],"running":true,"socket":"/run/user/1000/rbw/ssh-agent-socket","ssh":{"agent":"rbw","socket":"/run/user/1000/rbw/ssh-agent-socket"}}
```

* `supported`: the system has launchd or systemd;
* `installed`: the profile's agent runs as a service;
* `otherProfiles`: the profiles whose service keeps this one from being
  installed (on Linux, where only one can set `SSH_AUTH_SOCK`), `null` for
  the default profile;
* `running`: the agent runs now. A service starts it when a program
  connects;
* `socket`: the socket that serves the profile's SSH keys;
* `ssh`: the agent `ssh` uses for a host without settings of its own:
  `agent` is `rbw` (this profile), `other`, `none` or `unknown`, with its
  `socket`.

The keys the agent serves are the vault's SSH key entries: Ed25519, ECDSA
(P-256, P-384, P-521) and RSA keys. It signs with RSA keys with
`rsa-sha2-256` or `rsa-sha2-512`, not with SHA-1 (`ssh-rsa`), which only
servers older than OpenSSH 7.2 ask for. It leaves security keys
(`sk-ssh-ed25519@openssh.com`, `sk-ecdsa-sha2-nistp256@openssh.com`) out,
since they sign on their authenticator: `ssh` uses them from their key file.

With `ssh_confirm` on, the agent asks before each signature (Touch ID on
macOS, a graphical pinentry elsewhere), and refuses the signature when the
prompt can't be shown or isn't answered. The prompt says what the signature
is for and lists the programs that asked.

`ssh_confirm_ttl`, in seconds, lets an approval stand for that long, or
until the vault locks, so that a program that signs over and over (a `git
rebase` of signed commits, an agent that pushes) is asked once. `0`, the
default, asks every time. An approval holds for the same key, the same
target, and the programs the prompt listed and any they start. The target
is:

* for a login, the user and the server's host key, on a connection that
  OpenSSH's `ssh` (8.9 or later) made and bound to that server with
  `session-bind@openssh.com`;
* for a signature by `ssh-keygen -Y sign`, which is how git signs, its
  namespace (`git`, `file`, ...), when the program that connected is
  `ssh-keygen`.

The program that connected is matched by the kernel's name for it.
Anything else, such as a login on a connection that isn't bound, or an
agent forwarded with OpenSSH's own forwarding (`ssh -A`), which binds the
connection as forwarded, is asked every time. A relay of the agent's
socket, such as socat, `ssh -R` onto the socket or a container's socket
service, passes on whatever the far end sends, including a binding that
says it isn't forwarded, so the agent can't tell it from a local login. A
login through a relay is kept only when the relay itself is `ssh`, as it is
for `ssh -R`. The programs an approval covers stop
below the nearest interactive shell, one started without `-c` or a script,
and below a known terminal multiplexer, display server or compositor: a
command run from a terminal is asked again in another terminal, while a
script or an agent that runs `git` through `bash -c` is asked once. They
are also only the programs the prompt lists: on macOS, where it isn't known
how much of a long text the Touch ID dialog shows, it lists at most five,
and a longer chain is covered only as far as it is listed. A connection
belongs to the program that made it, which the agent notes (pid and start
time) when it accepts the connection. If that program has exited by the
time a signature needs its programs, or its pid has gone to another
program, the request is asked about as coming from an unknown program, and
is never covered.
