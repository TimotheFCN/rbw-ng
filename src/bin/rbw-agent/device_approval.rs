use std::{
    future::Future,
    os::fd::OwnedFd,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Weak,
    },
    time::{Duration, SystemTime},
};

use anyhow::Context as _;
use rbw::{
    device_approval,
    error::{code, coded},
    protocol::{ErrorCode, Response},
};
use tokio::{
    sync::{watch, Mutex},
    task::AbortHandle,
};

use crate::{sock::Sock, state::State};

const APPROVAL_TIMEOUT: Duration = Duration::from_secs(15 * 60);

// How long rbw ssh-agent approval waits for an SSH request to wait for an
// approval: long enough for the git a program just started to get there.
const SSH_APPROVAL_WAIT: Duration = Duration::from_secs(60);

// After an approval was denied or expired, an SSH agent request starts no
// new one for this long: a program that retries on its own would otherwise
// send the approving device one request after another. rbw unlock --device
// still can, and an SSH request still waits for an approval in flight.
const SSH_RETRY_AFTER: Duration = Duration::from_secs(60);

// After everyone who waited for an approval left once its fingerprint was
// out, an SSH agent request starts no new one for this long. The request
// stays on the approving device until it expires, and a program that gives
// up and tries again, or sshd's LoginGraceTime followed by a retry, would
// add one each time. Shorter than after a denial: nobody refused here, and
// it is often the person who pressed Ctrl-C and runs the command again.
const SSH_RETRY_AFTER_ABANDONED: Duration = Duration::from_secs(30);

// rbw unlock --device: waits for the device approval in flight, or starts
// one, and tells the client its fingerprint.
pub async fn unlock(
    sock: &mut Sock,
    state: &Arc<Mutex<State>>,
) -> anyhow::Result<()> {
    if let Some(mut approval) = approval(state).await? {
        let phrase = tokio::select! {
            biased;
            () = sock.closed() => return Err(canceled()),
            phrase = approval.fingerprint() => phrase?,
        };
        if let Some(phrase) = phrase {
            let message = format!(
                "Device approval fingerprint: {phrase}\n\
                 Approve only if this phrase matches the one on your other Bitwarden device.\n\
                 Waiting for approval (Ctrl-C to cancel)…"
            );
            sock.send(&Response::Progress { message }).await?;
            tokio::select! {
                biased;
                () = sock.closed() => return Err(canceled()),
                result = approval.finished() => result?,
            }
        }
    }
    sock.send(&Response::Ack).await
}

// An SSH agent request that needs the vault unlocked: waits for the device
// approval in flight, or starts one, while the client stays connected.
// `peer` is the program that connected, whose terminal shows the
// fingerprint, and `program` names who asks, for the person approving.
pub async fn unlock_ssh(
    socket: &OwnedFd,
    peer: Option<crate::peer::Peer>,
    program: &str,
    state: &Arc<Mutex<State>>,
) -> anyhow::Result<()> {
    anyhow::ensure!(
        state.lock().await.ssh_unlock_with_device,
        "SSH agent device unlock is disabled"
    );
    let Some(mut approval) = approval_for(state, Asking::SshAgent).await?
    else {
        return Ok(());
    };
    let phrase = tokio::select! {
        biased;
        () = ssh_stops(socket, state) => return Err(canceled()),
        phrase = approval.fingerprint() => phrase?,
    };
    let Some(phrase) = phrase else {
        return Ok(());
    };
    let _waiting = state.lock().await.ssh_waiters.add(&phrase, program);
    log::info!(
        "an SSH agent request waits for device approval to unlock the \
         vault, with the fingerprint {phrase}, for {program}"
    );
    // the terminal may be in raw mode, as ssh puts it in for a session,
    // where a line feed alone doesn't go back to the start of the line
    tell_terminal(
        peer,
        format!(
            "\r\nrbw-agent: an SSH agent request needs the vault unlocked.\r\n\
             Asked by: {program}\r\n\
             Device approval fingerprint: {phrase}\r\n\
             Approve only if this phrase matches the one on your other Bitwarden device.\r\n\
             Waiting for approval (Ctrl-C to cancel)…\r\n"
        ),
    );
    tokio::select! {
        biased;
        () = ssh_stops(socket, state) => Err(canceled()),
        result = approval.finished() => result,
    }
}

// Writes `message` to the terminal of the program that connected, if it
// has one, on Linux. Finding the terminal reads /proc and opens a path
// under the program's own root, which can be a FUSE mount that never
// answers: that blocks a thread of its own rather than one of the async
// workers, and the request doesn't wait for it.
#[cfg(target_os = "linux")]
fn tell_terminal(peer: Option<crate::peer::Peer>, message: String) {
    let Some(peer) = peer else {
        return;
    };
    tokio::task::spawn_blocking(move || {
        use std::io::Write as _;

        if let Some(mut terminal) = crate::peer::terminal(peer) {
            let _ = terminal.write_all(message.as_bytes());
        }
    });
}

#[cfg(not(target_os = "linux"))]
fn tell_terminal(_peer: Option<crate::peer::Peer>, _message: String) {}

// rbw ssh-agent approval: the oldest SSH request that waits for a device
// approval, once there is one.
pub async fn show_ssh_approval(
    sock: &mut Sock,
    state: &Arc<Mutex<State>>,
) -> anyhow::Result<()> {
    let mut waiting = state.lock().await.ssh_waiters.subscribe();
    let pending = tokio::time::timeout(
        SSH_APPROVAL_WAIT,
        waiting.wait_for(|waiting| !waiting.is_empty()),
    );
    let first = tokio::select! {
        () = sock.closed() => return Err(canceled()),
        current = pending => current
            .map_err(|_| coded(
                ErrorCode::SshApprovalNotPending,
                format!(
                    "no SSH agent request waited for device approval in {} \
                     seconds",
                    SSH_APPROVAL_WAIT.as_secs()
                ),
            ))?
            .map_err(|_| canceled())?
            .first()
            .cloned()
            .unwrap(),
    };
    sock.send(&Response::SshApproval {
        fingerprint: first.fingerprint,
        program: first.program,
    })
    .await
}

// The SSH requests that wait for a device approval, oldest first, for
// `rbw ssh-agent approval`. They all wait for the same approval, so they
// have the same fingerprint, but each was made by its own program.
pub struct SshWaiters {
    next: u64,
    waiting: watch::Sender<Vec<SshWaiter>>,
}

#[derive(Clone)]
pub struct SshWaiter {
    id: u64,
    fingerprint: String,
    program: String,
}

impl Default for SshWaiters {
    fn default() -> Self {
        Self {
            next: 0,
            waiting: watch::Sender::new(Vec::new()),
        }
    }
}

impl SshWaiters {
    fn add(&mut self, fingerprint: &str, program: &str) -> Waiting {
        let id = self.next;
        self.next += 1;
        self.waiting.send_modify(|waiting| {
            waiting.push(SshWaiter {
                id,
                fingerprint: fingerprint.to_string(),
                program: program.to_string(),
            });
        });
        Waiting {
            id,
            waiting: self.waiting.clone(),
        }
    }

    fn subscribe(&self) -> watch::Receiver<Vec<SshWaiter>> {
        self.waiting.subscribe()
    }
}

// An SSH request that waits, until it stops: never leave a fingerprint
// visible for a request that ended.
struct Waiting {
    id: u64,
    waiting: watch::Sender<Vec<SshWaiter>>,
}

impl Drop for Waiting {
    fn drop(&mut self) {
        self.waiting.send_modify(|waiting| {
            waiting.retain(|waiter| waiter.id != self.id);
        });
    }
}

// Resolves once an SSH request stops waiting: its client hung up, or
// ssh_unlock_with_device was turned off.
async fn ssh_stops(socket: &OwnedFd, state: &Arc<Mutex<State>>) {
    tokio::select! {
        () = ssh_closed(socket) => {}
        () = async {
            while state.lock().await.ssh_unlock_with_device {
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
        } => log::info!(
            "ssh_unlock_with_device was turned off: an SSH request stops \
             waiting for device approval"
        ),
    }
}

// Resolves once the SSH client hung up, as soon as it does.
#[cfg(not(target_os = "macos"))]
async fn ssh_closed(socket: &OwnedFd) {
    use tokio::io::{unix::AsyncFd, Interest};

    // A copy of the socket, watched for readiness alone: the agent protocol
    // owns reads, and a queued request must stay in the socket. A queued
    // request makes it readable; the hangup comes as another event.
    let registered = socket.try_clone().and_then(|socket| {
        // SAFETY: the OwnedFd owns its descriptor, and closes it only once
        // the AsyncFd is dropped.
        unsafe { AsyncFd::register_with_interest(socket, Interest::READABLE) }
            .map_err(|error| error.into_parts().1)
    });
    let socket = match registered {
        Ok(socket) => socket,
        Err(error) => {
            log::warn!("could not watch an SSH agent connection: {error}");
            return;
        }
    };
    loop {
        let Ok(mut ready) = socket.readable().await else {
            return;
        };
        if ready.ready().is_read_closed() || ready.ready().is_error() {
            return;
        }
        ready.clear_ready();
    }
}

// Resolves once the SSH client hung up.
#[cfg(target_os = "macos")]
async fn ssh_closed(socket: &OwnedFd) {
    while !ssh_socket_closed(socket) {
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

#[cfg(target_os = "macos")]
fn ssh_socket_closed(socket: &OwnedFd) -> bool {
    use std::os::fd::AsRawFd as _;

    use rustix::event::kqueue::{
        kevent, kqueue, Event, EventFilter, EventFlags,
    };

    // macOS poll doesn't report this socket hangup with no events requested.
    // kqueue reports EOF even if an agent request is still queued.
    let Ok(queue) = kqueue() else {
        return true;
    };
    let read = Event::new(
        EventFilter::Read(socket.as_raw_fd()),
        EventFlags::ADD,
        std::ptr::null_mut(),
    );
    let mut events = [read];
    // SAFETY: the borrowed socket outlives this private kqueue.
    match unsafe {
        kevent(&queue, &[read], &mut events[..], Some(Duration::ZERO))
    } {
        Ok(0) | Err(rustix::io::Errno::INTR) => false,
        Ok(_) => events[0]
            .flags()
            .intersects(EventFlags::EOF | EventFlags::ERROR),
        Err(_) => true,
    }
}

// Joins the device approval in flight, or starts one; None when the vault
// is unlocked. The vault's unlock is one request to the server, which every
// request that wants it shares: they see one fingerprint, and one approval
// unlocks for all. Dropping the Approval stops waiting; the request goes on
// for the others, and is canceled once nobody waits for it.
pub async fn approval(
    state: &Arc<Mutex<State>>,
) -> anyhow::Result<Option<Approval>> {
    approval_for(state, Asking::Person).await
}

// Who wants the vault unlocked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Asking {
    // a person, who ran rbw unlock --device or a command with
    // RBW_UNLOCK=device
    Person,
    // a program, through the SSH agent, which may ask again on its own
    SshAgent,
}

async fn approval_for(
    state: &Arc<Mutex<State>>,
    asking: Asking,
) -> anyhow::Result<Option<Approval>> {
    if !state.lock().await.needs_unlock() {
        return Ok(None);
    }
    let config = rbw::config::Config::load_async().await?;
    let account = Account::of(&config);
    let mut locked = state.lock().await;
    if !locked.needs_unlock() {
        return Ok(None);
    }
    let slot = &mut locked.device_approval;
    // a request for another account would fail once approved
    slot.config_changed(&config);
    if let Some(approval) = slot.join(asking) {
        return Ok(Some(approval));
    }
    if asking == Asking::SshAgent {
        if let Some(error) = slot.refused_recently(std::time::Instant::now())
        {
            return Err(error);
        }
    }
    let state = state.clone();
    Ok(Some(slot.start(
        asking,
        account,
        APPROVAL_TIMEOUT,
        move |flight| approve(flight, state),
    )))
}

// What the server and the approving device know the request by. A change
// to any other setting leaves the request as it is.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Account {
    email: Option<String>,
    base_url: String,
    identity_url: String,
}

impl Account {
    fn of(config: &rbw::config::Config) -> Self {
        Self {
            email: config
                .email
                .as_deref()
                .map(|email| email.trim().to_lowercase()),
            base_url: config.base_url(),
            identity_url: config.identity_url(),
        }
    }
}

// Why the agent ended an approval before the server answered it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stop {
    // the vault was unlocked another way, which is what the waiters wanted
    Unlocked,
    // rbw lock, or the account changed
    Canceled,
}

#[derive(Clone)]
enum Status {
    Starting,
    // the fingerprint phrase to compare on the approving device
    Waiting(String),
    Done(Result<(), Failure>),
}

// An error as the client sees it, which every waiter gets a copy of.
#[derive(Clone)]
struct Failure {
    code: ErrorCode,
    message: String,
}

impl Failure {
    fn new(error: &anyhow::Error) -> Self {
        Self {
            code: code(error),
            message: format!("{error:#}"),
        }
    }

    fn error(&self) -> anyhow::Error {
        coded(self.code.clone(), self.message.clone())
    }
}

struct Ending {
    at: std::time::Instant,
    // everyone who waited left while the approving device showed it
    abandoned: bool,
}

struct Flight {
    account: Account,
    status: watch::Sender<Status>,
    // set by the agent, with the state locked
    stop: watch::Sender<Option<Stop>>,
    // when and how the approval ended, once it did
    ended: std::sync::OnceLock<Ending>,
    // how many wait for it: people, and SSH requests
    people: AtomicUsize,
    programs: AtomicUsize,
}

impl Flight {
    fn publish(&self, phrase: String) {
        self.status.send_replace(Status::Waiting(phrase));
    }

    fn stopped(&self) -> Option<Stop> {
        *self.stop.borrow()
    }

    fn end(&self, abandoned: bool) {
        let _ = self.ended.set(Ending {
            at: std::time::Instant::now(),
            abandoned,
        });
    }

    // Ends it when its task goes without finishing: everyone who waited
    // left. If the fingerprint was out, the approving device shows the
    // request, and goes on showing it.
    fn abandon(&self) {
        self.end(
            self.stopped().is_none()
                && matches!(*self.status.borrow(), Status::Waiting(_)),
        );
    }

    // Whether a new request can still wait for this one.
    fn open(&self) -> bool {
        self.stopped().is_none()
            && !matches!(*self.status.borrow(), Status::Done(_))
    }

    fn waiters(&self, asking: Asking) -> &AtomicUsize {
        match asking {
            Asking::Person => &self.people,
            Asking::SshAgent => &self.programs,
        }
    }

    // Whether someone still waits for the vault to be unlocked: a person,
    // or an SSH request while ssh_unlock_with_device is on.
    fn wanted(&self, ssh_unlock_with_device: bool) -> bool {
        self.people.load(Ordering::SeqCst) > 0
            || (ssh_unlock_with_device
                && self.programs.load(Ordering::SeqCst) > 0)
    }
}

// Held by each waiter: the approval is canceled when the last one goes.
struct Ticket {
    flight: Arc<Flight>,
    task: AbortHandle,
}

impl Drop for Ticket {
    fn drop(&mut self) {
        // now, rather than once the runtime drops the aborted task, for a
        // request that comes right after
        self.flight.abandon();
        self.task.abort();
    }
}

// The approval in flight, kept in the agent's state, and the one that
// started last, for how it ended.
#[derive(Default)]
pub struct Slot {
    flight: Option<Weak<Ticket>>,
    last: Option<Arc<Flight>>,
}

impl Slot {
    fn flight(&self) -> Option<Arc<Ticket>> {
        self.flight.as_ref().and_then(Weak::upgrade)
    }

    // The error for a new SSH request, when the last approval was denied
    // or expired less than SSH_RETRY_AFTER before `now`, or everyone who
    // waited for it left less than SSH_RETRY_AFTER_ABANDONED before.
    fn refused_recently(
        &self,
        now: std::time::Instant,
    ) -> Option<anyhow::Error> {
        let flight = self.last.as_ref()?;
        let ending = flight.ended.get()?;
        let (cooldown, code, what) = match &*flight.status.borrow() {
            Status::Done(Err(failure))
                if matches!(
                    failure.code,
                    ErrorCode::DeviceApprovalDenied
                        | ErrorCode::DeviceApprovalExpired
                ) =>
            {
                (
                    SSH_RETRY_AFTER,
                    failure.code.clone(),
                    failure.message.clone(),
                )
            }
            Status::Done(Ok(())) => return None,
            _ if ending.abandoned => (
                SSH_RETRY_AFTER_ABANDONED,
                ErrorCode::DeviceApprovalCanceled,
                "every request that waited for the last device approval \
                 stopped waiting"
                    .to_string(),
            ),
            _ => return None,
        };
        let since = now.saturating_duration_since(ending.at);
        let left =
            cooldown.checked_sub(since).filter(|left| !left.is_zero())?;
        Some(coded(
            code,
            format!(
                "{what} {} seconds ago, and an SSH agent request asks again \
                 only after another {} seconds (rbw unlock --device can ask \
                 at once)",
                since.as_secs(),
                left.as_secs_f64().ceil(),
            ),
        ))
    }

    fn join(&self, asking: Asking) -> Option<Approval> {
        let ticket = self.flight().filter(|ticket| ticket.flight.open())?;
        Some(Approval::new(ticket, asking))
    }

    fn start<W, F>(
        &mut self,
        asking: Asking,
        account: Account,
        timeout: Duration,
        work: W,
    ) -> Approval
    where
        W: FnOnce(Arc<Flight>) -> F,
        F: Future<Output = anyhow::Result<()>> + Send + 'static,
    {
        let flight = Arc::new(Flight {
            account,
            status: watch::Sender::new(Status::Starting),
            stop: watch::Sender::new(None),
            ended: std::sync::OnceLock::new(),
            people: AtomicUsize::new(0),
            programs: AtomicUsize::new(0),
        });
        self.last = Some(flight.clone());
        let task =
            tokio::spawn(run(flight.clone(), timeout, work(flight.clone())));
        let ticket = Arc::new(Ticket {
            flight,
            task: task.abort_handle(),
        });
        self.flight = Some(Arc::downgrade(&ticket));
        Approval::new(ticket, asking)
    }

    // The first reason to stop is the one that counts.
    fn stop(&self, stop: Stop) {
        if let Some(ticket) = self.flight() {
            ticket.flight.stop.send_if_modified(|current| {
                current.is_none() && {
                    *current = Some(stop);
                    true
                }
            });
        }
    }

    // The vault was unlocked: whoever waits for the approval is done.
    pub fn unlocked(&self) {
        self.stop(Stop::Unlocked);
    }

    pub fn cancel(&self) {
        self.stop(Stop::Canceled);
    }

    // ssh_unlock_with_device was turned off: an approval that only SSH
    // requests wait for is canceled, as rbw lock would. One that a person
    // waits for too goes on for them.
    pub fn ssh_unlock_turned_off(&self) {
        if self
            .flight()
            .is_some_and(|ticket| !ticket.flight.wanted(false))
        {
            self.cancel();
        }
    }

    // Cancels the approval if the server or the account it is for changed.
    pub fn config_changed(&self, config: &rbw::config::Config) {
        if self.flight().is_some_and(|ticket| {
            ticket.flight.account != Account::of(config)
        }) {
            self.cancel();
        }
    }
}

pub struct Approval {
    ticket: Arc<Ticket>,
    asking: Asking,
    status: watch::Receiver<Status>,
}

impl Drop for Approval {
    fn drop(&mut self) {
        self.ticket
            .flight
            .waiters(self.asking)
            .fetch_sub(1, Ordering::SeqCst);
    }
}

impl Approval {
    fn new(ticket: Arc<Ticket>, asking: Asking) -> Self {
        ticket.flight.waiters(asking).fetch_add(1, Ordering::SeqCst);
        let status = ticket.flight.status.subscribe();
        Self {
            ticket,
            asking,
            status,
        }
    }

    // The fingerprint phrase, once the server has the request; None when
    // the vault was unlocked before that.
    pub async fn fingerprint(&mut self) -> anyhow::Result<Option<String>> {
        let status = self
            .status
            .wait_for(|status| !matches!(status, Status::Starting))
            .await
            .map_err(|_| canceled())?;
        match &*status {
            Status::Waiting(phrase) => Ok(Some(phrase.clone())),
            Status::Done(result) => {
                result.clone().map_err(|failure| failure.error())?;
                Ok(None)
            }
            Status::Starting => unreachable!(),
        }
    }

    // Waits until the vault is unlocked, or the approval failed.
    pub async fn finished(&mut self) -> anyhow::Result<()> {
        let status = self
            .status
            .wait_for(|status| matches!(status, Status::Done(_)))
            .await
            .map_err(|_| canceled())?;
        match &*status {
            Status::Done(result) => {
                result.clone().map_err(|failure| failure.error())
            }
            _ => unreachable!(),
        }
    }
}

// Ends the approval for its waiters however the task stops.
struct Finish(Arc<Flight>);

impl Finish {
    fn done(self, result: anyhow::Result<()>) {
        self.0.end(false);
        self.0.status.send_replace(Status::Done(
            result.map_err(|error| Failure::new(&error)),
        ));
    }
}

impl Drop for Finish {
    fn drop(&mut self) {
        self.0.abandon();
        self.0.status.send_if_modified(|status| {
            !matches!(status, Status::Done(_)) && {
                *status = Status::Done(Err(Failure::new(&canceled())));
                true
            }
        });
    }
}

async fn run(
    flight: Arc<Flight>,
    timeout: Duration,
    work: impl Future<Output = anyhow::Result<()>>,
) {
    let mut stop = flight.stop.subscribe();
    let finish = Finish(flight);
    let result = tokio::select! {
        biased;
        stop = stop.wait_for(Option::is_some) => {
            match stop.map(|stop| *stop) {
                Ok(Some(Stop::Unlocked)) => Ok(()),
                _ => Err(canceled()),
            }
        }
        () = tokio::time::sleep(timeout) => Err(expired()),
        result = work => result,
    };
    finish.done(result);
}

async fn approve(
    flight: Arc<Flight>,
    state: Arc<Mutex<State>>,
) -> anyhow::Result<()> {
    let started = SystemTime::now();
    let unlock_lock = state.lock().await.unlock_lock.clone();

    let db = crate::actions::load_db().await?;
    if db.needs_login() {
        return Err(coded(ErrorCode::NotLoggedIn, "not logged in"));
    }
    let (api, config) = rbw::actions::api_client_async().await?;
    let email = normalized_email(&config)?;
    let device_id = tokio::fs::read_to_string(rbw::dirs::device_id_file())
        .await
        .context("could not read the existing rbw device identifier")?;
    let user_id = db
        .user_id
        .clone()
        .context("missing cached account ID; run rbw sync first")?;
    anyhow::ensure!(
        db.protected_key.is_some() && db.protected_private_key.is_some(),
        "missing cached vault keys; run rbw sync first"
    );
    let client = api.device_approval_client(device_id.trim()).await?;
    let check_session = async |db: &rbw::db::Db| {
        let token =
            db.access_token.as_deref().context("missing access token")?;
        client.check_session(token, &user_id, &email).await
    };
    if let Err(error) = check_session(&db).await {
        if code(&error) != ErrorCode::DeviceApprovalSessionInvalid {
            return Err(error);
        }
        // A refresh may rotate the token. Let sync save it even if the
        // approval is canceled while the exchange is in flight.
        if let Err(error) =
            tokio::spawn(crate::actions::sync(None, state.clone())).await?
        {
            if code(&error) == ErrorCode::NotLoggedIn {
                return Err(coded(
                    ErrorCode::DeviceApprovalSessionInvalid,
                    "could not refresh the rbw login; run rbw login",
                ));
            }
            return Err(error).context("could not refresh the rbw login");
        }
        check_session(&crate::actions::load_db().await?).await?;
    }
    let request =
        tokio::task::spawn_blocking(device_approval::Request::new).await??;
    let public_key = request.public_key()?;
    let phrase = device_approval::fingerprint(&email, public_key.as_bytes())?;
    let id = client
        .start(&request, &email, public_key.as_bytes())
        .await?;
    flight.publish(phrase);

    let response = loop {
        // a change to the interval applies to the next wait
        let interval = rbw::config::Config::load_async()
            .await
            .map_or(config.device_approval_poll_interval, |config| {
                config.device_approval_poll_interval
            });
        tokio::time::sleep(Duration::from_secs(interval.get())).await;
        match client.poll(&request, id).await {
            Ok(Some(response)) => break response,
            Ok(None) => {}
            Err(error)
                if matches!(
                    code(&error),
                    ErrorCode::Network
                        | ErrorCode::Server { status: Some(429) }
                ) => {}
            Err(error) => return Err(error),
        }
    };

    let _unlock_guard = unlock_lock.lock().await;
    let current_config = rbw::config::Config::load_async().await?;
    let db = crate::actions::load_db().await?;
    if Account::of(&current_config) != flight.account
        || db.user_id.as_deref() != Some(user_id.as_str())
        || db.needs_login()
    {
        return Err(coded(
            ErrorCode::DeviceApprovalCanceled,
            "the rbw account changed during device approval",
        ));
    }
    // A sync can rotate tokens or update wrapped keys during approval.
    // Validate the recovered key against the current cached vault.
    let key = request.recover_user_key(
        &response,
        db.protected_key
            .as_deref()
            .context("missing cached protected key")?,
    )?;
    drop(request);
    let unlocked = rbw::actions::unlock_with_key(
        key,
        db.protected_private_key
            .as_deref()
            .context("missing cached private key")?,
        &db.protected_org_keys,
        db.account_keys.as_ref(),
        db.security_version,
    )
    .context("device approval key could not unlock the cached vault")?;

    let state = state.lock().await;
    // The agent may have stopped the approval since it was last polled.
    match flight.stopped() {
        Some(Stop::Unlocked) => return Ok(()),
        Some(Stop::Canceled) => return Err(canceled()),
        None => {}
    }
    if !state.needs_unlock() {
        return Ok(());
    }
    // Whoever asked may have left, an SSH client by hanging up, since the
    // last time the agent looked: nobody would be waiting for the unlock.
    if !flight.wanted(state.ssh_unlock_with_device) {
        log::info!(
            "a device approval arrived after every request for it stopped \
             waiting: the vault stays locked"
        );
        return Err(canceled());
    }
    // The monotonic timer may pause while the host is suspended.
    if started
        .elapsed()
        .map_or(true, |elapsed| elapsed >= APPROVAL_TIMEOUT)
    {
        return Err(expired());
    }
    state.set_timeout();
    // nothing may wait after this: unlocking stops this work (see run)
    crate::actions::finish_unlock(state, unlocked).await;
    Ok(())
}

fn normalized_email(config: &rbw::config::Config) -> anyhow::Result<String> {
    Ok(config
        .email
        .as_deref()
        .context("missing rbw account email")?
        .trim()
        .to_lowercase())
}

fn canceled() -> anyhow::Error {
    coded(
        ErrorCode::DeviceApprovalCanceled,
        "device approval was canceled",
    )
}

fn expired() -> anyhow::Error {
    coded(ErrorCode::DeviceApprovalExpired, "device approval expired")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn account() -> Account {
        let mut config = rbw::config::Config::new();
        config.email = Some("Someone@Example.com".to_string());
        config.base_url = Some("https://vault.example.com".to_string());
        Account::of(&config)
    }

    // Work that publishes its fingerprint, then ends as `end` says. It
    // counts its runs, and `alive` closes once it was dropped.
    fn work(
        runs: &Arc<std::sync::atomic::AtomicU32>,
        end: tokio::sync::oneshot::Receiver<anyhow::Result<()>>,
        alive: tokio::sync::oneshot::Sender<()>,
    ) -> impl FnOnce(
        Arc<Flight>,
    ) -> std::pin::Pin<
        Box<dyn Future<Output = anyhow::Result<()>> + Send>,
    > {
        let runs = runs.clone();
        move |flight| {
            Box::pin(async move {
                let _alive = alive;
                runs.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                flight.publish("alpha bravo".to_string());
                end.await
                    .unwrap_or_else(|_| Err(anyhow::anyhow!("dropped")))
            })
        }
    }

    #[tokio::test]
    async fn requests_share_one_approval() {
        let mut slot = Slot::default();
        let runs = Arc::default();
        let (end, ended) = tokio::sync::oneshot::channel();
        let (alive, _gone) = tokio::sync::oneshot::channel();
        let mut first = slot.start(
            Asking::Person,
            account(),
            APPROVAL_TIMEOUT,
            work(&runs, ended, alive),
        );
        let mut second = slot
            .join(Asking::Person)
            .expect("joins the approval in flight");
        assert_eq!(
            first.fingerprint().await.unwrap().as_deref(),
            Some("alpha bravo")
        );
        // a request that comes later gets the same phrase at once
        assert_eq!(
            second.fingerprint().await.unwrap().as_deref(),
            Some("alpha bravo")
        );
        end.send(Ok(())).unwrap();
        first.finished().await.unwrap();
        second.finished().await.unwrap();
        assert_eq!(runs.load(std::sync::atomic::Ordering::SeqCst), 1);
        // a finished approval takes no one else
        assert!(slot.join(Asking::Person).is_none());
    }

    #[tokio::test]
    async fn a_failure_reaches_every_waiter_with_its_code() {
        let mut slot = Slot::default();
        let (end, ended) = tokio::sync::oneshot::channel();
        let (alive, _gone) = tokio::sync::oneshot::channel();
        let mut first = slot.start(
            Asking::Person,
            account(),
            APPROVAL_TIMEOUT,
            work(&Arc::default(), ended, alive),
        );
        let mut second = slot.join(Asking::Person).unwrap();
        end.send(Err(coded(
            ErrorCode::DeviceApprovalDenied,
            "device approval was denied",
        )))
        .unwrap();
        for approval in [&mut first, &mut second] {
            let error = approval.finished().await.unwrap_err();
            assert_eq!(code(&error), ErrorCode::DeviceApprovalDenied);
            assert_eq!(error.to_string(), "device approval was denied");
        }
    }

    #[tokio::test]
    async fn the_approval_goes_on_until_the_last_waiter_leaves() {
        let mut slot = Slot::default();
        let (_end, ended) = tokio::sync::oneshot::channel();
        let (alive, mut gone) = tokio::sync::oneshot::channel();
        let mut first = slot.start(
            Asking::Person,
            account(),
            APPROVAL_TIMEOUT,
            work(&Arc::default(), ended, alive),
        );
        let second = slot.join(Asking::Person).unwrap();
        first.fingerprint().await.unwrap();
        drop(first);
        tokio::task::yield_now().await;
        assert!(matches!(
            gone.try_recv(),
            Err(tokio::sync::oneshot::error::TryRecvError::Empty)
        ));
        let mut third = slot
            .join(Asking::Person)
            .expect("still open to new requests");
        drop(second);
        tokio::task::yield_now().await;
        assert!(matches!(
            gone.try_recv(),
            Err(tokio::sync::oneshot::error::TryRecvError::Empty)
        ));
        assert_eq!(
            third.fingerprint().await.unwrap().as_deref(),
            Some("alpha bravo")
        );
        drop(third);
        // the request is dropped, and the next one starts afresh
        assert!(gone.await.is_err());
        assert!(slot.join(Asking::Person).is_none());
    }

    #[tokio::test]
    async fn unlocking_another_way_ends_the_wait_successfully() {
        let mut slot = Slot::default();
        // still preparing the request
        let mut before =
            slot.start(Asking::Person, account(), APPROVAL_TIMEOUT, |_| {
                std::future::pending()
            });
        slot.unlocked();
        assert!(before.fingerprint().await.unwrap().is_none());
        before.finished().await.unwrap();

        // waiting for the approving device
        let (_end, ended) = tokio::sync::oneshot::channel();
        let (alive, _gone) = tokio::sync::oneshot::channel();
        let mut waiting = slot.start(
            Asking::Person,
            account(),
            APPROVAL_TIMEOUT,
            work(&Arc::default(), ended, alive),
        );
        waiting.fingerprint().await.unwrap();
        slot.unlocked();
        // a lock that comes after doesn't undo it
        slot.cancel();
        waiting.finished().await.unwrap();
    }

    #[tokio::test]
    async fn a_lock_cancels_the_approval() {
        let mut slot = Slot::default();
        let mut approval =
            slot.start(Asking::Person, account(), APPROVAL_TIMEOUT, |_| {
                std::future::pending()
            });
        slot.cancel();
        assert!(slot.join(Asking::Person).is_none());
        let error = approval.finished().await.unwrap_err();
        assert_eq!(code(&error), ErrorCode::DeviceApprovalCanceled);
        assert_eq!(error.to_string(), "device approval was canceled");
    }

    // An SSH request that pinentry is to unlock sets the lock timer on a
    // locked vault.
    #[tokio::test]
    async fn the_lock_timer_leaves_an_approval_of_a_locked_vault_alone() {
        let mut keys = rbw::locked::Vec::new();
        keys.extend(std::iter::repeat_n(7, 64));
        let mut state =
            State::unlocked_for_test(rbw::locked::Keys::new(keys));
        state.clear();
        let mut approval = state.device_approval.start(
            Asking::Person,
            account(),
            APPROVAL_TIMEOUT,
            |flight| async move {
                flight.publish("fingerprint".to_string());
                std::future::pending().await
            },
        );
        approval.fingerprint().await.unwrap();
        state.timed_out();
        assert!(state.device_approval.join(Asking::Person).is_some());
        // and it still locks a vault that is unlocked, which ends what
        // waits for the unlock
        let mut keys = rbw::locked::Vec::new();
        keys.extend(std::iter::repeat_n(7, 64));
        state.priv_key = Some(rbw::locked::Keys::new(keys));
        state.org_keys = Some(std::collections::HashMap::new());
        state.timed_out();
        assert!(state.needs_unlock());
        let error = approval.finished().await.unwrap_err();
        assert_eq!(code(&error), ErrorCode::DeviceApprovalCanceled);
    }

    #[tokio::test]
    async fn a_stop_beats_an_approval_that_is_ready() {
        let mut slot = Slot::default();
        let (ready, go) = tokio::sync::oneshot::channel::<()>();
        let mut approval = slot.start(
            Asking::Person,
            account(),
            APPROVAL_TIMEOUT,
            |_| async {
                go.await.unwrap();
                Ok(())
            },
        );
        ready.send(()).unwrap();
        slot.cancel();
        let error = approval.finished().await.unwrap_err();
        assert_eq!(code(&error), ErrorCode::DeviceApprovalCanceled);
    }

    #[tokio::test]
    async fn an_approval_expires() {
        let mut slot = Slot::default();
        let mut approval =
            slot.start(Asking::Person, account(), Duration::ZERO, |_| {
                std::future::pending()
            });
        let error = approval.fingerprint().await.unwrap_err();
        assert_eq!(code(&error), ErrorCode::DeviceApprovalExpired);
        assert_eq!(error.to_string(), "device approval expired");
    }

    #[tokio::test]
    async fn a_denial_or_an_expiry_holds_off_new_requests_for_a_while() {
        let now = std::time::Instant::now;
        let mut slot = Slot::default();
        assert!(slot.refused_recently(now()).is_none());

        let (end, ended) = tokio::sync::oneshot::channel();
        let (alive, _gone) = tokio::sync::oneshot::channel();
        let mut approval = slot.start(
            Asking::Person,
            account(),
            APPROVAL_TIMEOUT,
            work(&Arc::default(), ended, alive),
        );
        // not while it waits
        approval.fingerprint().await.unwrap();
        assert!(slot.refused_recently(now()).is_none());
        end.send(Err(coded(
            ErrorCode::DeviceApprovalDenied,
            "device approval was denied",
        )))
        .unwrap();
        approval.finished().await.unwrap_err();
        let error = slot.refused_recently(now()).unwrap();
        assert_eq!(code(&error), ErrorCode::DeviceApprovalDenied);
        assert_eq!(
            error.to_string(),
            "device approval was denied 0 seconds ago, and an SSH agent \
             request asks again only after another 60 seconds (rbw unlock \
             --device can ask at once)"
        );
        let ended = slot.last.as_ref().unwrap().ended.get().unwrap().at;
        assert!(slot
            .refused_recently(ended + Duration::from_secs(59))
            .is_some());
        assert!(slot
            .refused_recently(ended + Duration::from_secs(60))
            .is_none());

        let mut expiring =
            slot.start(Asking::Person, account(), Duration::ZERO, |_| {
                std::future::pending()
            });
        expiring.finished().await.unwrap_err();
        let error = slot.refused_recently(now()).unwrap();
        assert_eq!(code(&error), ErrorCode::DeviceApprovalExpired);

        // an approval that was canceled, or that unlocked, holds off nothing
        let mut canceled =
            slot.start(Asking::Person, account(), APPROVAL_TIMEOUT, |_| {
                std::future::pending()
            });
        slot.cancel();
        canceled.finished().await.unwrap_err();
        assert!(slot.refused_recently(now()).is_none());
        let mut unlocked =
            slot.start(Asking::Person, account(), APPROVAL_TIMEOUT, |_| {
                std::future::pending()
            });
        slot.unlocked();
        unlocked.finished().await.unwrap();
        assert!(slot.refused_recently(now()).is_none());
    }

    #[tokio::test]
    async fn leaving_an_approval_the_device_shows_holds_off_new_requests() {
        let now = std::time::Instant::now;
        let mut slot = Slot::default();

        // every waiter leaves once the fingerprint is out
        let (_end, ended) = tokio::sync::oneshot::channel();
        let (alive, gone) = tokio::sync::oneshot::channel();
        let mut first = slot.start(
            Asking::SshAgent,
            account(),
            APPROVAL_TIMEOUT,
            work(&Arc::default(), ended, alive),
        );
        let mut second = slot.join(Asking::Person).unwrap();
        first.fingerprint().await.unwrap();
        drop(first);
        assert!(slot.refused_recently(now()).is_none());
        second.fingerprint().await.unwrap();
        drop(second);
        // at once, before the runtime has dropped the aborted task
        let error = slot.refused_recently(now()).unwrap();
        assert_eq!(code(&error), ErrorCode::DeviceApprovalCanceled);
        assert_eq!(
            error.to_string(),
            "every request that waited for the last device approval stopped \
             waiting 0 seconds ago, and an SSH agent request asks again only \
             after another 30 seconds (rbw unlock --device can ask at once)"
        );
        assert!(gone.await.is_err());
        assert!(slot.refused_recently(now()).is_some());
        let ended = slot.last.as_ref().unwrap().ended.get().unwrap().at;
        assert!(slot
            .refused_recently(ended + Duration::from_secs(29))
            .is_some());
        assert!(slot
            .refused_recently(ended + Duration::from_secs(30))
            .is_none());

        // leaving before there is a fingerprint holds off nothing
        let starting =
            slot.start(Asking::SshAgent, account(), APPROVAL_TIMEOUT, |_| {
                std::future::pending()
            });
        drop(starting);
        assert!(slot.refused_recently(now()).is_none());

        // nor leaving once rbw lock, or an unlock, stopped it
        for stop in [Slot::cancel, Slot::unlocked] {
            let (_end, ended) = tokio::sync::oneshot::channel();
            let (alive, _gone) = tokio::sync::oneshot::channel();
            let mut approval = slot.start(
                Asking::SshAgent,
                account(),
                APPROVAL_TIMEOUT,
                work(&Arc::default(), ended, alive),
            );
            approval.fingerprint().await.unwrap();
            stop(&slot);
            drop(approval);
            assert!(slot.refused_recently(now()).is_none());
        }
    }

    #[tokio::test]
    async fn an_approval_knows_who_still_wants_the_unlock() {
        let mut slot = Slot::default();
        let person =
            slot.start(Asking::Person, account(), APPROVAL_TIMEOUT, |_| {
                std::future::pending()
            });
        let program = slot.join(Asking::SshAgent).unwrap();
        let flight = slot.last.clone().unwrap();
        assert!(flight.wanted(true) && flight.wanted(false));
        drop(person);
        // an SSH request wants it only while ssh_unlock_with_device is on
        assert!(flight.wanted(true) && !flight.wanted(false));
        drop(program);
        assert!(!flight.wanted(true));
    }

    #[tokio::test]
    async fn turning_ssh_unlock_off_cancels_what_only_ssh_requests_wait_for()
    {
        let mut slot = Slot::default();
        let mut program =
            slot.start(Asking::SshAgent, account(), APPROVAL_TIMEOUT, |_| {
                std::future::pending()
            });
        slot.ssh_unlock_turned_off();
        let error = program.finished().await.unwrap_err();
        assert_eq!(code(&error), ErrorCode::DeviceApprovalCanceled);

        // a person who waits too keeps it going
        let _program =
            slot.start(Asking::SshAgent, account(), APPROVAL_TIMEOUT, |_| {
                std::future::pending()
            });
        let _person = slot.join(Asking::Person).unwrap();
        slot.ssh_unlock_turned_off();
        assert!(slot.join(Asking::Person).is_some());
    }

    #[test]
    fn every_waiting_ssh_request_is_listed_until_it_stops() {
        let mut waiters = SshWaiters::default();
        let listed = waiters.subscribe();
        let programs = || {
            listed
                .borrow()
                .iter()
                .map(|waiter| waiter.program.clone())
                .collect::<Vec<_>>()
        };
        let first = waiters.add("alpha bravo", "ssh (10)");
        let second = waiters.add("alpha bravo", "ssh-keygen (11)");
        assert_eq!(programs(), ["ssh (10)", "ssh-keygen (11)"]);
        drop(first);
        assert_eq!(programs(), ["ssh-keygen (11)"]);
        let third = waiters.add("alpha bravo", "ssh-add (12)");
        drop(second);
        assert_eq!(programs(), ["ssh-add (12)"]);
        drop(third);
        assert!(listed.borrow().is_empty());
    }

    #[tokio::test]
    async fn ssh_disconnect_is_seen_without_reading_requests() {
        use std::os::fd::AsFd as _;
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let (mut cli, mut agent) = tokio::net::UnixStream::pair().unwrap();
        let socket = agent.as_fd().try_clone_to_owned().unwrap();
        cli.write_all(b"queued request").await.unwrap();
        assert!(tokio::time::timeout(
            Duration::from_millis(500),
            ssh_closed(&socket)
        )
        .await
        .is_err());
        drop(cli);
        tokio::time::timeout(Duration::from_secs(2), ssh_closed(&socket))
            .await
            .expect("the hangup is seen");
        let mut data = [0; b"queued request".len()];
        agent.read_exact(&mut data).await.unwrap();
        assert_eq!(&data, b"queued request");
    }

    #[tokio::test]
    async fn only_a_change_of_account_cancels_the_approval() {
        let mut config = rbw::config::Config::new();
        config.email = Some("Someone@Example.com".to_string());
        config.base_url = Some("https://vault.example.com".to_string());
        let mut slot = Slot::default();
        let _approval = slot.start(
            Asking::Person,
            Account::of(&config),
            APPROVAL_TIMEOUT,
            |_| std::future::pending(),
        );

        config.lock_timeout = 60;
        config.sync_interval = 0;
        config.pinentry = "pinentry-tty".to_string();
        config.device_approval_poll_interval =
            std::num::NonZeroU64::new(5).unwrap();
        config.email = Some(" someone@example.com".to_string());
        slot.config_changed(&config);
        assert!(slot.join(Asking::Person).is_some());

        config.email = Some("someone.else@example.com".to_string());
        slot.config_changed(&config);
        assert!(slot.join(Asking::Person).is_none());

        for change in [
            |config: &mut rbw::config::Config| {
                config.base_url =
                    Some("https://other.example.com".to_string());
            },
            |config: &mut rbw::config::Config| {
                config.identity_url =
                    Some("https://vault.example.com/sso".to_string());
            },
        ] {
            let mut config = rbw::config::Config::new();
            config.email = Some("someone@example.com".to_string());
            config.base_url = Some("https://vault.example.com".to_string());
            let mut slot = Slot::default();
            let _approval = slot.start(
                Asking::Person,
                Account::of(&config),
                APPROVAL_TIMEOUT,
                |_| std::future::pending(),
            );
            change(&mut config);
            slot.config_changed(&config);
            assert!(slot.join(Asking::Person).is_none());
        }
    }
}
