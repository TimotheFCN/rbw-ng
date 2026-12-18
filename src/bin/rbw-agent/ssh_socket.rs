// The SSH agent's socket, as ssh-agent-lib serves it.
//
// The library stops serving a socket for good when accepting a connection
// fails once, which running out of file descriptors does, and it reads a
// message of any length its sender announces into memory, up to 4 GiB.
// Whoever reaches the socket could so stop the agent, which loses the
// unlocked vault, or have it take all the memory: any program of the user,
// and with a forwarded agent the computer at the other end. This listener
// keeps accepting, as the agent's own socket does, and its connections
// fail on a message longer than OpenSSH's agent takes.

use std::os::fd::{AsFd as _, OwnedFd};

// What OpenSSH's agent takes (AGENT_MAX_LEN).
const MAX_MESSAGE_LEN: u32 = 256 * 1024;

const ACCEPT_RETRY: std::time::Duration =
    std::time::Duration::from_millis(100);

#[derive(Debug)]
pub struct Listener(tokio::net::UnixListener);

impl Listener {
    pub fn new(listener: tokio::net::UnixListener) -> Self {
        Self(listener)
    }
}

#[ssh_agent_lib::async_trait]
impl ssh_agent_lib::agent::ListeningSocket for Listener {
    type Stream = Connection;

    async fn accept(&mut self) -> std::io::Result<Connection> {
        loop {
            match self.0.accept().await {
                Ok((stream, _)) => return Ok(Connection::new(stream)),
                // a failed accept only affects that client, so keep
                // serving instead of stopping and losing the unlocked state
                Err(e) => {
                    log::warn!("failed to accept an SSH connection: {e}");
                    // don't spin while the condition lasts
                    tokio::time::sleep(ACCEPT_RETRY).await;
                }
            }
        }
    }
}

// Follows the messages of the SSH agent protocol in the bytes a connection
// receives: each is a length in four bytes, then as many bytes.
#[derive(Debug, Default)]
struct Framing {
    length: [u8; 4],
    // how many bytes of the length arrived
    length_bytes: usize,
    // how many bytes of the message are still to come
    message_bytes: u32,
}

impl Framing {
    // Whether no message in the bytes, which come after those it saw
    // before, is longer than the agent takes.
    fn take(&mut self, mut bytes: &[u8]) -> bool {
        while !bytes.is_empty() {
            if self.message_bytes > 0 {
                let skipped = bytes.len().min(
                    usize::try_from(self.message_bytes).unwrap_or(usize::MAX),
                );
                bytes = &bytes[skipped..];
                self.message_bytes -=
                    u32::try_from(skipped).expect("at most message_bytes");
                continue;
            }
            self.length[self.length_bytes] = bytes[0];
            self.length_bytes += 1;
            bytes = &bytes[1..];
            if self.length_bytes == self.length.len() {
                self.length_bytes = 0;
                self.message_bytes = u32::from_be_bytes(self.length);
                if self.message_bytes > MAX_MESSAGE_LEN {
                    return false;
                }
            }
        }
        true
    }
}

// A connection from an SSH client.
#[derive(Debug)]
pub struct Connection {
    stream: tokio::net::UnixStream,
    framing: Framing,
}

impl Connection {
    fn new(stream: tokio::net::UnixStream) -> Self {
        Self {
            stream,
            framing: Framing::default(),
        }
    }

    pub fn stream(&self) -> &tokio::net::UnixStream {
        &self.stream
    }

    // The socket again, to watch for the client hanging up while the
    // library holds the connection.
    pub fn socket(&self) -> std::io::Result<OwnedFd> {
        self.stream.as_fd().try_clone_to_owned()
    }
}

impl tokio::io::AsyncRead for Connection {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        let read = std::pin::Pin::new(&mut this.stream).poll_read(cx, buf);
        if matches!(read, std::task::Poll::Ready(Ok(())))
            && !this.framing.take(&buf.filled()[before..])
        {
            return std::task::Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "an SSH agent message longer than {MAX_MESSAGE_LEN} \
                     bytes"
                ),
            )));
        }
        read
    }
}

impl tokio::io::AsyncWrite for Connection {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.get_mut().stream).poll_write(cx, buf)
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().stream).poll_flush(cx)
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().stream).poll_shutdown(cx)
    }
}

// What `asking` answers, unless the client hangs up first: nobody is there
// for the answer then, and a prompt left up would hold up the requests
// queued behind it and could still be approved. `socket` is the
// connection's (see Connection::socket).
pub async fn while_connected<T>(
    socket: &std::io::Result<OwnedFd>,
    asking: impl std::future::Future<Output = anyhow::Result<T>>,
) -> anyhow::Result<T> {
    let Ok(socket) = socket else {
        return asking.await;
    };
    tokio::select! {
        answer = asking => answer,
        () = closed(socket) => {
            Err(anyhow::anyhow!("the SSH client hung up"))
        }
    }
}

// Resolves once the SSH client of a connection hung up, as soon as it
// does. `socket` is the connection's (see Connection::socket).
#[cfg(not(target_os = "macos"))]
pub async fn closed(socket: &OwnedFd) {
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
pub async fn closed(socket: &OwnedFd) {
    while !is_closed(socket) {
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    }
}

#[cfg(target_os = "macos")]
fn is_closed(socket: &OwnedFd) -> bool {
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
        kevent(
            &queue,
            &[read],
            &mut events[..],
            Some(std::time::Duration::ZERO),
        )
    } {
        Ok(0) | Err(rustix::io::Errno::INTR) => false,
        Ok(_) => events[0]
            .flags()
            .intersects(EventFlags::EOF | EventFlags::ERROR),
        Err(_) => true,
    }
}

#[cfg(test)]
mod test {
    use super::*;

    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    fn message(length: u32) -> Vec<u8> {
        let mut message = length.to_be_bytes().to_vec();
        message.resize(4 + usize::try_from(length).unwrap(), 7);
        message
    }

    #[test]
    fn messages_are_followed_however_their_bytes_arrive() {
        let mut bytes = message(5);
        bytes.extend(message(0));
        bytes.extend(message(MAX_MESSAGE_LEN));
        bytes.extend(message(1));
        for chunk in [1, 3, 4, 7, bytes.len()] {
            let mut framing = Framing::default();
            assert!(bytes.chunks(chunk).all(|bytes| framing.take(bytes)));
            // the next message is too long, and what comes after a
            // message is a length again, whatever the message held
            let mut longer = framing;
            assert!(!longer.take(&(MAX_MESSAGE_LEN + 1).to_be_bytes()));
        }
        // bytes of a message that look like a length too long aren't one
        let mut framing = Framing::default();
        let mut within = 8_u32.to_be_bytes().to_vec();
        within.extend([0xff; 8]);
        assert!(framing.take(&within));
    }

    #[tokio::test]
    async fn a_connection_fails_on_a_message_too_long_before_it_reads_it() {
        let (client, server) = tokio::net::UnixStream::pair().unwrap();
        let mut client = client;
        let mut connection = Connection::new(server);
        client.write_all(&message(3)).await.unwrap();
        let mut read = [0; 7];
        connection.read_exact(&mut read).await.unwrap();
        assert_eq!(read, *message(3));
        // only the length arrives, and no more needs to
        client.write_all(&[0xff; 4]).await.unwrap();
        let error = connection.read(&mut [0; 64]).await.unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
    }

    #[tokio::test]
    async fn the_listener_goes_on_after_a_connection() {
        use ssh_agent_lib::agent::ListeningSocket as _;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("socket");
        let mut listener =
            Listener::new(tokio::net::UnixListener::bind(&path).unwrap());
        for _ in 0..2 {
            let client = tokio::net::UnixStream::connect(&path);
            let (client, accepted) = tokio::join!(client, listener.accept());
            client.unwrap();
            accepted.unwrap();
        }
    }

    #[tokio::test]
    async fn ssh_disconnect_is_seen_without_reading_requests() {
        let (mut cli, mut agent) = tokio::net::UnixStream::pair().unwrap();
        let socket = agent.as_fd().try_clone_to_owned().unwrap();
        cli.write_all(b"queued request").await.unwrap();
        assert!(tokio::time::timeout(
            std::time::Duration::from_millis(500),
            closed(&socket)
        )
        .await
        .is_err());
        drop(cli);
        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            closed(&socket),
        )
        .await
        .expect("the hangup is seen");
        let mut data = [0; b"queued request".len()];
        agent.read_exact(&mut data).await.unwrap();
        assert_eq!(&data, b"queued request");
    }

    #[tokio::test]
    async fn a_question_ends_when_its_client_hangs_up() {
        let (cli, agent) = tokio::net::UnixStream::pair().unwrap();
        let socket = agent.as_fd().try_clone_to_owned();
        assert_eq!(
            while_connected(&socket, async { Ok(7) }).await.unwrap(),
            7
        );
        let asked = tokio::spawn(async move {
            while_connected(
                &socket,
                std::future::pending::<anyhow::Result<()>>(),
            )
            .await
        });
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert!(!asked.is_finished());
        drop(cli);
        tokio::time::timeout(std::time::Duration::from_secs(2), asked)
            .await
            .expect("the hangup ends the question")
            .unwrap()
            .unwrap_err();
        // without a socket to watch, the question is asked all the same
        let none = Err(std::io::Error::other("no socket"));
        assert_eq!(while_connected(&none, async { Ok(7) }).await.unwrap(), 7);
    }
}
