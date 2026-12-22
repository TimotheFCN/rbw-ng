// How far the system has come with what this process sent.
//
// A write to a socket ends once the system took the bytes, which can be
// megabytes before they are on their way. On a slow connection it says
// nothing for minutes, while they are.

// How many bytes sent over TCP the other sides haven't confirmed yet, of all
// connections of this process together, as the HTTP client doesn't show its
// own. None if the system doesn't say.
pub fn bytes() -> Option<u64> {
    let descriptors = std::fs::read_dir("/dev/fd").ok()?;
    Some(
        descriptors
            .filter_map(|entry| {
                of_socket(entry.ok()?.file_name().to_str()?.parse().ok()?)
            })
            .sum(),
    )
}

// None if the descriptor isn't a TCP connection's.
fn of_socket(descriptor: libc::c_int) -> Option<u64> {
    let kind = option(descriptor, libc::SO_TYPE)?;
    // SAFETY: a sockaddr_storage of zeros is valid, holds the address of any
    // socket, and its length is given.
    let family = unsafe {
        let mut address = std::mem::zeroed::<libc::sockaddr_storage>();
        let mut length = length_of(&address);
        if libc::getsockname(
            descriptor,
            (&raw mut address).cast(),
            &raw mut length,
        ) != 0
        {
            return None;
        }
        libc::c_int::from(address.ss_family)
    };
    if kind != libc::SOCK_STREAM
        || !matches!(family, libc::AF_INET | libc::AF_INET6)
    {
        return None;
    }
    unsent(descriptor).and_then(|bytes| u64::try_from(bytes).ok())
}

#[cfg(target_os = "macos")]
fn unsent(descriptor: libc::c_int) -> Option<libc::c_int> {
    option(descriptor, libc::SO_NWRITE)
}

#[cfg(target_os = "linux")]
fn unsent(descriptor: libc::c_int) -> Option<libc::c_int> {
    let mut bytes = 0;
    // SAFETY: TIOCOUTQ, which is SIOCOUTQ for a socket, writes a c_int.
    let result =
        unsafe { libc::ioctl(descriptor, libc::TIOCOUTQ, &raw mut bytes) };
    (result == 0).then_some(bytes)
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn unsent(_: libc::c_int) -> Option<libc::c_int> {
    None
}

// An option of a socket that is a c_int.
fn option(descriptor: libc::c_int, name: libc::c_int) -> Option<libc::c_int> {
    let mut value: libc::c_int = 0;
    let mut length = length_of(&value);
    // SAFETY: the option is written to value, whose length is given. A
    // descriptor that was closed meanwhile, or isn't a socket's, is an error.
    let result = unsafe {
        libc::getsockopt(
            descriptor,
            libc::SOL_SOCKET,
            name,
            (&raw mut value).cast(),
            &raw mut length,
        )
    };
    (result == 0).then_some(value)
}

fn length_of<T>(value: &T) -> libc::socklen_t {
    libc::socklen_t::try_from(std::mem::size_of_val(value))
        .expect("the length of an address or a number is small")
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn bytes_on_their_way_are_counted() {
        use std::io::{Read as _, Write as _};
        use std::os::fd::AsRawFd as _;

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let mut from =
            std::net::TcpStream::connect(listener.local_addr().unwrap())
                .unwrap();
        let (mut to, _) = listener.accept().unwrap();
        assert_eq!(of_socket(from.as_raw_fd()), Some(0));

        // until the system takes no more, as nothing is read, also after a
        // pause: the other end goes on taking bytes for a moment
        from.set_nonblocking(true).unwrap();
        let mut sent = 0;
        let mut piece = [0; 4096];
        loop {
            let before = sent;
            while let Ok(written) = from.write(&piece) {
                sent += written;
            }
            if sent == before {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        // the socket's own count comes second, as it can only fall now
        let all = bytes().unwrap();
        let stuck = of_socket(from.as_raw_fd()).unwrap();
        assert!(stuck > 0);
        assert!(all >= stuck, "{all} of all sockets, {stuck} of one");

        let mut read = 0;
        while read < sent {
            read += to.read(&mut piece).unwrap();
        }
        let start = std::time::Instant::now();
        while of_socket(from.as_raw_fd()) != Some(0) {
            assert!(start.elapsed() < std::time::Duration::from_secs(10));
            std::thread::sleep(std::time::Duration::from_millis(10));
        }

        // neither a file's nor another kind of socket's
        let file = tempfile::tempfile().unwrap();
        assert_eq!(of_socket(file.as_raw_fd()), None);
        let (pair, _other) = std::os::unix::net::UnixStream::pair().unwrap();
        assert_eq!(of_socket(pair.as_raw_fd()), None);
        let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        assert_eq!(of_socket(udp.as_raw_fd()), None);
    }
}
