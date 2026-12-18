// What a signature request signs, read from the data to sign, so that the
// prompt can say what a signature is for and an approval can be kept for
// that alone: logging in to one server, or signing for one namespace with
// `ssh-keygen -Y sign`. The program that asks chooses the data, but it can't
// give it another meaning: the data is what gets signed.

// RFC 4252, section 7.
const SSH_MSG_USERAUTH_REQUEST: u8 = 50;

// OpenSSH's PROTOCOL.sshsig.
const SSHSIG_MAGIC: &[u8] = b"SSHSIG";

#[derive(Debug, PartialEq, Eq)]
pub enum Signed {
    // A request to log in with a public key: the session it is for, the
    // user it logs in as, and the server's host key when the client put it
    // in (OpenSSH's publickey-hostbound-v00@openssh.com).
    Login {
        session_id: Vec<u8>,
        user: String,
        host_key: Option<Vec<u8>>,
    },
    // A signature made by `ssh-keygen -Y sign`, for this namespace ("git",
    // "file", ...).
    Sshsig {
        namespace: String,
    },
    // Anything else.
    Other,
}

// What a signature is for, in an approval and in the prompt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Target {
    // Logging in as this user, to the server with this host key (its
    // SHA256 fingerprint) when the connection was bound to one.
    Login {
        user: String,
        host_key: Option<String>,
    },
    // Signing for this namespace with `ssh-keygen -Y sign`.
    Sshsig {
        namespace: String,
    },
}

impl std::fmt::Display for Target {
    // For the log.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Login {
                user,
                host_key: Some(host_key),
            } => write!(f, "logging in as {user:?} to {host_key}"),
            Self::Login {
                user,
                host_key: None,
            } => write!(f, "logging in as {user:?}"),
            Self::Sshsig { namespace } => {
                write!(f, "signing for namespace {namespace:?}")
            }
        }
    }
}

pub fn parse(data: &[u8]) -> Signed {
    parse_sshsig(data)
        .or_else(|| parse_login(data))
        .unwrap_or(Signed::Other)
}

// byte[6] "SSHSIG", string namespace, string reserved, string
// hash_algorithm, string H(message).
fn parse_sshsig(data: &[u8]) -> Option<Signed> {
    let mut reader = Reader(data.strip_prefix(SSHSIG_MAGIC)?);
    let namespace = reader.text()?;
    let _reserved = reader.string()?;
    let hash_len = match reader.string()? {
        b"sha256" => 32,
        b"sha512" => 64,
        _ => return None,
    };
    let hash = reader.string()?;
    (!namespace.is_empty() && hash.len() == hash_len && reader.is_empty())
        .then_some(Signed::Sshsig { namespace })
}

// string session identifier, byte SSH_MSG_USERAUTH_REQUEST, string user
// name, string service name, string "publickey", boolean TRUE, string
// public key algorithm name, string public key, and with
// "publickey-hostbound-v00@openssh.com", string server host key.
fn parse_login(data: &[u8]) -> Option<Signed> {
    let mut reader = Reader(data);
    let session_id = reader.string()?.to_vec();
    if reader.byte()? != SSH_MSG_USERAUTH_REQUEST {
        return None;
    }
    let user = reader.text()?;
    if reader.string()? != b"ssh-connection" {
        return None;
    }
    let hostbound = match reader.string()? {
        b"publickey" => false,
        b"publickey-hostbound-v00@openssh.com" => true,
        _ => return None,
    };
    if reader.byte()? != 1 {
        return None;
    }
    let _algorithm = reader.string()?;
    let _public_key = reader.string()?;
    let host_key = if hostbound {
        Some(reader.string()?.to_vec())
    } else {
        None
    };
    reader.is_empty().then_some(Signed::Login {
        session_id,
        user,
        host_key,
    })
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn byte(&mut self) -> Option<u8> {
        let (&byte, rest) = self.0.split_first()?;
        self.0 = rest;
        Some(byte)
    }

    fn string(&mut self) -> Option<&'a [u8]> {
        let (len, rest) = self.0.split_first_chunk::<4>()?;
        let len = usize::try_from(u32::from_be_bytes(*len)).ok()?;
        let (string, rest) = rest.split_at_checked(len)?;
        self.0 = rest;
        Some(string)
    }

    fn text(&mut self) -> Option<String> {
        String::from_utf8(self.string()?.to_vec()).ok()
    }

    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

#[cfg(test)]
pub mod tests {
    use super::Signed;

    pub fn string(out: &mut Vec<u8>, bytes: &[u8]) {
        out.extend_from_slice(
            &u32::try_from(bytes.len()).unwrap().to_be_bytes(),
        );
        out.extend_from_slice(bytes);
    }

    pub fn sshsig(namespace: &str) -> Vec<u8> {
        let mut data = b"SSHSIG".to_vec();
        string(&mut data, namespace.as_bytes());
        string(&mut data, b"");
        string(&mut data, b"sha512");
        string(&mut data, &[7; 64]);
        data
    }

    pub fn login(
        session_id: &[u8],
        user: &str,
        host_key: Option<&[u8]>,
    ) -> Vec<u8> {
        let mut data = Vec::new();
        string(&mut data, session_id);
        data.push(50);
        string(&mut data, user.as_bytes());
        string(&mut data, b"ssh-connection");
        if let Some(host_key) = host_key {
            string(&mut data, b"publickey-hostbound-v00@openssh.com");
            data.push(1);
            string(&mut data, b"ssh-ed25519");
            string(&mut data, b"the public key");
            string(&mut data, host_key);
        } else {
            string(&mut data, b"publickey");
            data.push(1);
            string(&mut data, b"ssh-ed25519");
            string(&mut data, b"the public key");
        }
        data
    }

    #[test]
    fn a_signature_by_ssh_keygen_names_its_namespace() {
        assert_eq!(
            super::parse(&sshsig("git")),
            Signed::Sshsig {
                namespace: "git".to_string()
            }
        );
        let mut sha256 = b"SSHSIG".to_vec();
        string(&mut sha256, b"file");
        string(&mut sha256, b"");
        string(&mut sha256, b"sha256");
        string(&mut sha256, &[0; 32]);
        assert_eq!(
            super::parse(&sha256),
            Signed::Sshsig {
                namespace: "file".to_string()
            }
        );

        // anything else after the magic is not a signature by ssh-keygen
        let mut trailing = sshsig("git");
        trailing.push(0);
        assert_eq!(super::parse(&trailing), Signed::Other);
        let mut short = sshsig("git");
        short.pop();
        assert_eq!(super::parse(&short), Signed::Other);
        let mut wrong_hash = b"SSHSIG".to_vec();
        string(&mut wrong_hash, b"git");
        string(&mut wrong_hash, b"");
        string(&mut wrong_hash, b"sha256");
        string(&mut wrong_hash, &[0; 64]);
        assert_eq!(super::parse(&wrong_hash), Signed::Other);
        assert_eq!(super::parse(&sshsig("")), Signed::Other);
        assert_eq!(super::parse(b"SSHSIG"), Signed::Other);
        assert_eq!(super::parse(b""), Signed::Other);
    }

    #[test]
    fn a_login_names_its_session_and_user() {
        assert_eq!(
            super::parse(&login(b"session", "git", None)),
            Signed::Login {
                session_id: b"session".to_vec(),
                user: "git".to_string(),
                host_key: None,
            }
        );
        assert_eq!(
            super::parse(&login(b"session", "root", Some(b"host key"))),
            Signed::Login {
                session_id: b"session".to_vec(),
                user: "root".to_string(),
                host_key: Some(b"host key".to_vec()),
            }
        );

        let mut trailing = login(b"session", "git", None);
        trailing.push(0);
        assert_eq!(super::parse(&trailing), Signed::Other);
        let mut other_message = login(b"session", "git", None);
        other_message[4 + b"session".len()] = 51;
        assert_eq!(super::parse(&other_message), Signed::Other);
        let mut huge = login(b"session", "git", None);
        huge[0] = 0xff;
        assert_eq!(super::parse(&huge), Signed::Other);
    }
}
