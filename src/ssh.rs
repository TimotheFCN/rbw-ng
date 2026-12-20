//! OpenSSH private keys, as OpenSSH and the official clients write them.

use ssh_agent_lib::ssh_key;
use zeroize::Zeroizing;

const BEGIN: &str = "-----BEGIN OPENSSH PRIVATE KEY-----";
const END: &str = "-----END OPENSSH PRIVATE KEY-----";
const MAGIC: &[u8] = b"openssh-key-v1\0";
// the block size of a key without a passphrase, which its private part is
// padded to
const BLOCK: usize = 8;
// the length of the lines of base64 that OpenSSH writes
const LINE: usize = 70;

/// Reads an OpenSSH private key.
///
/// OpenSSH writes the private scalar of an ECDSA key as an mpint, without
/// leading zero bytes, but ssh-key 0.6 takes only the full size of the
/// curve: it fails with `Encoding(Length)` on a scalar whose first byte is
/// zero and whose next one is below 0x80, which is a quarter of P-521 keys
/// and one in 512 of P-256 and P-384 keys. When ssh-key refuses a key, the
/// key is read again with its scalar padded to the curve's size, if it is
/// such a key; any other key is read as it is.
pub fn private_key_from_openssh(
    text: &str,
) -> Result<ssh_key::PrivateKey, ssh_key::Error> {
    ssh_key::PrivateKey::from_openssh(text).or_else(|e| {
        padded_ecdsa_scalar(text).map_or(Err(e), |padded| {
            ssh_key::PrivateKey::from_openssh(padded.as_str())
        })
    })
}

// The key with the private scalar of its ECDSA key padded to the size of
// the curve, if it is an ECDSA key without a passphrase whose scalar is
// shorter than that. Every buffer that holds the key is wiped when dropped,
// and made at its full size first, so that growing it leaves no copy.
fn padded_ecdsa_scalar(text: &str) -> Option<Zeroizing<String>> {
    let text = text.trim();
    let armored = text.strip_prefix(BEGIN)?.strip_suffix(END)?;
    let mut base64 = Zeroizing::new(String::with_capacity(armored.len()));
    base64.extend(armored.chars().filter(|c| !c.is_ascii_whitespace()));
    let body = Zeroizing::new(crate::base64::decode(base64.as_str()).ok()?);

    let mut reader = Reader(body.strip_prefix(MAGIC)?);
    let cipher = reader.string()?;
    let kdf = reader.string()?;
    let kdf_options = reader.string()?;
    let keys = reader.u32()?;
    let public = reader.string()?;
    let private = reader.string()?;
    if cipher != b"none" || keys != 1 || !reader.0.is_empty() {
        return None;
    }

    let mut reader = Reader(private);
    let checks = reader.bytes(8)?;
    let key_type = reader.string()?;
    let size = match key_type {
        b"ecdsa-sha2-nistp256" => 32,
        b"ecdsa-sha2-nistp384" => 48,
        b"ecdsa-sha2-nistp521" => 66,
        _ => return None,
    };
    let curve = reader.string()?;
    let point = reader.string()?;
    let scalar = reader.string()?;
    let comment = reader.string()?;
    // the padding, 1, 2, 3 and so on up to the block size, is made again
    // for the new length
    let padding = reader.0;
    if padding.len() >= BLOCK
        || padding
            .iter()
            .zip(1..)
            .any(|(&byte, i): (&u8, u8)| byte != i)
    {
        return None;
    }
    // ssh-key reads a scalar of the curve's size, or one more for a leading
    // zero. A shorter one, of a number above zero, is padded; one with its
    // high bit set is a negative mpint, which OpenSSH refuses too.
    if scalar.len() >= size || scalar.first().is_none_or(|&b| b >= 0x80) {
        return None;
    }
    let first = scalar.iter().position(|&b| b != 0)?;
    let scalar = &scalar[first..];
    let mut padded = Zeroizing::new(vec![0; size]);
    padded[size - scalar.len()..].copy_from_slice(scalar);

    let fields = [key_type, curve, point, &padded[..], comment];
    let len =
        checks.len() + fields.iter().map(|f| 4 + f.len()).sum::<usize>();
    let mut private = Zeroizing::new(Vec::with_capacity(len + BLOCK));
    private.extend_from_slice(checks);
    for field in fields {
        put_string(&mut private, field);
    }
    for i in 1..=(BLOCK - private.len() % BLOCK) % BLOCK {
        private.push(u8::try_from(i).ok()?);
    }

    let fields = [cipher, kdf, kdf_options];
    let len = MAGIC.len()
        + fields.iter().map(|f| 4 + f.len()).sum::<usize>()
        + 4
        + (4 + public.len())
        + (4 + private.len());
    let mut body = Zeroizing::new(Vec::with_capacity(len));
    body.extend_from_slice(MAGIC);
    for field in fields {
        put_string(&mut body, field);
    }
    body.extend_from_slice(&keys.to_be_bytes());
    put_string(&mut body, public);
    put_string(&mut body, &private);

    let base64 = Zeroizing::new(crate::base64::encode(body.as_slice()));
    let mut text = Zeroizing::new(String::with_capacity(
        BEGIN.len() + END.len() + base64.len() + base64.len() / LINE + 3,
    ));
    text.push_str(BEGIN);
    text.push('\n');
    for line in base64.as_bytes().chunks(LINE) {
        text.push_str(std::str::from_utf8(line).ok()?);
        text.push('\n');
    }
    text.push_str(END);
    text.push('\n');
    Some(text)
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn bytes(&mut self, len: usize) -> Option<&'a [u8]> {
        if self.0.len() < len {
            return None;
        }
        let (bytes, rest) = self.0.split_at(len);
        self.0 = rest;
        Some(bytes)
    }

    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_be_bytes(self.bytes(4)?.try_into().ok()?))
    }

    fn string(&mut self) -> Option<&'a [u8]> {
        let len = usize::try_from(self.u32()?).ok()?;
        self.bytes(len)
    }
}

fn put_string(out: &mut Vec<u8>, bytes: &[u8]) {
    // the fields of a key are far below 4 GiB
    out.extend_from_slice(
        &u32::try_from(bytes.len()).unwrap_or(u32::MAX).to_be_bytes(),
    );
    out.extend_from_slice(bytes);
}

#[cfg(test)]
mod test {
    use super::*;

    // ECDSA keys that ssh-keygen made, kept because the first byte of
    // their private scalar is zero (and the next below 0x80), so OpenSSH
    // writes it shorter than the curve's size
    const SHORT: [(&str, &str); 3] = [
        (
            include_str!("testdata/ssh/ecdsa-p256-short"),
            include_str!("testdata/ssh/ecdsa-p256-short.pub"),
        ),
        (
            include_str!("testdata/ssh/ecdsa-p384-short"),
            include_str!("testdata/ssh/ecdsa-p384-short.pub"),
        ),
        (
            include_str!("testdata/ssh/ecdsa-p521-short"),
            include_str!("testdata/ssh/ecdsa-p521-short.pub"),
        ),
    ];

    #[test]
    fn ecdsa_keys_with_a_short_scalar_are_read() {
        use signature::{Signer as _, Verifier as _};

        for (private, public) in SHORT {
            // what the padding is for: ssh-key alone refuses the key
            let error =
                ssh_key::PrivateKey::from_openssh(private).unwrap_err();
            assert_eq!(format!("{error:?}"), "Encoding(Length)");
            let key = private_key_from_openssh(private).unwrap();
            let public = ssh_key::PublicKey::from_openssh(public).unwrap();
            assert_eq!(key.public_key().key_data(), public.key_data());
            assert_eq!(key.comment(), public.comment());
            let ssh_key::private::KeypairData::Ecdsa(keypair) =
                key.key_data()
            else {
                panic!("not an ECDSA key");
            };
            // the scalar is the same number, only padded
            let scalar = keypair.private_key_bytes();
            assert_eq!(scalar[0], 0);
            assert!(scalar.iter().any(|&b| b != 0));
            let signed: ssh_key::Signature =
                keypair.try_sign(b"data").unwrap();
            public.key_data().verify(b"data", &signed).unwrap();
        }
    }

    #[test]
    fn other_keys_are_read_as_they_are() {
        for algorithm in [
            ssh_key::Algorithm::Ed25519,
            ssh_key::Algorithm::Ecdsa {
                curve: ssh_key::EcdsaCurve::NistP521,
            },
        ] {
            let key = ssh_key::PrivateKey::random(
                &mut rand_8::rngs::OsRng,
                algorithm,
            )
            .unwrap();
            let text = key.to_openssh(ssh_key::LineEnding::LF).unwrap();
            assert_eq!(private_key_from_openssh(&text).unwrap(), key);
        }
        // a key that ssh-key writes has its scalar at the full size, which
        // is left as it is
        let (private, _) = SHORT[2];
        let padded = padded_ecdsa_scalar(private).unwrap();
        assert_eq!(padded_ecdsa_scalar(&padded), None);
        let key = private_key_from_openssh(private).unwrap();
        assert_eq!(
            key.to_openssh(ssh_key::LineEnding::LF).unwrap().as_str(),
            padded.as_str()
        );
    }

    #[test]
    fn what_isnt_a_short_ecdsa_key_still_fails() {
        let (private, _) = SHORT[0];
        for broken in [
            "",
            "-----BEGIN OPENSSH PRIVATE KEY-----",
            &private.replace('A', "B"),
            &private[..private.len() / 2],
        ] {
            assert_eq!(padded_ecdsa_scalar(broken), None, "{broken}");
            assert!(private_key_from_openssh(broken).is_err());
        }
    }

    // The key, with its scalar and its padding changed.
    fn changed(
        private: &str,
        scalar: impl FnOnce(&[u8]) -> Vec<u8>,
        padding: &[u8],
    ) -> String {
        let body = crate::base64::decode(
            private
                .lines()
                .filter(|line| !line.starts_with("-----"))
                .collect::<String>(),
        )
        .unwrap();
        let mut reader = Reader(&body[MAGIC.len()..]);
        let header: Vec<_> =
            (0..3).map(|_| reader.string().unwrap()).collect();
        let keys = reader.u32().unwrap();
        let public = reader.string().unwrap();
        let mut fields = Reader(reader.string().unwrap());
        let checks = fields.bytes(8).unwrap();
        let mut key: Vec<_> =
            (0..5).map(|_| fields.string().unwrap().to_vec()).collect();
        key[3] = scalar(&key[3]);
        let mut section = checks.to_vec();
        for field in &key {
            put_string(&mut section, field);
        }
        section.extend_from_slice(padding);
        let mut out = MAGIC.to_vec();
        for field in header {
            put_string(&mut out, field);
        }
        out.extend_from_slice(&keys.to_be_bytes());
        put_string(&mut out, public);
        put_string(&mut out, &section);
        format!("{BEGIN}\n{}\n{END}\n", crate::base64::encode(out))
    }

    #[test]
    fn a_negative_scalar_or_a_wrong_padding_is_refused() {
        let (private, _) = SHORT[0];
        let same = |scalar: &[u8]| scalar.to_vec();
        // the key as it is, padded to the block or not
        assert!(padded_ecdsa_scalar(&changed(private, same, &[])).is_some());
        assert!(
            padded_ecdsa_scalar(&changed(private, same, &[1, 2])).is_some()
        );
        // a scalar with its high bit set is negative
        let negative = |scalar: &[u8]| {
            let mut scalar = scalar.to_vec();
            scalar[0] |= 0x80;
            scalar
        };
        assert_eq!(
            padded_ecdsa_scalar(&changed(private, negative, &[])),
            None
        );
        // and a scalar of zero no key
        let zero = |scalar: &[u8]| vec![0; scalar.len()];
        assert_eq!(padded_ecdsa_scalar(&changed(private, zero, &[])), None);
        // the padding counts from 1, and is shorter than a block
        for padding in [&[0][..], &[1, 3], &[2], &[1, 2, 3, 4, 5, 6, 7, 8]] {
            assert_eq!(
                padded_ecdsa_scalar(&changed(private, same, padding)),
                None,
                "{padding:?}"
            );
        }
    }
}
