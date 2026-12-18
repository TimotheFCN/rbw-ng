use crate::prelude::*;

use aes::cipher::{
    BlockDecryptMut as _, BlockEncryptMut as _, KeyIvInit as _,
};
use hmac::Mac as _;
use pkcs8::DecodePrivateKey as _;
use rand::RngCore as _;
use sha2::Digest as _;
use zeroize::Zeroize as _;

pub enum CipherString {
    Symmetric {
        // ty: 2 (AES_256_CBC_HMAC_SHA256), always with its MAC: without it,
        // anyone could have changed the ciphertext
        iv: Vec<u8>,
        ciphertext: Vec<u8>,
        mac: Vec<u8>,
    },
    Asymmetric {
        // ty: 4 (RSA_2048_OAEP_SHA1)
        ciphertext: Vec<u8>,
    },
    // ty: 7, a COSE_Encrypt0 message, which says how it is encrypted: V2
    // accounts use it
    Cose(crate::cose::Encrypt0),
}

impl CipherString {
    pub fn new(s: &str) -> Result<Self> {
        let parts: Vec<&str> = s.split('.').collect();
        if parts.len() != 2 {
            return Err(Error::InvalidCipherString {
                reason: "couldn't find type".to_string(),
            });
        }

        let ty = parts[0].as_bytes();
        if ty.len() != 1 {
            return Err(Error::UnimplementedCipherStringType {
                ty: parts[0].to_string(),
            });
        }

        let ty = ty[0].wrapping_sub(b'0');
        let contents = parts[1];

        match ty {
            2 => {
                let parts: Vec<&str> = contents.split('|').collect();
                if parts.len() != 3 {
                    return Err(Error::InvalidCipherString {
                        reason: format!(
                            "type 2 cipherstring with {} parts",
                            parts.len()
                        ),
                    });
                }

                let decode = |part| {
                    crate::base64::decode(part)
                        .map_err(|source| Error::InvalidBase64 { source })
                };
                let iv = decode(parts[0])?;
                let ciphertext = decode(parts[1])?;
                let mac = decode(parts[2])?;
                if iv.len() != 16 || mac.len() != 32 {
                    return Err(Error::InvalidCipherString {
                        reason: "type 2 cipherstring with a wrong IV or MAC \
                                 length"
                            .to_string(),
                    });
                }

                Ok(Self::Symmetric {
                    iv,
                    ciphertext,
                    mac,
                })
            }
            4 | 6 => {
                // the only difference between 4 and 6 is the HMAC256
                // signature appended at the end
                // https://github.com/bitwarden/jslib/blob/785b681f61f81690de6df55159ab07ae710bcfad/src/enums/encryptionType.ts#L8
                // format is: <cipher_text_b64>|<hmac_sig>
                let contents = contents.split('|').next().unwrap();
                let ciphertext = crate::base64::decode(contents)
                    .map_err(|source| Error::InvalidBase64 { source })?;
                Ok(Self::Asymmetric { ciphertext })
            }
            7 => {
                let bytes = crate::base64::decode(contents)
                    .map_err(|source| Error::InvalidBase64 { source })?;
                Ok(Self::Cose(crate::cose::Encrypt0::parse(&bytes)?))
            }
            _ => {
                if ty < 6 {
                    Err(Error::TooOldCipherStringType { ty: ty.to_string() })
                } else {
                    Err(Error::UnimplementedCipherStringType {
                        ty: ty.to_string(),
                    })
                }
            }
        }
    }

    // Encrypts a value the way Bitwarden's clients do with this key: type 2
    // with a 64-byte key, type 7 with a V2 account key.
    pub fn encrypt_symmetric(
        keys: &crate::locked::Keys,
        plaintext: &[u8],
    ) -> Result<Self> {
        if keys.kind() != crate::locked::KeyKind::AesCbcHmac {
            return Ok(Self::Cose(crate::cose::Encrypt0::seal(
                keys,
                crate::cose::Content::Utf8,
                &[],
                plaintext,
            )?));
        }
        Self::encrypt_cbc_hmac(keys, plaintext)
    }

    // Encrypts a key with another, as Bitwarden's clients wrap keys: a
    // 64-byte wrapping key gives type 2 of the key's encoding, an account
    // key a type 7 message of the key's own format.
    pub fn encrypt_key(
        keys: &crate::locked::Keys,
        key: &crate::locked::Keys,
    ) -> Result<Self> {
        match keys.kind() {
            crate::locked::KeyKind::AesCbcHmac => {
                Self::encrypt_cbc_hmac(keys, key.to_encoded().data())
            }
            crate::locked::KeyKind::XAes256Gcm => {
                let (content, mut bytes) = if key.kind()
                    == crate::locked::KeyKind::AesCbcHmac
                {
                    (crate::cose::Content::LegacyKey, key.secret().to_vec())
                } else {
                    (
                        crate::cose::Content::CoseKey,
                        crate::cose::encode_symmetric_key(key),
                    )
                };
                let sealed =
                    crate::cose::Encrypt0::seal(keys, content, &[], &bytes);
                bytes.zeroize();
                Ok(Self::Cose(sealed?))
            }
            crate::locked::KeyKind::Aes256Gcm => Err(Error::WrongKeyType),
        }
    }

    fn encrypt_cbc_hmac(
        keys: &crate::locked::Keys,
        plaintext: &[u8],
    ) -> Result<Self> {
        Self::encrypt_cbc_hmac_with_iv(keys, random_iv(), plaintext)
    }

    // Encrypts the same plaintext in the same context to the same type 2
    // cipherstring, with a 64-byte key: the IV is a MAC of both. Only the
    // agent's own copies of values use it, whose fingerprints must not
    // change from one copy to the next (see the views of rbw-agent).
    pub fn encrypt_symmetric_deterministic(
        keys: &crate::locked::Keys,
        context: &[u8],
        plaintext: &[u8],
    ) -> Result<Self> {
        let mac_key = keys.mac_key().ok_or(Error::WrongKeyType)?;
        let mut digest = hmac::Hmac::<sha2::Sha256>::new_from_slice(mac_key)
            .map_err(|source| Error::CreateHmac { source })?;
        digest.update(b"rbw-ng deterministic iv");
        digest.update(&u64::try_from(context.len()).unwrap().to_be_bytes());
        digest.update(context);
        digest.update(plaintext);
        let iv = digest.finalize().into_bytes()[..16].to_vec();
        Self::encrypt_cbc_hmac_with_iv(keys, iv, plaintext)
    }

    fn encrypt_cbc_hmac_with_iv(
        keys: &crate::locked::Keys,
        iv: Vec<u8>,
        plaintext: &[u8],
    ) -> Result<Self> {
        let mac_key = keys.mac_key().ok_or(Error::WrongKeyType)?;

        let cipher = cbc::Encryptor::<aes::Aes256>::new(
            keys.enc_key().into(),
            iv.as_slice().into(),
        );
        let ciphertext =
            cipher.encrypt_padded_vec_mut::<block_padding::Pkcs7>(plaintext);

        let mut digest = hmac::Hmac::<sha2::Sha256>::new_from_slice(mac_key)
            .map_err(|source| Error::CreateHmac { source })?;
        digest.update(&iv);
        digest.update(&ciphertext);
        let mac = digest.finalize().into_bytes().as_slice().to_vec();

        Ok(Self::Symmetric {
            iv,
            ciphertext,
            mac,
        })
    }

    // Identifies the encrypted value whatever text it came as: the same IV
    // and ciphertext decrypt to the same plaintext.
    pub fn fingerprint(&self) -> [u8; 32] {
        let mut digest = sha2::Sha256::new();
        match self {
            Self::Symmetric { iv, ciphertext, .. } => {
                digest.update([2]);
                digest.update(iv);
                digest.update(ciphertext);
            }
            Self::Asymmetric { ciphertext } => {
                digest.update([4]);
                digest.update(ciphertext);
            }
            Self::Cose(message) => {
                digest.update([7]);
                message.fingerprint(&mut digest);
            }
        }
        digest.finalize().into()
    }

    pub fn decrypt_symmetric(
        &self,
        keys: &crate::locked::Keys,
        entry_key: Option<&crate::locked::Keys>,
    ) -> Result<Vec<u8>> {
        let keys = entry_key.unwrap_or(keys);
        match self {
            Self::Symmetric {
                iv,
                ciphertext,
                mac,
            } => {
                let cipher =
                    decrypt_common_symmetric(keys, iv, ciphertext, mac)?;
                cipher
                    .decrypt_padded_vec_mut::<block_padding::Pkcs7>(
                        ciphertext,
                    )
                    .map_err(|source| Error::Decrypt { source })
            }
            // a value is text: anything else, such as a key or a sealed
            // item, must not come out as one
            Self::Cose(message) => {
                if message.content() != Some(crate::cose::Content::Utf8) {
                    return Err(Error::InvalidCose {
                        reason: "a value of another content type than text"
                            .to_string(),
                    });
                }
                Ok(std::mem::take(&mut *message.decrypt_value(keys)?))
            }
            Self::Asymmetric { .. } => Err(Error::InvalidCipherString {
                reason:
                    "found an asymmetric cipherstring, expecting symmetric"
                        .to_string(),
            }),
        }
    }

    // The plaintext, in locked memory, without its padding. A type 7
    // cipherstring must say it holds `content`.
    pub fn decrypt_locked_symmetric(
        &self,
        keys: &crate::locked::Keys,
        content: crate::cose::Content,
    ) -> Result<crate::locked::Vec> {
        let res = match self {
            Self::Symmetric {
                iv,
                ciphertext,
                mac,
            } => {
                let mut res = in_locked_memory(ciphertext)?;
                let cipher =
                    decrypt_common_symmetric(keys, iv, ciphertext, mac)?;
                let len = cipher
                    .decrypt_padded_mut::<block_padding::Pkcs7>(
                        res.data_mut(),
                    )
                    .map_err(|source| Error::Decrypt { source })?
                    .len();
                res.truncate(len);
                res
            }
            Self::Cose(message) => {
                if message.content() != Some(content) {
                    return Err(Error::InvalidCose {
                        reason: "a value of another content type".to_string(),
                    });
                }
                in_locked_memory(&message.decrypt_value(keys)?)?
            }
            Self::Asymmetric { .. } => {
                return Err(Error::InvalidCipherString {
                    reason:
                        "found an asymmetric cipherstring, expecting symmetric"
                            .to_string(),
                });
            }
        };
        Ok(res)
    }

    // A key that another key encrypts (see encrypt_key).
    pub fn decrypt_key(
        &self,
        keys: &crate::locked::Keys,
    ) -> Result<crate::locked::Keys> {
        if let Self::Cose(message) = self {
            let content = message.content();
            let plaintext = message.decrypt(keys)?;
            return match content {
                Some(crate::cose::Content::LegacyKey) => {
                    crate::locked::Keys::from_encoded(&plaintext)
                }
                Some(crate::cose::Content::CoseKey) => {
                    crate::cose::symmetric_key(&plaintext)
                }
                _ => Err(Error::InvalidKey {
                    reason: "an encrypted key of another content type"
                        .to_string(),
                }),
            };
        }
        crate::locked::Keys::from_encoded(
            self.decrypt_locked_symmetric(
                keys,
                crate::cose::Content::LegacyKey,
            )?
            .data(),
        )
    }

    // A key that a public key encrypts: an organization's key.
    pub fn decrypt_key_asymmetric(
        &self,
        private_key: &crate::locked::PrivateKey,
    ) -> Result<crate::locked::Keys> {
        crate::locked::Keys::from_encoded(
            self.decrypt_locked_asymmetric(private_key)?.data(),
        )
    }

    pub fn decrypt_locked_asymmetric(
        &self,
        private_key: &crate::locked::PrivateKey,
    ) -> Result<crate::locked::Vec> {
        if let Self::Asymmetric { ciphertext } = self {
            let pkey =
                rsa::RsaPrivateKey::from_pkcs8_der(private_key.private_key())
                    .map_err(|source| Error::RsaPkcs8 { source })?;
            let mut bytes = pkey
                .decrypt(rsa::Oaep::new::<sha1::Sha1>(), ciphertext)
                .map_err(|source| Error::Rsa { source })?;

            // XXX it'd be great if the rsa crate would let us decrypt
            // into a preallocated buffer directly to avoid the
            // intermediate vec that needs to be manually zeroized, etc
            let res = in_locked_memory(&bytes);
            bytes.zeroize();
            res
        } else {
            Err(Error::InvalidCipherString {
                reason:
                    "found a symmetric cipherstring, expecting asymmetric"
                        .to_string(),
            })
        }
    }
}

// Locked memory has a fixed size, enough for any key, and a cipherstring
// comes from the server or the local copy of the vault: one that is longer
// is refused rather than left to overflow it.
fn in_locked_memory(bytes: &[u8]) -> Result<crate::locked::Vec> {
    if bytes.len() > crate::locked::CAPACITY {
        return Err(Error::InvalidCipherString {
            reason: format!(
                "{} bytes where a key is expected, which has at most {}",
                bytes.len(),
                crate::locked::CAPACITY
            ),
        });
    }
    let mut locked = crate::locked::Vec::new();
    locked.extend(bytes.iter().copied());
    Ok(locked)
}

fn decrypt_common_symmetric(
    keys: &crate::locked::Keys,
    iv: &[u8],
    ciphertext: &[u8],
    mac: &[u8],
) -> Result<cbc::Decryptor<aes::Aes256>> {
    let mut key = hmac::Hmac::<sha2::Sha256>::new_from_slice(
        keys.mac_key().ok_or(Error::WrongKeyType)?,
    )
    .map_err(|source| Error::CreateHmac { source })?;
    key.update(iv);
    key.update(ciphertext);
    if key.verify(mac.into()).is_err() {
        return Err(Error::InvalidMac);
    }

    cbc::Decryptor::<aes::Aes256>::new_from_slices(keys.enc_key(), iv)
        .map_err(|source| Error::CreateBlockMode { source })
}

impl std::fmt::Display for CipherString {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            Self::Symmetric {
                iv,
                ciphertext,
                mac,
            } => {
                let iv = crate::base64::encode(iv);
                let ciphertext = crate::base64::encode(ciphertext);
                let mac = crate::base64::encode(mac);
                write!(f, "2.{iv}|{ciphertext}|{mac}")
            }
            Self::Asymmetric { ciphertext } => {
                let ciphertext = crate::base64::encode(ciphertext);
                write!(f, "4.{ciphertext}")
            }
            Self::Cose(message) => {
                write!(f, "7.{}", crate::base64::encode(message.to_bytes()))
            }
        }
    }
}

fn random_iv() -> Vec<u8> {
    let mut iv = vec![0_u8; 16];
    let mut rng = rand::rng();
    rng.fill_bytes(&mut iv);
    iv
}

// XXX this should ideally just be block_padding::Pkcs7::unpad, but i can't
// figure out how to get the generic types to work out
pub(crate) fn pkcs7_unpad(b: &[u8]) -> Option<&[u8]> {
    if b.is_empty() {
        return None;
    }

    let padding_val = b[b.len() - 1];
    if padding_val == 0 {
        return None;
    }

    let padding_len = usize::from(padding_val);
    if padding_len > b.len() {
        return None;
    }

    for c in b.iter().copied().skip(b.len() - padding_len) {
        if c != padding_val {
            return None;
        }
    }

    Some(&b[..b.len() - padding_len])
}

#[test]
fn test_pkcs7_unpad() {
    let tests = [
        (&[][..], None),
        (&[0x01][..], Some(&[][..])),
        (&[0x02, 0x02][..], Some(&[][..])),
        (&[0x03, 0x03, 0x03][..], Some(&[][..])),
        (&[0x69, 0x01][..], Some(&[0x69][..])),
        (&[0x69, 0x02, 0x02][..], Some(&[0x69][..])),
        (&[0x69, 0x03, 0x03, 0x03][..], Some(&[0x69][..])),
        (&[0x02][..], None),
        (&[0x03][..], None),
        (&[0x69, 0x69, 0x03, 0x03][..], None),
        (&[0x00][..], None),
        (&[0x02, 0x00][..], None),
    ];
    for (input, expected) in tests {
        let got = pkcs7_unpad(input);
        assert_eq!(got, expected);
    }
}

#[cfg(test)]
mod test {
    use super::*;

    fn keys() -> crate::locked::Keys {
        let mut keys = crate::locked::Vec::new();
        keys.extend((0..64).map(|i: u8| i.wrapping_mul(37)));
        crate::locked::Keys::new(keys)
    }

    // a key is decrypted into locked memory of a fixed size
    #[test]
    fn a_key_too_long_for_locked_memory_is_refused() {
        let keys = keys();
        let long = vec![7; crate::locked::CAPACITY + 1];
        let encrypted = CipherString::encrypt_symmetric(&keys, &long)
            .unwrap()
            .to_string();
        let parsed = CipherString::new(&encrypted).unwrap();
        assert!(matches!(
            parsed
                .decrypt_locked_symmetric(&keys, crate::cose::Content::Pkcs8),
            Err(Error::InvalidCipherString { .. })
        ));
    }

    #[test]
    fn a_symmetric_cipherstring_needs_its_mac() {
        let keys = keys();
        let encrypted = CipherString::encrypt_symmetric(&keys, b"hunter2")
            .unwrap()
            .to_string();
        let parsed = CipherString::new(&encrypted).unwrap();
        assert_eq!(
            parsed.decrypt_symmetric(&keys, None).unwrap(),
            b"hunter2"
        );

        let (without_mac, _) = encrypted.rsplit_once('|').unwrap();
        assert!(matches!(
            CipherString::new(without_mac),
            Err(Error::InvalidCipherString { .. })
        ));
        let (start, mac) = encrypted.rsplit_once('|').unwrap();
        let mut mac = crate::base64::decode(mac).unwrap();
        mac[0] ^= 1;
        let tampered = format!("{start}|{}", crate::base64::encode(&mac));
        assert!(matches!(
            CipherString::new(&tampered)
                .unwrap()
                .decrypt_symmetric(&keys, None),
            Err(Error::InvalidMac)
        ));
        for broken in ["2.", "2.a|b", "!.x", "2.AAAA|AAAA|AAAA"] {
            assert!(CipherString::new(broken).is_err(), "{broken}");
        }
    }

    // A V2 account encrypts values, keys, private keys and sealed items
    // with the same keys: each comes out only as what it says it is.
    #[test]
    fn type_7_cipherstrings_decrypt_as_their_content_type() {
        use crate::cose::Content;
        use crate::locked::{KeyKind, Keys};

        let key = Keys::generate(KeyKind::XAes256Gcm);
        let seal = |content, plaintext: &[u8]| {
            CipherString::Cose(
                crate::cose::Encrypt0::seal(&key, content, &[], plaintext)
                    .unwrap(),
            )
        };
        let text = CipherString::encrypt_symmetric(&key, b"hunter2").unwrap();
        assert_eq!(text.decrypt_symmetric(&key, None).unwrap(), b"hunter2");
        let item_key = Keys::generate(KeyKind::AesCbcHmac);
        let wrapped = CipherString::encrypt_key(&key, &item_key).unwrap();
        assert!(wrapped.decrypt_key(&key).unwrap().same_as(&item_key));
        let private_key = seal(Content::Pkcs8, b"a private key");
        assert_eq!(
            private_key
                .decrypt_locked_symmetric(&key, Content::Pkcs8)
                .unwrap()
                .data(),
            b"a private key"
        );

        // not as a value
        for other in [
            &wrapped,
            &private_key,
            &seal(Content::PaddedCbor, b"\xa0"),
            &seal(Content::OctetStream, b"bytes"),
        ] {
            assert!(matches!(
                other.decrypt_symmetric(&key, None),
                Err(Error::InvalidCose { .. })
            ));
        }
        // not as a private key
        for other in [&text, &wrapped] {
            assert!(matches!(
                other.decrypt_locked_symmetric(&key, Content::Pkcs8),
                Err(Error::InvalidCose { .. })
            ));
        }
        // not as a key
        for other in [&text, &private_key] {
            assert!(matches!(
                other.decrypt_key(&key),
                Err(Error::InvalidKey { .. })
            ));
        }
    }

    #[test]
    fn cipherstring_types() {
        assert!(matches!(
            CipherString::new("7.AAAA"),
            Err(Error::InvalidCose { .. })
        ));
        assert!(matches!(
            CipherString::new("0.AAAA"),
            Err(Error::TooOldCipherStringType { .. })
        ));
        assert!(matches!(
            CipherString::new("8.AAAA"),
            Err(Error::UnimplementedCipherStringType { .. })
        ));
    }

    #[test]
    fn fingerprints_ignore_the_text_and_the_mac() {
        let keys = keys();
        let encrypted =
            CipherString::encrypt_symmetric(&keys, b"hunter2").unwrap();
        let other =
            CipherString::encrypt_symmetric(&keys, b"hunter2").unwrap();
        assert_ne!(encrypted.fingerprint(), other.fingerprint());
        let CipherString::Symmetric { iv, ciphertext, .. } = &encrypted
        else {
            unreachable!();
        };
        let same = CipherString::Symmetric {
            iv: iv.clone(),
            ciphertext: ciphertext.clone(),
            mac: vec![0; 32],
        };
        assert_eq!(encrypted.fingerprint(), same.fingerprint());
    }
}
