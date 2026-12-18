// The COSE (RFC 9052) structures of Bitwarden's V2 account encryption:
// symmetric keys, COSE_Encrypt0 messages (the type 7 cipherstrings and the
// envelopes of items) and the COSE_Sign1 objects that sign an account's
// public key and security state.

use crate::prelude::*;

use aes::cipher::{BlockDecryptMut as _, KeyIvInit as _};
use aes_gcm::aead::AeadInPlace as _;
use coset::{iana::EnumI64 as _, CborSerializable as _};
use hmac::Mac as _;
use rand::RngCore as _;
use sha2::Digest as _;
use zeroize::Zeroize as _;

use crate::locked::{KeyKind, Keys};

// Bitwarden's private-use algorithms
pub const XCHACHA20_POLY1305: i64 = -70000;
pub const XAES_256_GCM: i64 = -70010;
pub const AES_256_CBC_HMAC_SHA256_AEAD: i64 = -70011;

// Bitwarden's private-use header labels
const SIGNING_NAMESPACE: i64 = -80000;
pub const SAFE_CONTENT_NAMESPACE: i64 = -80001;
pub const SAFE_OBJECT_NAMESPACE: i64 = -80002;

pub const SIGNING_NAMESPACE_PUBLIC_KEY: i64 = 1;
pub const SIGNING_NAMESPACE_SECURITY_STATE: i64 = 2;

const CONTENT_TYPE_PADDED_UTF8: &str = "application/x.bitwarden.utf8-padded";
const CONTENT_TYPE_PADDED_CBOR: &str = "application/x.bitwarden.cbor-padded";
const CONTENT_TYPE_LEGACY_KEY: &str = "application/x.bitwarden.legacy-key";
const CONTENT_TYPE_SPKI_PUBLIC_KEY: &str =
    "application/x.bitwarden.spki-public-key";

const KEY_ID_LEN: usize = 16;
const MAC_DOMAIN: &[u8] = b"bitwarden.aes256-cbc-hmac-sha256-aead.v1";
// text is padded to a multiple of this, so that its length shows less
const TEXT_PAD_BLOCK: usize = 32;

// What the plaintext of a COSE_Encrypt0 message is, from its protected
// content type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Content {
    // text, padded (the padding is removed on decryption)
    Utf8,
    // the bytes of a key as Keys::from_encoded reads them
    LegacyKey,
    // an unpadded COSE key
    CoseKey,
    // a PKCS#8 private key
    Pkcs8,
    // CBOR, padded by the caller
    PaddedCbor,
    Cbor,
    SpkiPublicKey,
    OctetStream,
}

impl Content {
    fn from_header(header: &coset::Header) -> Option<Self> {
        use coset::iana::CoapContentFormat;

        match header.content_type.as_ref()? {
            coset::ContentType::Text(text) => match text.as_str() {
                CONTENT_TYPE_PADDED_UTF8 => Some(Self::Utf8),
                CONTENT_TYPE_PADDED_CBOR => Some(Self::PaddedCbor),
                CONTENT_TYPE_LEGACY_KEY => Some(Self::LegacyKey),
                CONTENT_TYPE_SPKI_PUBLIC_KEY => Some(Self::SpkiPublicKey),
                _ => None,
            },
            coset::ContentType::Assigned(format) => match format {
                CoapContentFormat::CoseKey => Some(Self::CoseKey),
                CoapContentFormat::Pkcs8 => Some(Self::Pkcs8),
                CoapContentFormat::Cbor => Some(Self::Cbor),
                CoapContentFormat::OctetStream => Some(Self::OctetStream),
                _ => None,
            },
        }
    }

    fn header(self) -> coset::HeaderBuilder {
        use coset::iana::CoapContentFormat;

        let builder = coset::HeaderBuilder::new();
        match self {
            Self::Utf8 => {
                builder.content_type(CONTENT_TYPE_PADDED_UTF8.into())
            }
            Self::PaddedCbor => {
                builder.content_type(CONTENT_TYPE_PADDED_CBOR.into())
            }
            Self::LegacyKey => {
                builder.content_type(CONTENT_TYPE_LEGACY_KEY.into())
            }
            Self::SpkiPublicKey => {
                builder.content_type(CONTENT_TYPE_SPKI_PUBLIC_KEY.into())
            }
            Self::CoseKey => {
                builder.content_format(CoapContentFormat::CoseKey)
            }
            Self::Pkcs8 => builder.content_format(CoapContentFormat::Pkcs8),
            Self::Cbor => builder.content_format(CoapContentFormat::Cbor),
            Self::OctetStream => {
                builder.content_format(CoapContentFormat::OctetStream)
            }
        }
    }
}

fn invalid(reason: impl Into<String>) -> Error {
    Error::InvalidCose {
        reason: reason.into(),
    }
}

// Bitwarden's padding: n bytes of value n, at least one, up to `min_len`.
pub fn pad(bytes: &mut Vec<u8>, min_len: usize) -> Result<()> {
    let padding = min_len.saturating_sub(bytes.len()).max(1);
    let padding = u8::try_from(padding).map_err(|_| Error::Padding)?;
    bytes.extend(std::iter::repeat_n(padding, padding.into()));
    Ok(())
}

pub fn unpad(bytes: &[u8]) -> Result<&[u8]> {
    crate::cipherstring::pkcs7_unpad(bytes).ok_or(Error::Padding)
}

// The key id Bitwarden gives a 64-byte key: the start of the RFC 9679
// thumbprint of the COSE key {kty: Symmetric, k: key}.
pub fn legacy_key_id(key: &[u8]) -> [u8; KEY_ID_LEN] {
    let mut digest = sha2::Sha256::new();
    // map(2) {1: 4, -1: bytes(64)}, in deterministic CBOR
    digest.update([0xa2, 0x01, 0x04, 0x20, 0x58, 0x40]);
    digest.update(key);
    let thumbprint: [u8; 32] = digest.finalize().into();
    thumbprint[..KEY_ID_LEN].try_into().unwrap()
}

fn key_id(bytes: &[u8]) -> Result<[u8; KEY_ID_LEN]> {
    bytes
        .try_into()
        .map_err(|_| invalid(format!("a {}-byte key id", bytes.len())))
}

// A symmetric COSE key, unpadded.
pub fn symmetric_key(bytes: &[u8]) -> Result<Keys> {
    let mut cose_key = coset::CoseKey::from_slice(bytes)
        .map_err(|_| invalid("a symmetric key isn't a COSE key"))?;
    let result = (|| {
        if cose_key.kty
            != coset::KeyType::Assigned(coset::iana::KeyType::Symmetric)
        {
            return Err(invalid("a symmetric key of another key type"));
        }
        let kind = match cose_key.alg {
            Some(coset::Algorithm::PrivateUse(XAES_256_GCM)) => {
                KeyKind::XAes256Gcm
            }
            Some(coset::Algorithm::Assigned(
                coset::iana::Algorithm::A256GCM,
            )) => KeyKind::Aes256Gcm,
            Some(coset::Algorithm::PrivateUse(XCHACHA20_POLY1305)) => {
                return Err(Error::UnsupportedEncryption {
                    what: "XChaCha20-Poly1305 keys".to_string(),
                });
            }
            _ => {
                return Err(Error::UnsupportedEncryption {
                    what: "a COSE key of another algorithm".to_string(),
                });
            }
        };
        let secret = cose_key
            .params
            .iter()
            .find_map(|(label, value)| match (label, value) {
                (coset::Label::Int(label), ciborium::Value::Bytes(bytes))
                    if *label
                        == coset::iana::SymmetricKeyParameter::K.to_i64() =>
                {
                    Some(bytes)
                }
                _ => None,
            })
            .ok_or_else(|| invalid("a symmetric key without its secret"))?;
        let secret: &[u8; 32] =
            secret.as_slice().try_into().map_err(|_| {
                invalid(format!("a {}-byte symmetric key", secret.len()))
            })?;
        Ok(Keys::new_cose(kind, key_id(&cose_key.key_id)?, secret))
    })();
    zeroize_cose_key(&mut cose_key);
    result
}

fn zeroize_cose_key(cose_key: &mut coset::CoseKey) {
    for (_, value) in &mut cose_key.params {
        if let ciborium::Value::Bytes(bytes) = value {
            bytes.zeroize();
        }
    }
}

// A COSE key's unpadded encoding. The key operations say what Bitwarden's
// clients may do with it: everything with an account key, only decrypt with
// the key of an item version, which is never used to encrypt again.
pub fn encode_symmetric_key(key: &Keys) -> Vec<u8> {
    use coset::iana::KeyOperation;

    let (alg, ops): (_, &[_]) = match key.kind() {
        KeyKind::XAes256Gcm => (
            coset::Algorithm::PrivateUse(XAES_256_GCM),
            &[
                KeyOperation::Encrypt,
                KeyOperation::Decrypt,
                KeyOperation::WrapKey,
                KeyOperation::UnwrapKey,
            ],
        ),
        KeyKind::Aes256Gcm => (
            coset::Algorithm::Assigned(coset::iana::Algorithm::A256GCM),
            &[KeyOperation::Decrypt],
        ),
        KeyKind::AesCbcHmac => {
            unreachable!("a 64-byte key has no COSE encoding")
        }
    };
    let mut builder =
        coset::CoseKeyBuilder::new_symmetric_key(key.secret().to_vec())
            .key_id(key.key_id().to_vec());
    for op in ops {
        builder = builder.add_key_op(*op);
    }
    let mut cose_key = builder.build();
    cose_key.alg = Some(alg);
    let encoded = cose_key.clone().to_vec().expect("a COSE key encodes");
    zeroize_cose_key(&mut cose_key);
    encoded
}

// A COSE_Encrypt0 message.
#[derive(Clone)]
pub struct Encrypt0 {
    message: coset::CoseEncrypt0,
}

impl Encrypt0 {
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let message = coset::CoseEncrypt0::from_slice(bytes)
            .map_err(|_| invalid("not a COSE_Encrypt0 message"))?;
        if message.ciphertext.is_none() {
            return Err(invalid(
                "a COSE_Encrypt0 message without ciphertext",
            ));
        }
        Ok(Self { message })
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        // keeps the protected header as it came: it is authenticated
        self.message
            .clone()
            .to_vec()
            .expect("a parsed COSE_Encrypt0 message encodes")
    }

    pub fn content(&self) -> Option<Content> {
        Content::from_header(&self.message.protected.header)
    }

    pub fn key_id(&self) -> &[u8] {
        &self.message.protected.header.key_id
    }

    // An integer in the protected header.
    pub fn protected_int(&self, label: i64) -> Option<Result<i64>> {
        protected_int(&self.message.protected.header, label)
    }

    // Identifies the encrypted value whatever bytes it came as: the
    // protected header, the IV and the ciphertext (with its tag).
    pub fn fingerprint(&self, digest: &mut sha2::Sha256) {
        let protected = self.protected_bytes();
        let iv = &self.message.unprotected.iv;
        let ciphertext = self.message.ciphertext.as_deref().unwrap_or(&[]);
        for part in [&protected[..], iv, ciphertext] {
            digest.update(u64::try_from(part.len()).unwrap().to_be_bytes());
            digest.update(part);
        }
    }

    fn protected_bytes(&self) -> Vec<u8> {
        match &self.message.protected.original_data {
            Some(bytes) => bytes.clone(),
            None if self.message.protected.header.is_empty() => vec![],
            None => self
                .message
                .protected
                .header
                .clone()
                .to_vec()
                .expect("a COSE header encodes"),
        }
    }

    // The plaintext, as it was encrypted: the caller removes the padding
    // the content type asks for (decrypt_value does it for text).
    pub fn decrypt(&self, key: &Keys) -> Result<zeroize::Zeroizing<Vec<u8>>> {
        let header = &self.message.protected.header;
        let algorithm = match &header.alg {
            Some(coset::Algorithm::PrivateUse(XAES_256_GCM)) => {
                KeyKind::XAes256Gcm
            }
            Some(coset::Algorithm::Assigned(
                coset::iana::Algorithm::A256GCM,
            )) => KeyKind::Aes256Gcm,
            Some(coset::Algorithm::PrivateUse(
                AES_256_CBC_HMAC_SHA256_AEAD,
            )) => KeyKind::AesCbcHmac,
            Some(coset::Algorithm::PrivateUse(XCHACHA20_POLY1305)) => {
                return Err(Error::UnsupportedEncryption {
                    what: "values encrypted with XChaCha20-Poly1305"
                        .to_string(),
                });
            }
            Some(_) => {
                return Err(Error::UnsupportedEncryption {
                    what: "a COSE message of another algorithm".to_string(),
                });
            }
            None => {
                return Err(invalid(
                    "a COSE_Encrypt0 message without an algorithm",
                ));
            }
        };
        check_critical(header)?;
        if algorithm != key.kind() {
            return Err(Error::WrongKeyType);
        }
        if header.key_id.as_slice() != key.key_id() {
            return Err(Error::WrongKey);
        }

        let aad = coset::enc_structure_data(
            coset::EncryptionContext::CoseEncrypt0,
            self.message.protected.clone(),
            &[],
        );
        let iv = &self.message.unprotected.iv;
        let ciphertext = self.message.ciphertext.as_deref().unwrap();
        match key.kind() {
            KeyKind::XAes256Gcm => {
                let nonce: &[u8; crate::xaes::NONCE_LEN] = iv
                    .as_slice()
                    .try_into()
                    .map_err(|_| invalid("an XAES-256-GCM nonce's length"))?;
                let (ciphertext, tag) = split_tag(ciphertext)?;
                let mut plaintext =
                    zeroize::Zeroizing::new(ciphertext.to_vec());
                crate::xaes::decrypt_in_place(
                    key.enc_key().try_into().unwrap(),
                    nonce,
                    &aad,
                    &mut plaintext,
                    tag,
                )
                .map_err(|_| Error::InvalidMac)?;
                Ok(plaintext)
            }
            KeyKind::Aes256Gcm => {
                if iv.len() != 12 {
                    return Err(invalid("an AES-256-GCM nonce's length"));
                }
                let (ciphertext, tag) = split_tag(ciphertext)?;
                let mut plaintext =
                    zeroize::Zeroizing::new(ciphertext.to_vec());
                <aes_gcm::Aes256Gcm as aes_gcm::KeyInit>::new_from_slice(
                    key.enc_key(),
                )
                .unwrap()
                .decrypt_in_place_detached(
                    iv.as_slice().into(),
                    &aad,
                    &mut plaintext,
                    tag.into(),
                )
                .map_err(|_| Error::InvalidMac)?;
                Ok(plaintext)
            }
            KeyKind::AesCbcHmac => {
                if iv.len() != 16 || ciphertext.len() < 32 {
                    return Err(invalid(
                        "an AES-256-CBC-HMAC message's length",
                    ));
                }
                let (ciphertext, mac) =
                    ciphertext.split_at(ciphertext.len() - 32);
                cbc_hmac_mac(key, iv, ciphertext, &aad)?
                    .verify_slice(mac)
                    .map_err(|_| Error::InvalidMac)?;
                let plaintext =
                    cbc::Decryptor::<aes::Aes256>::new_from_slices(
                        key.enc_key(),
                        iv,
                    )
                    .map_err(|source| Error::CreateBlockMode { source })?
                    .decrypt_padded_vec_mut::<block_padding::Pkcs7>(
                        ciphertext,
                    )
                    .map_err(|source| Error::Decrypt { source })?;
                Ok(zeroize::Zeroizing::new(plaintext))
            }
        }
    }

    // Decrypts a value: text loses its padding.
    pub fn decrypt_value(
        &self,
        key: &Keys,
    ) -> Result<zeroize::Zeroizing<Vec<u8>>> {
        let mut plaintext = self.decrypt(key)?;
        if self.content() == Some(Content::Utf8) {
            let len = unpad(&plaintext)?.len();
            plaintext.truncate(len);
        }
        Ok(plaintext)
    }

    // Encrypts with an account key (XAES-256-GCM) or the key of an item
    // version (AES-256-GCM), as Bitwarden's clients do. Text is padded.
    // `namespaces` go in the protected header.
    pub fn seal(
        key: &Keys,
        content: Content,
        namespaces: &[(i64, i64)],
        plaintext: &[u8],
    ) -> Result<Self> {
        let mut header = content.header().key_id(key.key_id().to_vec());
        for (label, value) in namespaces {
            header = header.value(*label, ciborium::Value::from(*value));
        }
        let mut header = header.build();
        let mut nonce = vec![
            0;
            match key.kind() {
                KeyKind::XAes256Gcm => {
                    header.alg =
                        Some(coset::Algorithm::PrivateUse(XAES_256_GCM));
                    crate::xaes::NONCE_LEN
                }
                KeyKind::Aes256Gcm => {
                    header.alg = Some(coset::Algorithm::Assigned(
                        coset::iana::Algorithm::A256GCM,
                    ));
                    12
                }
                // Bitwarden's clients only decrypt these for now
                KeyKind::AesCbcHmac => return Err(Error::WrongKeyType),
            }
        ];
        rand::rng().fill_bytes(&mut nonce);

        let mut buffer = zeroize::Zeroizing::new(plaintext.to_vec());
        if content == Content::Utf8 {
            pad(
                &mut buffer,
                TEXT_PAD_BLOCK * (1 + plaintext.len() / TEXT_PAD_BLOCK),
            )?;
        }
        let message = coset::CoseEncrypt0Builder::new()
            .protected(header)
            .unprotected(coset::HeaderBuilder::new().iv(nonce.clone()).build())
            .create_ciphertext(&[], &[], |_, aad| {
                let tag: [u8; 16] = match key.kind() {
                    KeyKind::XAes256Gcm => crate::xaes::encrypt_in_place(
                        key.enc_key().try_into().unwrap(),
                        nonce.as_slice().try_into().unwrap(),
                        aad,
                        &mut buffer,
                    ),
                    _ => <aes_gcm::Aes256Gcm as aes_gcm::KeyInit>::new_from_slice(key.enc_key())
                        .unwrap()
                        .encrypt_in_place_detached(
                            nonce.as_slice().into(),
                            aad,
                            &mut buffer,
                        )
                        .expect("an AES-256-GCM plaintext too long")
                        .into(),
                };
                let mut ciphertext = buffer.to_vec();
                ciphertext.extend_from_slice(&tag);
                ciphertext
            })
            .build();
        // read back, so that the protected header keeps the bytes that
        // were authenticated
        Self::parse(&message.to_vec().expect("a COSE message encodes"))
    }
}

fn split_tag(ciphertext: &[u8]) -> Result<(&[u8], &[u8; 16])> {
    if ciphertext.len() < 16 {
        return Err(invalid("a ciphertext shorter than its tag"));
    }
    let (ciphertext, tag) = ciphertext.split_at(ciphertext.len() - 16);
    Ok((ciphertext, tag.try_into().unwrap()))
}

fn cbc_hmac_mac(
    key: &Keys,
    iv: &[u8],
    ciphertext: &[u8],
    aad: &[u8],
) -> Result<hmac::Hmac<sha2::Sha256>> {
    let mut mac = <hmac::Hmac<sha2::Sha256> as hmac::Mac>::new_from_slice(
        key.mac_key().ok_or(Error::WrongKeyType)?,
    )
    .map_err(|source| Error::CreateHmac { source })?;
    mac.update(MAC_DOMAIN);
    mac.update(iv);
    mac.update(&u64::try_from(ciphertext.len()).unwrap().to_be_bytes());
    mac.update(ciphertext);
    mac.update(&u64::try_from(aad.len()).unwrap().to_be_bytes());
    mac.update(aad);
    Ok(mac)
}

// A header may mark labels as critical: a message whose critical labels
// aren't all understood must be refused (RFC 9052, section 3.1). rbw
// understands Bitwarden's namespaces; the clients mark none.
fn check_critical(header: &coset::Header) -> Result<()> {
    let understood = |label: &coset::RegisteredLabelWithPrivate<
        coset::iana::HeaderParameter,
    >| {
        matches!(
            label,
            coset::RegisteredLabelWithPrivate::PrivateUse(
                SIGNING_NAMESPACE
                    | SAFE_CONTENT_NAMESPACE
                    | SAFE_OBJECT_NAMESPACE
            )
        )
    };
    if header.crit.iter().all(understood) {
        Ok(())
    } else {
        Err(Error::UnsupportedEncryption {
            what: "a COSE message with a critical header rbw doesn't know"
                .to_string(),
        })
    }
}

fn protected_int(header: &coset::Header, label: i64) -> Option<Result<i64>> {
    header.rest.iter().find_map(|(l, value)| match l {
        coset::Label::Int(l) if *l == label => Some(
            value
                .as_integer()
                .and_then(|i| i64::try_from(i).ok())
                .ok_or_else(|| {
                    invalid(format!("header {label} not a number"))
                }),
        ),
        _ => None,
    })
}

// Checks Bitwarden's namespaces in a protected header: a present one must
// have the expected value, a missing one is accepted as the clients do.
pub fn check_namespaces(
    message: &Encrypt0,
    object: i64,
    content: i64,
) -> Result<()> {
    for (label, expected) in [
        (SAFE_OBJECT_NAMESPACE, object),
        (SAFE_CONTENT_NAMESPACE, content),
    ] {
        if let Some(found) = message.protected_int(label) {
            if found? != expected {
                return Err(invalid("a value of another namespace"));
            }
        }
    }
    Ok(())
}

// The ML-DSA-44 public key of a COSE signing key (as the account's
// encrypted signing key holds it), from its 32-byte seed.
pub fn signing_key_public_key(
    bytes: &[u8],
) -> Result<fips204::ml_dsa_44::PublicKey> {
    use fips204::traits::KeyGen as _;

    let mut cose_key = coset::CoseKey::from_slice(bytes)
        .map_err(|_| invalid("the signing key isn't a COSE key"))?;
    let result = (|| {
        if cose_key.kty != coset::KeyType::Assigned(coset::iana::KeyType::AKP)
            || cose_key.alg
                != Some(coset::Algorithm::Assigned(
                    coset::iana::Algorithm::ML_DSA_44,
                ))
        {
            return Err(Error::UnsupportedEncryption {
                what: "a signing key other than ML-DSA-44".to_string(),
            });
        }
        let seed = cose_key
            .params
            .iter()
            .find_map(|(label, value)| match (label, value) {
                (coset::Label::Int(label), ciborium::Value::Bytes(bytes))
                    if *label
                        == coset::iana::AkpKeyParameter::Priv.to_i64() =>
                {
                    Some(bytes)
                }
                _ => None,
            })
            .ok_or_else(|| invalid("a signing key without its seed"))?;
        let mut seed: [u8; 32] = seed
            .as_slice()
            .try_into()
            .map_err(|_| invalid("a signing key seed's length"))?;
        let (public_key, _private_key) =
            fips204::ml_dsa_44::KG::keygen_from_seed(&seed);
        seed.zeroize();
        Ok(public_key)
    })();
    zeroize_cose_key(&mut cose_key);
    result
}

// The payload of a COSE_Sign1 object, once its ML-DSA-44 signature and its
// namespace are checked.
pub fn verify_signed(
    bytes: &[u8],
    public_key: &fips204::ml_dsa_44::PublicKey,
    namespace: i64,
) -> Result<Vec<u8>> {
    use fips204::traits::Verifier as _;

    let signed = coset::CoseSign1::from_slice(bytes)
        .map_err(|_| invalid("not a COSE_Sign1 object"))?;
    let header = &signed.protected.header;
    if header.alg
        != Some(coset::Algorithm::Assigned(
            coset::iana::Algorithm::ML_DSA_44,
        ))
    {
        return Err(Error::UnsupportedEncryption {
            what: "a signature other than ML-DSA-44".to_string(),
        });
    }
    check_critical(header)?;
    if protected_int(header, SIGNING_NAMESPACE).transpose()?
        != Some(namespace)
    {
        return Err(Error::InvalidSignature {
            reason: "it is signed for another purpose".to_string(),
        });
    }
    let signature: &[u8; fips204::ml_dsa_44::SIG_LEN] =
        signed.signature.as_slice().try_into().map_err(|_| {
            Error::InvalidSignature {
                reason: "the signature has the wrong length".to_string(),
            }
        })?;
    if !public_key.verify(&signed.tbs_data(&[]), signature, &[]) {
        return Err(Error::InvalidSignature {
            reason: "the signature doesn't match".to_string(),
        });
    }
    signed
        .payload
        .ok_or_else(|| invalid("a signed object without payload"))
}

#[cfg(test)]
mod tests;
