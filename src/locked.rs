use zeroize::Zeroize as _;

const LEN: usize = 4096;

// How many bytes a `Vec` holds: `extend` panics past it.
pub const CAPACITY: usize = LEN;

static REGION_LOCK_WORKS: std::sync::OnceLock<bool> =
    std::sync::OnceLock::new();
// whether a lock failed after the first ones worked, to say so only once
static REGION_LOCK_FAILED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

pub struct Vec {
    // Fields are dropped in declaration order after `Vec::drop`. Keep the
    // guard first so it unlocks the allocation before `data` is deallocated.
    _lock: Option<region::LockGuard>,
    data: Box<arrayvec::ArrayVec<u8, LEN>>,
}

impl Default for Vec {
    fn default() -> Self {
        let data = Box::new(arrayvec::ArrayVec::<_, LEN>::new());
        let lock = match REGION_LOCK_WORKS.get() {
            // locking can still fail later, for example once the process
            // reaches RLIMIT_MEMLOCK with many keys at once: the secret
            // then stays unlocked rather than taking the process down
            Some(true) => {
                match region::lock(data.as_ptr(), data.capacity()) {
                    Ok(lock) => Some(lock),
                    Err(e) => {
                        if !REGION_LOCK_FAILED
                            .swap(true, std::sync::atomic::Ordering::Relaxed)
                        {
                            eprintln!("failed to lock memory region: {e}");
                        }
                        None
                    }
                }
            }
            Some(false) => None,
            None => match region::lock(data.as_ptr(), data.capacity()) {
                Ok(lock) => {
                    let _ = REGION_LOCK_WORKS.set(true);
                    Some(lock)
                }
                Err(e) => {
                    if REGION_LOCK_WORKS.set(false).is_ok() {
                        eprintln!("failed to lock memory region: {e}");
                    }
                    None
                }
            },
        };
        Self { _lock: lock, data }
    }
}

impl Vec {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn data(&self) -> &[u8] {
        self.data.as_slice()
    }

    pub fn data_mut(&mut self) -> &mut [u8] {
        self.data.as_mut_slice()
    }

    pub fn zero(&mut self) {
        self.truncate(0);
        self.data.extend(std::iter::repeat_n(0, LEN));
    }

    pub fn extend(&mut self, it: impl Iterator<Item = u8>) {
        self.data.extend(it);
    }

    pub fn truncate(&mut self, len: usize) {
        self.data.truncate(len);
    }
}

impl Drop for Vec {
    fn drop(&mut self) {
        self.zero();
        self.data.as_mut().zeroize();
    }
}

impl Clone for Vec {
    fn clone(&self) -> Self {
        let mut new_vec = Self::new();
        new_vec.extend(self.data().iter().copied());
        new_vec
    }
}

#[derive(Clone)]
pub struct Password {
    password: Vec,
}

impl Password {
    pub fn new(password: Vec) -> Self {
        Self { password }
    }

    pub fn password(&self) -> &[u8] {
        self.password.data()
    }
}

// What a symmetric key is for, which says how it encrypts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyKind {
    // the 64 bytes of an AES-256-CBC key and an HMAC-SHA256 key: the keys
    // of V1 accounts, of organizations and of items
    AesCbcHmac,
    // the 32-byte COSE key of a V2 account
    XAes256Gcm,
    // the 32-byte COSE key that encrypts one version of a V2 item
    Aes256Gcm,
}

#[derive(Clone)]
pub struct Keys {
    kind: KeyKind,
    // The COSE key id: the one stored with a COSE key, and for a 64-byte
    // key the first 16 bytes of its RFC 9679 thumbprint, as Bitwarden
    // derives it.
    key_id: [u8; 16],
    keys: Vec,
}

impl Keys {
    // A 64-byte key: the first 32 bytes encrypt, the last 32 authenticate.
    // Bytes past the 64th are left out.
    pub fn new(mut keys: Vec) -> Self {
        assert!(keys.data().len() >= 64, "a 64-byte key is shorter");
        keys.truncate(64);
        let key_id = crate::cose::legacy_key_id(keys.data());
        Self {
            kind: KeyKind::AesCbcHmac,
            key_id,
            keys,
        }
    }

    // A COSE key with its 32-byte secret.
    pub(crate) fn new_cose(
        kind: KeyKind,
        key_id: [u8; 16],
        key: &[u8; 32],
    ) -> Self {
        debug_assert_ne!(kind, KeyKind::AesCbcHmac);
        let mut keys = Vec::new();
        keys.extend(key.iter().copied());
        Self { kind, key_id, keys }
    }

    // A fresh random key.
    pub fn generate(kind: KeyKind) -> Self {
        use rand::RngCore as _;

        let mut rng = rand::rng();
        let mut keys = Vec::new();
        keys.extend(std::iter::repeat_n(
            0,
            if kind == KeyKind::AesCbcHmac { 64 } else { 32 },
        ));
        rng.fill_bytes(keys.data_mut());
        if kind == KeyKind::AesCbcHmac {
            return Self::new(keys);
        }
        let mut key_id = [0; 16];
        rng.fill_bytes(&mut key_id);
        Self { kind, key_id, keys }
    }

    // A key as Bitwarden encodes it as bytes: the 64 bytes of an
    // AES-CBC-HMAC key, or a COSE key padded to more than 64 bytes.
    pub fn from_encoded(encoded: &[u8]) -> crate::error::Result<Self> {
        match encoded.len() {
            64 => {
                let mut keys = Vec::new();
                keys.extend(encoded.iter().copied());
                Ok(Self::new(keys))
            }
            65.. => crate::cose::symmetric_key(
                crate::cipherstring::pkcs7_unpad(encoded)
                    .ok_or(crate::error::Error::Padding)?,
            ),
            len => Err(crate::error::Error::InvalidKey {
                reason: format!("a {len}-byte key"),
            }),
        }
    }

    // The reverse of from_encoded.
    pub fn to_encoded(&self) -> Vec {
        let mut encoded = Vec::new();
        if self.kind == KeyKind::AesCbcHmac {
            encoded.extend(self.keys.data().iter().copied());
        } else {
            let mut cose = crate::cose::encode_symmetric_key(self);
            encoded.extend(cose.iter().copied());
            let padding = 65_usize.saturating_sub(cose.len()).max(1);
            encoded.extend(std::iter::repeat_n(
                u8::try_from(padding).unwrap(),
                padding,
            ));
            cose.zeroize();
        }
        encoded
    }

    pub fn kind(&self) -> KeyKind {
        self.kind
    }

    pub fn key_id(&self) -> &[u8; 16] {
        &self.key_id
    }

    // The AES key: the first half of a 64-byte key, or a COSE key's secret.
    pub fn enc_key(&self) -> &[u8] {
        &self.keys.data()[0..32]
    }

    // The HMAC key of a 64-byte key.
    pub fn mac_key(&self) -> Option<&[u8]> {
        (self.kind == KeyKind::AesCbcHmac).then(|| &self.keys.data()[32..64])
    }

    // All the secret bytes: 64 for an AES-CBC-HMAC key, 32 for a COSE key.
    pub fn secret(&self) -> &[u8] {
        self.keys.data()
    }

    // Whether both are the same key, in constant time for the secret.
    pub fn same_as(&self, other: &Self) -> bool {
        use subtle::ConstantTimeEq as _;

        self.kind == other.kind
            && self.key_id == other.key_id
            && bool::from(self.secret().ct_eq(other.secret()))
    }
}

#[derive(Clone)]
pub struct PasswordHash {
    hash: Vec,
}

impl PasswordHash {
    pub fn new(hash: Vec) -> Self {
        Self { hash }
    }

    pub fn hash(&self) -> &[u8] {
        self.hash.data()
    }
}

#[derive(Clone)]
pub struct PrivateKey {
    private_key: Vec,
}

impl PrivateKey {
    pub fn new(private_key: Vec) -> Self {
        Self { private_key }
    }

    pub fn private_key(&self) -> &[u8] {
        self.private_key.data()
    }
}

#[derive(Clone)]
pub struct ApiKey {
    client_id: Password,
    client_secret: Password,
}

impl ApiKey {
    pub fn new(client_id: Password, client_secret: Password) -> Self {
        Self {
            client_id,
            client_secret,
        }
    }

    pub fn client_id(&self) -> &[u8] {
        self.client_id.password()
    }

    pub fn client_secret(&self) -> &[u8] {
        self.client_secret.password()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_exclude_trailing_buffer_data() {
        let mut data = Vec::new();
        data.extend(0_u8..80);
        let keys = Keys::new(data);

        assert_eq!(keys.secret(), &(0_u8..64).collect::<std::vec::Vec<_>>());
        assert_eq!(keys.enc_key(), &(0_u8..32).collect::<std::vec::Vec<_>>());
        assert_eq!(
            keys.mac_key().unwrap(),
            &(32_u8..64).collect::<std::vec::Vec<_>>()
        );
    }

    #[test]
    fn keys_round_trip_through_their_encoding() {
        for kind in
            [KeyKind::AesCbcHmac, KeyKind::XAes256Gcm, KeyKind::Aes256Gcm]
        {
            let key = Keys::generate(kind);
            let encoded = key.to_encoded();
            assert_eq!(
                encoded.data().len() == 64,
                kind == KeyKind::AesCbcHmac
            );
            assert!(encoded.data().len() >= 64);
            let back = Keys::from_encoded(encoded.data()).unwrap();
            assert!(back.same_as(&key));
            assert_eq!(back.kind(), kind);
            assert!(!Keys::generate(kind).same_as(&key));
        }
        assert!(Keys::from_encoded(&[1; 32]).is_err());
        assert!(Keys::from_encoded(&[0; 70]).is_err());
    }
}
