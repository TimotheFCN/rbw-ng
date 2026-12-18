// XAES-256-GCM (https://c2sp.org/XAES-256-GCM): AES-256-GCM with a 192-bit
// nonce, through a key derived per nonce. Bitwarden's V2 accounts encrypt
// with it.

use aes_gcm::aead::AeadInPlace as _;
use aes_gcm::aes::cipher::{BlockEncrypt as _, KeyInit as _};
use zeroize::Zeroize as _;

pub const KEY_LEN: usize = 32;
pub const NONCE_LEN: usize = 24;
pub const TAG_LEN: usize = 16;

#[derive(Debug)]
pub struct Unauthentic;

// The AES-256-GCM key and 96-bit nonce that a key and an XAES nonce stand
// for.
fn derive(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
) -> (aes_gcm::Aes256Gcm, [u8; 12]) {
    let aes = aes_gcm::aes::Aes256::new(key.into());

    // L = AES-256_K(0^128), and K1 its double in GF(2^128) as in CMAC
    let mut l = aes_gcm::aes::Block::default();
    aes.encrypt_block(&mut l);
    let msb = l[0] >> 7;
    let mut k1 = [0_u8; 16];
    for i in 0..16 {
        let next = if i < 15 { l[i + 1] >> 7 } else { 0 };
        k1[i] = (l[i] << 1) | next;
    }
    k1[15] ^= 0x87 * msb;

    // Kx = AES-256_K(M1 ^ K1) || AES-256_K(M2 ^ K1), where
    // M1 = 0x00 0x01 'X' 0x00 || N[:12] and M2 = 0x00 0x02 'X' 0x00 || N[:12]
    let mut derived = [0_u8; KEY_LEN];
    for (counter, half) in
        derived.as_chunks_mut::<16>().0.iter_mut().enumerate()
    {
        let mut block = aes_gcm::aes::Block::default();
        block[1] = u8::try_from(counter + 1).unwrap();
        block[2] = b'X';
        block[4..].copy_from_slice(&nonce[..12]);
        for (b, k) in block.iter_mut().zip(k1) {
            *b ^= k;
        }
        aes.encrypt_block(&mut block);
        half.copy_from_slice(&block);
        block.zeroize();
    }
    l.zeroize();
    k1.zeroize();

    let gcm = aes_gcm::Aes256Gcm::new((&derived).into());
    derived.zeroize();
    (gcm, nonce[12..].try_into().unwrap())
}

// Encrypts `buffer` in place and returns the tag.
pub fn encrypt_in_place(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    buffer: &mut [u8],
) -> [u8; TAG_LEN] {
    let (gcm, nonce) = derive(key, nonce);
    gcm.encrypt_in_place_detached((&nonce).into(), aad, buffer)
        // only fails past GCM's length limit of 64 GiB
        .expect("XAES-256-GCM plaintext too long")
        .into()
}

// Decrypts `buffer` in place. On failure, `buffer` holds no plaintext.
pub fn decrypt_in_place(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    buffer: &mut [u8],
    tag: &[u8; TAG_LEN],
) -> Result<(), Unauthentic> {
    let (gcm, nonce) = derive(key, nonce);
    gcm.decrypt_in_place_detached((&nonce).into(), aad, buffer, tag.into())
        .map_err(|_| Unauthentic)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    // the two test vectors of the specification
    #[test]
    fn c2sp_vectors() {
        let nonce: [u8; NONCE_LEN] = b"ABCDEFGHIJKLMNOPQRSTUVWX".to_owned();
        for (key, aad, expected) in [
            (
                [1_u8; KEY_LEN],
                &b""[..],
                "ce546ef63c9cc60765923609b33a9a1974e96e52daf2fcf7075e2271",
            ),
            (
                [3_u8; KEY_LEN],
                &b"c2sp.org/XAES-256-GCM"[..],
                "986ec1832593df5443a179437fd083bf3fdb41abd740a21f71eb769d",
            ),
        ] {
            let mut buffer = b"XAES-256-GCM".to_vec();
            let tag = encrypt_in_place(&key, &nonce, aad, &mut buffer);
            buffer.extend_from_slice(&tag);
            assert_eq!(buffer, hex(expected));

            let (ciphertext, tag) = buffer.split_at_mut(12);
            let tag: [u8; TAG_LEN] = (&*tag).try_into().unwrap();
            decrypt_in_place(&key, &nonce, aad, ciphertext, &tag).unwrap();
            assert_eq!(ciphertext, b"XAES-256-GCM");
        }
    }

    #[test]
    fn derived_key_matches_the_specification() {
        let nonce: [u8; NONCE_LEN] = b"ABCDEFGHIJKLMNOPQRSTUVWX".to_owned();
        // with the derived key and nonce of the specification's first
        // vector, plain AES-256-GCM gives the same ciphertext
        let gcm = aes_gcm::Aes256Gcm::new_from_slice(&hex(
            "c8612c9ed53fe43e8e005b828a1631a0\
             bbcb6ab2f46514ec4f439fcfd0fa969b",
        ))
        .unwrap();
        let mut direct = b"XAES-256-GCM".to_vec();
        let tag = gcm
            .encrypt_in_place_detached(
                (&hex("4d4e4f505152535455565758")[..]).into(),
                b"",
                &mut direct,
            )
            .unwrap();
        let mut derived = b"XAES-256-GCM".to_vec();
        let derived_tag =
            encrypt_in_place(&[1; KEY_LEN], &nonce, b"", &mut derived);
        assert_eq!(direct, derived);
        assert_eq!(tag.as_slice(), derived_tag);
    }

    #[test]
    fn tampering_is_caught() {
        let key = [9_u8; KEY_LEN];
        let nonce = [4_u8; NONCE_LEN];
        let mut buffer = b"hunter2".to_vec();
        let tag = encrypt_in_place(&key, &nonce, b"aad", &mut buffer);

        let mut flipped = buffer.clone();
        flipped[0] ^= 1;
        assert!(decrypt_in_place(&key, &nonce, b"aad", &mut flipped, &tag)
            .is_err());
        let mut other_aad = buffer.clone();
        assert!(decrypt_in_place(&key, &nonce, b"add", &mut other_aad, &tag)
            .is_err());
        let mut other_nonce = buffer.clone();
        let mut nonce2 = nonce;
        // the half of the nonce that only goes into the derived key
        nonce2[0] ^= 1;
        assert!(decrypt_in_place(
            &key,
            &nonce2,
            b"aad",
            &mut other_nonce,
            &tag
        )
        .is_err());
        let mut other_key = buffer;
        assert!(decrypt_in_place(
            &[8; KEY_LEN],
            &nonce,
            b"aad",
            &mut other_key,
            &tag
        )
        .is_err());
    }

    // The accumulated vector of the specification: 10,000 encryptions of
    // inputs read from SHAKE-128, with every ciphertext hashed.
    #[test]
    fn c2sp_accumulated_vector() {
        use sha3::digest::{
            ExtendableOutput as _, Update as _, XofReader as _,
        };

        let mut source = sha3::Shake128::default().finalize_xof();
        let mut accumulated = sha3::Shake128::default();
        let mut read = |len: usize| {
            let mut bytes = vec![0; len];
            source.read(&mut bytes);
            bytes
        };
        for _ in 0..10_000 {
            let key: [u8; KEY_LEN] = read(KEY_LEN).try_into().unwrap();
            let nonce: [u8; NONCE_LEN] = read(NONCE_LEN).try_into().unwrap();
            let len = read(1)[0];
            let plaintext = read(len.into());
            let len = read(1)[0];
            let aad = read(len.into());

            let mut buffer = plaintext.clone();
            let tag = encrypt_in_place(&key, &nonce, &aad, &mut buffer);
            accumulated.update(&buffer);
            accumulated.update(&tag);
            decrypt_in_place(&key, &nonce, &aad, &mut buffer, &tag).unwrap();
            assert_eq!(buffer, plaintext);
        }
        let mut hash = [0_u8; 32];
        accumulated.finalize_xof().read(&mut hash);
        assert_eq!(
            hash.to_vec(),
            hex("e6b9edf2df6cec60c8cbd864e2211b59\
                 7fb69a529160cd040d56c0c210081939")
        );
    }
}
