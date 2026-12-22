// The contents of attachments, as Bitwarden encrypts them: a byte for the
// kind of encryption, the IV, the MAC of the IV and the ciphertext, and the
// ciphertext, with a key of the attachment's own.
//
// The MAC covers the whole file, so nothing of it is decrypted before all of
// it was read: Verified has read it once and checked it, and only a Verified
// decrypts. The file can be of hundreds of megabytes, so it is read piece by
// piece, twice, from a file, never held in memory.

use std::io::{Read, Seek, SeekFrom, Write};

use aes::cipher::{
    inout::InOutBuf, BlockDecryptMut as _, BlockSizeUser as _, KeyIvInit as _,
};
use hmac::Mac as _;

use crate::prelude::*;

// AES-256-CBC with HMAC-SHA256, which every account's attachments use
const AES_CBC_HMAC: u8 = 2;
const IV: usize = 16;
const MAC: usize = 32;
const HEADER: usize = 1 + IV + MAC;
const BLOCK: usize = 16;
// a multiple of BLOCK
const CHUNK: usize = 64 * 1024;
// what decrypting the last block takes
const END: usize = 2 * BLOCK;

type Decryptor = cbc::Decryptor<aes::Aes256>;

// The encrypted contents of an attachment, whose MAC holds.
pub struct Verified<'a, R> {
    encrypted: R,
    keys: &'a crate::locked::Keys,
    iv: [u8; IV],
    // without its padding
    len: u64,
}

impl<'a, R: Read + Seek> Verified<'a, R> {
    pub fn new(
        mut encrypted: R,
        keys: &'a crate::locked::Keys,
    ) -> Result<Self> {
        let too_short = || Error::InvalidAttachment {
            reason: "it is cut short".to_string(),
        };
        let size = encrypted.seek(SeekFrom::End(0)).map_err(file_error)?;
        encrypted.rewind().map_err(file_error)?;
        if size == 0 {
            return Err(Error::InvalidAttachment {
                reason: "it is empty".to_string(),
            });
        }
        let mut kind = [0];
        encrypted.read_exact(&mut kind).map_err(file_error)?;
        match kind[0] {
            AES_CBC_HMAC => {}
            // the other types that Bitwarden has
            kind @ 0..=7 => {
                return Err(Error::UnsupportedEncryption {
                    what: format!("an attachment encrypted with type {kind}"),
                });
            }
            // most often a web page
            _ => {
                return Err(Error::InvalidAttachment {
                    reason: "it isn't an encrypted attachment".to_string(),
                });
            }
        }
        let ciphertext = size
            .checked_sub(len(HEADER))
            .filter(|ciphertext| *ciphertext >= len(BLOCK))
            .ok_or_else(too_short)?;
        if ciphertext % len(BLOCK) != 0 {
            return Err(too_short());
        }
        let mut iv = [0; IV];
        encrypted.read_exact(&mut iv).map_err(file_error)?;
        let mut mac = [0; MAC];
        encrypted.read_exact(&mut mac).map_err(file_error)?;

        let mut hmac = hmac::Hmac::<sha2::Sha256>::new_from_slice(
            keys.mac_key().ok_or(Error::WrongKeyType)?,
        )
        .map_err(|source| Error::CreateHmac { source })?;
        hmac.update(&iv);
        // the block before the last, or the IV, and the last
        let mut end = [0; END];
        end[BLOCK..].copy_from_slice(&iv);
        let mut chunk = vec![0; CHUNK];
        let mut left = ciphertext;
        while left > 0 {
            let chunk = piece(&mut chunk, left);
            encrypted.read_exact(chunk).map_err(file_error)?;
            hmac.update(chunk);
            if chunk.len() >= END {
                end.copy_from_slice(&chunk[chunk.len() - END..]);
            } else {
                end.copy_within(BLOCK.., 0);
                end[BLOCK..].copy_from_slice(chunk);
            }
            left -= len(chunk.len());
        }
        if hmac.verify(&mac.into()).is_err() {
            return Err(Error::InvalidMac);
        }

        // the padding, which says how long the contents are, now rather
        // than after everything else was written
        let (before, last) = end.split_at_mut(BLOCK);
        decryptor(keys, before)?.decrypt_block_mut(last.into());
        let padding = crate::cipherstring::pkcs7_unpad(last)
            .map(|unpadded| BLOCK - unpadded.len());
        zeroize::Zeroize::zeroize(last);
        let padding = padding.ok_or(Error::Padding)?;
        Ok(Self {
            encrypted,
            keys,
            iv,
            len: ciphertext - len(padding),
        })
    }

    // Writes the contents.
    pub fn decrypt(mut self, to: &mut impl Write) -> Result<()> {
        self.encrypted
            .seek(SeekFrom::Start(len(HEADER)))
            .map_err(file_error)?;
        let mut decryptor = decryptor(self.keys, &self.iv)?;
        let mut chunk = zeroize::Zeroizing::new(vec![0; CHUNK]);
        let mut left = self.len;
        while left > 0 {
            // whole blocks, the last of which can end in padding
            let blocks = piece(&mut chunk, left.next_multiple_of(len(BLOCK)));
            self.encrypted.read_exact(blocks).map_err(file_error)?;
            let (whole, _) = InOutBuf::from(&mut *blocks)
                .into_chunks::<<Decryptor as aes::cipher::BlockSizeUser>::BlockSize>();
            decryptor.decrypt_blocks_inout_mut(whole);
            let plain = piece(blocks, left);
            to.write_all(plain).map_err(file_error)?;
            left -= len(plain.len());
        }
        to.flush().map_err(file_error)
    }
}

fn decryptor(keys: &crate::locked::Keys, iv: &[u8]) -> Result<Decryptor> {
    debug_assert_eq!(Decryptor::block_size(), BLOCK);
    Decryptor::new_from_slices(keys.enc_key(), iv)
        .map_err(|source| Error::CreateBlockMode { source })
}

// The start of the buffer that `left` bytes fill, or all of it.
fn piece(buffer: &mut [u8], left: u64) -> &mut [u8] {
    let end = usize::try_from(left)
        .map_or(buffer.len(), |left| left.min(buffer.len()));
    &mut buffer[..end]
}

fn len(len: usize) -> u64 {
    u64::try_from(len).expect("a length in memory fits in 64 bits")
}

fn file_error(source: std::io::Error) -> Error {
    Error::AttachmentFile { source }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aes::cipher::BlockEncryptMut as _;

    fn keys(seed: u8) -> crate::locked::Keys {
        let mut keys = crate::locked::Vec::new();
        keys.extend((0..64).map(|i: u8| i.wrapping_mul(seed)));
        crate::locked::Keys::new(keys)
    }

    fn mac(keys: &crate::locked::Keys, iv: &[u8], text: &[u8]) -> Vec<u8> {
        let mut hmac = hmac::Hmac::<sha2::Sha256>::new_from_slice(
            keys.mac_key().unwrap(),
        )
        .unwrap();
        hmac.update(iv);
        hmac.update(text);
        hmac.finalize().into_bytes().to_vec()
    }

    // A file with a MAC that holds, of a ciphertext as it is.
    fn file(
        keys: &crate::locked::Keys,
        iv: &[u8],
        ciphertext: &[u8],
    ) -> Vec<u8> {
        let mac = mac(keys, iv, ciphertext);
        [&[AES_CBC_HMAC], iv, &mac, ciphertext].concat()
    }

    fn encrypt(keys: &crate::locked::Keys, plain: &[u8]) -> Vec<u8> {
        let iv = [7; IV];
        let ciphertext = cbc::Encryptor::<aes::Aes256>::new_from_slices(
            keys.enc_key(),
            &iv,
        )
        .unwrap()
        .encrypt_padded_vec_mut::<block_padding::Pkcs7>(plain);
        file(keys, &iv, &ciphertext)
    }

    fn decrypt(keys: &crate::locked::Keys, file: &[u8]) -> Result<Vec<u8>> {
        let mut plain = vec![];
        Verified::new(std::io::Cursor::new(file), keys)?
            .decrypt(&mut plain)?;
        Ok(plain)
    }

    fn contents(len: usize) -> Vec<u8> {
        (0..=250).cycle().take(len).collect()
    }

    #[test]
    fn contents_of_every_length_around_a_block_and_a_chunk() {
        let keys = keys(37);
        for len in (0..=33).chain(CHUNK - 33..=CHUNK + 33).chain([
            3 * CHUNK - 1,
            3 * CHUNK,
            3 * CHUNK + 1,
        ]) {
            let plain = contents(len);
            let encrypted = encrypt(&keys, &plain);
            assert!(decrypt(&keys, &encrypted).unwrap() == plain, "{len}");
        }
    }

    // against the encryption that values have, which others tests check
    // against Bitwarden's
    #[test]
    fn the_same_encryption_as_a_values() {
        let keys = keys(37);
        let value = crate::cipherstring::CipherString::encrypt_symmetric(
            &keys,
            b"contents",
        )
        .unwrap()
        .to_string();
        let parts: Vec<_> = value
            .strip_prefix("2.")
            .unwrap()
            .split('|')
            .map(|part| crate::base64::decode(part).unwrap())
            .collect();
        let file = [&[2], &parts[0][..], &parts[2], &parts[1]].concat();
        assert_eq!(decrypt(&keys, &file).unwrap(), b"contents");
    }

    #[test]
    fn a_flipped_bit_anywhere_fails_before_anything_is_decrypted() {
        let keys = keys(37);
        let encrypted = encrypt(&keys, &contents(40));
        for byte in 1..encrypted.len() {
            let mut flipped = encrypted.clone();
            flipped[byte] ^= 1;
            assert!(
                matches!(
                    Verified::new(std::io::Cursor::new(&flipped), &keys),
                    Err(Error::InvalidMac)
                ),
                "{byte}"
            );
        }
        // in the last chunk of several
        let mut large = encrypt(&keys, &contents(2 * CHUNK));
        *large.last_mut().unwrap() ^= 0x80;
        assert!(matches!(decrypt(&keys, &large), Err(Error::InvalidMac)));
    }

    #[test]
    fn another_key_fails() {
        let encrypted = encrypt(&keys(37), &contents(40));
        assert!(matches!(
            decrypt(&keys(11), &encrypted),
            Err(Error::InvalidMac)
        ));
        let cose =
            crate::locked::Keys::generate(crate::locked::KeyKind::XAes256Gcm);
        assert!(matches!(
            decrypt(&cose, &encrypted),
            Err(Error::WrongKeyType)
        ));
    }

    #[test]
    fn a_file_cut_short_fails() {
        let keys = keys(37);
        let encrypted = encrypt(&keys, &contents(40));
        for len in 0..encrypted.len() {
            let error = decrypt(&keys, &encrypted[..len]).unwrap_err();
            let whole_blocks =
                len >= HEADER + BLOCK && (len - HEADER).is_multiple_of(BLOCK);
            assert!(
                if whole_blocks {
                    matches!(error, Error::InvalidMac)
                } else {
                    matches!(error, Error::InvalidAttachment { .. })
                },
                "{len}: {error}"
            );
        }
        // and so does one with more behind
        let longer = [encrypted, vec![0; BLOCK]].concat();
        assert!(matches!(decrypt(&keys, &longer), Err(Error::InvalidMac)));
    }

    #[test]
    fn another_kind_of_encryption_is_unsupported() {
        let keys = keys(37);
        let damaged = crate::protocol::ErrorCode::Other;
        let unsupported = crate::protocol::ErrorCode::Unsupported;
        for (kind, code) in [
            (0, &unsupported),
            (1, &unsupported),
            (7, &unsupported),
            // a web page
            (b'<', &damaged),
            (255, &damaged),
        ] {
            let mut encrypted = encrypt(&keys, b"contents");
            encrypted[0] = kind;
            let error = decrypt(&keys, &encrypted).unwrap_err();
            let error = anyhow::Error::new(error);
            assert_eq!(crate::error::code(&error), *code);
            assert_eq!(
                error.to_string().contains("isn't an encrypted attachment"),
                *code == damaged
            );
        }
    }

    #[test]
    fn padding_that_is_wrong_fails_before_anything_is_written() {
        let keys = keys(37);
        let iv = [7; IV];
        for last in [0, 17, 2] {
            let mut plain = contents(2 * BLOCK);
            plain[2 * BLOCK - 2] = 9;
            plain[2 * BLOCK - 1] = last;
            let ciphertext = cbc::Encryptor::<aes::Aes256>::new_from_slices(
                keys.enc_key(),
                &iv,
            )
            .unwrap()
            .encrypt_padded_vec_mut::<block_padding::NoPadding>(&plain);
            assert!(matches!(
                Verified::new(
                    std::io::Cursor::new(file(&keys, &iv, &ciphertext)),
                    &keys
                ),
                Err(Error::Padding)
            ));
        }
    }
}
