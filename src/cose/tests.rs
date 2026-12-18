use super::*;

use crate::cipherstring::CipherString;
use cbc::cipher::BlockEncryptMut as _;

fn legacy_key(byte: u8) -> Keys {
    let mut bytes = crate::locked::Vec::new();
    bytes.extend(std::iter::repeat_n(byte, 64));
    Keys::new(bytes)
}

fn message(cipherstring: &CipherString) -> &Encrypt0 {
    match cipherstring {
        CipherString::Cose(message) => message,
        _ => panic!("not a COSE message"),
    }
}

// The message with its fields changed and encoded again.
fn changed(
    message: &Encrypt0,
    change: impl FnOnce(&mut coset::CoseEncrypt0),
) -> Encrypt0 {
    let mut changed = message.message.clone();
    change(&mut changed);
    Encrypt0::parse(&changed.to_vec().unwrap()).unwrap()
}

#[test]
fn padding() {
    let mut bytes = vec![9; 50];
    pad(&mut bytes, 65).unwrap();
    assert_eq!(bytes.len(), 65);
    assert_eq!(bytes[50..], [15; 15]);
    assert_eq!(unpad(&bytes).unwrap(), [9; 50]);

    // always at least one byte
    let mut bytes = vec![9; 70];
    pad(&mut bytes, 65).unwrap();
    assert_eq!(bytes.len(), 71);
    assert_eq!(bytes[70], 1);
    assert_eq!(unpad(&bytes).unwrap(), [9; 70]);

    for broken in [&[][..], &[0], &[1, 2], &[2, 3, 2], &[5, 5]] {
        assert!(matches!(unpad(broken), Err(Error::Padding)), "{broken:?}");
    }
}

#[test]
fn a_legacy_key_id_is_the_thumbprint_of_its_cose_key() {
    let key = [7_u8; 64];
    // RFC 9679: the deterministic encoding of {kty: Symmetric, k: key}
    let mut thumbprint_input =
        coset::CoseKeyBuilder::new_symmetric_key(key.to_vec()).build();
    thumbprint_input
        .canonicalize(coset::CborOrdering::LengthFirstLexicographic);
    let encoded = thumbprint_input.to_vec().unwrap();
    assert_eq!(encoded[..6], [0xa2, 0x01, 0x04, 0x20, 0x58, 0x40]);
    let digest = sha2::Sha256::digest(&encoded);
    assert_eq!(legacy_key_id(&key), digest[..16]);
    assert_eq!(legacy_key(7).key_id(), &digest[..16]);
}

#[test]
fn symmetric_keys_round_trip() {
    for kind in [KeyKind::XAes256Gcm, KeyKind::Aes256Gcm] {
        let key = Keys::generate(kind);
        let encoded = encode_symmetric_key(&key);
        let decoded = symmetric_key(&encoded).unwrap();
        assert!(decoded.same_as(&key));
        assert_eq!(decoded.kind(), kind);
        assert_eq!(decoded.key_id(), key.key_id());
        assert_eq!(decoded.mac_key(), None);
    }
}

#[test]
fn symmetric_keys_of_other_kinds_are_refused() {
    let key = |alg, secret_len: usize| {
        let mut key =
            coset::CoseKeyBuilder::new_symmetric_key(vec![1; secret_len])
                .key_id(vec![2; 16])
                .build();
        key.alg = alg;
        key.to_vec().unwrap()
    };
    assert!(matches!(
        symmetric_key(&key(
            Some(coset::Algorithm::PrivateUse(XCHACHA20_POLY1305)),
            32
        )),
        Err(Error::UnsupportedEncryption { .. })
    ));
    assert!(matches!(
        symmetric_key(&key(
            Some(coset::Algorithm::Assigned(coset::iana::Algorithm::A128GCM)),
            16
        )),
        Err(Error::UnsupportedEncryption { .. })
    ));
    assert!(matches!(
        symmetric_key(&key(
            Some(coset::Algorithm::PrivateUse(XAES_256_GCM)),
            16
        )),
        Err(Error::InvalidCose { .. })
    ));
    assert!(matches!(
        symmetric_key(b"not cbor"),
        Err(Error::InvalidCose { .. })
    ));
}

#[test]
fn values_round_trip_padded() {
    let key = Keys::generate(KeyKind::XAes256Gcm);
    for plaintext in ["", "hunter2", &"x".repeat(32), &"é".repeat(40)] {
        let cipherstring =
            CipherString::encrypt_symmetric(&key, plaintext.as_bytes())
                .unwrap();
        let encoded = cipherstring.to_string();
        assert!(encoded.starts_with("7."), "{encoded}");
        let parsed = CipherString::new(&encoded).unwrap();
        let message = message(&parsed);
        assert_eq!(message.content(), Some(Content::Utf8));
        assert_eq!(message.key_id(), key.key_id());
        // padded to the next 32 bytes, plus the tag
        let ciphertext = message.message.ciphertext.as_ref().unwrap();
        assert_eq!(
            ciphertext.len(),
            32 * (1 + plaintext.len() / 32) + 16,
            "{plaintext}"
        );
        assert_eq!(
            parsed.decrypt_symmetric(&key, None).unwrap(),
            plaintext.as_bytes()
        );
    }
}

#[test]
fn tampering_is_detected() {
    let key = Keys::generate(KeyKind::XAes256Gcm);
    let cipherstring =
        CipherString::encrypt_symmetric(&key, b"hunter2").unwrap();
    let message = message(&cipherstring);
    assert_eq!(&message.decrypt_value(&key).unwrap()[..], b"hunter2");

    let flipped = changed(message, |message| {
        message.ciphertext.as_mut().unwrap()[0] ^= 1;
    });
    assert!(matches!(flipped.decrypt(&key), Err(Error::InvalidMac)));

    let truncated = changed(message, |message| {
        message.ciphertext.as_mut().unwrap().pop();
    });
    assert!(matches!(truncated.decrypt(&key), Err(Error::InvalidMac)));

    // the protected header is authenticated
    let relabeled = changed(message, |message| {
        message.protected = coset::ProtectedHeader {
            original_data: None,
            header: Content::OctetStream
                .header()
                .key_id(key.key_id().to_vec())
                .build(),
        };
        message.protected.header.alg =
            Some(coset::Algorithm::PrivateUse(XAES_256_GCM));
    });
    assert!(matches!(relabeled.decrypt(&key), Err(Error::InvalidMac)));

    let other_nonce = changed(message, |message| {
        message.unprotected.iv[0] ^= 1;
    });
    assert!(matches!(other_nonce.decrypt(&key), Err(Error::InvalidMac)));
}

#[test]
fn unknown_critical_headers_are_refused() {
    use coset::RegisteredLabelWithPrivate::{Assigned, PrivateUse};

    let header = |crit| coset::Header {
        crit,
        ..Default::default()
    };
    check_critical(&header(vec![])).unwrap();
    check_critical(&header(vec![
        PrivateUse(SAFE_OBJECT_NAMESPACE),
        PrivateUse(SIGNING_NAMESPACE),
    ]))
    .unwrap();
    for crit in [
        PrivateUse(-90000),
        Assigned(coset::iana::HeaderParameter::Alg),
    ] {
        assert!(matches!(
            check_critical(&header(vec![crit])),
            Err(Error::UnsupportedEncryption { .. })
        ));
    }

    // checked before anything is decrypted
    let key = Keys::generate(KeyKind::XAes256Gcm);
    let cipherstring =
        CipherString::encrypt_symmetric(&key, b"hunter2").unwrap();
    let marked = changed(message(&cipherstring), |message| {
        message.protected.original_data = None;
        message.protected.header.crit.push(PrivateUse(-90000));
    });
    assert!(matches!(
        marked.decrypt(&key),
        Err(Error::UnsupportedEncryption { .. })
    ));
    let signed = coset::CoseSign1Builder::new()
        .protected(
            coset::HeaderBuilder::new()
                .algorithm(coset::iana::Algorithm::ML_DSA_44)
                .value(SIGNING_NAMESPACE, ciborium::Value::from(1))
                .add_critical_label(PrivateUse(-90000))
                .build(),
        )
        .payload(b"x".to_vec())
        .signature(vec![0; fips204::ml_dsa_44::SIG_LEN])
        .build()
        .to_vec()
        .unwrap();
    let public_key = signing_key_public_key(&signing_key([1; 32])).unwrap();
    assert!(matches!(
        verify_signed(&signed, &public_key, 1),
        Err(Error::UnsupportedEncryption { .. })
    ));
}

#[test]
fn the_wrong_key_is_refused() {
    let key = Keys::generate(KeyKind::XAes256Gcm);
    let cipherstring =
        CipherString::encrypt_symmetric(&key, b"hunter2").unwrap();
    let message = message(&cipherstring);

    let other = Keys::generate(KeyKind::XAes256Gcm);
    assert!(matches!(message.decrypt(&other), Err(Error::WrongKey)));

    // the same key id, another secret
    let impostor =
        Keys::new_cose(KeyKind::XAes256Gcm, *key.key_id(), &[3; 32]);
    assert!(matches!(message.decrypt(&impostor), Err(Error::InvalidMac)));

    // the same key id, another algorithm
    let other_kind =
        Keys::new_cose(KeyKind::Aes256Gcm, *key.key_id(), &[3; 32]);
    assert!(matches!(
        message.decrypt(&other_kind),
        Err(Error::WrongKeyType)
    ));
    assert!(matches!(
        message.decrypt(&legacy_key(1)),
        Err(Error::WrongKeyType)
    ));
}

#[test]
fn aes_gcm_content_keys_seal_and_open() {
    let key = Keys::generate(KeyKind::Aes256Gcm);
    let sealed =
        Encrypt0::seal(&key, Content::Cbor, &[(-80001, 1)], b"\xa0").unwrap();
    let parsed = Encrypt0::parse(&sealed.to_bytes()).unwrap();
    assert_eq!(parsed.message.unprotected.iv.len(), 12);
    assert_eq!(parsed.content(), Some(Content::Cbor));
    assert_eq!(parsed.protected_int(-80001).unwrap().unwrap(), 1);
    assert_eq!(&parsed.decrypt(&key).unwrap()[..], b"\xa0");
    // a 64-byte key seals nothing
    assert!(matches!(
        Encrypt0::seal(&legacy_key(1), Content::Cbor, &[], b"x"),
        Err(Error::WrongKeyType)
    ));
}

#[test]
fn namespaces_are_checked() {
    let key = Keys::generate(KeyKind::Aes256Gcm);
    let seal = |namespaces: &[(i64, i64)]| {
        Encrypt0::seal(&key, Content::PaddedCbor, namespaces, b"x").unwrap()
    };
    check_namespaces(&seal(&[]), 2, 1).unwrap();
    check_namespaces(&seal(&[(SAFE_OBJECT_NAMESPACE, 2)]), 2, 1).unwrap();
    check_namespaces(
        &seal(&[(SAFE_OBJECT_NAMESPACE, 2), (SAFE_CONTENT_NAMESPACE, 1)]),
        2,
        1,
    )
    .unwrap();
    assert!(
        check_namespaces(&seal(&[(SAFE_OBJECT_NAMESPACE, 3)]), 2, 1).is_err()
    );
    assert!(
        check_namespaces(&seal(&[(SAFE_CONTENT_NAMESPACE, 2)]), 2, 1)
            .is_err()
    );
}

// Bitwarden's AES-256-CBC-HMAC-SHA256 AEAD, which its clients decrypt
// until early 2027, built here from its description.
#[test]
fn cbc_hmac_messages_decrypt() {
    let key = legacy_key(5);
    let protected = coset::HeaderBuilder::new()
        .algorithm(coset::iana::Algorithm::Direct)
        .key_id(key.key_id().to_vec())
        .content_type(CONTENT_TYPE_PADDED_UTF8.to_string())
        .build();
    let mut protected = coset::ProtectedHeader {
        original_data: None,
        header: protected,
    };
    protected.header.alg =
        Some(coset::Algorithm::PrivateUse(AES_256_CBC_HMAC_SHA256_AEAD));
    let protected_bytes = protected.header.clone().to_vec().unwrap();
    protected.original_data = Some(protected_bytes);
    let aad = coset::enc_structure_data(
        coset::EncryptionContext::CoseEncrypt0,
        protected.clone(),
        &[],
    );
    let iv = [4_u8; 16];
    let mut plaintext = b"hunter2".to_vec();
    pad(&mut plaintext, 32).unwrap();
    let mut ciphertext =
        cbc::Encryptor::<aes::Aes256>::new_from_slices(key.enc_key(), &iv)
            .unwrap()
            .encrypt_padded_vec_mut::<block_padding::Pkcs7>(&plaintext);
    let mac = {
        use hmac::Mac as _;
        let mut mac =
            <hmac::Hmac<sha2::Sha256> as hmac::Mac>::new_from_slice(
                key.mac_key().unwrap(),
            )
            .unwrap();
        mac.update(b"bitwarden.aes256-cbc-hmac-sha256-aead.v1");
        mac.update(&iv);
        mac.update(&u64::try_from(ciphertext.len()).unwrap().to_be_bytes());
        mac.update(&ciphertext);
        mac.update(&u64::try_from(aad.len()).unwrap().to_be_bytes());
        mac.update(&aad);
        mac.finalize().into_bytes()
    };
    ciphertext.extend_from_slice(&mac);
    let message = coset::CoseEncrypt0 {
        protected,
        unprotected: coset::HeaderBuilder::new().iv(iv.to_vec()).build(),
        ciphertext: Some(ciphertext),
    };
    let bytes = message.clone().to_vec().unwrap();
    let parsed = Encrypt0::parse(&bytes).unwrap();
    assert_eq!(&parsed.decrypt_value(&key).unwrap()[..], b"hunter2");
    let cipherstring =
        CipherString::new(&format!("7.{}", crate::base64::encode(&bytes)))
            .unwrap();
    assert_eq!(
        cipherstring.decrypt_symmetric(&key, None).unwrap(),
        b"hunter2"
    );

    let mut flipped = message;
    flipped.ciphertext.as_mut().unwrap()[3] ^= 1;
    let flipped = Encrypt0::parse(&flipped.to_vec().unwrap()).unwrap();
    assert!(matches!(flipped.decrypt(&key), Err(Error::InvalidMac)));
    assert!(matches!(
        parsed.decrypt(&legacy_key(6)),
        Err(Error::WrongKey)
    ));
}

#[test]
fn xchacha_messages_are_unsupported() {
    let mut protected =
        coset::HeaderBuilder::new().key_id(vec![1; 16]).build();
    protected.alg = Some(coset::Algorithm::PrivateUse(XCHACHA20_POLY1305));
    let message = coset::CoseEncrypt0 {
        protected: coset::ProtectedHeader {
            original_data: None,
            header: protected,
        },
        unprotected: coset::HeaderBuilder::new().iv(vec![0; 24]).build(),
        ciphertext: Some(vec![0; 32]),
    };
    let parsed = Encrypt0::parse(&message.to_vec().unwrap()).unwrap();
    assert!(matches!(
        parsed.decrypt(&Keys::generate(KeyKind::XAes256Gcm)),
        Err(Error::UnsupportedEncryption { .. })
    ));
}

#[test]
fn broken_messages_are_refused() {
    for bytes in [
        &b""[..],
        b"\x84",
        b"not cbor",
        &[0x84, 0x40, 0xa0, 0xf6, 0x40],
    ] {
        assert!(
            matches!(Encrypt0::parse(bytes), Err(Error::InvalidCose { .. })),
            "{bytes:?}"
        );
    }
}

// A COSE signing key of an account, as its wrapped signing key holds it.
fn signing_key(seed: [u8; 32]) -> Vec<u8> {
    let mut key = coset::CoseKey {
        kty: coset::KeyType::Assigned(coset::iana::KeyType::AKP),
        alg: Some(coset::Algorithm::Assigned(
            coset::iana::Algorithm::ML_DSA_44,
        )),
        ..Default::default()
    };
    key.params.push((
        coset::Label::Int(coset::iana::AkpKeyParameter::Priv.to_i64()),
        ciborium::Value::Bytes(seed.to_vec()),
    ));
    key.to_vec().unwrap()
}

fn sign(seed: [u8; 32], namespace: i64, payload: &[u8]) -> Vec<u8> {
    use fips204::traits::{KeyGen as _, Signer as _};

    let (_, private_key) = fips204::ml_dsa_44::KG::keygen_from_seed(&seed);
    let mut protected = coset::HeaderBuilder::new()
        .value(SIGNING_NAMESPACE, ciborium::Value::from(namespace))
        .build();
    protected.alg = Some(coset::Algorithm::Assigned(
        coset::iana::Algorithm::ML_DSA_44,
    ));
    coset::CoseSign1Builder::new()
        .protected(protected)
        .payload(payload.to_vec())
        .create_signature(&[], |tbs| {
            private_key
                .try_sign_with_seed(&[9; 32], tbs, &[])
                .unwrap()
                .to_vec()
        })
        .build()
        .to_vec()
        .unwrap()
}

#[test]
fn signatures_are_verified() {
    use fips204::traits::KeyGen as _;

    let seed = [1; 32];
    let public_key = signing_key_public_key(&signing_key(seed)).unwrap();
    let (expected, _) = fips204::ml_dsa_44::KG::keygen_from_seed(&seed);
    {
        use fips204::traits::SerDes as _;
        assert_eq!(public_key.clone().into_bytes(), expected.into_bytes());
    }

    let signed = sign(seed, SIGNING_NAMESPACE_SECURITY_STATE, b"payload");
    assert_eq!(
        verify_signed(&signed, &public_key, SIGNING_NAMESPACE_SECURITY_STATE)
            .unwrap(),
        b"payload"
    );
    // signed for another purpose
    assert!(matches!(
        verify_signed(&signed, &public_key, SIGNING_NAMESPACE_PUBLIC_KEY),
        Err(Error::InvalidSignature { .. })
    ));
    // by another key
    let other = signing_key_public_key(&signing_key([2; 32])).unwrap();
    assert!(matches!(
        verify_signed(&signed, &other, SIGNING_NAMESPACE_SECURITY_STATE),
        Err(Error::InvalidSignature { .. })
    ));
    // with another payload
    let mut changed = coset::CoseSign1::from_slice(&signed).unwrap();
    changed.payload = Some(b"payloae".to_vec());
    assert!(matches!(
        verify_signed(
            &changed.to_vec().unwrap(),
            &public_key,
            SIGNING_NAMESPACE_SECURITY_STATE
        ),
        Err(Error::InvalidSignature { .. })
    ));
    // with a damaged signature
    let mut changed = coset::CoseSign1::from_slice(&signed).unwrap();
    changed.signature[100] ^= 1;
    assert!(matches!(
        verify_signed(
            &changed.clone().to_vec().unwrap(),
            &public_key,
            SIGNING_NAMESPACE_SECURITY_STATE
        ),
        Err(Error::InvalidSignature { .. })
    ));
    changed.signature.pop();
    assert!(matches!(
        verify_signed(
            &changed.to_vec().unwrap(),
            &public_key,
            SIGNING_NAMESPACE_SECURITY_STATE
        ),
        Err(Error::InvalidSignature { .. })
    ));
}

#[test]
fn signing_keys_of_other_algorithms_are_unsupported() {
    let mut key = coset::CoseKey::from_slice(&signing_key([1; 32])).unwrap();
    key.alg = Some(coset::Algorithm::Assigned(coset::iana::Algorithm::EdDSA));
    assert!(matches!(
        signing_key_public_key(&key.to_vec().unwrap()),
        Err(Error::UnsupportedEncryption { .. })
    ));
}
