use super::*;

use crate::db::{Entry, EntryData, Field, HistoryEntry, Uri};
use crate::locked::{KeyKind, Keys};

fn entry(data: EntryData) -> Entry {
    Entry {
        id: "e".to_string(),
        org_id: None,
        collection_ids: vec![],
        folder: None,
        folder_id: Some("f".to_string()),
        name: "name".to_string(),
        data,
        fields: vec![],
        notes: None,
        history: vec![],
        key: None,
        master_password_reprompt: crate::api::CipherRepromptType::None,
        revision_date: Some("2026-01-01T00:00:00Z".to_string()),
        favorite: true,
        archived: false,
        read_only: false,
        blob: None,
        attachments: None,
    }
}

fn login() -> Entry {
    Entry {
        fields: vec![
            Field {
                ty: Some(crate::api::FieldType::Hidden),
                name: Some("pin".to_string()),
                value: Some("1234".to_string()),
                linked_id: None,
            },
            Field {
                ty: Some(crate::api::FieldType::Linked),
                name: Some("user".to_string()),
                value: None,
                linked_id: Some(crate::api::LinkedIdType::LoginUsername),
            },
        ],
        notes: Some("notes".to_string()),
        history: vec![HistoryEntry {
            last_used_date: "2025-01-01T00:00:00Z".to_string(),
            password: "old".to_string(),
        }],
        ..entry(EntryData::Login {
            username: Some("user".to_string()),
            password: Some("hunter2".to_string()),
            totp: Some("otpauth://totp/x?secret=AAAA".to_string()),
            uris: vec![
                Uri {
                    uri: "https://example.com".to_string(),
                    match_type: Some(crate::api::UriMatchType::Host),
                    uri_checksum: None,
                },
                Uri {
                    uri: "https://example.org".to_string(),
                    match_type: None,
                    uri_checksum: None,
                },
            ],
        })
    }
}

fn every_type() -> Vec<Entry> {
    vec![
        login(),
        entry(EntryData::Card {
            cardholder_name: Some("A B".to_string()),
            number: Some("4111111111111111".to_string()),
            brand: Some("Visa".to_string()),
            exp_month: Some("1".to_string()),
            exp_year: Some("2030".to_string()),
            code: None,
        }),
        entry(EntryData::Identity {
            title: Some("Mx".to_string()),
            first_name: Some("A".to_string()),
            middle_name: None,
            last_name: Some("B".to_string()),
            address1: None,
            address2: None,
            address3: None,
            city: Some("Paris".to_string()),
            state: None,
            postal_code: None,
            country: Some("FR".to_string()),
            phone: None,
            email: Some("a@example.com".to_string()),
            ssn: None,
            license_number: None,
            passport_number: Some("P1".to_string()),
            username: None,
        }),
        Entry {
            notes: Some("a note".to_string()),
            ..entry(EntryData::SecureNote)
        },
        entry(EntryData::SshKey {
            private_key: Some(
                "-----BEGIN OPENSSH PRIVATE KEY-----".to_string(),
            ),
            public_key: Some("ssh-ed25519 AAAA".to_string()),
            fingerprint: Some("SHA256:x".to_string()),
        }),
    ]
}

fn content_map(content: &Content) -> &Map {
    content.content().unwrap()
}

fn type_data(content: &Content) -> &Map {
    get(content_map(content), "typeData")
        .and_then(Value::as_map)
        .unwrap()
}

#[test]
fn entries_round_trip_through_a_sealed_item() {
    let account = Keys::generate(KeyKind::XAes256Gcm);
    let item = Keys::generate(KeyKind::AesCbcHmac);
    for entry in every_type() {
        for key in [&account, &item] {
            let data = Sealed::seal(&Content::new(&entry), key).unwrap();
            assert!(is_blob(&data));
            let sealed = Sealed::parse(&data).unwrap();
            let opened = sealed.open(key).unwrap();
            let skeleton = Entry {
                name: String::new(),
                fields: vec![],
                notes: None,
                history: vec![],
                ..entry.clone()
            };
            assert_eq!(opened.to_entry(&skeleton).unwrap(), entry);
        }
    }
}

// The shape Bitwarden's clients read, from the format's description: what
// rbw-ng writes must decode as it, with nothing left over.
mod shape {
    #![allow(dead_code)]

    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Document {
        pub version: String,
        pub content: Content,
    }

    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    pub struct Content {
        pub name: String,
        pub notes: Option<String>,
        pub type_data: TypeData,
        #[serde(default)]
        pub fields: Vec<Field>,
        #[serde(default)]
        pub password_history: Vec<History>,
    }

    #[derive(serde::Deserialize)]
    #[serde(tag = "type", rename_all = "camelCase")]
    pub enum TypeData {
        Login(Login),
        Card(Card),
        Identity(Identity),
        SecureNote(SecureNote),
        SshKey(SshKey),
    }

    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    pub struct Login {
        pub username: Option<String>,
        pub password: Option<String>,
        pub password_revision_date: Option<String>,
        #[serde(default)]
        pub uris: Vec<LoginUri>,
        pub totp: Option<String>,
        pub autofill_on_page_load: Option<bool>,
        #[serde(default)]
        pub http_authentication_enabled: bool,
        #[serde(default)]
        pub fido2_credentials: Vec<Fido2Credential>,
    }

    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct LoginUri {
        pub uri: Option<String>,
        pub r#match: Option<u8>,
    }

    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    pub struct Fido2Credential {
        pub credential_id: String,
        pub key_type: String,
        pub key_algorithm: String,
        pub key_curve: String,
        pub key_value: String,
        pub rp_id: String,
        pub user_handle: Option<String>,
        pub user_name: Option<String>,
        pub counter: u64,
        pub rp_name: Option<String>,
        pub user_display_name: Option<String>,
        pub discoverable: bool,
        pub creation_date: String,
    }

    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    pub struct Card {
        pub cardholder_name: Option<String>,
        pub exp_month: Option<String>,
        pub exp_year: Option<String>,
        pub code: Option<String>,
        pub brand: Option<String>,
        pub number: Option<String>,
    }

    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    pub struct Identity {
        pub title: Option<String>,
        pub first_name: Option<String>,
        pub middle_name: Option<String>,
        pub last_name: Option<String>,
        pub address1: Option<String>,
        pub address2: Option<String>,
        pub address3: Option<String>,
        pub city: Option<String>,
        pub state: Option<String>,
        pub postal_code: Option<String>,
        pub country: Option<String>,
        pub company: Option<String>,
        pub email: Option<String>,
        pub phone: Option<String>,
        pub ssn: Option<String>,
        pub username: Option<String>,
        pub passport_number: Option<String>,
        pub license_number: Option<String>,
    }

    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct SecureNote {
        #[serde(rename = "secureNoteType")]
        pub ty: u8,
    }

    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    pub struct SshKey {
        pub private_key: String,
        pub public_key: String,
        pub fingerprint: String,
    }

    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    pub struct Field {
        pub name: Option<String>,
        pub value: Option<String>,
        pub r#type: u16,
        pub linked_id: Option<u16>,
    }

    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    pub struct History {
        pub password: String,
        pub last_used_date: String,
    }
}

fn shape(content: &Content) -> shape::Document {
    content.0.deserialized().unwrap()
}

#[test]
fn new_items_have_the_shape_of_bitwarden_items() {
    for entry in every_type() {
        let document = shape(&Content::new(&entry));
        assert_eq!(document.version, "1");
        assert_eq!(document.content.name, "name");
    }
    let document = shape(&Content::new(&login()));
    let shape::TypeData::Login(login) = document.content.type_data else {
        panic!("not a login");
    };
    assert_eq!(login.uris.len(), 2);
    assert_eq!(login.uris[0].r#match, Some(1));
    assert_eq!(login.uris[1].r#match, None);
    assert!(!login.http_authentication_enabled);
    assert_eq!(document.content.fields.len(), 2);
    assert_eq!(document.content.fields[1].r#type, 3);
    assert_eq!(document.content.fields[1].linked_id, Some(100));
    assert_eq!(document.content.password_history.len(), 1);

    // empty lists are left out
    let bare = Content::new(&entry(EntryData::Login {
        username: None,
        password: None,
        totp: None,
        uris: vec![],
    }));
    for key in ["fields", "passwordHistory"] {
        assert!(get(content_map(&bare), key).is_none(), "{key}");
    }
    assert!(get(type_data(&bare), "uris").is_none());
}

// What the agent opens of a sealed item is wiped once used.
#[test]
fn plain_entries_are_wiped() {
    for entry in every_type() {
        let mut wiped = entry.clone();
        wiped.wipe_values();
        wiped
            .map_values(|path, value| {
                assert!(value.is_empty(), "{}: {path}", entry.id);
                Ok::<_, std::convert::Infallible>(String::new())
            })
            .unwrap();
        let mut values = 0;
        entry
            .map_values(|_, _| {
                values += 1;
                Ok::<_, std::convert::Infallible>(String::new())
            })
            .unwrap();
        assert!(values > 1, "{}", entry.id);
    }
}

#[test]
fn an_update_keeps_what_rbw_does_not_model() {
    let mut content = Content::new(&login());
    let extra = |key: &str| (Value::Text(key.to_string()), Value::Bool(true));
    content.content_mut().unwrap().push(extra("futureKey"));
    {
        let Some(Value::Map(type_data)) =
            get_mut(content.content_mut().unwrap(), "typeData")
        else {
            panic!();
        };
        set(type_data, "autofillOnPageLoad", Value::Bool(true));
        set(
            type_data,
            "fido2Credentials",
            Value::Array(vec![Value::Null]),
        );
        set(
            type_data,
            "passwordRevisionDate",
            Value::Text("2020-01-01T00:00:00Z".to_string()),
        );
        let Some(Value::Array(uris)) = get_mut(type_data, "uris") else {
            panic!();
        };
        let Value::Map(uri) = &mut uris[0] else {
            panic!()
        };
        uri.push(extra("futureUriKey"));
        // a URI without an address, which rbw doesn't show
        uris.push(Value::Map(vec![
            (Value::Text("uri".to_string()), Value::Null),
            extra("futureUriKey"),
        ]));
    }
    for list in ["fields", "passwordHistory"] {
        let Some(Value::Array(items)) =
            get_mut(content.content_mut().unwrap(), list)
        else {
            panic!("{list}");
        };
        let Value::Map(item) = &mut items[0] else {
            panic!()
        };
        item.push(extra("futureItemKey"));
    }

    // the same password: its date stays
    let mut edited = login();
    edited.name = "renamed".to_string();
    content
        .update(&edited, Some("2026-12-17T00:00:00Z"))
        .unwrap();
    let data = type_data(&content);
    assert_eq!(
        text(data, "passwordRevisionDate").unwrap().as_deref(),
        Some("2020-01-01T00:00:00Z")
    );
    assert_eq!(get(data, "autofillOnPageLoad"), Some(&Value::Bool(true)));
    assert!(get(data, "fido2Credentials").is_some());
    assert_eq!(
        get(content_map(&content), "futureKey"),
        Some(&Value::Bool(true))
    );
    let uris = get(data, "uris").and_then(Value::as_array).unwrap();
    assert!(get(uris[0].as_map().unwrap(), "futureUriKey").is_some());
    assert_eq!(uris.len(), 3);
    assert!(get(uris[2].as_map().unwrap(), "futureUriKey").is_some());
    for list in ["fields", "passwordHistory"] {
        let items = get(content_map(&content), list)
            .and_then(Value::as_array)
            .unwrap();
        assert!(get(items[0].as_map().unwrap(), "futureItemKey").is_some());
    }
    assert_eq!(
        text(content_map(&content), "name").unwrap().as_deref(),
        Some("renamed")
    );

    // another password, and the first URI changed
    let EntryData::Login { password, uris, .. } = &mut edited.data else {
        panic!();
    };
    *password = Some("hunter3".to_string());
    uris[0].uri = "https://example.net".to_string();
    content
        .update(&edited, Some("2026-12-17T00:00:00Z"))
        .unwrap();
    let data = type_data(&content);
    assert_eq!(
        text(data, "passwordRevisionDate").unwrap().as_deref(),
        Some("2026-12-17T00:00:00Z")
    );
    let uris = get(data, "uris").and_then(Value::as_array).unwrap();
    assert!(get(uris[0].as_map().unwrap(), "futureUriKey").is_none());
    assert_eq!(
        text(uris[0].as_map().unwrap(), "uri").unwrap().as_deref(),
        Some("https://example.net")
    );

    // what it shows is what was set
    let shown = content.to_entry(&edited).unwrap();
    assert_eq!(shown, edited);

    // a field taken out, and the other one moved up: what it kept goes
    // with it
    edited.fields.remove(0);
    content.update(&edited, None).unwrap();
    let fields = get(content_map(&content), "fields")
        .and_then(Value::as_array)
        .unwrap();
    assert_eq!(fields.len(), 1);
    assert!(get(fields[0].as_map().unwrap(), "futureItemKey").is_none());
    assert_eq!(content.to_entry(&edited).unwrap(), edited);

    // no fields and no history: left out
    edited.fields.clear();
    edited.history.clear();
    content.update(&edited, None).unwrap();
    assert!(get(content_map(&content), "fields").is_none());
    assert!(get(content_map(&content), "passwordHistory").is_none());
}

#[test]
fn legacy_items_carry_what_rbw_does_not_model() {
    // a stand-in for decryption: the value with a mark
    let mut decrypt = |value: &str| Ok(format!("plain {value}"));
    let base = login();
    let mut content = Content::new(&base);
    let server = serde_json::json!({
        "data": null,
        "Login": {
            "Username": "2.x",
            "password": "2.x",
            "passwordRevisionDate": "2024-05-01T00:00:00.000Z",
            "autofillOnPageLoad": false,
            "uris": [{"uri": "2.x", "match": 1, "uriChecksum": "2.x"}],
            "fido2Credentials": [{
                "credentialId": "c",
                "keyType": "t",
                "keyAlgorithm": "a",
                "keyCurve": "k",
                "keyValue": "v",
                "rpId": "r",
                "userHandle": null,
                "userName": "u",
                "counter": "c42",
                "rpName": null,
                "userDisplayName": null,
                "discoverable": "d",
                "creationDate": "2024-05-01T00:00:00Z"
            }]
        },
        "card": null
    });
    // "c42" and "d" decrypt to text that isn't a number or "true"
    assert!(content.adopt_legacy(&server, &mut decrypt).unwrap());
    let data = type_data(&content);
    assert_eq!(
        text(data, "passwordRevisionDate").unwrap().as_deref(),
        Some("2024-05-01T00:00:00.000Z")
    );
    assert_eq!(get(data, "autofillOnPageLoad"), Some(&Value::Bool(false)));
    let shape::TypeData::Login(login) = shape(&content).content.type_data
    else {
        panic!();
    };
    assert_eq!(login.fido2_credentials.len(), 1);
    let credential = &login.fido2_credentials[0];
    assert_eq!(credential.credential_id, "plain c");
    assert_eq!(credential.user_name.as_deref(), Some("plain u"));
    assert_eq!(credential.user_handle, None);
    assert_eq!(credential.counter, 0);
    assert!(!credential.discoverable);

    let mut decrypt = |value: &str| {
        Ok(match value {
            "n" => "42".to_string(),
            "t" => "true".to_string(),
            value => value.to_string(),
        })
    };
    let mut server = server;
    server["Login"]["fido2Credentials"][0]["counter"] = "n".into();
    server["Login"]["fido2Credentials"][0]["discoverable"] = "t".into();
    let mut content = Content::new(&base);
    assert!(content.adopt_legacy(&server, &mut decrypt).unwrap());
    let shape::TypeData::Login(login) = shape(&content).content.type_data
    else {
        panic!();
    };
    assert_eq!(login.fido2_credentials[0].counter, 42);
    assert!(login.fido2_credentials[0].discoverable);

    // something newer than rbw-ng: the item is left as it was
    for (path, value) in [
        ("/Login/newSetting", serde_json::json!(true)),
        (
            "/Login/fido2Credentials/0/newValue",
            serde_json::json!("2.x"),
        ),
        ("/Login/fido2Credentials/0/rpId", serde_json::Value::Null),
        ("/Login/fido2Credentials/0/counter", serde_json::json!(1)),
    ] {
        let mut changed = server.clone();
        let (parent, key) = path.rsplit_once('/').unwrap();
        changed.pointer_mut(parent).unwrap()[key] = value;
        let mut content = Content::new(&base);
        assert!(
            !content.adopt_legacy(&changed, &mut decrypt).unwrap(),
            "{path}"
        );
    }

    // an identity's company, a note's type
    let identity = &every_type()[2];
    let mut content = Content::new(identity);
    assert!(content
        .adopt_legacy(
            &serde_json::json!({"identity": {"company": "2.x", "title": "2.x"}}),
            &mut |value| Ok(format!("plain {value}")),
        )
        .unwrap());
    assert_eq!(
        text(type_data(&content), "company").unwrap().as_deref(),
        Some("plain 2.x")
    );
    shape(&content);
    let mut content = Content::new(&every_type()[3]);
    assert!(content
        .adopt_legacy(
            &serde_json::json!({"secureNote": {"type": 0}}),
            &mut decrypt,
        )
        .unwrap());
    shape(&content);
}

#[test]
fn tampering_and_wrong_keys_are_refused() {
    let key = Keys::generate(KeyKind::AesCbcHmac);
    let data = Sealed::seal(&Content::new(&login()), &key).unwrap();
    let json: serde_json::Value = serde_json::from_str(&data).unwrap();

    // another key
    let sealed = Sealed::parse(&data).unwrap();
    assert!(sealed.open(&Keys::generate(KeyKind::AesCbcHmac)).is_err());
    assert!(sealed.open(&Keys::generate(KeyKind::XAes256Gcm)).is_err());

    // a changed envelope
    let mut envelope =
        crate::base64::decode(json["envelope"].as_str().unwrap()).unwrap();
    let last = envelope.len() - 1;
    envelope[last] ^= 1;
    let mut changed = json.clone();
    changed["envelope"] = crate::base64::encode(&envelope).into();
    let sealed = Sealed::parse(&changed.to_string()).unwrap();
    assert!(matches!(sealed.open(&key), Err(Error::InvalidMac)));

    // the envelope of another item
    let other = Sealed::seal(&Content::new(&login()), &key).unwrap();
    let other: serde_json::Value = serde_json::from_str(&other).unwrap();
    let mut changed = json.clone();
    changed["envelope"] = other["envelope"].clone();
    let sealed = Sealed::parse(&changed.to_string()).unwrap();
    assert!(matches!(sealed.open(&key), Err(Error::WrongKey)));

    // a newer format
    let mut changed = json;
    changed["format_version"] = 2.into();
    assert!(matches!(
        Sealed::parse(&changed.to_string()),
        Err(Error::UnsupportedEncryption { .. })
    ));
    assert!(Sealed::parse("{}").is_err());
    assert!(Sealed::parse("2.abc").is_err());
}

// An envelope sealed by hand, with the namespaces and content given.
fn sealed_with(
    key: &Keys,
    namespaces: &[(i64, i64)],
    content: crate::cose::Content,
    document: &Value,
) -> String {
    let mut cbor = vec![];
    ciborium::into_writer(document, &mut cbor).unwrap();
    crate::cose::pad(&mut cbor, PAD_LEN).unwrap();
    let cek = Keys::generate(KeyKind::Aes256Gcm);
    let envelope =
        crate::cose::Encrypt0::seal(&cek, content, namespaces, &cbor)
            .unwrap();
    serde_json::json!({
        "format_version": 1,
        "wrapped_cek": crate::cipherstring::CipherString::encrypt_key(key, &cek)
            .unwrap()
            .to_string(),
        "envelope": crate::base64::encode(envelope.to_bytes()),
    })
    .to_string()
}

#[test]
fn envelopes_of_other_kinds_are_refused() {
    let key = Keys::generate(KeyKind::XAes256Gcm);
    let document = Content::new(&login()).0.clone();
    let ours = [
        (crate::cose::SAFE_OBJECT_NAMESPACE, 2),
        (crate::cose::SAFE_CONTENT_NAMESPACE, 1),
    ];
    let open = |data: &str| Sealed::parse(data).unwrap().open(&key);

    // namespaces may be missing
    open(&sealed_with(
        &key,
        &[],
        crate::cose::Content::PaddedCbor,
        &document,
    ))
    .unwrap();
    open(&sealed_with(
        &key,
        &ours,
        crate::cose::Content::PaddedCbor,
        &document,
    ))
    .unwrap();
    for namespaces in [
        [(crate::cose::SAFE_OBJECT_NAMESPACE, 1), ours[1]],
        [ours[0], (crate::cose::SAFE_CONTENT_NAMESPACE, 2)],
    ] {
        assert!(open(&sealed_with(
            &key,
            &namespaces,
            crate::cose::Content::PaddedCbor,
            &document
        ))
        .is_err());
    }
    assert!(open(&sealed_with(
        &key,
        &ours,
        crate::cose::Content::Cbor,
        &document
    ))
    .is_err());

    // another content version
    let mut newer = document.clone();
    if let Value::Map(map) = &mut newer {
        set(map, "version", Value::Text("2".to_string()));
    }
    assert!(matches!(
        open(&sealed_with(
            &key,
            &ours,
            crate::cose::Content::PaddedCbor,
            &newer
        )),
        Err(Error::UnsupportedEncryption { .. })
    ));

    // a content key that is an account key
    let account_cek = {
        let mut cbor = vec![];
        ciborium::into_writer(&document, &mut cbor).unwrap();
        crate::cose::pad(&mut cbor, PAD_LEN).unwrap();
        let cek = Keys::generate(KeyKind::XAes256Gcm);
        let envelope = crate::cose::Encrypt0::seal(
            &cek,
            crate::cose::Content::PaddedCbor,
            &ours,
            &cbor,
        )
        .unwrap();
        let wrapped_cek =
            crate::cipherstring::CipherString::encrypt_key(&key, &cek)
                .unwrap()
                .to_string();
        serde_json::json!({
            "format_version": 1,
            "wrapped_cek": wrapped_cek,
            "envelope": crate::base64::encode(envelope.to_bytes()),
        })
        .to_string()
    };
    assert!(open(&account_cek).is_ok());
    let legacy_cek = {
        let cek = Keys::generate(KeyKind::AesCbcHmac);
        let mut json: serde_json::Value = serde_json::from_str(&sealed_with(
            &key,
            &ours,
            crate::cose::Content::PaddedCbor,
            &document,
        ))
        .unwrap();
        json["wrapped_cek"] =
            crate::cipherstring::CipherString::encrypt_key(&key, &cek)
                .unwrap()
                .to_string()
                .into();
        json.to_string()
    };
    assert!(matches!(open(&legacy_cek), Err(Error::InvalidBlob { .. })));
}

#[test]
fn items_of_types_rbw_does_not_show_are_unsupported() {
    let mut document = Content::new(&login());
    {
        let content = document.content_mut().unwrap();
        set(
            content,
            "typeData",
            Value::Map(vec![(
                Value::Text("type".to_string()),
                Value::Text("passport".to_string()),
            )]),
        );
    }
    assert_eq!(document.type_tag().unwrap(), "passport");
    assert!(matches!(
        document.to_entry(&login()),
        Err(Error::UnsupportedEncryption { .. })
    ));
}

#[test]
fn only_blobs_are_blobs() {
    assert!(is_blob(r#"{"format_version":1}"#));
    assert!(!is_blob(r#"{"name":"x"}"#));
    assert!(!is_blob("2.abc|def|ghi"));
    assert!(!is_blob(""));
}
