// The sync data of a V2 account that tools/v2-fixtures wrote with an
// implementation of the format apart from rbw-ng's own, read as rbw-ng reads
// a sync: unlocked with the master password, its keys verified, and each
// entry opened or decrypted.

use base64::Engine as _;

use crate::cipherstring::CipherString;

fn fixture() -> serde_json::Value {
    serde_json::from_str(include_str!("../testdata/v2-account.json")).unwrap()
}

// What an entry reads as, in the form of the fixture's `expected`.
fn summary(entry: &crate::db::Entry) -> serde_json::Value {
    use crate::db::EntryData;

    let mut summary = match &entry.data {
        EntryData::Login {
            username,
            password,
            totp,
            uris,
        } => serde_json::json!({
            "type": "login",
            "username": username,
            "password": password,
            "totp": totp,
            "uris": uris.iter().map(|uri| uri.uri.clone()).collect::<Vec<_>>(),
        }),
        EntryData::Card {
            cardholder_name,
            number,
            code,
            ..
        } => serde_json::json!({
            "type": "card",
            "cardholder_name": cardholder_name,
            "number": number,
            "code": code,
        }),
        EntryData::SecureNote => serde_json::json!({"type": "note"}),
        EntryData::SshKey {
            public_key,
            fingerprint,
            ..
        } => serde_json::json!({
            "type": "ssh_key",
            "public_key": public_key,
            "fingerprint": fingerprint,
        }),
        EntryData::Identity { .. } => serde_json::json!({"type": "identity"}),
    };
    let fields: Vec<_> = entry
        .fields
        .iter()
        .map(|field| serde_json::json!([field.name, field.value]))
        .collect();
    let history: Vec<_> = entry
        .history
        .iter()
        .map(|old| old.password.clone())
        .collect();
    let object = summary.as_object_mut().unwrap();
    object.insert("name".to_string(), entry.name.clone().into());
    object.insert("notes".to_string(), entry.notes.clone().into());
    object.insert("fields".to_string(), fields.into());
    object.insert("history".to_string(), history.into());
    object.insert(
        "reprompt".to_string(),
        u8::from(entry.master_password_reprompt()).into(),
    );
    object.insert("org".to_string(), entry.org_id.clone().into());
    summary
}

#[test]
fn a_v2_account_reads_as_its_clients_wrote_it() {
    let fixture = fixture();
    let sync: super::SyncRes =
        serde_json::from_value(fixture["sync"].clone()).unwrap();
    let account_keys = sync.profile.account_keys();
    assert!(account_keys.is_some());

    let mut password = crate::locked::Vec::new();
    password.extend(fixture["password"].as_str().unwrap().bytes());
    let org_keys: std::collections::HashMap<_, _> = sync
        .profile
        .organizations
        .iter()
        .map(|org| (org.id.clone(), org.key.clone()))
        .collect();
    let unlocked = crate::actions::unlock(
        fixture["email"].as_str().unwrap(),
        &crate::locked::Password::new(password),
        crate::api::KdfType::Pbkdf2,
        u32::try_from(fixture["iterations"].as_u64().unwrap()).unwrap(),
        None,
        None,
        &sync.profile.key,
        &sync.profile.private_key,
        &org_keys,
        account_keys.as_ref(),
        None,
    )
    .unwrap();
    assert_eq!(unlocked.keys.kind(), crate::locked::KeyKind::XAes256Gcm);
    assert_eq!(unlocked.security_version, 2);
    let private_key = CipherString::new(&sync.profile.private_key)
        .unwrap()
        .decrypt_locked_symmetric(&unlocked.keys, crate::cose::Content::Pkcs8)
        .unwrap();
    assert_eq!(
        private_key.data(),
        base64::engine::general_purpose::STANDARD
            .decode(fixture["private_key"].as_str().unwrap())
            .unwrap()
    );

    let decrypt = |value: &str,
                   key: &crate::locked::Keys,
                   item_key: Option<&crate::locked::Keys>| {
        String::from_utf8(
            CipherString::new(value)
                .unwrap()
                .decrypt_symmetric(key, item_key)
                .unwrap(),
        )
        .unwrap()
    };
    let folders: std::collections::HashMap<_, _> = sync
        .folders
        .iter()
        .map(|folder| (folder.id.as_str(), folder.name.as_str()))
        .collect();
    let entries: Vec<_> = sync
        .ciphers
        .iter()
        .filter_map(|cipher| cipher.to_entry(&folders))
        .collect();
    let expected = fixture["expected"].as_object().unwrap();
    // the passport is left out
    assert_eq!(entries.len(), expected.len());
    for entry in &entries {
        let want = &expected[&entry.id];
        let key = entry
            .org_id
            .as_ref()
            .map_or(&unlocked.keys, |org| &unlocked.org_keys[org]);
        let item_key = entry.key.as_deref().map(|item_key| {
            CipherString::new(item_key)
                .unwrap()
                .decrypt_key(key)
                .unwrap()
        });
        let plain = entry.blob.as_deref().map_or_else(
            || {
                entry
                    .map_values(|_, value| {
                        Ok::<_, ()>(decrypt(value, key, item_key.as_ref()))
                    })
                    .unwrap()
            },
            |blob| {
                crate::blob::Sealed::parse(blob)
                    .unwrap()
                    .open(item_key.as_ref().unwrap_or(key))
                    .unwrap()
                    .to_entry(entry)
                    .unwrap()
            },
        );
        let mut summary = summary(&plain);
        summary["folder"] = entry
            .folder
            .as_deref()
            .map(|folder| decrypt(folder, &unlocked.keys, None))
            .into();
        for (name, value) in want.as_object().unwrap() {
            assert_eq!(&summary[name], value, "{name} of {}", plain.name);
        }
    }
}
