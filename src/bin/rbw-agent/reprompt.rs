// Which values the agent decrypts without asking, which need the master
// password again first, and which it doesn't decrypt at all.
//
// The agent decrypts single cipherstrings, and opens sealed items, without
// knowing where the caller took them from, so it recognizes them by their
// fingerprint (CipherString::fingerprint, Sealed::fingerprint): a value
// that doesn't decrypt without its MAC, and whose fingerprint doesn't
// change with the text it comes as. It knows the fingerprint of each value
// and sealed item of the vault it last synced, and of the names of its
// folders and collections, with the entry whose reprompt keeps the value
// closed, if any. A value it can't place there, in any account, it doesn't
// decrypt at all, master password or not (see stale_value in actions.rs):
// most often one that a program read from the local copy of the vault just
// before a sync changed its entry, but it can also be an older copy of an
// entry that was saved again since, which can hold what the entry holds
// now, or anything else.
//
// The entries' reprompt flags are neither encrypted nor authenticated, and
// the local copy of the vault is a file that any program of the user can
// change. So the agent takes what it knows only from what it synced from
// the server itself, and from a local copy that carries the agent's MAC of
// it, which needs the vault key: an agent started later can then answer
// without syncing first. A local copy without a valid MAC makes the agent
// sync before it decrypts anything. The MAC is checked against the local
// copy, so one that outlived a change vouches for nothing.

use hmac::Mac as _;

// What keeps a value closed: until the master password is given again,
// or for good.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Closed {
    // the reprompt of this entry, by id
    Entry(String),
    // nothing the agent knows of the vault: the value isn't one of it, and
    // the agent doesn't decrypt it
    Unknown,
}

// What the agent knows of the vault it last synced (see above).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Known {
    // fingerprint -> the id of the entry whose reprompt keeps the value
    // closed, or None for one that opens without asking
    values: std::collections::HashMap<[u8; 32], Option<String>>,
    // the entries with reprompt
    reprompt: std::collections::BTreeSet<String>,
}

impl Known {
    pub fn new(
        entries: &[rbw::db::Entry],
        folders: &[rbw::db::Folder],
        collections: &[rbw::db::Collection],
    ) -> Self {
        let mut known = Self::default();
        for entry in entries {
            let reprompt = entry.master_password_reprompt();
            let closing = reprompt.then(|| entry.id.clone());
            if reprompt {
                known.reprompt.insert(entry.id.clone());
            }
            let protected: std::collections::HashSet<_> = if reprompt {
                entry.protected_values().into_iter().collect()
            } else {
                std::collections::HashSet::new()
            };
            // a sealed item has none: its views note their values (see
            // views.rs)
            for value in entry.values() {
                let closing = if protected.contains(value) {
                    closing.clone()
                } else {
                    None
                };
                known.add(value, closing);
            }
            if let Some(folder) = &entry.folder {
                known.add(folder, None);
            }
            // one that doesn't parse can't be opened either
            if let Some(sealed) = entry
                .blob
                .as_deref()
                .and_then(|blob| rbw::blob::Sealed::parse(blob).ok())
            {
                known.insert(sealed.fingerprint(), closing);
            }
        }
        for folder in folders {
            known.add(&folder.name, None);
        }
        for collection in collections {
            known.add(&collection.name, None);
        }
        known
    }

    fn add(&mut self, value: &str, closing: Option<String>) {
        // a value that doesn't parse can't be decrypted either
        if let Ok(cipherstring) = rbw::cipherstring::CipherString::new(value)
        {
            self.insert(cipherstring.fingerprint(), closing);
        }
    }

    // A value that an entry's reprompt keeps closed stays closed wherever
    // else it is.
    fn insert(&mut self, fingerprint: [u8; 32], closing: Option<String>) {
        let known = self.values.entry(fingerprint).or_default();
        if closing.is_some() {
            *known = closing;
        }
    }

    // What keeps the value or sealed item with this fingerprint closed, or
    // None if it opens without asking. A value of a view goes by its sealed
    // item: by the item's reprompt if the item is one of the vault, and if
    // reprompt keeps that value closed.
    pub fn closing(
        &self,
        fingerprint: &[u8; 32],
        views: Option<&crate::views::Views>,
    ) -> Option<Closed> {
        if let Some(closing) = self.values.get(fingerprint) {
            return closing.clone().map(Closed::Entry);
        }
        let Some(origin) = views.and_then(|views| views.origin(fingerprint))
        else {
            return Some(Closed::Unknown);
        };
        match self.values.get(&origin.item) {
            Some(Some(id)) if origin.protected => {
                Some(Closed::Entry(id.clone()))
            }
            Some(_) => None,
            None => Some(Closed::Unknown),
        }
    }

    // What keeps an entry of the local copy closed: its reprompt, by what
    // the agent knows, and whatever keeps its sealed item or one of its
    // values closed. The local copy is a file another program could have
    // put another entry's values in, or older ones.
    pub fn closing_entry(
        &self,
        entry: &rbw::db::Entry,
    ) -> rbw::error::Result<Vec<Closed>> {
        let mut closed = vec![];
        if self.reprompt.contains(&entry.id) {
            closed.push(Closed::Entry(entry.id.clone()));
        }
        if let Some(blob) = &entry.blob {
            let sealed = rbw::blob::Sealed::parse(blob)?;
            closed.extend(self.closing(&sealed.fingerprint(), None));
        } else {
            for value in entry.values() {
                let fingerprint =
                    rbw::cipherstring::CipherString::new(value)?
                        .fingerprint();
                closed.extend(self.closing(&fingerprint, None));
            }
        }
        closed.sort_unstable();
        closed.dedup();
        Ok(closed)
    }

    // Whether the agent knows the value or sealed item.
    pub fn contains(&self, fingerprint: &[u8; 32]) -> bool {
        self.values.contains_key(fingerprint)
    }
}

// The MACs that let a later agent trust the local copy of the vault (see
// Db::known_mac and Db::reprompt_mac).
pub struct Macs {
    // of all that the agent knows
    pub known: String,
    // of the values that reprompt keeps closed only, which is what rbw-ng
    // agents from before Known check
    pub reprompt: String,
}

pub fn macs(keys: &rbw::locked::Keys, known: &Known) -> Macs {
    Macs {
        known: rbw::base64::encode(
            known_digest(keys, known).finalize().into_bytes(),
        ),
        reprompt: rbw::base64::encode(
            reprompt_digest(keys, known).finalize().into_bytes(),
        ),
    }
}

fn verify(keys: &rbw::locked::Keys, known: &Known, mac: &str) -> bool {
    rbw::base64::decode(mac)
        .is_ok_and(|mac| known_digest(keys, known).verify_slice(&mac).is_ok())
}

// What the local copy of the vault says, if it carries the agent's MAC of
// it under the vault key, so that no other program changed it.
pub fn trusted(keys: &rbw::locked::Keys, db: &rbw::db::Db) -> Option<Known> {
    let mac = db.known_mac.as_deref()?;
    let known = Known::new(&db.entries, &db.folders, &db.collections);
    verify(keys, &known, mac).then_some(known)
}

// A key of its own for each MAC, so that no other MAC the vault key makes,
// such as the ones of the cipherstrings the agent encrypts, can pass for
// one of these.
fn hmac(keys: &rbw::locked::Keys, info: &[u8]) -> hmac::Hmac<sha2::Sha256> {
    let mut key = [0; 32];
    // the MAC key of a V1 account key, the only secret of a V2 one
    hkdf::Hkdf::<sha2::Sha256>::from_prk(
        keys.mac_key().unwrap_or_else(|| keys.secret()),
    )
    .expect("the MAC key is as long as a SHA-256 hash")
    .expand(info, &mut key)
    .expect("32 bytes is a valid length for HKDF-SHA256");
    hmac::Hmac::<sha2::Sha256>::new_from_slice(&key)
        .expect("HMAC takes keys of any length")
}

fn update_id(digest: &mut hmac::Hmac<sha2::Sha256>, id: &str) {
    digest.update(&u64::try_from(id.len()).unwrap_or(u64::MAX).to_be_bytes());
    digest.update(id.as_bytes());
}

fn known_digest(
    keys: &rbw::locked::Keys,
    known: &Known,
) -> hmac::Hmac<sha2::Sha256> {
    let mut digest = hmac(keys, b"rbw-ng known vault values");
    digest.update(
        &u64::try_from(known.reprompt.len())
            .unwrap_or(u64::MAX)
            .to_be_bytes(),
    );
    for id in &known.reprompt {
        update_id(&mut digest, id);
    }
    let mut sorted: Vec<_> = known.values.iter().collect();
    sorted.sort();
    for (fingerprint, closing) in sorted {
        digest.update(fingerprint);
        match closing {
            None => digest.update(&[0]),
            Some(id) => {
                digest.update(&[1]);
                update_id(&mut digest, id);
            }
        }
    }
    digest
}

// The MAC that rbw-ng agents from before Known check, of the values that
// reprompt keeps closed, with the entry that keeps each closed.
fn reprompt_digest(
    keys: &rbw::locked::Keys,
    known: &Known,
) -> hmac::Hmac<sha2::Sha256> {
    let mut digest = hmac(keys, b"rbw-ng master password reprompt");
    let mut sorted: Vec<_> = known
        .values
        .iter()
        .filter_map(|(fingerprint, closing)| {
            Some((fingerprint, closing.as_ref()?))
        })
        .collect();
    sorted.sort();
    for (fingerprint, id) in sorted {
        digest.update(fingerprint);
        update_id(&mut digest, id);
    }
    digest
}

#[cfg(test)]
mod test {
    use super::*;

    fn keys(seed: u8) -> rbw::locked::Keys {
        let mut keys = rbw::locked::Vec::new();
        keys.extend((0..64).map(|i: u8| i.wrapping_mul(seed)));
        rbw::locked::Keys::new(keys)
    }

    fn encrypt(keys: &rbw::locked::Keys, text: &str) -> String {
        rbw::cipherstring::CipherString::encrypt_symmetric(
            keys,
            text.as_bytes(),
        )
        .unwrap()
        .to_string()
    }

    fn entry(
        keys: &rbw::locked::Keys,
        id: &str,
        data: rbw::db::EntryData,
    ) -> rbw::db::Entry {
        rbw::db::Entry {
            id: id.to_string(),
            org_id: None,
            collection_ids: vec![],
            folder: None,
            folder_id: None,
            name: encrypt(keys, id),
            data,
            fields: vec![rbw::db::Field {
                ty: Some(rbw::api::FieldType::Text),
                name: Some(encrypt(keys, "PIN")),
                value: Some(encrypt(keys, "1234")),
                linked_id: None,
            }],
            notes: Some(encrypt(keys, "notes")),
            history: vec![rbw::db::HistoryEntry {
                last_used_date: "2026-01-01T00:00:00Z".to_string(),
                password: encrypt(keys, "old"),
            }],
            key: None,
            master_password_reprompt: rbw::api::CipherRepromptType::Password,
            revision_date: None,
            favorite: false,
            archived: false,
            read_only: false,
            blob: None,
            attachments: None,
        }
    }

    // One entry of each type, with every value set.
    fn entries(keys: &rbw::locked::Keys) -> Vec<rbw::db::Entry> {
        let value = |text: &str| Some(encrypt(keys, text));
        vec![
            entry(
                keys,
                "login",
                rbw::db::EntryData::Login {
                    username: value("username"),
                    password: value("password"),
                    totp: value("totp"),
                    uris: vec![rbw::db::Uri {
                        uri: encrypt(keys, "https://example.com"),
                        match_type: None,
                        uri_checksum: None,
                    }],
                },
            ),
            entry(
                keys,
                "card",
                rbw::db::EntryData::Card {
                    cardholder_name: value("cardholder"),
                    number: value("4111111111111111"),
                    brand: value("Visa"),
                    exp_month: value("09"),
                    exp_year: value("2029"),
                    code: value("123"),
                },
            ),
            entry(
                keys,
                "identity",
                rbw::db::EntryData::Identity {
                    title: value("title"),
                    first_name: value("first"),
                    middle_name: value("middle"),
                    last_name: value("last"),
                    address1: value("address1"),
                    address2: value("address2"),
                    address3: value("address3"),
                    city: value("city"),
                    state: value("state"),
                    postal_code: value("postal"),
                    country: value("country"),
                    phone: value("phone"),
                    email: value("email"),
                    ssn: value("ssn"),
                    license_number: value("license"),
                    passport_number: value("passport"),
                    username: value("identity username"),
                },
            ),
            entry(keys, "note", rbw::db::EntryData::SecureNote),
            entry(
                keys,
                "ssh",
                rbw::db::EntryData::SshKey {
                    private_key: value("private key"),
                    public_key: value("public key"),
                    fingerprint: value("fingerprint"),
                },
            ),
        ]
    }

    fn plaintexts(
        keys: &rbw::locked::Keys,
        values: &[&str],
    ) -> std::collections::BTreeSet<String> {
        values
            .iter()
            .map(|value| {
                let decrypted = rbw::cipherstring::CipherString::new(value)
                    .unwrap()
                    .decrypt_symmetric(keys, None)
                    .unwrap();
                String::from_utf8(decrypted).unwrap()
            })
            .collect()
    }

    #[test]
    fn everything_but_what_a_list_shows_is_protected() {
        let keys = keys(37);
        let entries = entries(&keys);
        for (entry, listed) in entries.iter().zip([
            vec!["login", "username", "https://example.com"],
            vec!["card", "Visa"],
            vec!["identity", "title", "first", "middle", "last"],
            vec!["note"],
            vec!["ssh", "public key", "fingerprint"],
        ]) {
            let protected = plaintexts(&keys, &entry.protected_values());
            for common in ["notes", "PIN", "1234", "old"] {
                assert!(protected.contains(common), "{}: {common}", entry.id);
            }
            for listed in listed {
                assert!(
                    !protected.contains(listed),
                    "{}: {listed}",
                    entry.id
                );
            }
        }
        let all: Vec<_> = plaintexts(
            &keys,
            &entries
                .iter()
                .flat_map(rbw::db::Entry::protected_values)
                .collect::<Vec<_>>(),
        )
        .into_iter()
        .collect();
        for secret in [
            "password",
            "totp",
            "cardholder",
            "4111111111111111",
            "09",
            "2029",
            "123",
            "address1",
            "phone",
            "email",
            "ssn",
            "passport",
            "identity username",
            "private key",
        ] {
            assert!(all.iter().any(|value| value == secret), "{secret}");
        }
    }

    fn known(entries: &[rbw::db::Entry]) -> Known {
        Known::new(entries, &[], &[])
    }

    fn fingerprint(value: &str) -> [u8; 32] {
        rbw::cipherstring::CipherString::new(value)
            .unwrap()
            .fingerprint()
    }

    fn closing(known: &Known, value: &str) -> Option<Closed> {
        known.closing(&fingerprint(value), None)
    }

    fn db(keys: &rbw::locked::Keys) -> rbw::db::Db {
        let mut entries = entries(keys);
        // one entry without reprompt
        entries[3].master_password_reprompt =
            rbw::api::CipherRepromptType::None;
        let mut db = rbw::db::Db {
            entries,
            folders: vec![rbw::db::Folder {
                id: "f1".to_string(),
                name: encrypt(keys, "Work"),
            }],
            collections: vec![rbw::db::Collection {
                id: "c1".to_string(),
                org_id: "o1".to_string(),
                name: encrypt(keys, "Shared"),
                read_only: false,
                hide_passwords: false,
                manage: false,
            }],
            ..rbw::db::Db::default()
        };
        let known = Known::new(&db.entries, &db.folders, &db.collections);
        db.known_mac = Some(macs(keys, &known).known);
        db
    }

    #[test]
    fn the_vault_opens_but_what_reprompt_keeps_closed() {
        let keys = keys(37);
        let db = db(&keys);
        let known = Known::new(&db.entries, &db.folders, &db.collections);
        for entry in &db.entries {
            let protected = entry.protected_values();
            entry
                .map_values(|path, value| {
                    let expected = (entry.master_password_reprompt()
                        && protected.contains(&value))
                    .then(|| Closed::Entry(entry.id.clone()));
                    assert_eq!(
                        closing(&known, value),
                        expected,
                        "{} {path}",
                        entry.id
                    );
                    Ok::<_, std::convert::Infallible>(String::new())
                })
                .unwrap();
        }
        // the entry without reprompt opens whole
        assert_eq!(
            closing(&known, db.entries[3].notes.as_deref().unwrap()),
            None
        );
        // so do the names of folders and collections
        assert_eq!(closing(&known, &db.folders[0].name), None);
        assert_eq!(closing(&known, &db.collections[0].name), None);
    }

    #[test]
    fn what_the_agent_cant_place_is_unknown() {
        let keys = keys(37);
        let entries = entries(&keys);
        let known = known(&entries);
        // the same password, saved again: the older copy holds what the
        // entry holds now
        let rbw::db::EntryData::Login {
            password: Some(password),
            ..
        } = &entries[0].data
        else {
            unreachable!()
        };
        assert_eq!(
            closing(&known, password),
            Some(Closed::Entry("login".to_string()))
        );
        let mut saved_again = entries.clone();
        saved_again[0] = entry(
            &keys,
            "login",
            rbw::db::EntryData::Login {
                username: None,
                password: Some(encrypt(&keys, "password")),
                totp: None,
                uris: vec![],
            },
        );
        let known = self::known(&saved_again);
        assert_eq!(closing(&known, password), Some(Closed::Unknown));
        // so do its older name, which the entry would show, and any value
        // from elsewhere
        assert_eq!(closing(&known, &entries[0].name), Some(Closed::Unknown));
        assert_eq!(
            closing(&known, &encrypt(&keys, "anything")),
            Some(Closed::Unknown)
        );
    }

    #[test]
    fn an_account_without_reprompt_places_values_too() {
        let keys = keys(37);
        let mut entries = entries(&keys);
        for entry in &mut entries {
            entry.master_password_reprompt =
                rbw::api::CipherRepromptType::None;
        }
        let known = known(&entries);
        // what the vault holds opens, all of it
        for entry in &entries {
            for value in entry.values() {
                assert_eq!(closing(&known, value), None, "{}", entry.id);
            }
            assert_eq!(known.closing_entry(entry).unwrap(), []);
        }
        // nothing keeps a value from elsewhere closed but the agent can't
        // place it, and it doesn't decrypt it either
        assert_eq!(
            closing(&known, &encrypt(&keys, "anything")),
            Some(Closed::Unknown)
        );
        // nor an older copy of an entry, which writing over fails too
        let mut older = entries[0].clone();
        older.notes = Some(encrypt(&keys, "notes"));
        assert_eq!(
            closing(&known, older.notes.as_deref().unwrap()),
            Some(Closed::Unknown)
        );
        assert_eq!(known.closing_entry(&older).unwrap(), [Closed::Unknown]);
    }

    #[test]
    fn values_are_the_ones_map_values_maps() {
        let keys = keys(37);
        for entry in entries(&keys) {
            let mut mapped = vec![];
            entry
                .map_values(|_, value| {
                    mapped.push(value.to_string());
                    Ok::<_, std::convert::Infallible>(String::new())
                })
                .unwrap();
            let mut values: Vec<_> =
                entry.values().into_iter().map(str::to_string).collect();
            mapped.sort();
            values.sort();
            assert_eq!(values, mapped, "{}", entry.id);
        }
    }

    // A sealed item of each kind of reprompt, with its view.
    fn sealed(
        keys: &rbw::locked::Keys,
        views: &mut crate::views::Views,
        id: &str,
        reprompt: rbw::api::CipherRepromptType,
    ) -> (rbw::db::Entry, rbw::db::Entry) {
        let plain = rbw::db::PlainEntry(rbw::db::Entry {
            name: id.to_string(),
            notes: Some(format!("{id} notes")),
            data: rbw::db::EntryData::Login {
                username: Some("me".to_string()),
                password: Some(format!("{id} password")),
                totp: None,
                uris: vec![],
            },
            fields: vec![],
            history: vec![],
            master_password_reprompt: reprompt,
            ..entry(keys, id, rbw::db::EntryData::SecureNote)
        });
        let blob =
            rbw::blob::Sealed::seal(&rbw::blob::Content::new(&plain), keys)
                .unwrap();
        let sealed = rbw::blob::Sealed::parse(&blob).unwrap();
        let entry = rbw::db::Entry {
            name: String::new(),
            notes: None,
            data: rbw::db::EntryData::Login {
                username: None,
                password: None,
                totp: None,
                uris: vec![],
            },
            fields: vec![],
            history: vec![],
            blob: Some(blob),
            ..plain.0.clone()
        };
        let view = views.view(&plain, &sealed).unwrap();
        (entry, view)
    }

    fn view_password(view: &rbw::db::Entry) -> [u8; 32] {
        let rbw::db::EntryData::Login {
            password: Some(password),
            ..
        } = &view.data
        else {
            unreachable!()
        };
        fingerprint(password)
    }

    #[test]
    fn views_go_by_their_sealed_item() {
        let keys = keys(37);
        let mut views = crate::views::Views::new();
        let (bank, bank_view) = sealed(
            &keys,
            &mut views,
            "bank",
            rbw::api::CipherRepromptType::Password,
        );
        let (note, note_view) = sealed(
            &keys,
            &mut views,
            "note",
            rbw::api::CipherRepromptType::None,
        );
        let known = known(&[bank.clone(), note.clone()]);
        assert_eq!(
            known.closing(&view_password(&bank_view), Some(&views)),
            Some(Closed::Entry("bank".to_string()))
        );
        assert_eq!(
            known.closing(&fingerprint(&bank_view.name), Some(&views)),
            None
        );
        assert_eq!(
            known.closing(&view_password(&note_view), Some(&views)),
            None
        );
        assert_eq!(
            known.closing_entry(&bank).unwrap(),
            [Closed::Entry("bank".to_string())]
        );
        assert_eq!(known.closing_entry(&note).unwrap(), []);

        // the protected item sealed again: views of the older copy open
        // nothing, not even what a list shows
        let (bank_again, _) = sealed(
            &keys,
            &mut views,
            "bank",
            rbw::api::CipherRepromptType::Password,
        );
        let known = self::known(&[bank_again, note]);
        assert_eq!(
            known.closing(&view_password(&bank_view), Some(&views)),
            Some(Closed::Unknown)
        );
        assert_eq!(
            known.closing(&fingerprint(&bank_view.name), Some(&views)),
            Some(Closed::Unknown)
        );
        // nor does writing over it
        assert_eq!(
            known.closing_entry(&bank).unwrap(),
            [Closed::Entry("bank".to_string()), Closed::Unknown]
        );
        // nor the older copy put in place of another entry
        assert_eq!(
            known
                .closing_entry(&rbw::db::Entry {
                    id: "note".to_string(),
                    ..bank
                })
                .unwrap(),
            [Closed::Unknown]
        );
        assert_eq!(
            known.closing(&view_password(&note_view), Some(&views)),
            None
        );
    }

    #[test]
    fn the_mac_vouches_for_the_vault_with_the_vault_key() {
        let keys = keys(37);
        let db = db(&keys);
        let known = Known::new(&db.entries, &db.folders, &db.collections);
        assert_eq!(trusted(&keys, &db), Some(known));
        assert_eq!(trusted(&self::keys(41), &db), None);

        let edited = |edit: &dyn Fn(&mut rbw::db::Db)| {
            let mut db = self::db(&keys);
            let mac = db.known_mac.clone();
            edit(&mut db);
            db.known_mac = mac;
            trusted(&keys, &db)
        };
        // a local copy edited to turn the reprompt off
        assert_eq!(
            edited(&|db| {
                db.entries[0].master_password_reprompt =
                    rbw::api::CipherRepromptType::None;
            }),
            None
        );
        // to move a protected value into another entry
        assert_eq!(
            edited(&|db| db.entries[3].notes = db.entries[0].notes.clone()),
            None
        );
        // to put in an older copy of a value, or any other
        assert_eq!(
            edited(&|db| {
                db.entries[3].notes = Some(encrypt(&keys, "older"));
            }),
            None
        );
        assert_eq!(
            edited(&|db| db.folders[0].name = encrypt(&keys, "Work")),
            None
        );
        assert_eq!(
            edited(&|db| db.collections[0].name = encrypt(&keys, "Shared")),
            None
        );
        // without its MAC, or with another
        let mut db = self::db(&keys);
        db.known_mac = None;
        assert_eq!(trusted(&keys, &db), None);
        db.known_mac = Some("not base64!".to_string());
        assert_eq!(trusted(&keys, &db), None);
        // the MAC of older agents passes for none
        db.known_mac = Some(
            macs(
                &keys,
                &Known::new(&db.entries, &db.folders, &db.collections),
            )
            .reprompt,
        );
        assert_eq!(trusted(&keys, &db), None);
    }

    // The MAC that rbw-ng agents from before Known check, as they make it.
    fn older_mac(
        keys: &rbw::locked::Keys,
        entries: &[rbw::db::Entry],
    ) -> String {
        let protected: std::collections::HashMap<[u8; 32], String> = entries
            .iter()
            .filter(|entry| entry.master_password_reprompt())
            .flat_map(|entry| {
                let sealed = entry.blob.as_deref().and_then(|blob| {
                    let sealed = rbw::blob::Sealed::parse(blob).ok()?;
                    Some((sealed.fingerprint(), entry.id.clone()))
                });
                entry
                    .protected_values()
                    .into_iter()
                    .filter_map(|value| {
                        let cipherstring =
                            rbw::cipherstring::CipherString::new(value)
                                .ok()?;
                        Some((cipherstring.fingerprint(), entry.id.clone()))
                    })
                    .chain(sealed)
            })
            .collect();
        let mut key = [0; 32];
        hkdf::Hkdf::<sha2::Sha256>::from_prk(keys.mac_key().unwrap())
            .unwrap()
            .expand(b"rbw-ng master password reprompt", &mut key)
            .unwrap();
        let mut digest =
            hmac::Hmac::<sha2::Sha256>::new_from_slice(&key).unwrap();
        let mut sorted: Vec<_> = protected.iter().collect();
        sorted.sort();
        for (fingerprint, id) in sorted {
            digest.update(fingerprint);
            digest.update(&u64::try_from(id.len()).unwrap().to_be_bytes());
            digest.update(id.as_bytes());
        }
        rbw::base64::encode(digest.finalize().into_bytes())
    }

    #[test]
    fn older_agents_still_trust_the_local_copy() {
        let keys = keys(37);
        let mut views = crate::views::Views::new();
        let mut db = db(&keys);
        let (bank, _) = sealed(
            &keys,
            &mut views,
            "bank",
            rbw::api::CipherRepromptType::Password,
        );
        db.entries.push(bank);
        // the same protected value in two entries
        let notes = db.entries[0].notes.clone();
        db.entries[1].notes = notes;
        let known = Known::new(&db.entries, &db.folders, &db.collections);
        assert_eq!(
            macs(&keys, &known).reprompt,
            older_mac(&keys, &db.entries)
        );
    }
}
