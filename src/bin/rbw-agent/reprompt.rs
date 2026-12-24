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
// Attachments are known by their name and their key. The official clients
// ask for the master password before they show an item with reprompt, whose
// place in a list only says that it has some, so it keeps both closed. The
// keys are apart from the values: the agent never decrypts one as a value,
// and gives out nothing else as an attachment's key (see
// Known::closing_attachment_key).
//
// The server says what an attachment's key is, though, and could name the key
// of an item there, for rbw to decrypt a value of that item with instead of a
// file. It can have kept an older encryption of the key, whose fingerprint
// the agent never saw, so the agent compares the keys themselves, with those
// of every item of the last sync, in the trash or not. What remains is an
// item that the server leaves out of that sync altogether, or sends without
// its key or with another one: the agent then doesn't know the key, and
// can't tell it from an attachment's.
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
    // the same for the encrypted keys of attachments
    attachment_keys: std::collections::HashMap<[u8; 32], Option<String>>,
    // the encrypted keys of the items, those that aren't among the entries
    // included, none of which is an attachment's, with what keeps each
    // closed to a caller that wants something encrypted with it: the
    // reprompt of its entry, or that no entry has it
    item_keys: std::collections::BTreeMap<rbw::db::ItemKey, Option<Closed>>,
    // whether item_keys is what a sync said. A local copy from an agent
    // that had no MAC for it can say anything there.
    item_keys_vouched: bool,
    // Only a sync or a whole-entry MAC vouches for the association
    // between an SSH key and its checkbox. Older copies authenticate
    // the individual values, so the person must review the fingerprints.
    pub ssh_entries: Option<Vec<rbw::db::Entry>>,
    pub legacy_ssh: bool,
    // the entries with reprompt
    reprompt: std::collections::BTreeSet<String>,
}

impl Known {
    pub fn new(
        entries: &[rbw::db::Entry],
        folders: &[rbw::db::Folder],
        collections: &[rbw::db::Collection],
        left_out_keys: &[rbw::db::ItemKey],
    ) -> Self {
        let mut known = Self {
            item_keys: left_out_keys
                .iter()
                .map(|key| (key.clone(), Some(Closed::Unknown)))
                .collect(),
            item_keys_vouched: true,
            ..Self::default()
        };
        let mut ssh = Vec::new();
        for entry in entries {
            if matches!(entry.data, rbw::db::EntryData::SshKey { .. }) {
                let mut item = entry.clone();
                // The folder's display name is joined in by sync. A rename
                // isn't an edit of any SSH item in it.
                item.folder = None;
                if item.attachments().is_empty() {
                    item.attachments = None;
                }
                ssh.push(item);
            }
            let reprompt = entry.master_password_reprompt();
            let closing = reprompt.then(|| entry.id.clone());
            if let Some(key) = &entry.key {
                let closed = known
                    .item_keys
                    .entry(rbw::db::ItemKey {
                        org_id: entry.org_id.clone(),
                        key: key.clone(),
                    })
                    .or_default();
                // the reprompt of any of its entries keeps it closed
                if !matches!(closed, Some(Closed::Entry(_))) {
                    *closed = closing.clone().map(Closed::Entry);
                }
            }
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
                known.insert(sealed.fingerprint(), closing.clone());
            }
            for attachment in entry.attachments() {
                known.add(&attachment.file_name, closing.clone());
                if let Some(key) =
                    attachment.key.as_deref().and_then(fingerprint)
                {
                    insert(&mut known.attachment_keys, key, closing.clone());
                }
            }
        }
        ssh.sort_unstable_by(|a, b| a.id.cmp(&b.id));
        known.ssh_entries = Some(ssh);
        for folder in folders {
            known.add(&folder.name, None);
        }
        for collection in collections {
            known.add(&collection.name, None);
        }
        // the server could name a value there too
        let values = &known.values;
        known
            .attachment_keys
            .retain(|key, _| !values.contains_key(key));
        known
    }

    fn add(&mut self, value: &str, closing: Option<String>) {
        // a value that doesn't parse can't be decrypted either
        if let Some(fingerprint) = fingerprint(value) {
            self.insert(fingerprint, closing);
        }
    }

    fn insert(&mut self, fingerprint: [u8; 32], closing: Option<String>) {
        insert(&mut self.values, fingerprint, closing);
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

    // The same for the encrypted key of an attachment. Anything else is
    // unknown here, whatever it is elsewhere in the vault.
    pub fn closing_attachment_key(
        &self,
        fingerprint: &[u8; 32],
    ) -> Option<Closed> {
        self.attachment_keys
            .get(fingerprint)
            .map_or(Some(Closed::Unknown), |closing| {
                closing.clone().map(Closed::Entry)
            })
    }

    // The encrypted keys of the items, which aren't an attachment's.
    pub fn item_keys(&self) -> impl Iterator<Item = &rbw::db::ItemKey> {
        self.item_keys.keys()
    }

    // Whether what the agent knows of the items' keys comes from a sync, or
    // from a local copy with its MAC.
    pub fn item_keys_vouched(&self) -> bool {
        self.item_keys_vouched
    }

    // What keeps the key of an item closed to a caller that wants something
    // encrypted with it. The caller names the encrypted key, and an entry of
    // the local copy can have another entry's there, or an older encryption
    // of it, so `is_same` compares the keys themselves.
    pub fn closing_item_key(
        &self,
        item_key: &rbw::db::ItemKey,
        is_same: impl Fn(&rbw::db::ItemKey) -> bool,
    ) -> Option<Closed> {
        let named = self.item_keys.get(item_key);
        if let Some(Some(closed)) = named {
            return Some(closed.clone());
        }
        self.item_keys
            .iter()
            .filter_map(|(other, closed)| Some((other, closed.as_ref()?)))
            // the key of an entry can be one of an item in the trash too
            .filter(|(_, closed)| {
                named.is_none() || matches!(closed, Closed::Entry(_))
            })
            .find(|(other, _)| is_same(other))
            .map(|(_, closed)| closed.clone())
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

fn fingerprint(value: &str) -> Option<[u8; 32]> {
    rbw::cipherstring::CipherString::new(value)
        .ok()
        .map(|cipherstring| cipherstring.fingerprint())
}

// A value that an entry's reprompt keeps closed stays closed wherever else
// it is.
fn insert(
    known: &mut std::collections::HashMap<[u8; 32], Option<String>>,
    fingerprint: [u8; 32],
    closing: Option<String>,
) {
    let known = known.entry(fingerprint).or_default();
    if closing.is_some() {
        *known = closing;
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
    // of the items' keys, if they are vouched for
    pub item_keys: Option<String>,
    pub ssh_entries: Option<String>,
}

pub fn macs(keys: &rbw::locked::Keys, known: &Known) -> Macs {
    Macs {
        known: rbw::base64::encode(
            known_digest(keys, known).finalize().into_bytes(),
        ),
        reprompt: rbw::base64::encode(
            reprompt_digest(keys, known).finalize().into_bytes(),
        ),
        // Never promote a legacy candidate list to a synced snapshot
        // just because the vault was unlocked again.
        ssh_entries: known
            .ssh_entries
            .as_deref()
            .filter(|_| !known.legacy_ssh)
            .map(|entries| {
                rbw::base64::encode(
                    ssh_digest(keys, entries).finalize().into_bytes(),
                )
            }),
        item_keys: known.item_keys_vouched.then(|| {
            rbw::base64::encode(
                item_keys_digest(keys, known).finalize().into_bytes(),
            )
        }),
    }
}

fn verify(digest: hmac::Hmac<sha2::Sha256>, mac: &str) -> bool {
    rbw::base64::decode(mac)
        .is_ok_and(|mac| digest.verify_slice(&mac).is_ok())
}

// What the local copy of the vault says, if it carries the agent's MAC of
// it under the vault key, so that no other program changed it.
pub fn trusted(keys: &rbw::locked::Keys, db: &rbw::db::Db) -> Option<Known> {
    let mac = db.known_mac.as_deref()?;
    let mut known = Known::new(
        &db.entries,
        &db.folders,
        &db.collections,
        &db.left_out_keys,
    );
    known.item_keys_vouched = db
        .item_keys_mac
        .as_deref()
        .is_some_and(|mac| verify(item_keys_digest(keys, &known), mac));
    if !verify(known_digest(keys, &known), mac) {
        return None;
    }
    match db.ssh_entries_mac.as_deref() {
        Some(mac) => {
            known.ssh_entries = known
                .ssh_entries
                .filter(|entries| verify(ssh_digest(keys, entries), mac));
        }
        // The pre-YOLO cache has no separate SSH list. Require its vault
        // MAC (above) and the item-key MAC when the writer supplied one.
        None if known.item_keys_vouched || db.item_keys_mac.is_none() => {
            known.legacy_ssh = true;
        }
        None => known.ssh_entries = None,
    }
    Some(known)
}

// Serialize the sorted encrypted items just as the local db does. If the
// format changes a later sync refreshes this MAC, not the ordinary ones.
fn ssh_digest(
    keys: &rbw::locked::Keys,
    entries: &[rbw::db::Entry],
) -> hmac::Hmac<sha2::Sha256> {
    let mut digest = hmac(keys, b"rbw-ng SSH entries");
    serde_json::to_writer(&mut digest, entries)
        .expect("SSH entries serialize into an HMAC");
    digest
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
    // the keys of attachments with bytes of their own, after the values: a
    // vault without attachments has the MAC that rbw-ng agents from before
    // them make and check
    for (known, [open, closed]) in
        [(&known.values, [0, 1]), (&known.attachment_keys, [2, 3])]
    {
        let mut sorted: Vec<_> = known.iter().collect();
        sorted.sort();
        for (fingerprint, closing) in sorted {
            digest.update(fingerprint);
            match closing {
                None => digest.update(&[open]),
                Some(id) => {
                    digest.update(&[closed]);
                    update_id(&mut digest, id);
                }
            }
        }
    }
    // The keys of the items only matter to those of attachments, so they
    // don't change the MAC of a vault without any either. As a hash, they
    // are one more entry, with a byte of its own.
    if !known.attachment_keys.is_empty() {
        use sha2::Digest as _;

        let mut keys = sha2::Sha256::new();
        for rbw::db::ItemKey { org_id, key } in known.item_keys.keys() {
            for text in [org_id.as_deref().unwrap_or_default(), key] {
                keys.update(
                    u64::try_from(text.len())
                        .unwrap_or(u64::MAX)
                        .to_be_bytes(),
                );
                keys.update(text.as_bytes());
            }
        }
        digest.update(&keys.finalize());
        digest.update(&[4]);
    }
    digest
}

// The MAC of the items' keys, with what keeps each closed. Apart from
// known_digest, which older agents check too.
fn item_keys_digest(
    keys: &rbw::locked::Keys,
    known: &Known,
) -> hmac::Hmac<sha2::Sha256> {
    let mut digest = hmac(keys, b"rbw-ng item keys");
    for (rbw::db::ItemKey { org_id, key }, closed) in &known.item_keys {
        update_id(&mut digest, org_id.as_deref().unwrap_or_default());
        update_id(&mut digest, key);
        match closed {
            None => digest.update(&[0]),
            Some(Closed::Entry(id)) => {
                digest.update(&[1]);
                update_id(&mut digest, id);
            }
            Some(Closed::Unknown) => digest.update(&[2]),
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
        Known::new(entries, &[], &[], &[])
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
        let macs = macs(keys, &known_of(&db));
        db.known_mac = Some(macs.known);
        db.item_keys_mac = macs.item_keys;
        db.ssh_entries_mac = macs.ssh_entries;
        db
    }

    #[test]
    fn legacy_ssh_values_remain_available_but_only_sync_can_vouch_for_the_list(
    ) {
        let keys = keys(37);
        let mut db = db(&keys);
        let original = db.ssh_entries_mac.take();
        let item_keys = db.item_keys_mac.clone();
        for old_mac in [item_keys.clone(), None] {
            db.item_keys_mac = old_mac;
            let old = trusted(&keys, &db).unwrap();
            assert!(old.legacy_ssh);
            assert_eq!(old.ssh_entries.as_ref().unwrap()[0].id, "ssh");
            assert!(macs(&keys, &old).ssh_entries.is_none());
        }
        db.item_keys_mac = Some("invalid".into());
        assert!(trusted(&keys, &db).unwrap().ssh_entries.is_none());
        db.item_keys_mac = item_keys;
        db.ssh_entries_mac = original;
        db.entries.reverse();
        let restored = trusted(&keys, &db).unwrap();
        assert!(!restored.legacy_ssh);
        assert_eq!(restored.ssh_entries.unwrap()[0].id, "ssh");
        // Changing only a field type leaves every ciphertext untouched.
        db.entries[0].fields[0].ty = Some(rbw::api::FieldType::Boolean);
        assert!(trusted(&keys, &db).unwrap().ssh_entries.is_none());
    }

    #[test]
    fn the_vault_opens_but_what_reprompt_keeps_closed() {
        let keys = keys(37);
        let db = db(&keys);
        let known = known_of(&db);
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

    fn attachment(keys: &rbw::locked::Keys, id: &str) -> rbw::db::Attachment {
        rbw::db::Attachment {
            id: id.to_string(),
            file_name: encrypt(keys, id),
            key: Some(wrapped_key(keys)),
            size: 65,
        }
    }

    fn wrapped_key(keys: &rbw::locked::Keys) -> String {
        rbw::cipherstring::CipherString::encrypt_key(
            keys,
            &rbw::locked::Keys::generate(rbw::locked::KeyKind::AesCbcHmac),
        )
        .unwrap()
        .to_string()
    }

    fn closing_key(known: &Known, key: &str) -> Option<Closed> {
        known.closing_attachment_key(&fingerprint(key))
    }

    #[test]
    fn attachments_are_known_by_name_and_key() {
        let keys = keys(37);
        let mut entries = db(&keys).entries;
        // the last is without reprompt, and its item has a key
        entries.swap(3, 4);
        for entry in &mut entries {
            entry.attachments = Some(vec![attachment(&keys, &entry.id)]);
            entry.key = Some(wrapped_key(&keys));
        }
        let known = known(&entries);
        for entry in &entries {
            let closed = entry
                .master_password_reprompt()
                .then(|| Closed::Entry(entry.id.clone()));
            assert_eq!(closed.is_none(), entry.id == "note");
            let attachment = &entry.attachments()[0];
            let key = attachment.key.as_deref().unwrap();
            assert_eq!(closing(&known, &attachment.file_name), closed);
            assert_eq!(closing_key(&known, key), closed);
            // neither passes for the other, nor does another key or value
            assert_eq!(closing(&known, key), Some(Closed::Unknown));
            for other in [
                &attachment.file_name,
                &entry.name,
                entry.key.as_ref().unwrap(),
                &wrapped_key(&keys),
            ] {
                assert_eq!(closing_key(&known, other), Some(Closed::Unknown));
            }
        }
    }

    // by a server that means to get it out of the agent
    #[test]
    fn a_value_isnt_an_attachments_key() {
        let keys = keys(37);
        let mut entries = entries(&keys);
        let planted = entries[1].name.clone();
        entries[4].attachments = Some(vec![rbw::db::Attachment {
            key: Some(planted.clone()),
            ..attachment(&keys, "a")
        }]);
        assert_eq!(
            closing_key(&known(&entries), &planted),
            Some(Closed::Unknown)
        );
    }

    #[test]
    fn the_mac_vouches_for_the_keys_of_items_beside_attachments() {
        let keys = keys(37);
        let mut db = db(&keys);
        let item_key = |org_id: Option<&str>| rbw::db::ItemKey {
            org_id: org_id.map(ToString::to_string),
            key: wrapped_key(&keys),
        };
        // without attachments nothing asks for them, and an agent from
        // before them has the same MAC
        db.left_out_keys = vec![item_key(None)];
        db.entries[0].key = Some(wrapped_key(&keys));
        assert!(trusted(&keys, &db).is_some());

        db.entries[0].attachments = Some(vec![attachment(&keys, "a")]);
        db.left_out_keys.push(item_key(Some("org")));
        db.known_mac = Some(macs(&keys, &known_of(&db)).known);
        let known = trusted(&keys, &db).unwrap();
        assert_eq!(known.item_keys().count(), 3);
        db.left_out_keys.reverse();
        assert!(trusted(&keys, &db).is_some());
        // left out, changed or of another organization
        let left_out = db.left_out_keys.clone();
        for changed in [
            vec![],
            left_out[..1].to_vec(),
            vec![left_out[0].clone(), item_key(None)],
            left_out
                .iter()
                .map(|item| rbw::db::ItemKey {
                    org_id: None,
                    key: item.key.clone(),
                })
                .collect(),
        ] {
            db.left_out_keys = changed;
            assert!(trusted(&keys, &db).is_none());
        }
        db.left_out_keys = left_out;
        db.entries[0].key = None;
        assert!(trusted(&keys, &db).is_none());
    }

    #[test]
    fn the_mac_vouches_for_attachments_too() {
        let keys = keys(37);
        // of a local copy from before attachments, and of a vault without
        // any
        let mut db = db(&keys);
        let mac = db.known_mac.clone();
        assert!(trusted(&keys, &db).is_some());
        for entry in &mut db.entries {
            entry.attachments = Some(vec![]);
        }
        assert!(trusted(&keys, &db).is_some());

        db.entries[0].attachments = Some(vec![attachment(&keys, "a")]);
        assert!(trusted(&keys, &db).is_none());
        db.known_mac = Some(macs(&keys, &known_of(&db)).known);
        assert_ne!(db.known_mac, mac);
        assert_eq!(trusted(&keys, &db), Some(known_of(&db)));
        // moved to an entry without reprompt, swapped for others, or left
        // out, as by a version that doesn't know them
        let attachments = db.entries[0].attachments.take();
        assert!(trusted(&keys, &db).is_none());
        db.entries[3].attachments = attachments;
        assert!(trusted(&keys, &db).is_none());
        let [a, b] = ["a", "b"].map(|id| attachment(&keys, id));
        db.entries[0].attachments = Some(vec![a.clone()]);
        db.entries[3].attachments = Some(vec![b.clone()]);
        db.known_mac = Some(macs(&keys, &known_of(&db)).known);
        assert!(trusted(&keys, &db).is_some());
        for (first, second) in [
            (
                rbw::db::Attachment {
                    key: b.key.clone(),
                    ..a.clone()
                },
                rbw::db::Attachment {
                    key: a.key.clone(),
                    ..b.clone()
                },
            ),
            (
                rbw::db::Attachment {
                    file_name: b.file_name.clone(),
                    ..a.clone()
                },
                rbw::db::Attachment {
                    file_name: a.file_name,
                    ..b
                },
            ),
        ] {
            db.entries[0].attachments = Some(vec![first]);
            db.entries[3].attachments = Some(vec![second]);
            assert!(trusted(&keys, &db).is_none());
        }
    }

    // Which item each key belongs to, which only the MAC of the keys says for
    // a vault without attachments.
    #[test]
    fn the_keys_of_items_are_vouched_for_apart() {
        let keys = keys(37);
        let mut db = db(&keys);
        for (i, entry) in db.entries.iter_mut().enumerate() {
            entry.key = Some(encrypt(&keys, &format!("key {i}")));
        }
        // an agent from before that MAC wrote the copy
        db.known_mac = Some(macs(&keys, &known_of(&db)).known);
        db.item_keys_mac = None;
        let old = trusted(&keys, &db).unwrap();
        assert!(!old.item_keys_vouched());
        // one that doesn't know the keys vouches for none
        assert_eq!(macs(&keys, &old).item_keys, None);

        let refreshed = macs(&keys, &known_of(&db));
        db.item_keys_mac = refreshed.item_keys;
        // Rewrapping the SSH item's key changes its snapshot too.
        db.ssh_entries_mac = refreshed.ssh_entries;
        let known = trusted(&keys, &db).unwrap();
        assert!(known.item_keys_vouched());
        assert_eq!(known, known_of(&db));

        // the first entry has reprompt, the fourth doesn't
        let (closed, open) =
            (db.entries[0].key.clone(), db.entries[3].key.clone());
        for (first, fourth) in [(open, closed.clone()), (None, closed)] {
            db.entries[0].key = first;
            db.entries[3].key = fourth;
            let known = trusted(&keys, &db).unwrap();
            assert!(!known.item_keys_vouched());
        }
    }

    fn known_of(db: &rbw::db::Db) -> Known {
        Known::new(
            &db.entries,
            &db.folders,
            &db.collections,
            &db.left_out_keys,
        )
    }

    #[test]
    fn the_mac_vouches_for_the_vault_with_the_vault_key() {
        let keys = keys(37);
        let db = db(&keys);
        let known = known_of(&db);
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
        db.known_mac = Some(macs(&keys, &known_of(&db)).reprompt);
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
        let known = known_of(&db);
        assert_eq!(
            macs(&keys, &known).reprompt,
            older_mac(&keys, &db.entries)
        );
    }
}
