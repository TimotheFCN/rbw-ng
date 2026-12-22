use crate::prelude::*;

use std::io::{Read as _, Write as _};

use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

#[derive(
    serde::Serialize, serde::Deserialize, Debug, Clone, Eq, PartialEq,
)]
pub struct Entry {
    pub id: String,
    pub org_id: Option<String>,
    // the collections of the organization the entry is in, by id. dbs from
    // before rbw-ng 1.21 don't have them until the next sync.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub collection_ids: Vec<String>,
    pub folder: Option<String>,
    pub folder_id: Option<String>,
    pub name: String,
    pub data: EntryData,
    pub fields: Vec<Field>,
    pub notes: Option<String>,
    pub history: Vec<HistoryEntry>,
    pub key: Option<String>,
    pub master_password_reprompt: crate::api::CipherRepromptType,
    // when the server last changed the entry, as the server wrote it. edits
    // send it back so the server can refuse to overwrite a newer change.
    // dbs from before rbw-ng 1.19 don't have it until the next sync.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision_date: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub favorite: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub archived: bool,
    // in a collection this account can only read
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub read_only: bool,
    // The item of a V2 account, sealed as one blob (see blob.rs): its name,
    // data, fields, notes and history above are then empty, and its data
    // only says its type.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blob: Option<String>,
    // The entry's attachments, which a V2 account keeps outside the blob.
    // None when they aren't known: dbs from before rbw-ng 1.23 don't have
    // them until the next sync.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attachments: Option<Vec<Attachment>>,
}

impl Entry {
    pub fn master_password_reprompt(&self) -> bool {
        self.master_password_reprompt != crate::api::CipherRepromptType::None
    }

    // Whether the entry turns up when looking for entries: in lists,
    // searches, lookups by name or address, and the SSH agent's keys.
    // Archived entries don't, as in the official clients; they are still
    // found by their id.
    pub fn discoverable(&self) -> bool {
        !self.archived
    }

    // Whether the entry is a login with an authenticator (TOTP) key, which
    // tells without decrypting the key.
    pub fn has_totp(&self) -> bool {
        matches!(self.data, EntryData::Login { totp: Some(_), .. })
    }

    // The entry's attachments, none if they aren't known yet. Their names
    // and keys aren't among the values below, which are those a sealed item
    // seals.
    pub fn attachments(&self) -> &[Attachment] {
        self.attachments.as_deref().unwrap_or_default()
    }

    // The encrypted values that an entry with master password reprompt
    // keeps closed: all but its name and what a list shows of it (a login's
    // username and addresses, a card's brand, an identity's title and names,
    // an SSH key's public key and fingerprint). The official clients show
    // no more of such an entry before the password.
    pub fn protected_values(&self) -> Vec<&str> {
        let mut values = vec![self.notes.as_deref()];
        for field in &self.fields {
            values.extend([field.name.as_deref(), field.value.as_deref()]);
        }
        values.extend(
            self.history
                .iter()
                .map(|history| Some(history.password.as_str())),
        );
        match &self.data {
            EntryData::Login {
                username: _,
                password,
                totp,
                uris: _,
            } => values.extend([password.as_deref(), totp.as_deref()]),
            EntryData::Card {
                cardholder_name,
                number,
                brand: _,
                exp_month,
                exp_year,
                code,
            } => values.extend([
                cardholder_name.as_deref(),
                number.as_deref(),
                exp_month.as_deref(),
                exp_year.as_deref(),
                code.as_deref(),
            ]),
            EntryData::Identity {
                title: _,
                first_name: _,
                middle_name: _,
                last_name: _,
                address1,
                address2,
                address3,
                city,
                state,
                postal_code,
                country,
                phone,
                email,
                ssn,
                license_number,
                passport_number,
                username,
            } => values.extend([
                address1.as_deref(),
                address2.as_deref(),
                address3.as_deref(),
                city.as_deref(),
                state.as_deref(),
                postal_code.as_deref(),
                country.as_deref(),
                phone.as_deref(),
                email.as_deref(),
                ssn.as_deref(),
                license_number.as_deref(),
                passport_number.as_deref(),
                username.as_deref(),
            ]),
            EntryData::SecureNote => {}
            EntryData::SshKey {
                private_key,
                public_key: _,
                fingerprint: _,
            } => values.push(private_key.as_deref()),
        }
        values.into_iter().flatten().collect()
    }

    // Every encrypted value of the entry, the ones that map_values maps,
    // without making a copy of the entry.
    pub fn values(&self) -> Vec<&str> {
        let mut values = self.protected_values();
        values.push(&self.name);
        let listed = match &self.data {
            EntryData::Login { username, uris, .. } => {
                values.extend(uris.iter().map(|uri| uri.uri.as_str()));
                vec![username]
            }
            EntryData::Card { brand, .. } => vec![brand],
            EntryData::Identity {
                title,
                first_name,
                middle_name,
                last_name,
                ..
            } => vec![title, first_name, middle_name, last_name],
            EntryData::SecureNote => vec![],
            EntryData::SshKey {
                public_key,
                fingerprint,
                ..
            } => vec![public_key, fingerprint],
        };
        values.extend(listed.into_iter().filter_map(Option::as_deref));
        values
    }

    // Wipes the values that map_values maps, of an entry that holds them
    // in plaintext (see PlainEntry).
    pub fn wipe_values(&mut self) {
        use zeroize::Zeroize as _;

        self.name.zeroize();
        self.notes.zeroize();
        match &mut self.data {
            EntryData::Login {
                username,
                password,
                totp,
                uris,
            } => {
                for value in [username, password, totp] {
                    value.zeroize();
                }
                for uri in uris {
                    uri.uri.zeroize();
                }
            }
            EntryData::Card {
                cardholder_name,
                number,
                brand,
                exp_month,
                exp_year,
                code,
            } => {
                for value in [
                    cardholder_name,
                    number,
                    brand,
                    exp_month,
                    exp_year,
                    code,
                ] {
                    value.zeroize();
                }
            }
            EntryData::Identity {
                title,
                first_name,
                middle_name,
                last_name,
                address1,
                address2,
                address3,
                city,
                state,
                postal_code,
                country,
                phone,
                email,
                ssn,
                license_number,
                passport_number,
                username,
            } => {
                for value in [
                    title,
                    first_name,
                    middle_name,
                    last_name,
                    address1,
                    address2,
                    address3,
                    city,
                    state,
                    postal_code,
                    country,
                    phone,
                    email,
                    ssn,
                    license_number,
                    passport_number,
                    username,
                ] {
                    value.zeroize();
                }
            }
            EntryData::SecureNote => {}
            EntryData::SshKey {
                private_key,
                public_key,
                fingerprint,
            } => {
                for value in [private_key, public_key, fingerprint] {
                    value.zeroize();
                }
            }
        }
        for field in &mut self.fields {
            field.name.zeroize();
            field.value.zeroize();
        }
        for entry in &mut self.history {
            entry.password.zeroize();
        }
    }

    // The entry with each of its encrypted values replaced by
    // `f(path, value)`, where the path names the value within the entry,
    // such as "name", "data.password", "fields.0.value" or "history.1". A
    // URI's checksum is left out: it goes with an encrypted URI.
    pub fn map_values<E>(
        &self,
        mut f: impl FnMut(&str, &str) -> std::result::Result<String, E>,
    ) -> std::result::Result<Self, E> {
        let mut opt = |path: &str, value: &Option<String>| {
            value.as_deref().map(|value| f(path, value)).transpose()
        };
        let data = match &self.data {
            EntryData::Login {
                username,
                password,
                totp,
                uris,
            } => EntryData::Login {
                username: opt("data.username", username)?,
                password: opt("data.password", password)?,
                totp: opt("data.totp", totp)?,
                uris: uris
                    .iter()
                    .enumerate()
                    .map(|(i, uri)| {
                        Ok(Uri {
                            uri: opt(
                                &format!("data.uris.{i}"),
                                &Some(uri.uri.clone()),
                            )?
                            .unwrap_or_default(),
                            match_type: uri.match_type,
                            uri_checksum: None,
                        })
                    })
                    .collect::<std::result::Result<_, E>>()?,
            },
            EntryData::Card {
                cardholder_name,
                number,
                brand,
                exp_month,
                exp_year,
                code,
            } => EntryData::Card {
                cardholder_name: opt(
                    "data.cardholder_name",
                    cardholder_name,
                )?,
                number: opt("data.number", number)?,
                brand: opt("data.brand", brand)?,
                exp_month: opt("data.exp_month", exp_month)?,
                exp_year: opt("data.exp_year", exp_year)?,
                code: opt("data.code", code)?,
            },
            EntryData::Identity {
                title,
                first_name,
                middle_name,
                last_name,
                address1,
                address2,
                address3,
                city,
                state,
                postal_code,
                country,
                phone,
                email,
                ssn,
                license_number,
                passport_number,
                username,
            } => EntryData::Identity {
                title: opt("data.title", title)?,
                first_name: opt("data.first_name", first_name)?,
                middle_name: opt("data.middle_name", middle_name)?,
                last_name: opt("data.last_name", last_name)?,
                address1: opt("data.address1", address1)?,
                address2: opt("data.address2", address2)?,
                address3: opt("data.address3", address3)?,
                city: opt("data.city", city)?,
                state: opt("data.state", state)?,
                postal_code: opt("data.postal_code", postal_code)?,
                country: opt("data.country", country)?,
                phone: opt("data.phone", phone)?,
                email: opt("data.email", email)?,
                ssn: opt("data.ssn", ssn)?,
                license_number: opt("data.license_number", license_number)?,
                passport_number: opt(
                    "data.passport_number",
                    passport_number,
                )?,
                username: opt("data.username", username)?,
            },
            EntryData::SecureNote => EntryData::SecureNote,
            EntryData::SshKey {
                private_key,
                public_key,
                fingerprint,
            } => EntryData::SshKey {
                private_key: opt("data.private_key", private_key)?,
                public_key: opt("data.public_key", public_key)?,
                fingerprint: opt("data.fingerprint", fingerprint)?,
            },
        };
        let fields = self
            .fields
            .iter()
            .enumerate()
            .map(|(i, field)| {
                Ok(Field {
                    name: opt(&format!("fields.{i}.name"), &field.name)?,
                    value: opt(&format!("fields.{i}.value"), &field.value)?,
                    ..field.clone()
                })
            })
            .collect::<std::result::Result<_, E>>()?;
        let history = self
            .history
            .iter()
            .enumerate()
            .map(|(i, entry)| {
                Ok(HistoryEntry {
                    last_used_date: entry.last_used_date.clone(),
                    password: opt(
                        &format!("history.{i}"),
                        &Some(entry.password.clone()),
                    )?
                    .unwrap_or_default(),
                })
            })
            .collect::<std::result::Result<_, E>>()?;
        Ok(Self {
            name: opt("name", &Some(self.name.clone()))?.unwrap_or_default(),
            notes: opt("notes", &self.notes)?,
            data,
            fields,
            history,
            ..self.clone()
        })
    }
}

#[derive(serde::Serialize, Debug, Clone, Eq, PartialEq)]
pub struct Uri {
    pub uri: String,
    pub match_type: Option<crate::api::UriMatchType>,
    // the encrypted sha256 of the uri, which the official clients check
    // before they show the uri of an entry that has its own key. sync
    // doesn't store it, so that older versions can still read the db: rbw
    // sets it only on uris it encrypts for a request, and an edit takes the
    // checksums of unchanged uris from the server.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uri_checksum: Option<String>,
}

// backwards compatibility
impl<'de> serde::Deserialize<'de> for Uri {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct StringOrUri;
        impl<'de> serde::de::Visitor<'de> for StringOrUri {
            type Value = Uri;

            fn expecting(
                &self,
                formatter: &mut std::fmt::Formatter,
            ) -> std::fmt::Result {
                formatter.write_str("uri")
            }

            fn visit_str<E>(
                self,
                value: &str,
            ) -> std::result::Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                Ok(Uri {
                    uri: value.to_string(),
                    match_type: None,
                    uri_checksum: None,
                })
            }

            fn visit_map<M>(
                self,
                mut map: M,
            ) -> std::result::Result<Self::Value, M::Error>
            where
                M: serde::de::MapAccess<'de>,
            {
                let mut uri = None;
                let mut match_type = None;
                let mut uri_checksum = None;
                while let Some(key) = map.next_key()? {
                    match key {
                        "uri" => {
                            if uri.is_some() {
                                return Err(
                                    serde::de::Error::duplicate_field("uri"),
                                );
                            }
                            uri = Some(map.next_value()?);
                        }
                        "match_type" => {
                            if match_type.is_some() {
                                return Err(
                                    serde::de::Error::duplicate_field(
                                        "match_type",
                                    ),
                                );
                            }
                            match_type = map.next_value()?;
                        }
                        "uri_checksum" => {
                            if uri_checksum.is_some() {
                                return Err(
                                    serde::de::Error::duplicate_field(
                                        "uri_checksum",
                                    ),
                                );
                            }
                            uri_checksum = map.next_value()?;
                        }
                        _ => {
                            return Err(serde::de::Error::unknown_field(
                                key,
                                &["uri", "match_type", "uri_checksum"],
                            ))
                        }
                    }
                }

                uri.map_or_else(
                    || Err(serde::de::Error::missing_field("uri")),
                    |uri| {
                        Ok(Self::Value {
                            uri,
                            match_type,
                            uri_checksum,
                        })
                    },
                )
            }
        }

        deserializer.deserialize_any(StringOrUri)
    }
}

#[derive(
    serde::Serialize, serde::Deserialize, Debug, Clone, Eq, PartialEq,
)]
pub enum EntryData {
    Login {
        username: Option<String>,
        password: Option<String>,
        totp: Option<String>,
        uris: Vec<Uri>,
    },
    Card {
        cardholder_name: Option<String>,
        number: Option<String>,
        brand: Option<String>,
        exp_month: Option<String>,
        exp_year: Option<String>,
        code: Option<String>,
    },
    Identity {
        title: Option<String>,
        first_name: Option<String>,
        middle_name: Option<String>,
        last_name: Option<String>,
        address1: Option<String>,
        address2: Option<String>,
        address3: Option<String>,
        city: Option<String>,
        state: Option<String>,
        postal_code: Option<String>,
        country: Option<String>,
        phone: Option<String>,
        email: Option<String>,
        ssn: Option<String>,
        license_number: Option<String>,
        passport_number: Option<String>,
        username: Option<String>,
    },
    SecureNote,
    SshKey {
        private_key: Option<String>,
        public_key: Option<String>,
        fingerprint: Option<String>,
    },
}

#[derive(
    serde::Serialize, serde::Deserialize, Debug, Clone, Eq, PartialEq,
)]
pub struct Field {
    pub ty: Option<crate::api::FieldType>,
    pub name: Option<String>,
    pub value: Option<String>,
    pub linked_id: Option<crate::api::LinkedIdType>,
}

// The key of an item, encrypted with the account's or its organization's.
#[derive(
    serde::Serialize,
    serde::Deserialize,
    Debug,
    Clone,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
)]
pub struct ItemKey {
    pub org_id: Option<String>,
    pub key: String,
}

// An item that the last sync had but that isn't among the entries, as rbw
// has no type for it or the server sent it without its values.
#[derive(
    serde::Serialize, serde::Deserialize, Debug, Clone, PartialEq, Eq,
)]
pub struct UnknownItem {
    pub id: String,
    // Bitwarden's number for the type, if the server sent one
    #[serde(rename = "type")]
    pub ty: Option<u8>,
}

// A file attached to an entry. Its contents stay on the server.
#[derive(
    serde::Serialize, serde::Deserialize, Debug, Clone, Eq, PartialEq,
)]
pub struct Attachment {
    pub id: String,
    // encrypted with the entry's key, or with the account's or the
    // organization's when the entry has none
    pub file_name: String,
    // the key of the file's contents, encrypted like the name. Attachments
    // from before Bitwarden gave them keys have none: the account's or the
    // organization's key encrypts their contents.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    // of the encrypted file, in bytes
    pub size: u64,
}

#[derive(
    serde::Serialize, serde::Deserialize, Debug, Clone, Eq, PartialEq,
)]
pub struct Folder {
    pub id: String,
    // encrypted
    pub name: String,
}

#[derive(
    serde::Serialize, serde::Deserialize, Debug, Clone, Eq, PartialEq,
)]
pub struct Organization {
    pub id: String,
    // in plain text, as the server sends it
    pub name: String,
}

#[derive(
    serde::Serialize, serde::Deserialize, Debug, Clone, Eq, PartialEq,
)]
pub struct Collection {
    pub id: String,
    pub org_id: String,
    // encrypted with the organization's key
    pub name: String,
    // what this account may do with the collection's entries, as the
    // server says it
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub read_only: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub hide_passwords: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub manage: bool,
}

// An entry whose values are in plaintext, as an opened sealed item gives
// them (see blob::Content::to_entry), wiped when it is dropped.
pub struct PlainEntry(pub Entry);

impl std::ops::Deref for PlainEntry {
    type Target = Entry;

    fn deref(&self) -> &Entry {
        &self.0
    }
}

impl Drop for PlainEntry {
    fn drop(&mut self) {
        self.0.wipe_values();
    }
}

#[derive(
    serde::Serialize, serde::Deserialize, Debug, Clone, Eq, PartialEq,
)]
pub struct HistoryEntry {
    pub last_used_date: String,
    pub password: String,
}

#[derive(serde::Serialize, serde::Deserialize, Default, Debug)]
pub struct Db {
    pub access_token: Option<String>,
    pub refresh_token: Option<String>,

    pub kdf: Option<crate::api::KdfType>,
    pub iterations: Option<u32>,
    pub memory: Option<u32>,
    pub parallelism: Option<u32>,
    pub protected_key: Option<String>,
    pub protected_private_key: Option<String>,
    pub protected_org_keys: std::collections::HashMap<String, String>,
    // the signed keys of a V2 account; V1 accounts have none
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_keys: Option<AccountKeys>,
    // the highest security version that the account's signed security
    // state had when it unlocked here. A server could serve older keys and
    // an older signed state again, which still verify; rbw refuses them
    // (see actions::unlock_with_key). Accounts that never unlocked here as
    // V2 have none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub security_version: Option<u64>,

    pub user_id: Option<String>,

    pub entries: Vec<Entry>,
    // every folder, also the empty ones. dbs from before rbw-ng 1.19 don't
    // have them until the next sync.
    #[serde(default)]
    pub folders: Vec<Folder>,
    // the organizations the account is in, and the collections of them it
    // can see. dbs from before rbw-ng 1.21 don't have them until the next
    // sync.
    #[serde(default)]
    pub organizations: Vec<Organization>,
    #[serde(default)]
    pub collections: Vec<Collection>,
    // the keys of the items that the last sync had but entries leaves out,
    // those in the trash and of types rbw doesn't know: the agent compares
    // the keys of attachments with them (see reprompt.rs)
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub left_out_keys: Vec<ItemKey>,
    // the items of types rbw doesn't know, but for those archived or in the
    // trash, for programs to say that a list isn't complete. None, which
    // isn't to be taken for no such items, in dbs from before rbw-ng 1.23
    // until the next sync.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unknown_items: Option<Vec<UnknownItem>>,
    // when the agent last synced, as RFC 3339
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_sync: Option<String>,
    // why the agent's most recent sync failed, until one succeeds
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "SyncError::lenient"
    )]
    pub sync_error: Option<SyncError>,
    // the agent's MAC of which values need the master password again, as
    // it learned them from the server, so that an agent started later can
    // trust the entries' reprompt flags without syncing first. rbw-ng
    // agents from before known_mac check this one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reprompt_mac: Option<String>,
    // the agent's MAC of every value of the vault, its sealed items and
    // the names of its folders and collections, with which need the master
    // password again, as it learned them from the server: an agent started
    // later then knows without syncing first which values it can place,
    // and asks for the master password for the others. Older versions
    // leave it out when they write the db, and the next agent syncs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub known_mac: Option<String>,
    // the agent's MAC of the items' keys, with which of them are of an entry
    // that needs the master password again. Without it, the agent syncs
    // before it encrypts anything with one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub item_keys_mac: Option<String>,
}

// What a V2 account signs with its ML-DSA key, which its account key
// encrypts.
#[derive(
    serde::Serialize, serde::Deserialize, Debug, Clone, PartialEq, Eq,
)]
pub struct AccountKeys {
    // the signing key: a type 7 cipherstring of a COSE key
    pub wrapped_signing_key: String,
    // the account's public key, signed (base64 COSE_Sign1)
    pub signed_public_key: String,
    // the account's security state, signed (base64 COSE_Sign1)
    pub security_state: String,
}

// The beginning of the db: whether the account is logged in and when the
// vault last synced, read without the entries and folders, which a status
// check has no use for and which can be large.
#[derive(serde::Deserialize, Default, Debug)]
pub struct DbMeta {
    pub access_token: Option<String>,
    pub refresh_token: Option<String>,
    pub kdf: Option<crate::api::KdfType>,
    pub iterations: Option<u32>,
    pub protected_key: Option<String>,
    #[serde(default)]
    pub last_sync: Option<String>,
    #[serde(default, deserialize_with = "SyncError::lenient")]
    pub sync_error: Option<SyncError>,
}

// Why the agent's most recent sync failed: a background sync, one a
// notification from the server started, rbw sync or the sync after a
// write. The sync that next succeeds clears it. rbw status shows it, so
// that a vault that quietly stopped syncing says why.
#[derive(
    serde::Serialize, serde::Deserialize, Debug, Clone, PartialEq, Eq,
)]
pub struct SyncError {
    // the error's code as RBW_ERROR_FORMAT=json prints it, such as
    // {"code":"network"} or {"code":"server","status":502}; kept as JSON
    // so that a code from a newer version doesn't keep the db from loading
    #[serde(flatten)]
    pub code: serde_json::Map<String, serde_json::Value>,
    // for people, without secrets (see redact)
    pub message: String,
    // when the sync failed, as RFC 3339
    pub at: String,
}

impl SyncError {
    // The longest message kept, in bytes: an error can quote a server's
    // answer.
    const MAX_MESSAGE: usize = 1024;

    // `secrets` are values the message must not show, such as the login's
    // tokens.
    pub fn new(
        error: &anyhow::Error,
        secrets: &[&str],
        at: std::time::SystemTime,
    ) -> Self {
        let code = match serde_json::to_value(crate::error::code(error)) {
            Ok(serde_json::Value::Object(code)) => code,
            _ => serde_json::Map::from_iter([(
                "code".to_string(),
                serde_json::Value::from("other"),
            )]),
        };
        let mut message = redact(&format!("{error:#}"), secrets);
        if message.len() > Self::MAX_MESSAGE {
            let mut end = Self::MAX_MESSAGE;
            while !message.is_char_boundary(end) {
                end -= 1;
            }
            message.truncate(end);
            message.push('…');
        }
        Self {
            code,
            message,
            at: crate::api::format_rfc3339(at),
        }
    }

    // The code alone, such as network.
    pub fn code(&self) -> &str {
        self.code
            .get("code")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("other")
    }

    // A sync error that doesn't read, as from a newer version that keeps
    // it differently, is no reason to fail to load the db.
    fn lenient<'de, D>(
        deserializer: D,
    ) -> std::result::Result<Option<Self>, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let value: Option<serde_json::Value> =
            serde::Deserialize::deserialize(deserializer)?;
        Ok(value
            .and_then(|value| serde_json::from_value::<Self>(value).ok())
            .filter(|error| {
                error
                    .code
                    .get("code")
                    .is_some_and(serde_json::Value::is_string)
            }))
    }
}

// A message without the given secrets, and with the addresses in it cut
// down to their scheme, host, port and path: the credentials, query or
// fragment of an address can carry a token. An address runs up to the next
// whitespace, so that no character it may hold unencoded ends it early.
// Nothing is kept from its first ? or #, nor before the last @ ahead of
// them; an @ after them leaves it unclear where the credentials end, and
// an address with one, or that doesn't parse, is left out whole.
fn redact(message: &str, secrets: &[&str]) -> String {
    let mut message = message.to_string();
    for secret in secrets.iter().filter(|secret| !secret.is_empty()) {
        message = message.replace(secret, "[redacted]");
    }
    let scheme_char =
        |c: char| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.');
    let mut redacted = String::with_capacity(message.len());
    let mut rest = message.as_str();
    while let Some(sep) = rest.find("://") {
        let start = rest[..sep]
            .char_indices()
            .rev()
            .find(|&(_, c)| !scheme_char(c))
            .map_or(0, |(i, c)| i + c.len_utf8());
        let end = rest[sep..]
            .find(char::is_whitespace)
            .map_or(rest.len(), |i| sep + i);
        redacted.push_str(&rest[..sep]);
        redacted.push_str("://");
        let after = &rest[sep + 3..end];
        let (kept, cut) =
            after.split_at(after.find(['?', '#']).unwrap_or(after.len()));
        let kept = kept.rsplit('@').next().unwrap_or_default();
        let parses =
            url::Url::parse(&format!("{}://{kept}", &rest[start..sep]))
                .is_ok();
        if start < sep && !cut.contains('@') && parses {
            redacted.push_str(kept);
        } else {
            redacted.push_str("[redacted]");
        }
        rest = &rest[end..];
    }
    redacted.push_str(rest);
    redacted
}

impl DbMeta {
    // The db at this path, of any profile.
    pub fn load_from(file: std::path::PathBuf) -> Result<Self> {
        let json = std::fs::read(&file).map_err(|source| Error::LoadDb {
            source,
            file: file.clone(),
        })?;
        serde_json::from_slice(&json)
            .map_err(|source| Error::LoadDbJson { source, file })
    }

    // The same as Db::needs_login.
    pub fn needs_login(&self) -> bool {
        self.access_token.is_none()
            || self.refresh_token.is_none()
            || self.iterations.is_none()
            || self.kdf.is_none()
            || self.protected_key.is_none()
    }
}

// A temporary file in the same directory as the db (or the config), so that
// renaming it over the file is atomic. Unique per process and per save.
pub(crate) fn temp_file(file: &std::path::Path) -> std::path::PathBuf {
    static COUNTER: std::sync::atomic::AtomicU64 =
        std::sync::atomic::AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    // unwrap is safe here because the db file always has a file name
    let mut name = file.file_name().unwrap().to_os_string();
    name.push(format!(".{}.{n}.tmp", std::process::id()));
    file.with_file_name(name)
}

// Removes a file and the temporary files that saving it left behind: an
// agent that is told to quit exits at once, also between writing a
// temporary file and renaming it. Fine if there is nothing to remove.
pub fn remove_with_temp_files(file: &std::path::Path) -> std::io::Result<()> {
    // the temporary files first, as one may still become the file
    let temp_files = remove_temp_files(file);
    let removed = remove_if_there(file);
    temp_files.and(removed)
}

fn remove_temp_files(file: &std::path::Path) -> std::io::Result<()> {
    let (Some(dir), Some(name)) = (file.parent(), file.file_name()) else {
        return Ok(());
    };
    let entries = match std::fs::read_dir(dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        entries => entries?,
    };
    let mut res = Ok(());
    for entry in entries {
        let entry = entry?;
        if is_temp_file(&entry.file_name(), name) {
            // one that can't be removed doesn't keep the others
            let removed = remove_if_there(&entry.path());
            res = res.and(removed);
        }
    }
    res
}

// Whether temp_file made this name for a file called `name`.
fn is_temp_file(candidate: &std::ffi::OsStr, name: &std::ffi::OsStr) -> bool {
    use std::os::unix::ffi::OsStrExt as _;

    let number = |s: &[u8]| !s.is_empty() && s.iter().all(u8::is_ascii_digit);
    candidate
        .as_bytes()
        .strip_prefix(name.as_bytes())
        .and_then(|rest| rest.strip_prefix(b"."))
        .and_then(|rest| rest.strip_suffix(b".tmp"))
        .is_some_and(|numbers| {
            let parts: Vec<_> = numbers.split(|b| *b == b'.').collect();
            matches!(parts[..], [pid, n] if number(pid) && number(n))
        })
}

fn remove_if_there(file: &std::path::Path) -> std::io::Result<()> {
    match std::fs::remove_file(file) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        res => res,
    }
}

impl Db {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn load(server: &str, email: &str) -> Result<Self> {
        let file = crate::dirs::db_file(server, email);
        let mut fh =
            std::fs::File::open(&file).map_err(|source| Error::LoadDb {
                source,
                file: file.clone(),
            })?;
        let mut json = String::new();
        fh.read_to_string(&mut json)
            .map_err(|source| Error::LoadDb {
                source,
                file: file.clone(),
            })?;
        let slf: Self = serde_json::from_str(&json)
            .map_err(|source| Error::LoadDbJson { source, file })?;
        Ok(slf)
    }

    pub async fn load_async(server: &str, email: &str) -> Result<Self> {
        let file = crate::dirs::db_file(server, email);
        let mut fh =
            tokio::fs::File::open(&file).await.map_err(|source| {
                Error::LoadDbAsync {
                    source,
                    file: file.clone(),
                }
            })?;
        let mut json = String::new();
        fh.read_to_string(&mut json).await.map_err(|source| {
            Error::LoadDbAsync {
                source,
                file: file.clone(),
            }
        })?;
        let slf: Self = serde_json::from_str(&json)
            .map_err(|source| Error::LoadDbJson { source, file })?;
        Ok(slf)
    }

    // See DbMeta.
    pub fn load_meta(server: &str, email: &str) -> Result<DbMeta> {
        DbMeta::load_from(crate::dirs::db_file(server, email))
    }

    // See DbMeta.
    pub async fn load_meta_async(
        server: &str,
        email: &str,
    ) -> Result<DbMeta> {
        let file = crate::dirs::db_file(server, email);
        let json = tokio::fs::read(&file).await.map_err(|source| {
            Error::LoadDbAsync {
                source,
                file: file.clone(),
            }
        })?;
        serde_json::from_slice(&json)
            .map_err(|source| Error::LoadDbJson { source, file })
    }

    // Writes to a temporary file next to the db and renames it into place,
    // so the agent and the command line, which both read and write the db,
    // never see a partly written file.
    pub fn save(&self, server: &str, email: &str) -> Result<()> {
        use std::os::unix::fs::OpenOptionsExt as _;

        let file = crate::dirs::db_file(server, email);
        let json = serde_json::to_string(self).map_err(|source| {
            Error::SaveDbJson {
                source,
                file: file.clone(),
            }
        })?;
        // unwrap is safe here because Self::filename is explicitly
        // constructed as a filename in a directory
        std::fs::create_dir_all(file.parent().unwrap()).map_err(
            |source| Error::SaveDb {
                source,
                file: file.clone(),
            },
        )?;
        let temp = temp_file(&file);
        let res = (|| {
            let mut fh = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&temp)?;
            fh.write_all(json.as_bytes())?;
            fh.sync_all()?;
            std::fs::rename(&temp, &file)
        })();
        if res.is_err() {
            let _ = std::fs::remove_file(&temp);
        }
        res.map_err(|source| Error::SaveDb { source, file })
    }

    // See save.
    pub async fn save_async(&self, server: &str, email: &str) -> Result<()> {
        let file = crate::dirs::db_file(server, email);
        let json = serde_json::to_string(self).map_err(|source| {
            Error::SaveDbJson {
                source,
                file: file.clone(),
            }
        })?;
        // unwrap is safe here because Self::filename is explicitly
        // constructed as a filename in a directory
        tokio::fs::create_dir_all(file.parent().unwrap())
            .await
            .map_err(|source| Error::SaveDbAsync {
                source,
                file: file.clone(),
            })?;
        let temp = temp_file(&file);
        let res = async {
            let mut fh = tokio::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&temp)
                .await?;
            fh.write_all(json.as_bytes()).await?;
            fh.sync_all().await?;
            tokio::fs::rename(&temp, &file).await
        }
        .await;
        if res.is_err() {
            let _ = tokio::fs::remove_file(&temp).await;
        }
        res.map_err(|source| Error::SaveDbAsync { source, file })
    }

    pub fn remove(server: &str, email: &str) -> Result<()> {
        let file = crate::dirs::db_file(server, email);
        remove_with_temp_files(&file)
            .map_err(|source| Error::RemoveDb { source, file })
    }

    pub fn needs_login(&self) -> bool {
        self.access_token.is_none()
            || self.refresh_token.is_none()
            || self.iterations.is_none()
            || self.kdf.is_none()
            || self.protected_key.is_none()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn removing_a_file_takes_its_temporary_files_along() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("server:me@example.com.json");
        let kept = [
            "server:me@example.com.json.bak",
            "server:me@example.com.json.12.tmp",
            "server:me@example.com.json.12.x.tmp",
            "server:me@example.com.json.1.2.3.tmp",
            "server:me@example.com.jsonx.1.2.tmp",
            "server:also-me@example.com.json",
            "server:also-me@example.com.json.12.0.tmp",
        ];
        for name in kept {
            std::fs::write(dir.path().join(name), "").unwrap();
        }
        std::fs::write(&file, "").unwrap();
        std::fs::write(temp_file(&file), "").unwrap();
        std::fs::write(temp_file(&file), "").unwrap();

        remove_with_temp_files(&file).unwrap();
        let left: std::collections::BTreeSet<_> =
            std::fs::read_dir(dir.path())
                .unwrap()
                .map(|entry| {
                    entry.unwrap().file_name().into_string().unwrap()
                })
                .collect();
        assert_eq!(left, kept.map(String::from).into());

        // also when only a temporary file is left, and when nothing is
        let temp = temp_file(&file);
        std::fs::write(&temp, "").unwrap();
        remove_with_temp_files(&file).unwrap();
        assert!(!temp.exists());
        remove_with_temp_files(&file).unwrap();
        remove_with_temp_files(&dir.path().join("none/file")).unwrap();
    }

    #[test]
    fn the_meta_of_a_db_skips_its_entries() {
        let mut db = Db::new();
        let meta: DbMeta =
            serde_json::from_str(&serde_json::to_string(&db).unwrap())
                .unwrap();
        assert!(meta.needs_login() && db.needs_login());

        db.access_token = Some("access".to_string());
        db.refresh_token = Some("refresh".to_string());
        db.kdf = Some(crate::api::KdfType::Argon2id);
        db.iterations = Some(3);
        db.protected_key = Some("2.key".to_string());
        db.last_sync = Some("2026-11-26T10:00:00Z".to_string());
        db.entries.push(Entry {
            id: "id".to_string(),
            org_id: None,
            collection_ids: vec![],
            folder: None,
            folder_id: None,
            name: "2.name".to_string(),
            data: EntryData::SecureNote,
            fields: vec![],
            notes: None,
            history: vec![],
            key: None,
            master_password_reprompt: crate::api::CipherRepromptType::None,
            revision_date: None,
            favorite: false,
            archived: false,
            read_only: false,
            blob: None,
            attachments: None,
        });
        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(file.path(), serde_json::to_string(&db).unwrap())
            .unwrap();
        let meta = DbMeta::load_from(file.path().to_path_buf()).unwrap();
        assert!(!meta.needs_login() && !db.needs_login());
        assert_eq!(meta.access_token.as_deref(), Some("access"));
        assert_eq!(meta.last_sync, db.last_sync);
        for missing in [
            |meta: &mut DbMeta| meta.access_token = None,
            |meta: &mut DbMeta| meta.refresh_token = None,
            |meta: &mut DbMeta| meta.kdf = None,
            |meta: &mut DbMeta| meta.iterations = None,
            |meta: &mut DbMeta| meta.protected_key = None,
        ] {
            let mut meta =
                DbMeta::load_from(file.path().to_path_buf()).unwrap();
            missing(&mut meta);
            assert!(meta.needs_login());
        }
    }

    fn sync_error(error: &anyhow::Error, secrets: &[&str]) -> SyncError {
        SyncError::new(
            error,
            secrets,
            std::time::UNIX_EPOCH
                + std::time::Duration::from_secs(1_798_797_600),
        )
    }

    #[test]
    fn a_sync_error_is_kept_with_its_code() {
        let error = sync_error(
            &anyhow::Error::new(crate::error::Error::request_failed(502, ""))
                .context("failed to sync database from server"),
            &[],
        );
        assert_eq!(error.code(), "server");
        assert_eq!(
            serde_json::to_string(&error).unwrap(),
            r#"{"code":"server","status":502,"message":"failed to sync database from server: api request returned error: 502","at":"2027-01-01T10:00:00Z"}"#
        );
        let error = sync_error(&anyhow::anyhow!("oops"), &[]);
        assert_eq!(error.code(), "other");
        let error = sync_error(
            &crate::error::coded(
                crate::protocol::ErrorCode::Network,
                "the server can't be reached",
            ),
            &[],
        );
        assert_eq!(error.code(), "network");

        let mut db = Db::new();
        db.last_sync = Some("2026-11-26T10:00:00Z".to_string());
        db.sync_error = Some(error.clone());
        let json = serde_json::to_string(&db).unwrap();
        let back: Db = serde_json::from_str(&json).unwrap();
        assert_eq!(back.sync_error.as_ref(), Some(&error));
        let meta: DbMeta = serde_json::from_str(&json).unwrap();
        assert_eq!(meta.sync_error.as_ref(), Some(&error));

        // a sync that succeeds clears it, and the db then has none
        db.sync_error = None;
        let json = serde_json::to_string(&db).unwrap();
        assert!(!json.contains("sync_error"), "{json}");
        let meta: DbMeta = serde_json::from_str(&json).unwrap();
        assert_eq!(meta.sync_error, None);
    }

    #[test]
    fn a_sync_error_that_doesnt_read_leaves_the_db_loading() {
        for sync_error in [
            "null",
            r#""network""#,
            r#"{"code":"network"}"#,
            r#"{"message":"m","at":"t"}"#,
            r#"{"message":"m","at":"t","code":7}"#,
            r#"{"message":"m","at":"t","code":null}"#,
        ] {
            let json = format!(
                r#"{{"access_token":null,"refresh_token":null,"kdf":null,
                    "iterations":null,"memory":null,"parallelism":null,
                    "protected_key":null,"protected_private_key":null,
                    "protected_org_keys":{{}},"user_id":null,"entries":[],
                    "sync_error":{sync_error}}}"#
            );
            let db: Db = serde_json::from_str(&json).unwrap();
            let meta: DbMeta = serde_json::from_str(&json).unwrap();
            assert_eq!(db.sync_error, None, "{sync_error}");
            assert_eq!(meta.sync_error, None, "{sync_error}");
        }
        // a code from a newer version
        let db: Db = serde_json::from_str(
            r#"{"access_token":null,"refresh_token":null,"kdf":null,
                "iterations":null,"memory":null,"parallelism":null,
                "protected_key":null,"protected_private_key":null,
                "protected_org_keys":{},"user_id":null,"entries":[],
                "sync_error":{"code":"brand_new","detail":1,
                    "message":"m","at":"2027-01-01T10:00:00Z"}}"#,
        )
        .unwrap();
        let error = db.sync_error.unwrap();
        assert_eq!(error.code(), "brand_new");
        assert_eq!(error.code.get("detail"), Some(&serde_json::json!(1)));
    }

    #[test]
    fn a_sync_error_shows_no_secrets() {
        let error = sync_error(
            &anyhow::anyhow!(
                "error sending request for url \
                 (https://user:hunter2@vault.example.com/api/sync?token=t0k#f): \
                 refused with access-token-value"
            ),
            &["access-token-value", ""],
        );
        assert_eq!(
            error.message,
            "error sending request for url \
             (https://vault.example.com/api/sync refused with [redacted]"
        );
        assert_eq!(
            redact("wss://h/hub?access_token=x and ws://h:1/ \"x\"", &[]),
            "wss://h/hub and ws://h:1/ \"x\""
        );
        assert_eq!(
            redact("not a url: ://x", &[]),
            "not a url: ://[redacted]"
        );
        assert_eq!(redact("http://[::1", &[]), "http://[redacted]");
        assert_eq!(redact("é://x y", &[]), "é://[redacted] y");
        // characters that an address can hold unencoded, and that would
        // end it early if they ended it
        assert_eq!(
            redact("(https://user:pa)ss@vault.example.com/api/sync)", &[]),
            "(https://vault.example.com/api/sync)"
        );
        assert_eq!(
            redact("(https://user:pa'ss@vault.example.com/api/sync)", &[]),
            "(https://vault.example.com/api/sync)"
        );
        assert_eq!(
            redact("https://h/api/sync?t=ab)cd&e=f", &[]),
            "https://h/api/sync"
        );
        assert_eq!(redact("https://u:p/w@h/a", &[]), "https://h/a");
        // an @ past a ? or #: where the credentials end is unclear
        assert_eq!(redact("https://u:1?w@h/", &[]), "https://[redacted]");
        assert_eq!(
            redact("https://h/a?mail=a@b.c x", &[]),
            "https://[redacted] x"
        );
        // in a sentence
        assert_eq!(
            redact(
                "failed for https://h/a?t=1, then (https://u:p@h/b): no",
                &[]
            ),
            "failed for https://h/a then (https://h/b): no"
        );
        assert_eq!(
            redact("url (http://127.0.0.1:8080/api/sync): refused", &[]),
            "url (http://127.0.0.1:8080/api/sync): refused"
        );

        let long = sync_error(&anyhow::anyhow!("é".repeat(1000)), &[]);
        assert!(
            long.message.len() <= SyncError::MAX_MESSAGE + '…'.len_utf8()
        );
        assert!(long.message.ends_with('…'));
    }

    #[test]
    fn a_db_from_before_collections_loads() {
        let db: Db = serde_json::from_str(
            r#"{"access_token":null,"refresh_token":null,"kdf":null,
                "iterations":null,"memory":null,"parallelism":null,
                "protected_key":null,"protected_private_key":null,
                "protected_org_keys":{"o1":"4.key"},"user_id":null,
                "entries":[{"id":"e1","org_id":"o1","folder":null,
                    "folder_id":null,"name":"2.n","data":"SecureNote",
                    "fields":[],"notes":null,"history":[],"key":null,
                    "master_password_reprompt":0}]}"#,
        )
        .unwrap();
        assert!(db.organizations.is_empty() && db.collections.is_empty());
        assert_eq!(db.entries[0].collection_ids, Vec::<String>::new());
    }

    #[test]
    fn organizations_and_collections_round_trip() {
        let mut db = Db::new();
        db.organizations.push(Organization {
            id: "o1".to_string(),
            name: "Family".to_string(),
        });
        db.collections.push(Collection {
            id: "c1".to_string(),
            org_id: "o1".to_string(),
            name: "2.name".to_string(),
            read_only: true,
            hide_passwords: false,
            manage: false,
        });
        let json = serde_json::to_string(&db).unwrap();
        assert!(!json.contains("hide_passwords"), "{json}");
        let back: Db = serde_json::from_str(&json).unwrap();
        assert_eq!(back.organizations, db.organizations);
        assert_eq!(back.collections, db.collections);
    }

    #[test]
    fn uri_checksum_stays_out_of_the_db() {
        let uri = Uri {
            uri: "2.uri".to_string(),
            match_type: None,
            uri_checksum: None,
        };
        let json = serde_json::to_string(&uri).unwrap();
        assert_eq!(json, r#"{"uri":"2.uri","match_type":null}"#);
        assert_eq!(serde_json::from_str::<Uri>(&json).unwrap(), uri);

        let uri = Uri {
            uri_checksum: Some("2.checksum".to_string()),
            ..uri
        };
        let json = serde_json::to_string(&uri).unwrap();
        assert_eq!(serde_json::from_str::<Uri>(&json).unwrap(), uri);
        assert_eq!(
            serde_json::from_str::<Uri>(r#""2.uri""#).unwrap().uri,
            "2.uri"
        );
    }
}
