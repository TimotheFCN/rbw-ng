// serde_repr generates some as conversions that we can't seem to silence from
// here, unfortunately
#![allow(clippy::as_conversions)]

use crate::prelude::*;

use rand::distr::SampleString as _;
use sha2::Digest as _;
use tokio::io::AsyncReadExt as _;

use crate::json::{
    DeserializeJsonWithPath as _, DeserializeJsonWithPathAsync as _,
};
use crate::proxy::{Proxies, UseProxies as _};
use crate::refusal::{one_line, Body, Refused as _, RefusedAsync as _};

#[derive(
    serde_repr::Serialize_repr,
    serde_repr::Deserialize_repr,
    Debug,
    Copy,
    Clone,
    PartialEq,
    Eq,
)]
#[repr(u8)]
pub enum UriMatchType {
    Domain = 0,
    Host = 1,
    StartsWith = 2,
    Exact = 3,
    RegularExpression = 4,
    Never = 5,
}

impl std::fmt::Display for UriMatchType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        #[allow(clippy::enum_glob_use)]
        use UriMatchType::*;
        let s = match self {
            Domain => "domain",
            Host => "host",
            StartsWith => "starts_with",
            Exact => "exact",
            RegularExpression => "regular_expression",
            Never => "never",
        };
        write!(f, "{s}")
    }
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum TwoFactorProviderType {
    Authenticator = 0,
    Email = 1,
    Duo = 2,
    Yubikey = 3,
    U2f = 4,
    Remember = 5,
    OrganizationDuo = 6,
    WebAuthn = 7,
    RecoveryCode = 8,
}

impl TwoFactorProviderType {
    pub const fn message(self) -> &'static str {
        match self {
            Self::Authenticator => "Enter the 6 digit verification code from your authenticator app.",
            Self::Yubikey => "Insert your Yubikey and push the button.",
            Self::Email => "Enter the PIN you received via email.",
            _ => "Enter the code."
        }
    }

    pub const fn header(self) -> &'static str {
        match self {
            Self::Authenticator => "Authenticator App",
            Self::Yubikey => "Yubikey",
            Self::Email => "Email Code",
            _ => "Two Factor Authentication",
        }
    }

    pub fn grab(&self) -> bool {
        !matches!(self, Self::Email)
    }
}

// A code the user typed to finish logging in.
#[derive(Debug, Clone, Copy)]
pub enum LoginCode<'a> {
    // A two-step login code from one of the account's providers.
    TwoFactor {
        provider: TwoFactorProviderType,
        token: &'a str,
    },
    // The one-time code Bitwarden emails to approve a device it has not
    // seen before, for accounts without two-step login.
    NewDevice(&'a str),
}

impl<'de> serde::Deserialize<'de> for TwoFactorProviderType {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct TwoFactorProviderTypeVisitor;
        impl serde::de::Visitor<'_> for TwoFactorProviderTypeVisitor {
            type Value = TwoFactorProviderType;

            fn expecting(
                &self,
                formatter: &mut std::fmt::Formatter,
            ) -> std::fmt::Result {
                formatter.write_str("two factor provider id")
            }

            fn visit_str<E>(
                self,
                value: &str,
            ) -> std::result::Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                value.parse().map_err(serde::de::Error::custom)
            }

            fn visit_u64<E>(
                self,
                value: u64,
            ) -> std::result::Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                std::convert::TryFrom::try_from(value)
                    .map_err(serde::de::Error::custom)
            }
        }

        deserializer.deserialize_any(TwoFactorProviderTypeVisitor)
    }
}

impl std::convert::TryFrom<u64> for TwoFactorProviderType {
    type Error = Error;

    fn try_from(ty: u64) -> Result<Self> {
        match ty {
            0 => Ok(Self::Authenticator),
            1 => Ok(Self::Email),
            2 => Ok(Self::Duo),
            3 => Ok(Self::Yubikey),
            4 => Ok(Self::U2f),
            5 => Ok(Self::Remember),
            6 => Ok(Self::OrganizationDuo),
            7 => Ok(Self::WebAuthn),
            8 => Ok(Self::RecoveryCode),
            _ => Err(Error::InvalidTwoFactorProvider {
                ty: format!("{ty}"),
            }),
        }
    }
}

impl std::str::FromStr for TwoFactorProviderType {
    type Err = Error;

    fn from_str(ty: &str) -> Result<Self> {
        match ty {
            "0" => Ok(Self::Authenticator),
            "1" => Ok(Self::Email),
            "2" => Ok(Self::Duo),
            "3" => Ok(Self::Yubikey),
            "4" => Ok(Self::U2f),
            "5" => Ok(Self::Remember),
            "6" => Ok(Self::OrganizationDuo),
            "7" => Ok(Self::WebAuthn),
            "8" => Ok(Self::RecoveryCode),
            _ => Err(Error::InvalidTwoFactorProvider { ty: ty.to_string() }),
        }
    }
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum KdfType {
    Pbkdf2 = 0,
    Argon2id = 1,
}

impl<'de> serde::Deserialize<'de> for KdfType {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct KdfTypeVisitor;
        impl serde::de::Visitor<'_> for KdfTypeVisitor {
            type Value = KdfType;

            fn expecting(
                &self,
                formatter: &mut std::fmt::Formatter,
            ) -> std::fmt::Result {
                formatter.write_str("kdf id")
            }

            fn visit_str<E>(
                self,
                value: &str,
            ) -> std::result::Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                value.parse().map_err(serde::de::Error::custom)
            }

            fn visit_u64<E>(
                self,
                value: u64,
            ) -> std::result::Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                std::convert::TryFrom::try_from(value)
                    .map_err(serde::de::Error::custom)
            }
        }

        deserializer.deserialize_any(KdfTypeVisitor)
    }
}

impl std::convert::TryFrom<u64> for KdfType {
    type Error = Error;

    fn try_from(ty: u64) -> Result<Self> {
        match ty {
            0 => Ok(Self::Pbkdf2),
            1 => Ok(Self::Argon2id),
            _ => Err(Error::InvalidKdfType {
                ty: format!("{ty}"),
            }),
        }
    }
}

impl std::str::FromStr for KdfType {
    type Err = Error;

    fn from_str(ty: &str) -> Result<Self> {
        match ty {
            "0" => Ok(Self::Pbkdf2),
            "1" => Ok(Self::Argon2id),
            _ => Err(Error::InvalidKdfType { ty: ty.to_string() }),
        }
    }
}

impl serde::Serialize for KdfType {
    fn serialize<S>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        let s = match self {
            Self::Pbkdf2 => "0",
            Self::Argon2id => "1",
        };
        serializer.serialize_str(s)
    }
}

#[derive(
    serde_repr::Serialize_repr,
    serde_repr::Deserialize_repr,
    Debug,
    Copy,
    Clone,
    PartialEq,
    Eq,
)]
#[repr(u8)]
pub enum CipherRepromptType {
    None = 0,
    Password = 1,
}

#[derive(serde::Serialize, Debug)]
struct PreloginReq {
    email: String,
}

#[derive(serde::Deserialize, Debug)]
struct PreloginRes {
    #[serde(rename = "Kdf", alias = "kdf")]
    kdf: KdfType,
    #[serde(rename = "KdfIterations", alias = "kdfIterations")]
    kdf_iterations: u32,
    #[serde(rename = "KdfMemory", alias = "kdfMemory")]
    kdf_memory: Option<u32>,
    #[serde(rename = "KdfParallelism", alias = "kdfParallelism")]
    kdf_parallelism: Option<u32>,
}

#[derive(serde::Serialize, Debug)]
struct ConnectTokenReq {
    grant_type: String,
    scope: String,
    client_id: String,
    #[serde(rename = "deviceType")]
    device_type: u32,
    #[serde(rename = "deviceIdentifier")]
    device_identifier: String,
    #[serde(rename = "deviceName")]
    device_name: String,
    #[serde(rename = "devicePushToken")]
    device_push_token: String,
    #[serde(rename = "twoFactorToken")]
    two_factor_token: Option<String>,
    #[serde(rename = "twoFactorProvider")]
    two_factor_provider: Option<u32>,
    #[serde(
        rename = "newDeviceOtp",
        skip_serializing_if = "Option::is_none"
    )]
    new_device_otp: Option<String>,
    #[serde(flatten)]
    auth: ConnectTokenAuth,
}

#[derive(serde::Serialize, Debug)]
#[serde(untagged)]
enum ConnectTokenAuth {
    Password(ConnectTokenPassword),
    AuthCode(ConnectTokenAuthCode),
    ClientCredentials(ConnectTokenClientCredentials),
}

#[derive(serde::Serialize, Debug)]
struct ConnectTokenPassword {
    username: String,
    password: String,
}

#[derive(serde::Serialize, Debug)]
struct ConnectTokenAuthCode {
    code: String,
    code_verifier: String,
    redirect_uri: String,
}

#[derive(serde::Serialize, Debug)]
struct ConnectTokenClientCredentials {
    username: String,
    client_secret: String,
}

#[derive(serde::Deserialize, Debug)]
struct ConnectTokenRes {
    access_token: String,
    refresh_token: String,
    #[serde(rename = "Key", alias = "key")]
    key: String,
}

#[derive(serde::Deserialize, Debug)]
struct ConnectErrorRes {
    error: String,
    error_description: Option<String>,
    #[serde(rename = "ErrorModel", alias = "errorModel")]
    error_model: Option<ConnectErrorResErrorModel>,
    #[serde(
        default,
        rename = "TwoFactorProviders",
        alias = "twoFactorProviders",
        deserialize_with = "known_two_factor_providers"
    )]
    two_factor_providers: Option<Vec<TwoFactorProviderType>>,
    #[serde(rename = "TwoFactorProviders2", alias = "twoFactorProviders2")]
    two_factor_providers2:
        Option<std::collections::HashMap<String, serde_json::Value>>,
    #[serde(
        rename = "SsoEmail2faSessionToken",
        alias = "ssoEmail2faSessionToken"
    )]
    sso_email_2fa_session_token: Option<String>,
}

// The providers of the list that rbw knows. A server may offer one it
// doesn't, which is no reason to fail the login: the others still work.
fn known_two_factor_providers<'de, D>(
    deserializer: D,
) -> std::result::Result<Option<Vec<TwoFactorProviderType>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let providers: Option<Vec<serde_json::Value>> =
        serde::Deserialize::deserialize(deserializer)?;
    Ok(providers.map(|providers| {
        providers
            .into_iter()
            .filter_map(|provider| serde_json::from_value(provider).ok())
            .collect()
    }))
}

impl ConnectErrorRes {
    fn provider_types(&self) -> Option<Vec<TwoFactorProviderType>> {
        if let Some(providers) = &self.two_factor_providers {
            return Some(providers.clone());
        }
        let metadata = self.two_factor_providers2.as_ref()?;
        let mut providers: Vec<_> = metadata
            .keys()
            .filter_map(|provider| provider.parse().ok())
            .collect();
        providers.sort_by_key(|provider| *provider as u32);
        Some(providers)
    }
}

#[derive(serde::Deserialize, Debug)]
struct ConnectErrorResErrorModel {
    #[serde(rename = "Message", alias = "message")]
    message: String,
}

#[derive(serde::Serialize, Debug)]
struct ConnectRefreshTokenReq {
    grant_type: String,
    client_id: String,
    refresh_token: String,
}

#[derive(serde::Deserialize, Debug)]
struct ConnectRefreshTokenRes {
    access_token: String,
    // Bitwarden's own identity server returns long-lived refresh tokens and
    // does not rotate them, so this is absent there. A Vaultwarden backed by an
    // external identity provider relays a rotating token, and the previous one
    // is consumed by the exchange -- reusing it fails every subsequent refresh.
    #[serde(default)]
    refresh_token: Option<String>,
}

// Asks the server to email a two-step login code. Servers want proof that
// the login got as far as its password: Bitwarden's takes the token it
// gave with the failed login or the master password hash, and Vaultwarden
// goes by the device, which it knows from that login.
#[derive(serde::Serialize)]
struct SendEmailLoginReq {
    email: String,
    #[serde(rename = "masterPasswordHash")]
    master_password_hash: String,
    #[serde(rename = "deviceIdentifier")]
    device_identifier: String,
    #[serde(
        rename = "ssoEmail2FaSessionToken",
        skip_serializing_if = "Option::is_none"
    )]
    sso_email_2fa_session_token: Option<String>,
}

#[derive(serde::Deserialize, Debug)]
struct SyncRes {
    #[serde(rename = "Ciphers", alias = "ciphers")]
    ciphers: Vec<SyncResCipher>,
    #[serde(rename = "Profile", alias = "profile")]
    profile: SyncResProfile,
    #[serde(rename = "Folders", alias = "folders")]
    folders: Vec<SyncResFolder>,
    // each one read on its own, so that one the server sends wrong costs
    // only itself
    #[serde(rename = "Collections", alias = "collections", default)]
    collections: Option<Vec<serde_json::Value>>,
}

// What a sync brings: the account's keys and id, and its vault.
#[derive(Debug)]
pub struct SyncData {
    pub account_keys: Option<crate::db::AccountKeys>,
    pub protected_key: String,
    pub protected_private_key: String,
    pub protected_org_keys: std::collections::HashMap<String, String>,
    pub user_id: String,
    pub entries: Vec<crate::db::Entry>,
    pub folders: Vec<crate::db::Folder>,
    pub organizations: Vec<crate::db::Organization>,
    pub collections: Vec<crate::db::Collection>,
    // of the items that entries leaves out (see Db::left_out_keys)
    pub left_out_keys: Vec<crate::db::ItemKey>,
    pub unknown_items: Vec<crate::db::UnknownItem>,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
struct SyncResCipher {
    #[serde(rename = "Id", alias = "id")]
    id: String,
    #[serde(rename = "FolderId", alias = "folderId")]
    folder_id: Option<String>,
    #[serde(rename = "OrganizationId", alias = "organizationId")]
    organization_id: Option<String>,
    #[serde(rename = "CollectionIds", alias = "collectionIds", default)]
    collection_ids: Option<Vec<String>>,
    // null in the items of V2 accounts, which keep it in an encrypted blob
    #[serde(rename = "Name", alias = "name")]
    name: Option<String>,
    #[serde(rename = "Login", alias = "login")]
    login: Option<CipherLogin>,
    #[serde(rename = "Card", alias = "card")]
    card: Option<CipherCard>,
    #[serde(rename = "Identity", alias = "identity")]
    identity: Option<CipherIdentity>,
    #[serde(rename = "SecureNote", alias = "secureNote")]
    secure_note: Option<CipherSecureNote>,
    #[serde(rename = "SshKey", alias = "sshKey")]
    ssh_key: Option<CipherSshKey>,
    #[serde(rename = "Notes", alias = "notes")]
    notes: Option<String>,
    #[serde(rename = "PasswordHistory", alias = "passwordHistory")]
    password_history: Option<Vec<SyncResPasswordHistory>>,
    #[serde(rename = "Fields", alias = "fields")]
    fields: Option<Vec<CipherField>>,
    #[serde(rename = "DeletedDate", alias = "deletedDate")]
    deleted_date: Option<String>,
    #[serde(rename = "Key", alias = "key")]
    key: Option<String>,
    #[serde(rename = "Reprompt", alias = "reprompt")]
    reprompt: CipherRepromptType,
    #[serde(rename = "RevisionDate", alias = "revisionDate", default)]
    revision_date: Option<String>,
    #[serde(rename = "Favorite", alias = "favorite", default)]
    favorite: Option<bool>,
    #[serde(rename = "ArchivedDate", alias = "archivedDate", default)]
    archived_date: Option<String>,
    #[serde(rename = "Edit", alias = "edit", default)]
    edit: Option<bool>,
    // what kind of item it is, which a sealed item only says here
    #[serde(rename = "Type", alias = "type", default)]
    ty: Option<u8>,
    // the sealed values of a V2 account's item (see blob.rs)
    #[serde(rename = "Data", alias = "data", default)]
    data: Option<serde_json::Value>,
    // read one by one (see attachments)
    #[serde(rename = "Attachments", alias = "attachments", default)]
    attachments: Option<serde_json::Value>,
}

#[derive(serde::Deserialize, Debug)]
struct SyncResAttachment {
    #[serde(rename = "Id", alias = "id")]
    id: String,
    #[serde(rename = "FileName", alias = "fileName")]
    file_name: String,
    #[serde(rename = "Key", alias = "key", default)]
    key: Option<String>,
    #[serde(rename = "Size", alias = "size")]
    size: serde_json::Value,
}

// The size of an attachment, which the server sends as a string of digits.
fn attachment_size(size: &serde_json::Value) -> Option<u64> {
    size.as_u64()
        .or_else(|| size.as_str().and_then(|size| size.trim().parse().ok()))
}

// A cipher's values sealed as one blob (see blob.rs), as a write sends them:
// the blob, the item key that wraps its content key, encrypted with the
// account's or organization's key (none if the account's or organization's
// key wraps it), and for the account's own items, the id of the account
// key, which the server checks.
#[derive(
    serde::Serialize, serde::Deserialize, Debug, Clone, PartialEq, Eq,
)]
pub struct SealedCipher {
    pub data: String,
    pub key: Option<String>,
    pub key_id: Option<String>,
}

// The id and revision date of a cipher the server just created or changed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SavedCipher {
    pub id: String,
    pub revision_date: Option<String>,
}

impl SavedCipher {
    fn from_response(json: &serde_json::Value) -> Self {
        let field = |upper: &str, lower: &str| {
            json.get(lower)
                .or_else(|| json.get(upper))
                .and_then(serde_json::Value::as_str)
                .map(std::string::ToString::to_string)
        };
        Self {
            id: field("Id", "id").unwrap_or_default(),
            revision_date: field("RevisionDate", "revisionDate"),
        }
    }
}

// The path of a cipher at the server, or of something of it. The ids come
// from the server and the local copy of the vault, and with a `..` or `/` in
// one the request would go to another place of the server, such as a folder
// that would be deleted instead of the cipher.
fn cipher_path(id: &str, rest: &[&str]) -> Result<String> {
    let mut path = "/ciphers".to_string();
    for segment in std::iter::once(&id).chain(rest) {
        if !is_id(segment) {
            return Err(Error::InvalidId {
                id: (*segment).to_string(),
            });
        }
        path.push('/');
        path.push_str(segment);
    }
    Ok(path)
}

// Whether this can be an id of the server, whose ids are UUIDs or random
// letters and digits.
fn is_id(id: &str) -> bool {
    !id.is_empty()
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

// Bitwarden answers "The cipher you are updating is out of date. ..." and
// Vaultwarden "The client copy of this cipher is out of date. ..." when
// lastKnownRevisionDate is older than the cipher.
fn is_out_of_date(body: &str) -> bool {
    body.to_ascii_lowercase().contains("out of date")
}

impl SyncResCipher {
    // folders: the encrypted name of each folder, by id
    fn to_entry(
        &self,
        folders: &std::collections::HashMap<&str, &str>,
    ) -> Option<crate::db::Entry> {
        if self.deleted_date.is_some() {
            return None;
        }
        if let Some(blob) = self.sealed_data() {
            return self.to_sealed_entry(folders, blob);
        }
        let history =
            self.password_history
                .as_ref()
                .map_or_else(Vec::new, |history| {
                    history
                        .iter()
                        .filter_map(|entry| {
                            // Gets rid of entries with a non-existent
                            // password
                            entry.password.clone().map(|p| {
                                crate::db::HistoryEntry {
                                    last_used_date: entry
                                        .last_used_date
                                        .clone(),
                                    password: p,
                                }
                            })
                        })
                        .collect()
                });

        let (folder, folder_id) =
            self.folder_id.as_ref().map_or((None, None), |folder_id| {
                let folder_name = folders
                    .get(folder_id.as_str())
                    .map(|name| (*name).to_string());
                (folder_name, Some(folder_id))
            });
        let data = if let Some(login) = &self.login {
            crate::db::EntryData::Login {
                username: login.username.clone(),
                password: login.password.clone(),
                totp: login.totp.clone(),
                uris: login.uris.as_ref().map_or_else(
                    std::vec::Vec::new,
                    |uris| {
                        uris.iter()
                            .filter_map(|uri| {
                                uri.uri.clone().map(|s| crate::db::Uri {
                                    uri: s,
                                    match_type: uri.match_type,
                                    uri_checksum: None,
                                })
                            })
                            .collect()
                    },
                ),
            }
        } else if let Some(card) = &self.card {
            crate::db::EntryData::Card {
                cardholder_name: card.cardholder_name.clone(),
                number: card.number.clone(),
                brand: card.brand.clone(),
                exp_month: card.exp_month.clone(),
                exp_year: card.exp_year.clone(),
                code: card.code.clone(),
            }
        } else if let Some(identity) = &self.identity {
            crate::db::EntryData::Identity {
                title: identity.title.clone(),
                first_name: identity.first_name.clone(),
                middle_name: identity.middle_name.clone(),
                last_name: identity.last_name.clone(),
                address1: identity.address1.clone(),
                address2: identity.address2.clone(),
                address3: identity.address3.clone(),
                city: identity.city.clone(),
                state: identity.state.clone(),
                postal_code: identity.postal_code.clone(),
                country: identity.country.clone(),
                phone: identity.phone.clone(),
                email: identity.email.clone(),
                ssn: identity.ssn.clone(),
                license_number: identity.license_number.clone(),
                passport_number: identity.passport_number.clone(),
                username: identity.username.clone(),
            }
        } else if let Some(_secure_note) = &self.secure_note {
            crate::db::EntryData::SecureNote
        } else if let Some(ssh_key) = &self.ssh_key {
            crate::db::EntryData::SshKey {
                private_key: ssh_key.private_key.clone(),
                public_key: ssh_key.public_key.clone(),
                fingerprint: ssh_key.fingerprint.clone(),
            }
        } else {
            return None;
        };
        let fields = self.fields.as_ref().map_or_else(Vec::new, |fields| {
            fields
                .iter()
                .map(|field| crate::db::Field {
                    ty: field.ty,
                    name: field.name.clone(),
                    value: field.value.clone(),
                    linked_id: field.linked_id,
                })
                .collect()
        });
        Some(crate::db::Entry {
            id: self.id.clone(),
            org_id: self.organization_id.clone(),
            collection_ids: self
                .organization_id
                .as_ref()
                .and_then(|_| self.collection_ids.clone())
                .unwrap_or_default(),
            folder,
            folder_id: folder_id.map(std::string::ToString::to_string),
            name: self.name.clone()?,
            data,
            fields,
            notes: self.notes.clone(),
            history,
            key: self.key.clone(),
            master_password_reprompt: self.reprompt,
            revision_date: self.revision_date.clone(),
            favorite: self.favorite.unwrap_or(false),
            archived: self.archived_date.is_some(),
            read_only: self.edit == Some(false),
            blob: None,
            attachments: Some(self.attachments()),
        })
    }

    // The attachments the server sent, leaving out any it sent wrong. Their
    // url isn't kept: it is a secret, and expires.
    fn attachments(&self) -> Vec<crate::db::Attachment> {
        self.attachments
            .as_ref()
            .and_then(serde_json::Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|attachment| {
                let parsed =
                    <SyncResAttachment as serde::Deserialize>::deserialize(
                        attachment,
                    )
                    .ok()
                    .filter(|attachment| is_id(&attachment.id))
                    .and_then(|attachment| {
                        Some(crate::db::Attachment {
                            size: attachment_size(&attachment.size)?,
                            id: attachment.id,
                            file_name: attachment.file_name,
                            key: attachment.key,
                        })
                    });
                if parsed.is_none() {
                    log::warn!(
                        "ignoring an attachment of the entry {} from sync",
                        self.id
                    );
                }
                parsed
            })
            .collect()
    }

    // The blob of a sealed item, which Bitwarden's clients and servers tell
    // by its format version: `data` holds something else in other ciphers.
    fn sealed_data(&self) -> Option<&str> {
        self.data
            .as_ref()
            .and_then(serde_json::Value::as_str)
            .filter(|data| crate::blob::is_blob(data))
    }

    // An entry for a sealed item: its values stay sealed, and its data only
    // says its type. Types rbw doesn't show (bank accounts, passports and
    // driver's licenses) are left out, as they are when not sealed.
    fn to_sealed_entry(
        &self,
        folders: &std::collections::HashMap<&str, &str>,
        blob: &str,
    ) -> Option<crate::db::Entry> {
        let data = match self.ty? {
            1 => crate::db::EntryData::Login {
                username: None,
                password: None,
                totp: None,
                uris: vec![],
            },
            2 => crate::db::EntryData::SecureNote,
            3 => crate::db::EntryData::Card {
                cardholder_name: None,
                number: None,
                brand: None,
                exp_month: None,
                exp_year: None,
                code: None,
            },
            4 => crate::db::EntryData::Identity {
                title: None,
                first_name: None,
                middle_name: None,
                last_name: None,
                address1: None,
                address2: None,
                address3: None,
                city: None,
                state: None,
                postal_code: None,
                country: None,
                phone: None,
                email: None,
                ssn: None,
                license_number: None,
                passport_number: None,
                username: None,
            },
            5 => crate::db::EntryData::SshKey {
                private_key: None,
                public_key: None,
                fingerprint: None,
            },
            _ => return None,
        };
        let folder_id = self.folder_id.clone();
        Some(crate::db::Entry {
            id: self.id.clone(),
            org_id: self.organization_id.clone(),
            collection_ids: self
                .organization_id
                .as_ref()
                .and_then(|_| self.collection_ids.clone())
                .unwrap_or_default(),
            folder: folder_id
                .as_deref()
                .and_then(|id| folders.get(id))
                .map(|name| (*name).to_string()),
            folder_id,
            name: String::new(),
            data,
            fields: vec![],
            notes: None,
            history: vec![],
            key: self.key.clone(),
            master_password_reprompt: self.reprompt,
            revision_date: self.revision_date.clone(),
            favorite: self.favorite.unwrap_or(false),
            archived: self.archived_date.is_some(),
            read_only: self.edit == Some(false),
            blob: Some(blob.to_string()),
            attachments: Some(self.attachments()),
        })
    }
}

#[derive(serde::Deserialize, Debug)]
struct SyncResProfile {
    #[serde(rename = "Id", alias = "id")]
    id: String,
    #[serde(rename = "Key", alias = "key")]
    key: String,
    #[serde(rename = "PrivateKey", alias = "privateKey")]
    private_key: String,
    #[serde(rename = "Organizations", alias = "organizations")]
    organizations: Vec<SyncResProfileOrganization>,
    // the keys of a V2 account, beside its private key
    #[serde(rename = "AccountKeys", alias = "accountKeys", default)]
    account_keys: Option<serde_json::Value>,
}

impl SyncResProfile {
    // The signed keys of a V2 account, when the server sent all of them.
    fn account_keys(&self) -> Option<crate::db::AccountKeys> {
        let keys = self.account_keys.as_ref()?.as_object()?;
        let text = |object: &str, key: &str| {
            keys.iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(object))
                .and_then(|(_, value)| value.as_object())
                .and_then(|object| get_ignore_case(object, key))
                .and_then(serde_json::Value::as_str)
                .map(std::string::ToString::to_string)
        };
        Some(crate::db::AccountKeys {
            wrapped_signing_key: text(
                "signatureKeyPair",
                "wrappedSigningKey",
            )?,
            signed_public_key: text(
                "publicKeyEncryptionKeyPair",
                "signedPublicKey",
            )?,
            security_state: text("securityState", "securityState")?,
        })
    }
}

#[derive(serde::Deserialize, Debug)]
struct SyncResProfileOrganization {
    #[serde(rename = "Id", alias = "id")]
    id: String,
    #[serde(rename = "Key", alias = "key")]
    key: String,
    #[serde(rename = "Name", alias = "name", default)]
    name: Option<String>,
}

#[derive(serde::Deserialize, Debug)]
struct SyncResCollection {
    #[serde(rename = "Id", alias = "id")]
    id: String,
    #[serde(rename = "OrganizationId", alias = "organizationId")]
    organization_id: String,
    #[serde(rename = "Name", alias = "name")]
    name: String,
    #[serde(rename = "ReadOnly", alias = "readOnly", default)]
    read_only: Option<bool>,
    #[serde(rename = "HidePasswords", alias = "hidePasswords", default)]
    hide_passwords: Option<bool>,
    #[serde(rename = "Manage", alias = "manage", default)]
    manage: Option<bool>,
}

impl SyncRes {
    // The entries, and the keys of the items that aren't among them.
    fn entries(
        &self,
        folders: &std::collections::HashMap<&str, &str>,
    ) -> (Vec<crate::db::Entry>, Vec<crate::db::ItemKey>) {
        let mut left_out_keys = vec![];
        let entries = self
            .ciphers
            .iter()
            .filter_map(|cipher| {
                let entry = cipher.to_entry(folders);
                if entry.is_none() {
                    left_out_keys.extend(cipher.key.as_ref().map(|key| {
                        crate::db::ItemKey {
                            org_id: cipher.organization_id.clone(),
                            key: key.clone(),
                        }
                    }));
                }
                entry
            })
            .collect();
        (entries, left_out_keys)
    }

    // The items that aren't among the entries though a person has them in
    // the vault: neither archived nor in the trash (see Db::unknown_items).
    fn unknown_items(
        &self,
        entries: &[crate::db::Entry],
    ) -> Vec<crate::db::UnknownItem> {
        let known: std::collections::HashSet<_> =
            entries.iter().map(|entry| entry.id.as_str()).collect();
        self.ciphers
            .iter()
            .filter(|cipher| {
                cipher.deleted_date.is_none()
                    && cipher.archived_date.is_none()
                    && !known.contains(cipher.id.as_str())
            })
            .map(|cipher| crate::db::UnknownItem {
                id: cipher.id.clone(),
                ty: cipher.ty,
            })
            .collect()
    }

    // The organizations, named by their id when the server sends no name.
    fn organizations(&self) -> Vec<crate::db::Organization> {
        self.profile
            .organizations
            .iter()
            .map(|org| crate::db::Organization {
                id: org.id.clone(),
                name: org
                    .name
                    .clone()
                    .filter(|name| !name.is_empty())
                    .unwrap_or_else(|| org.id.clone()),
            })
            .collect()
    }

    // The collections the server sent, leaving out any it sent wrong.
    fn collections(&self) -> Vec<crate::db::Collection> {
        self.collections
            .iter()
            .flatten()
            .filter_map(|collection| {
                match <SyncResCollection as serde::Deserialize>::deserialize(
                    collection,
                ) {
                    Ok(collection) => Some(crate::db::Collection {
                        id: collection.id,
                        org_id: collection.organization_id,
                        name: collection.name,
                        read_only: collection.read_only.unwrap_or(false),
                        hide_passwords: collection
                            .hide_passwords
                            .unwrap_or(false),
                        manage: collection.manage.unwrap_or(false),
                    }),
                    Err(e) => {
                        log::warn!("ignoring a collection from sync: {e}");
                        None
                    }
                }
            })
            .collect()
    }
}

#[derive(serde::Deserialize, Debug, Clone)]
struct SyncResFolder {
    #[serde(rename = "Id", alias = "id")]
    id: String,
    #[serde(rename = "Name", alias = "name")]
    name: String,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
struct CipherLogin {
    #[serde(rename = "Username", alias = "username")]
    username: Option<String>,
    #[serde(rename = "Password", alias = "password")]
    password: Option<String>,
    #[serde(rename = "Totp", alias = "totp")]
    totp: Option<String>,
    #[serde(rename = "Uris", alias = "uris")]
    uris: Option<Vec<CipherLoginUri>>,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
struct CipherLoginUri {
    #[serde(rename = "Uri", alias = "uri")]
    uri: Option<String>,
    #[serde(rename = "Match", alias = "match")]
    match_type: Option<UriMatchType>,
    #[serde(rename = "UriChecksum", alias = "uriChecksum")]
    uri_checksum: Option<String>,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
struct CipherCard {
    #[serde(rename = "CardholderName", alias = "cardholderName")]
    cardholder_name: Option<String>,
    #[serde(rename = "Number", alias = "number")]
    number: Option<String>,
    #[serde(rename = "Brand", alias = "brand")]
    brand: Option<String>,
    #[serde(rename = "ExpMonth", alias = "expMonth")]
    exp_month: Option<String>,
    #[serde(rename = "ExpYear", alias = "expYear")]
    exp_year: Option<String>,
    #[serde(rename = "Code", alias = "code")]
    code: Option<String>,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
struct CipherIdentity {
    #[serde(rename = "Title", alias = "title")]
    title: Option<String>,
    #[serde(rename = "FirstName", alias = "firstName")]
    first_name: Option<String>,
    #[serde(rename = "MiddleName", alias = "middleName")]
    middle_name: Option<String>,
    #[serde(rename = "LastName", alias = "lastName")]
    last_name: Option<String>,
    #[serde(rename = "Address1", alias = "address1")]
    address1: Option<String>,
    #[serde(rename = "Address2", alias = "address2")]
    address2: Option<String>,
    #[serde(rename = "Address3", alias = "address3")]
    address3: Option<String>,
    #[serde(rename = "City", alias = "city")]
    city: Option<String>,
    #[serde(rename = "State", alias = "state")]
    state: Option<String>,
    #[serde(rename = "PostalCode", alias = "postalCode")]
    postal_code: Option<String>,
    #[serde(rename = "Country", alias = "country")]
    country: Option<String>,
    #[serde(rename = "Phone", alias = "phone")]
    phone: Option<String>,
    #[serde(rename = "Email", alias = "email")]
    email: Option<String>,
    #[serde(rename = "SSN", alias = "ssn")]
    ssn: Option<String>,
    #[serde(rename = "LicenseNumber", alias = "licenseNumber")]
    license_number: Option<String>,
    #[serde(rename = "PassportNumber", alias = "passportNumber")]
    passport_number: Option<String>,
    #[serde(rename = "Username", alias = "username")]
    username: Option<String>,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
struct CipherSshKey {
    #[serde(rename = "PrivateKey", alias = "privateKey")]
    private_key: Option<String>,
    #[serde(rename = "PublicKey", alias = "publicKey")]
    public_key: Option<String>,
    #[serde(
        rename = "KeyFingerprint",
        alias = "keyFingerprint",
        alias = "Fingerprint"
    )]
    fingerprint: Option<String>,
}

#[derive(
    serde_repr::Serialize_repr,
    serde_repr::Deserialize_repr,
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
)]
#[repr(u16)]
pub enum FieldType {
    Text = 0,
    Hidden = 1,
    Boolean = 2,
    Linked = 3,
}

#[derive(
    serde_repr::Serialize_repr,
    serde_repr::Deserialize_repr,
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
)]
#[repr(u16)]
pub enum LinkedIdType {
    LoginUsername = 100,
    LoginPassword = 101,
    CardCardholderName = 300,
    CardExpMonth = 301,
    CardExpYear = 302,
    CardCode = 303,
    CardBrand = 304,
    CardNumber = 305,
    IdentityTitle = 400,
    IdentityMiddleName = 401,
    IdentityAddress1 = 402,
    IdentityAddress2 = 403,
    IdentityAddress3 = 404,
    IdentityCity = 405,
    IdentityState = 406,
    IdentityPostalCode = 407,
    IdentityCountry = 408,
    IdentityCompany = 409,
    IdentityEmail = 410,
    IdentityPhone = 411,
    IdentitySsn = 412,
    IdentityUsername = 413,
    IdentityPassportNumber = 414,
    IdentityLicenseNumber = 415,
    IdentityFirstName = 416,
    IdentityLastName = 417,
    IdentityFullName = 418,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
struct CipherField {
    #[serde(rename = "Type", alias = "type")]
    ty: Option<FieldType>,
    #[serde(rename = "Name", alias = "name")]
    name: Option<String>,
    #[serde(rename = "Value", alias = "value")]
    value: Option<String>,
    #[serde(rename = "LinkedId", alias = "linkedId")]
    linked_id: Option<LinkedIdType>,
}

// this is just a name and some notes, both of which are already on the cipher
// object
#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
struct CipherSecureNote {
    // the only secure note type is "generic" (0)
    #[serde(rename = "type")]
    ty: Option<u32>,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
struct SyncResPasswordHistory {
    #[serde(rename = "LastUsedDate", alias = "lastUsedDate")]
    last_used_date: String,
    #[serde(rename = "Password", alias = "password")]
    password: Option<String>,
}

fn cipher_type(data: &crate::db::EntryData) -> u32 {
    match data {
        crate::db::EntryData::Login { .. } => 1,
        crate::db::EntryData::SecureNote => 2,
        crate::db::EntryData::Card { .. } => 3,
        crate::db::EntryData::Identity { .. } => 4,
        crate::db::EntryData::SshKey { .. } => 5,
    }
}

/// Formats a time as RFC 3339 in UTC with second precision, for example
/// `2026-11-23T09:41:07Z`.
pub fn format_rfc3339(time: std::time::SystemTime) -> String {
    let secs = time
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let days = i64::try_from(secs / 86_400).unwrap_or(i64::MAX);
    let rem = secs % 86_400;
    let (hour, minute, second) = (rem / 3600, (rem % 3600) / 60, rem % 60);

    // Howard Hinnant's civil_from_days algorithm.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);

    format!(
        "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z"
    )
}

fn cipher_fields(fields: &[crate::db::Field]) -> Vec<CipherField> {
    fields
        .iter()
        .map(|field| CipherField {
            ty: field.ty,
            name: field.name.clone(),
            value: field.value.clone(),
            linked_id: field.linked_id,
        })
        .collect()
}

// the type-specific part of a cipher request, of which exactly one is set
#[derive(Default)]
struct CipherReqData {
    login: Option<CipherLogin>,
    card: Option<CipherCard>,
    identity: Option<CipherIdentity>,
    secure_note: Option<CipherSecureNote>,
    ssh_key: Option<CipherSshKey>,
}

fn cipher_req_data(data: &crate::db::EntryData) -> CipherReqData {
    match data {
        crate::db::EntryData::Login {
            username,
            password,
            totp,
            uris,
        } => {
            let uris = if uris.is_empty() {
                None
            } else {
                Some(
                    uris.iter()
                        .map(|s| CipherLoginUri {
                            uri: Some(s.uri.clone()),
                            match_type: s.match_type,
                            uri_checksum: s.uri_checksum.clone(),
                        })
                        .collect(),
                )
            };
            let login = CipherLogin {
                username: username.clone(),
                password: password.clone(),
                totp: totp.clone(),
                uris,
            };
            CipherReqData {
                login: Some(login),
                ..CipherReqData::default()
            }
        }
        crate::db::EntryData::Card {
            cardholder_name,
            number,
            brand,
            exp_month,
            exp_year,
            code,
        } => {
            let card = CipherCard {
                cardholder_name: cardholder_name.clone(),
                number: number.clone(),
                brand: brand.clone(),
                exp_month: exp_month.clone(),
                exp_year: exp_year.clone(),
                code: code.clone(),
            };
            CipherReqData {
                card: Some(card),
                ..CipherReqData::default()
            }
        }
        crate::db::EntryData::Identity {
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
            let identity = CipherIdentity {
                title: title.clone(),
                first_name: first_name.clone(),
                middle_name: middle_name.clone(),
                last_name: last_name.clone(),
                address1: address1.clone(),
                address2: address2.clone(),
                address3: address3.clone(),
                city: city.clone(),
                state: state.clone(),
                postal_code: postal_code.clone(),
                country: country.clone(),
                phone: phone.clone(),
                email: email.clone(),
                ssn: ssn.clone(),
                license_number: license_number.clone(),
                passport_number: passport_number.clone(),
                username: username.clone(),
            };
            CipherReqData {
                identity: Some(identity),
                ..CipherReqData::default()
            }
        }
        crate::db::EntryData::SecureNote => CipherReqData {
            secure_note: Some(CipherSecureNote { ty: Some(0) }),
            ..CipherReqData::default()
        },
        crate::db::EntryData::SshKey {
            private_key,
            public_key,
            fingerprint,
        } => CipherReqData {
            ssh_key: Some(CipherSshKey {
                private_key: private_key.clone(),
                public_key: public_key.clone(),
                fingerprint: fingerprint.clone(),
            }),
            ..CipherReqData::default()
        },
    }
}

fn ciphers_post_req(
    user_id: &str,
    org_id: Option<&str>,
    name: &str,
    data: &crate::db::EntryData,
    fields: &[crate::db::Field],
    notes: Option<&str>,
    folder_id: Option<&str>,
    favorite: bool,
) -> CiphersPostReq {
    let data_req = cipher_req_data(data);
    CiphersPostReq {
        ty: cipher_type(data),
        folder_id: folder_id.map(std::string::ToString::to_string),
        organization_id: org_id.map(std::string::ToString::to_string),
        name: name.to_string(),
        notes: notes.map(std::string::ToString::to_string),
        login: data_req.login,
        card: data_req.card,
        identity: data_req.identity,
        secure_note: data_req.secure_note,
        ssh_key: data_req.ssh_key,
        favorite,
        encrypted_for: user_id.to_string(),
        fields: cipher_fields(fields),
    }
}

// Turns the request of a cipher into the request of its sealed form: the
// blob and its key instead of the values, which go null as Bitwarden's
// clients send them.
fn seal_request(req: &mut serde_json::Value, sealed: &SealedCipher) {
    let Some(req) = req.as_object_mut() else {
        return;
    };
    for key in [
        "name",
        "notes",
        "login",
        "card",
        "identity",
        "secureNote",
        "sshKey",
        "fields",
        "passwordHistory",
    ] {
        req.insert(key.to_string(), serde_json::Value::Null);
    }
    req.insert("key".to_string(), sealed.key.clone().into());
    req.insert("data".to_string(), sealed.data.clone().into());
    if let Some(key_id) = &sealed.key_id {
        req.insert("encryptedByKeyId".to_string(), key_id.clone().into());
    }
}

// looks a key up the way the server does, ignoring case: the official
// server has sent both PascalCase and camelCase keys
fn get_ignore_case<'a>(
    object: &'a serde_json::Map<String, serde_json::Value>,
    key: &str,
) -> Option<&'a serde_json::Value> {
    object
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(key))
        .map(|(_, v)| v)
}

fn text<'a>(object: &'a serde_json::Value, key: &str) -> Option<&'a str> {
    get_ignore_case(object.as_object()?, key)?.as_str()
}

// The attachments of a cipher of the server.
fn attachments_of(
    server: &serde_json::Value,
) -> impl Iterator<Item = &serde_json::Value> {
    server
        .as_object()
        .and_then(|server| get_ignore_case(server, "attachments"))
        .and_then(serde_json::Value::as_array)
        .into_iter()
        .flatten()
}

// a PUT replaces the whole cipher, and the server resets whatever the
// request leaves out. rbw's db doesn't hold everything the server does, so
// take these from the server's copy: without them an edit would unmark a
// favorite, turn off the master password reprompt and unarchive the entry.
const KEPT_CIPHER_KEYS: &[&str] = &["favorite", "reprompt", "archivedDate"];

// keys of the login object that rbw sends itself. "uri" is the old
// single-uri form of "uris", so it would be out of date after a uri edit.
const SENT_LOGIN_KEYS: &[&str] =
    &["username", "password", "totp", "uris", "uri"];

// fills in what an edit request leaves out with the values from the
// server's copy of the cipher (from GET /ciphers/{id}):
// - the keys in KEPT_CIPHER_KEYS
// - the keys of the type object (login, card, identity, secure note) that
//   rbw doesn't know about, such as passkeys, a login's autofill setting or
//   an identity's company
// - the checksum of each uri that is still the same ciphertext. official
//   clients hide the uris of entries with their own key when the checksum
//   is missing or wrong.
// - the date the password last changed, set to now if the request changes
//   the password
fn keep_server_data(
    req: &mut serde_json::Value,
    server: &serde_json::Value,
    now: &str,
) {
    let (Some(req), Some(server)) = (req.as_object_mut(), server.as_object())
    else {
        return;
    };

    for key in KEPT_CIPHER_KEYS {
        if let Some(value) = get_ignore_case(server, key) {
            req.insert((*key).to_string(), value.clone());
        }
    }

    for ty in ["login", "card", "identity", "secureNote", "sshKey"] {
        let Some(server_data) = get_ignore_case(server, ty)
            .and_then(serde_json::Value::as_object)
        else {
            continue;
        };
        let Some(req_data) = req
            .iter_mut()
            .find(|(k, _)| k.eq_ignore_ascii_case(ty))
            .and_then(|(_, v)| v.as_object_mut())
        else {
            continue;
        };
        for (key, value) in server_data {
            let sent = ty == "login"
                && SENT_LOGIN_KEYS
                    .iter()
                    .any(|k| k.eq_ignore_ascii_case(key));
            if !sent && get_ignore_case(req_data, key).is_none() {
                req_data.insert(key.clone(), value.clone());
            }
        }
        if ty == "login" {
            keep_login_data(req_data, server_data, now);
        }
    }
}

// Whether the edit gives a key of its own to a cipher that has none on the
// server, but attachments, which the account's or the organization's key
// encrypts: it would leave them unreadable. The agent gives a key only to a
// cipher without attachments (see SealEntry), and this one got its first
// since: Vaultwarden doesn't change a cipher's revision date for it, and
// would take the edit.
fn strands_attachments(
    req: &serde_json::Value,
    server: &serde_json::Value,
) -> bool {
    gives_key(req, server) && attachments_of(server).next().is_some()
}

fn gives_key(req: &serde_json::Value, server: &serde_json::Value) -> bool {
    text(req, "key").is_some() && text(server, "key").is_none()
}

// What an edit replaces of a cipher, beside the sealed form of a V2
// account's.
const EDITED_CIPHER_KEYS: &[&str] = &[
    "type",
    "folderId",
    "organizationId",
    "favorite",
    "reprompt",
    "archivedDate",
    "name",
    "notes",
    "login",
    "card",
    "identity",
    "secureNote",
    "sshKey",
    "fields",
    "passwordHistory",
    "key",
];

// The value of a key, null if there is none.
fn value_of(object: &serde_json::Value, key: &str) -> serde_json::Value {
    object
        .as_object()
        .and_then(|object| get_ignore_case(object, key))
        .cloned()
        .unwrap_or_default()
}

// The attachments of a cipher, by their ids and encrypted keys.
fn attachment_keys(
    server: &serde_json::Value,
) -> std::collections::BTreeMap<&str, Option<&str>> {
    attachments_of(server)
        .filter_map(|listed| Some((text(listed, "id")?, text(listed, "key"))))
        .collect()
}

// Whether a cipher is as the server answered to an edit, so that undoing
// the edit undoes nothing else: neither what the undo would overwrite, nor
// an attachment that is encrypted with the key that the edit gave it.
//
// The revision date alone doesn't tell. A server can keep it to the second,
// but answer to the edit with more digits, and two edits can have the same.
fn is_as_edited(saved: &serde_json::Value, now: &serde_json::Value) -> bool {
    EDITED_CIPHER_KEYS
        .iter()
        .all(|key| value_of(saved, key) == value_of(now, key))
        && text(saved, "data") == text(now, "data")
        && attachment_keys(saved) == attachment_keys(now)
}

// What an edit that gave a cipher a key, which `saved` has, ended up as,
// after it couldn't be undone because of `source`. `now` is the cipher as the
// server has it then, if it could be asked.
fn after_failed_undo(
    saved: &serde_json::Value,
    now: Option<&serde_json::Value>,
    source: Error,
) -> Result<SavedCipher> {
    let Some(now) = now else {
        return Err(attachments_unclear(saved, source));
    };
    let key = text(now, "key");
    if key.is_none() {
        // it was undone all the same
        return Err(Error::CipherOutOfDate);
    }
    if key != text(saved, "key") {
        // the same key encrypted again, or another one
        return Err(attachments_unclear(saved, source));
    }
    let listed = attachment_keys(saved);
    let now_listed = attachment_keys(now);
    if now_listed.keys().any(|id| !listed.contains_key(id)) {
        // added since, by a client that knew the new key or by one that
        // didn't
        return Err(attachments_unclear(now, source));
    }
    let stranded: Vec<_> = listed
        .into_iter()
        .filter(|(id, key)| now_listed.get(id) == Some(key))
        .map(|(id, _)| id)
        .collect();
    if stranded.is_empty() {
        return Ok(SavedCipher::from_response(now));
    }
    Err(Error::AttachmentsStranded {
        attachments: quoted(stranded),
        source: Box::new(source),
    })
}

fn attachments_unclear(server: &serde_json::Value, source: Error) -> Error {
    Error::AttachmentsUnclear {
        attachments: quoted(attachment_keys(server).into_keys()),
        source: Box::new(source),
    }
}

// Ids for an error, as the server can send anything there.
fn quoted<'a>(ids: impl IntoIterator<Item = &'a str>) -> String {
    ids.into_iter()
        .map(|id| format!("{id:?}"))
        .collect::<Vec<_>>()
        .join(", ")
}

// The request that puts a cipher back as it was on the server before `req`
// changed it. `now` is the cipher as the server has it since.
fn undo_request(
    req: &serde_json::Value,
    before: &serde_json::Value,
    now: &serde_json::Value,
) -> serde_json::Value {
    let mut undo = serde_json::Map::new();
    for key in EDITED_CIPHER_KEYS {
        undo.insert((*key).to_string(), value_of(before, key));
    }
    undo.insert("encryptedFor".to_string(), value_of(req, "encryptedFor"));
    undo.insert(
        "lastKnownRevisionDate".to_string(),
        value_of(now, "revisionDate"),
    );
    let mut undo = serde_json::Value::Object(undo);
    if let Some(data) =
        text(before, "data").filter(|data| crate::blob::is_blob(data))
    {
        seal_request(
            &mut undo,
            &SealedCipher {
                data: data.to_string(),
                key: None,
                key_id: text(req, "encryptedByKeyId").map(str::to_string),
            },
        );
    }
    undo
}

fn keep_login_data(
    req: &mut serde_json::Map<String, serde_json::Value>,
    server: &serde_json::Map<String, serde_json::Value>,
    now: &str,
) {
    let password_changed = get_ignore_case(req, "password")
        .filter(|password| !password.is_null())
        != get_ignore_case(server, "password")
            .filter(|password| !password.is_null());
    if password_changed {
        // the merge above copied the server's date, whatever its key
        req.retain(|k, _| !k.eq_ignore_ascii_case("passwordRevisionDate"));
        req.insert(
            "passwordRevisionDate".to_string(),
            serde_json::Value::String(now.to_string()),
        );
    }

    let server_uris = get_ignore_case(server, "uris")
        .and_then(serde_json::Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or_default();
    let Some(req_uris) = req
        .iter_mut()
        .find(|(k, _)| k.eq_ignore_ascii_case("uris"))
        .and_then(|(_, v)| v.as_array_mut())
    else {
        return;
    };
    for req_uri in req_uris.iter_mut().filter_map(|u| u.as_object_mut()) {
        if get_ignore_case(req_uri, "uriChecksum")
            .is_some_and(|checksum| !checksum.is_null())
        {
            continue;
        }
        let Some(uri) = get_ignore_case(req_uri, "uri").cloned() else {
            continue;
        };
        let checksum = server_uris
            .iter()
            .filter_map(serde_json::Value::as_object)
            .find(|server_uri| {
                get_ignore_case(server_uri, "uri") == Some(&uri)
            })
            .and_then(|server_uri| {
                get_ignore_case(server_uri, "uriChecksum")
            });
        if let Some(checksum) = checksum {
            req_uri.retain(|k, _| !k.eq_ignore_ascii_case("uriChecksum"));
            req_uri.insert("UriChecksum".to_string(), checksum.clone());
        }
    }
}

#[derive(serde::Serialize, Debug)]
struct CiphersPostReq {
    #[serde(rename = "type")]
    ty: u32,
    #[serde(rename = "folderId")]
    folder_id: Option<String>,
    #[serde(
        rename = "organizationId",
        skip_serializing_if = "Option::is_none"
    )]
    organization_id: Option<String>,
    name: String,
    notes: Option<String>,
    login: Option<CipherLogin>,
    card: Option<CipherCard>,
    identity: Option<CipherIdentity>,
    #[serde(rename = "secureNote")]
    secure_note: Option<CipherSecureNote>,
    #[serde(rename = "sshKey")]
    ssh_key: Option<CipherSshKey>,
    favorite: bool,
    #[serde(rename = "encryptedFor")]
    encrypted_for: String,
    fields: Vec<CipherField>,
}

// A cipher created in an organization, with the collections it goes in.
#[derive(serde::Serialize, Debug)]
struct CiphersCreateReq<T> {
    cipher: T,
    #[serde(rename = "collectionIds")]
    collection_ids: Vec<String>,
}

// The collections an organization's cipher is to be in.
#[derive(serde::Serialize, Debug)]
struct CiphersCollectionsReq<'a> {
    #[serde(rename = "collectionIds")]
    collection_ids: &'a [String],
}

// A change of the collections of an organization's cipher. The server only
// changes those that the account can write in, and leaves the cipher in its
// read-only collections.
#[derive(Debug, PartialEq, Eq)]
pub struct CollectionChange {
    // the collections of the organization that the account can write in
    pub writable: Vec<String>,
    // the cipher's collections as the last sync saw them
    pub known: Vec<String>,
    // the collections it is to be in, of those it can write in
    pub collection_ids: Vec<String>,
}

// Whether the server's copy of a cipher is in other collections than those
// the last sync saw. A change of collections doesn't move a cipher's
// revision date on Vaultwarden, so this is what tells that another change
// came first. Any collection the cipher wasn't in is a change, also one
// made since the sync; some servers leave read-only collections out of a
// cipher's collectionIds, so only the writable ones it was in must still be
// there. A copy that doesn't say which collections the cipher is in can't
// tell it, and fails.
fn collections_changed(
    server: &serde_json::Value,
    change: &CollectionChange,
) -> Result<bool> {
    let on_server = server
        .as_object()
        .and_then(|server| get_ignore_case(server, "collectionIds"))
        .and_then(serde_json::Value::as_array)
        .ok_or(Error::CollectionsUnknown)?;
    let lowercase = |ids: &[String]| -> std::collections::HashSet<String> {
        ids.iter().map(|id| id.to_ascii_lowercase()).collect()
    };
    let (writable, known) =
        (lowercase(&change.writable), lowercase(&change.known));
    // an id that isn't a string can't be compared
    let Some(on_server): Option<std::collections::HashSet<_>> = on_server
        .iter()
        .map(|id| id.as_str().map(str::to_ascii_lowercase))
        .collect()
    else {
        return Ok(true);
    };
    Ok(on_server.iter().any(|id| !known.contains(id))
        || known
            .iter()
            .any(|id| writable.contains(id) && !on_server.contains(id)))
}

// Where a new cipher goes when it isn't the account's own: an organization,
// and the collections of it that the cipher is in. Its values must be
// encrypted with the organization's key.
#[derive(Debug, PartialEq, Eq)]
pub struct InOrganization {
    pub org_id: String,
    pub collection_ids: Vec<String>,
}

#[derive(serde::Serialize, Debug)]
struct CiphersPutReq {
    #[serde(rename = "type")]
    ty: u32,
    #[serde(rename = "folderId")]
    folder_id: Option<String>,
    #[serde(rename = "organizationId")]
    organization_id: Option<String>,
    name: String,
    notes: Option<String>,
    login: Option<CipherLogin>,
    card: Option<CipherCard>,
    identity: Option<CipherIdentity>,
    fields: Vec<CipherField>,
    #[serde(rename = "secureNote")]
    secure_note: Option<CipherSecureNote>,
    #[serde(rename = "sshKey")]
    ssh_key: Option<CipherSshKey>,
    #[serde(rename = "passwordHistory")]
    password_history: Vec<CiphersPutReqHistory>,
    key: Option<String>,
    #[serde(rename = "encryptedFor")]
    encrypted_for: String,
}

#[derive(serde::Serialize, Debug)]
struct CiphersPutReqHistory {
    #[serde(rename = "LastUsedDate")]
    last_used_date: String,
    #[serde(rename = "Password")]
    password: String,
}

#[derive(serde::Deserialize, Debug)]
struct FoldersResData {
    #[serde(rename = "Id", alias = "id")]
    id: String,
}

#[derive(serde::Serialize, Debug)]
#[serde(rename_all = "camelCase")]
struct CiphersPartialReq {
    folder_id: Option<String>,
    favorite: bool,
}

// What a partial update changes. It sets the folder and the favorite flag
// together, so the other one comes from the server's copy, which another
// device may have changed since the last sync.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PartialChange {
    Folder(Option<String>),
    Favorite(bool),
}

impl CiphersPartialReq {
    fn new(server: &serde_json::Value, change: &PartialChange) -> Self {
        let server = server.as_object();
        let current =
            |key| server.and_then(|server| get_ignore_case(server, key));
        match change {
            PartialChange::Folder(folder_id) => Self {
                folder_id: folder_id.clone(),
                favorite: current("favorite")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(false),
            },
            PartialChange::Favorite(favorite) => Self {
                folder_id: current("folderId")
                    .and_then(serde_json::Value::as_str)
                    .map(std::string::ToString::to_string),
                favorite: *favorite,
            },
        }
    }
}

#[derive(serde::Serialize, Debug)]
struct FoldersPostReq {
    name: String,
}

// Used for the Bitwarden-Client-Name header. Accepted values:
// https://github.com/bitwarden/server/blob/main/src/Core/Enums/BitwardenClient.cs
const BITWARDEN_CLIENT: &str = "cli";
// Bitwarden refuses to log a V2 account in from a desktop client older
// than 2026.10.2, and Vaultwarden sends SSH keys only to 2024.12.0 and
// later. This is the version of Bitwarden's own CLI at the time.
const BITWARDEN_CLIENT_VERSION: &str = "2026.11.1";

// Icons are a few kilobytes; Bitwarden's icon service caches only those up
// to 50 kB.
const ICON_SIZE_LIMIT: u64 = 1024 * 1024;
const ICON_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(20);
// Vaultwarden with an external icon service answers with a redirect, which
// can lead to one more.
const ICON_REDIRECTS: usize = 5;

const ATTACHMENT_REDIRECTS: usize = 5;
// How much larger than announced the file of an attachment may be. Servers
// accept uploads that are up to 1 MiB off the size the uploader announced.
const ATTACHMENT_LEEWAY: u64 = 1024 * 1024;
// The most that an upload can be: what Azure's storage takes in one request.
// Servers have lower limits of their own.
pub const UPLOAD_LIMIT: u64 = 5000 * 1024 * 1024;
// How long the server can take to answer once it has the whole of a file,
// which it, or a proxy in front of it, may only then pass on.
const UPLOAD_ANSWER_TIMEOUT: std::time::Duration =
    std::time::Duration::from_secs(5 * 60);
// The slowest connection, in bytes per second, on which a proxy that took a
// file from rbw at once can still pass it on in time.
const SLOWEST_PROXY: u64 = 16 * 1024;
// How long to wait for a connection to the server, and for a request to
// it: for the blocking requests, the whole of it, and for the others, each
// read of the answer.
const CONNECT_TIMEOUT: std::time::Duration =
    std::time::Duration::from_secs(15);
pub(crate) const REQUEST_TIMEOUT: std::time::Duration =
    std::time::Duration::from_secs(60);
const READ_TIMEOUT: std::time::Duration = REQUEST_TIMEOUT;

// Whether the async requests share one HTTP client, which only rbw-agent
// asks for: as it lives for long, it then keeps connections and TLS
// sessions to the server between syncs, and reads the system's root
// certificates and the client certificate once. A client keeps its
// connections on the tokio runtime that made them, so a process with
// several runtimes, such as the tests, must not share one.
static REUSE_CLIENTS: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);
static CLIENTS: std::sync::Mutex<ClientCache> =
    std::sync::Mutex::new(ClientCache(None));

// Lets the async requests of this process share one HTTP client (see
// REUSE_CLIENTS).
pub fn reuse_clients() {
    REUSE_CLIENTS.store(true, std::sync::atomic::Ordering::Relaxed);
}

// Drops the shared HTTP client, for example after the configuration
// changed, so that the next request makes a new one.
pub fn forget_clients() {
    lock_clients().0 = None;
}

fn lock_clients() -> std::sync::MutexGuard<'static, ClientCache> {
    CLIENTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

// The shared client, with what it was made from: the client certificate's
// path and the extra headers, which decide its headers and redirects.
struct ClientCache(
    Option<(
        Option<std::path::PathBuf>,
        axum::http::HeaderMap,
        reqwest::Client,
    )>,
);

impl ClientCache {
    fn get(&self, for_client: &Client) -> Option<reqwest::Client> {
        self.0
            .as_ref()
            .filter(|(client_cert_path, extra_headers, _)| {
                *client_cert_path == for_client.client_cert_path
                    && *extra_headers == for_client.extra_headers
            })
            .map(|(_, _, client)| client.clone())
    }

    fn put(&mut self, for_client: &Client, client: reqwest::Client) {
        self.0 = Some((
            for_client.client_cert_path.clone(),
            for_client.extra_headers.clone(),
            client,
        ));
    }
}

// How a download ended (see Client::attachment_file).
#[derive(Debug)]
pub enum AttachmentFile {
    Written,
    // the host that the link names refused it, as it does once a link
    // expired: a new link can work
    LinkRefused(Error),
}

// Where the contents of an attachment are (see Client::attachment_link). The
// address is a secret while it lasts, so it isn't in the Debug output.
pub struct AttachmentLink {
    url: url::Url,
}

impl std::fmt::Debug for AttachmentLink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AttachmentLink").finish_non_exhaustive()
    }
}

#[derive(serde::Deserialize)]
struct AttachmentRes {
    #[serde(rename = "Url", alias = "url")]
    url: String,
}

// The cipher of a new attachment, by the last sync.
#[derive(Debug, Clone, Copy)]
pub struct AttachTo<'a> {
    pub id: &'a str,
    pub revision_date: &'a str,
}

// What the attachments of a cipher are encrypted with on the server: the
// cipher's own key, which the account's or the organization's encrypts, or
// that one if the cipher has none. Clients encrypt the same key again when
// they save a cipher, so another text here can be the same key (see
// protocol::Action::SameEntryKey).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CipherKey {
    pub key: Option<String>,
    pub org_id: Option<String>,
}

impl CipherKey {
    fn of(server: &serde_json::Value) -> Self {
        Self {
            key: text(server, "key").map(str::to_string),
            org_id: text(server, "organizationId").map(str::to_string),
        }
    }
}

// A new attachment, whose contents the server doesn't have yet.
#[derive(Debug, Clone, Copy)]
pub struct NewAttachment<'a> {
    // both encrypted
    pub key: &'a str,
    pub file_name: &'a str,
    // of the encrypted contents
    pub size: u64,
}

// How creating an attachment ended, unless the server surely didn't.
#[derive(Debug)]
pub enum CreatedAttachment {
    Created(AttachmentUpload),
    // it failed, but the server may have created it all the same, and rbw
    // doesn't know its id
    Unsure(Error),
}

// Where the contents of a new attachment go. The address opens the storage
// to whoever knows it, so it isn't in the Debug output.
#[derive(serde::Deserialize)]
pub struct AttachmentUpload {
    #[serde(rename = "attachmentId", alias = "AttachmentId")]
    pub attachment_id: String,
    #[serde(rename = "url", alias = "Url", default)]
    url: Option<String>,
    #[serde(rename = "fileUploadType", alias = "FileUploadType", default)]
    kind: u8,
    // the cipher once it has the attachment
    #[serde(rename = "cipherResponse", alias = "CipherResponse", default)]
    cipher: Option<serde_json::Value>,
}

impl AttachmentUpload {
    // The key that the cipher had when the server created the attachment, or
    // None if the answer doesn't say.
    pub fn cipher_key(&self) -> Option<CipherKey> {
        let cipher = self.cipher.as_ref()?;
        get_ignore_case(cipher.as_object()?, "key")?;
        Some(CipherKey::of(cipher))
    }
}

impl std::fmt::Debug for AttachmentUpload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AttachmentUpload")
            .field("attachment_id", &self.attachment_id)
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

// Bitwarden's FileUploadType: the contents go to the server's API, or to
// Azure's storage.
const UPLOAD_DIRECT: u8 = 0;
const UPLOAD_AZURE: u8 = 1;

// The most that Azure's storage takes in one request, which depends on the
// version of its API. A signed address names the version (sv) that it is
// for. For other addresses, what Bitwarden's clients send in one request.
// https://learn.microsoft.com/rest/api/storageservices/put-blob
fn azure_limit(url: &url::Url) -> u64 {
    const MIB: u64 = 1024 * 1024;
    let version = url
        .query_pairs()
        .find(|(name, _)| name == "sv")
        .map(|(_, version)| version);
    match version.as_deref() {
        // dates, which compare as text
        Some(version) if version >= "2019-12-12" => UPLOAD_LIMIT,
        Some(version) if version < "2016-05-31" => 64 * MIB,
        _ => 256 * MIB,
    }
}

// How far an upload has come.
#[derive(Debug)]
struct Sent {
    // when the last piece was handed over to be sent, or some of what was
    // handed over arrived
    last: std::time::Instant,
    all: bool,
    // how long the answer can take once all is sent
    answer_within: std::time::Duration,
}

// The body of an upload: a file, between what a multipart body has around
// it. It is read piece by piece, as they are sent.
struct UploadBody {
    before: axum::body::Bytes,
    file: std::fs::File,
    left: u64,
    after: axum::body::Bytes,
    sent: std::sync::Arc<std::sync::Mutex<Sent>>,
}

impl UploadBody {
    fn next(&mut self) -> std::io::Result<Option<axum::body::Bytes>> {
        use std::io::Read as _;

        if !self.before.is_empty() {
            return Ok(Some(std::mem::take(&mut self.before)));
        }
        if self.left == 0 {
            let after = std::mem::take(&mut self.after);
            return Ok((!after.is_empty()).then_some(after));
        }
        let mut piece = vec![
            0;
            usize::try_from(self.left)
                .map_or(UPLOAD_PIECE, |left| left
                    .min(UPLOAD_PIECE))
        ];
        self.file.read_exact(&mut piece)?;
        self.left -= piece.len() as u64;
        Ok(Some(piece.into()))
    }

    fn left(&self) -> u64 {
        self.left + self.before.len() as u64 + self.after.len() as u64
    }
}

const UPLOAD_PIECE: usize = 64 * 1024;

impl http_body::Body for UploadBody {
    type Data = axum::body::Bytes;
    type Error = std::io::Error;

    // The file is on a disk of this computer, and nothing else runs
    // meanwhile, so reading it here is fine.
    fn poll_frame(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<std::io::Result<http_body::Frame<Self::Data>>>>
    {
        let this = self.get_mut();
        let piece = this.next();
        if let Ok(mut sent) = this.sent.lock() {
            sent.last = std::time::Instant::now();
            sent.all = this.left() == 0;
        }
        std::task::Poll::Ready(
            piece
                .map(|piece| piece.map(http_body::Frame::data))
                .transpose(),
        )
    }

    fn is_end_stream(&self) -> bool {
        self.left() == 0
    }

    // which becomes the Content-Length
    fn size_hint(&self) -> http_body::SizeHint {
        http_body::SizeHint::with_exact(self.left())
    }
}

// DeviceType.LinuxDesktop, as per Bitwarden API device types.
const DEVICE_TYPE: u8 = 8;

#[derive(Debug)]
pub struct Client {
    base_url: String,
    identity_url: String,
    ui_url: String,
    client_cert_path: Option<std::path::PathBuf>,
    // already checked by Config::extra_headers
    extra_headers: axum::http::HeaderMap,
}

// How an SSO login reaches the person logging in. The login opens a
// browser on the server's SSO page, and sends its address here as well,
// for them to open it themselves when no browser opens, or one opens on
// another computer.
pub struct Sso {
    notices: tokio::sync::mpsc::UnboundedSender<String>,
}

impl Sso {
    pub fn new(notices: tokio::sync::mpsc::UnboundedSender<String>) -> Self {
        Self { notices }
    }
}

impl Client {
    pub fn new(
        base_url: &str,
        identity_url: &str,
        ui_url: &str,
        client_cert_path: Option<&std::path::Path>,
        extra_headers: axum::http::HeaderMap,
    ) -> Self {
        Self {
            base_url: base_url.to_string(),
            identity_url: identity_url.to_string(),
            ui_url: ui_url.to_string(),
            client_cert_path: client_cert_path
                .map(std::path::Path::to_path_buf),
            extra_headers,
        }
    }

    // The configured extra headers, then the ones rbw needs. The config
    // can't name the latter, and insert() would replace them anyway.
    fn default_headers(&self) -> axum::http::HeaderMap {
        let mut default_headers = self.extra_headers.clone();
        default_headers.insert(
            "Bitwarden-Client-Name",
            axum::http::HeaderValue::from_static(BITWARDEN_CLIENT),
        );
        default_headers.insert(
            "Bitwarden-Client-Version",
            axum::http::HeaderValue::from_static(BITWARDEN_CLIENT_VERSION),
        );
        default_headers.insert(
            "Device-Type",
            // unwrap is safe here because DEVICE_TYPE is a number and digits
            // are valid ASCII
            axum::http::HeaderValue::from_str(&DEVICE_TYPE.to_string())
                .unwrap(),
        );
        default_headers
    }

    // reqwest sends default headers along when it follows a redirect to
    // another host, and offers the client certificate to any server that
    // asks for one. Extra headers can hold secrets such as a Cloudflare
    // Access token, and a certificate says who its owner is. With either
    // set, only follow redirects that stay on the same server.
    fn redirect_policy(&self) -> reqwest::redirect::Policy {
        let receives = match (
            self.extra_headers.is_empty(),
            self.client_cert_path.is_none(),
        ) {
            (true, true) => None,
            (false, true) => Some("the extra_headers"),
            (true, false) => Some("the certificate of client_cert_path"),
            (false, false) => Some(
                "the extra_headers and the certificate of client_cert_path",
            ),
        };
        let proxies = Proxies::from_env();
        reqwest::redirect::Policy::custom(move |attempt| {
            if let Err(error) = proxies.to(attempt.url()) {
                return attempt.error(error);
            }
            let Some(receives) = receives else {
                return reqwest::redirect::Policy::default()
                    .redirect(attempt);
            };
            let same_server = attempt
                .previous()
                .last()
                .is_some_and(|from| same_server(from, attempt.url()));
            if attempt.previous().len() > 10 {
                attempt.error("too many redirects")
            } else if same_server {
                attempt.follow()
            } else {
                attempt.error(format!(
                    "refusing to follow a redirect to another server, which \
                     would receive {receives}"
                ))
            }
        })
    }

    // The proxies for the requests to the server, checked to be usable for
    // it. Requests to other hosts check them for each.
    fn proxies(&self) -> Result<Proxies> {
        let proxies = Proxies::from_env();
        for url in [&self.base_url, &self.identity_url] {
            // the requests themselves say when it isn't a URL
            if let Ok(url) = url::Url::parse(url) {
                proxies.to(&url)?;
            }
        }
        Ok(proxies)
    }

    fn user_agent() -> String {
        format!("{}/{}", env!("CARGO_PKG_NAME"), env!("CARGO_PKG_VERSION"))
    }

    fn client_identity(buf: &[u8]) -> Result<reqwest::Identity> {
        reqwest::Identity::from_pem(buf)
            .map_err(|e| Error::CreateReqwestClient { source: e })
    }

    async fn reqwest_client(&self) -> Result<reqwest::Client> {
        let reuse = REUSE_CLIENTS.load(std::sync::atomic::Ordering::Relaxed);
        if reuse {
            let cached = lock_clients().get(self);
            if let Some(client) = cached {
                return Ok(client);
            }
        }
        let client = self.build_async_client(self.redirect_policy()).await?;
        if reuse {
            lock_clients().put(self, client.clone());
        }
        Ok(client)
    }

    async fn build_async_client(
        &self,
        redirect: reqwest::redirect::Policy,
    ) -> Result<reqwest::Client> {
        self.async_client_builder(redirect)
            .await?
            .build()
            .map_err(|e| Error::CreateReqwestClient { source: e })
    }

    async fn async_client_builder(
        &self,
        redirect: reqwest::redirect::Policy,
    ) -> Result<reqwest::ClientBuilder> {
        let mut builder = reqwest::Client::builder()
            .proxies(&self.proxies()?)
            .user_agent(Self::user_agent())
            .redirect(redirect)
            .default_headers(self.default_headers())
            .connect_timeout(CONNECT_TIMEOUT)
            // a server that stops answering, but not a large vault on a
            // slow link, which a limit on the whole request would cut off
            // (json.rs has one that grows with what came)
            .read_timeout(READ_TIMEOUT);
        if let Some(client_cert_path) = self.client_cert_path.as_ref() {
            let mut buf = Vec::new();
            let mut f = tokio::fs::File::open(client_cert_path)
                .await
                .map_err(|e| Error::LoadClientCert {
                    source: e,
                    file: client_cert_path.clone(),
                })?;
            f.read_to_end(&mut buf).await.map_err(|e| {
                Error::LoadClientCert {
                    source: e,
                    file: client_cert_path.clone(),
                }
            })?;
            builder = builder.identity(Self::client_identity(&buf)?);
        }
        Ok(builder)
    }

    // The client that opens the websocket of the server's notifications,
    // through the same proxy and with the same headers and certificates as
    // the other requests. Only HTTP/1.1 can turn a connection into a
    // websocket. It follows no redirect: the websocket's address holds the
    // access token, which would go along in the Referer header.
    pub async fn notifications_client(&self) -> Result<reqwest::Client> {
        self.async_client_builder(reqwest::redirect::Policy::none())
            .await?
            .http1_only()
            // for servers that wrongly compare the case of these
            .http1_title_case_headers()
            .build()
            .map_err(|e| Error::CreateReqwestClient { source: e })
    }

    // The headers that client sends, for the one request it can't make (see
    // rbw-agent's notifications.rs).
    pub fn notifications_headers(&self) -> axum::http::HeaderMap {
        let mut headers = self.default_headers();
        headers.insert(
            axum::http::header::USER_AGENT,
            // unwrap is safe here because the name and the version of the
            // crate are ASCII
            axum::http::HeaderValue::from_str(&Self::user_agent()).unwrap(),
        );
        headers
    }

    pub async fn device_approval_client(
        &self,
        device_id: &str,
    ) -> Result<crate::device_approval::Client> {
        // The response URL contains an access code.
        let http = self
            .build_async_client(reqwest::redirect::Policy::none())
            .await?;
        Ok(crate::device_approval::Client::new(
            http,
            self.base_url.clone(),
            device_id,
        ))
    }

    // The blocking requests (add, edit, remove and folders) need the same
    // headers and client certificate as the async ones. Without the
    // Bitwarden-Client-Version header, the server refuses to edit items
    // that have their own encryption key.
    fn blocking_reqwest_client(&self) -> Result<reqwest::blocking::Client> {
        self.blocking_reqwest_client_with(
            self.default_headers(),
            self.redirect_policy(),
        )
    }

    fn blocking_reqwest_client_with(
        &self,
        headers: axum::http::HeaderMap,
        redirect: reqwest::redirect::Policy,
    ) -> Result<reqwest::blocking::Client> {
        self.blocking_client_builder(headers, redirect)?
            .build()
            .map_err(|e| Error::CreateReqwestClient { source: e })
    }

    fn blocking_client_builder(
        &self,
        headers: axum::http::HeaderMap,
        redirect: reqwest::redirect::Policy,
    ) -> Result<reqwest::blocking::ClientBuilder> {
        let mut builder = reqwest::blocking::Client::builder()
            .proxies(&self.proxies()?)
            .user_agent(Self::user_agent())
            .redirect(redirect)
            .default_headers(headers)
            .connect_timeout(CONNECT_TIMEOUT)
            .timeout(REQUEST_TIMEOUT);
        if let Some(client_cert_path) = self.client_cert_path.as_ref() {
            let buf = std::fs::read(client_cert_path).map_err(|e| {
                Error::LoadClientCert {
                    source: e,
                    file: client_cert_path.clone(),
                }
            })?;
            builder = builder.identity(Self::client_identity(&buf)?);
        }
        Ok(builder)
    }

    pub async fn prelogin(
        &self,
        email: &str,
    ) -> Result<(KdfType, u32, Option<u32>, Option<u32>)> {
        let prelogin = PreloginReq {
            email: email.to_string(),
        };
        let client = self.reqwest_client().await?;
        let res = client
            .post(self.identity_url("/accounts/prelogin"))
            .json(&prelogin)
            .send()
            .await
            .map_err(|source| Error::Reqwest { source })?;
        match res.status() {
            status if not_identity(status) => return Err(Error::WrongServer),
            status if !status.is_success() => {
                return Err(res.refused().await)
            }
            _ => {}
        }
        // a web page instead of JSON: some other site
        let prelogin_res: PreloginRes =
            res.json_with_path().await.map_err(|error| match error {
                // the last one when the connection failed on the way
                Error::AnswerTooLarge { .. }
                | Error::AnswerTooSlow
                | Error::Reqwest { .. } => error,
                _ => Error::WrongServer,
            })?;
        Ok((
            prelogin_res.kdf,
            prelogin_res.kdf_iterations,
            prelogin_res.kdf_memory,
            prelogin_res.kdf_parallelism,
        ))
    }

    pub async fn register(
        &self,
        email: &str,
        device_id: &str,
        apikey: &crate::locked::ApiKey,
    ) -> Result<()> {
        let connect_req = ConnectTokenReq {
            auth: ConnectTokenAuth::ClientCredentials(
                ConnectTokenClientCredentials {
                    username: email.to_string(),
                    client_secret: String::from_utf8(
                        apikey.client_secret().to_vec(),
                    )
                    .unwrap(),
                },
            ),
            grant_type: "client_credentials".to_string(),
            scope: "api".to_string(),
            // XXX unwraps here are not necessarily safe
            client_id: String::from_utf8(apikey.client_id().to_vec())
                .unwrap(),
            device_type: u32::from(DEVICE_TYPE),
            device_identifier: device_id.to_string(),
            device_name: "rbw".to_string(),
            device_push_token: String::new(),
            two_factor_token: None,
            two_factor_provider: None,
            new_device_otp: None,
        };
        let client = self.reqwest_client().await?;
        let res = client
            .post(self.identity_url("/connect/token"))
            .form(&connect_req)
            .send()
            .await
            .map_err(|source| Error::Reqwest { source })?;
        if res.status() == reqwest::StatusCode::OK {
            Ok(())
        } else if not_identity(res.status()) {
            Err(Error::WrongServer)
        } else {
            let code = res.status().as_u16();
            Err(login_error(code, &res.refusal_body().await))
        }
    }

    pub async fn login(
        &self,
        email: &str,
        sso_id: Option<&str>,
        device_id: &str,
        password_hash: &crate::locked::PasswordHash,
        code: Option<LoginCode<'_>>,
        sso: &Sso,
    ) -> Result<(String, String, String)> {
        let (two_factor_token, two_factor_provider, new_device_otp) =
            match code {
                Some(LoginCode::TwoFactor { provider, token }) => {
                    (Some(token.to_string()), Some(provider as u32), None)
                }
                Some(LoginCode::NewDevice(otp)) => {
                    (None, None, Some(otp.to_string()))
                }
                None => (None, None, None),
            };
        let connect_req = match sso_id {
            Some(sso_id) => {
                let (sso_code, sso_code_verifier, callback_url) =
                    self.obtain_sso_code(sso_id, sso).await?;

                ConnectTokenReq {
                    auth: ConnectTokenAuth::AuthCode(ConnectTokenAuthCode {
                        code: sso_code,
                        code_verifier: sso_code_verifier,
                        redirect_uri: callback_url,
                    }),
                    grant_type: "authorization_code".to_string(),
                    scope: "api offline_access".to_string(),
                    client_id: "cli".to_string(),
                    device_type: u32::from(DEVICE_TYPE),
                    device_identifier: device_id.to_string(),
                    device_name: "rbw".to_string(),
                    device_push_token: String::new(),
                    two_factor_token,
                    two_factor_provider,
                    new_device_otp,
                }
            }
            None => ConnectTokenReq {
                auth: ConnectTokenAuth::Password(ConnectTokenPassword {
                    username: email.to_string(),
                    password: crate::base64::encode(password_hash.hash()),
                }),

                grant_type: "password".to_string(),
                scope: "api offline_access".to_string(),
                client_id: "cli".to_string(),
                device_type: 8,
                device_identifier: device_id.to_string(),
                device_name: "rbw".to_string(),
                device_push_token: String::new(),
                two_factor_token,
                two_factor_provider,
                new_device_otp,
            },
        };

        let client = self.reqwest_client().await?;
        let res = client
            .post(self.identity_url("/connect/token"))
            .form(&connect_req)
            .header(
                "auth-email",
                crate::base64::encode_url_safe_no_pad(email),
            )
            .send()
            .await
            .map_err(|source| Error::Reqwest { source })?;

        if res.status() == reqwest::StatusCode::OK {
            let connect_res: ConnectTokenRes = res.json_with_path().await?;
            Ok((
                connect_res.access_token,
                connect_res.refresh_token,
                connect_res.key,
            ))
        } else if not_identity(res.status()) {
            Err(Error::WrongServer)
        } else {
            let code = res.status().as_u16();
            Err(login_error(code, &res.refusal_body().await))
        }
    }

    pub async fn send_email_login(
        &self,
        email: &str,
        device_id: &str,
        password_hash: &crate::locked::PasswordHash,
        sso_email_2fa_session_token: Option<&str>,
    ) -> Result<()> {
        let send_email_login_req = SendEmailLoginReq {
            email: email.to_string(),
            master_password_hash: crate::base64::encode(password_hash.hash()),
            device_identifier: device_id.to_string(),
            sso_email_2fa_session_token: sso_email_2fa_session_token
                .map(ToString::to_string),
        };

        let client = self.reqwest_client().await?;
        let res = client
            .post(self.api_url("/two-factor/send-email-login"))
            .json(&send_email_login_req)
            .header(
                "auth-email",
                crate::base64::encode_url_safe_no_pad(email),
            )
            .send()
            .await
            .map_err(|source| Error::Reqwest { source })?;

        if res.status() == reqwest::StatusCode::OK {
            Ok(())
        } else {
            Err(res.refused().await)
        }
    }

    async fn obtain_sso_code(
        &self,
        sso_id: &str,
        sso: &Sso,
    ) -> Result<(String, String, String)> {
        let state =
            rand::distr::Alphanumeric.sample_string(&mut rand::rng(), 64);
        let sso_code_verifier =
            rand::distr::Alphanumeric.sample_string(&mut rand::rng(), 64);

        let mut hasher = sha2::Sha256::new();
        hasher.update(sso_code_verifier.clone());
        let code_challenge =
            crate::base64::encode_url_safe_no_pad(hasher.finalize());

        let listener = bind_sso_listener(8065, 8070).await?;
        let port = listener
            .local_addr()
            .map_err(|e| Error::CreateSSOCallbackServer { err: e })?
            .port();
        let callback_url = format!("http://localhost:{port}");

        let sso_url = self.ui_url.clone()
            + "/#/sso?clientId="
            + "cli"
            + "&redirectUri="
            + urlencoding::encode(callback_url.as_str()).as_ref()
            + "&state="
            + state.as_str()
            + "&codeChallenge="
            + code_challenge.as_str()
            + "&identifier="
            + urlencoding::encode(sso_id).as_ref();

        // the browser may not open, as on a computer without one, or open
        // on another computer than the agent's, as under WSL: the person
        // can open the page themselves
        let _ = sso.notices.send(format!(
            "Log in with SSO in the browser that opens. If none opens, or \
             it opens on another computer, open this address:\n  {sso_url}\n\
             The browser has to reach {callback_url} on this computer to \
             finish (over SSH, forward the port with ssh -L \
             {port}:localhost:{port}).\n\
             Waiting up to {} minutes (Ctrl-C to cancel)…",
            SSO_TIMEOUT.as_secs() / 60
        ));
        // a launcher can wait for the browser it started to exit. Its
        // error quotes the command, with the address and its state, which
        // stays out of the log.
        tokio::task::spawn_blocking(move || {
            if let Err(e) = open::that(&sso_url) {
                log::warn!(
                    "failed to open a web browser for the SSO login ({})",
                    e.kind()
                );
            }
        });

        let sso_code =
            wait_for_sso_code(listener, &state, SSO_TIMEOUT).await?;

        Ok((sso_code, sso_code_verifier, callback_url))
    }

    pub async fn sync(&self, access_token: &str) -> Result<SyncData> {
        let client = self.reqwest_client().await?;
        let res = client
            .get(self.api_url("/sync"))
            .header("Authorization", format!("Bearer {access_token}"))
            // This is necessary for vaultwarden to include the ssh keys in the response
            .header("Bitwarden-Client-Version", BITWARDEN_CLIENT_VERSION)
            .send()
            .await
            .map_err(|source| Error::Reqwest { source })?;
        match res.status() {
            reqwest::StatusCode::OK => {
                let sync_res: SyncRes = res.json_with_path().await?;
                let (entries, left_out_keys) = {
                    // the last folder with an id wins, as it always did
                    let folders: std::collections::HashMap<_, _> = sync_res
                        .folders
                        .iter()
                        .map(|folder| {
                            (folder.id.as_str(), folder.name.as_str())
                        })
                        .collect();
                    sync_res.entries(&folders)
                };
                let unknown_items = sync_res.unknown_items(&entries);
                let organizations = sync_res.organizations();
                let collections = sync_res.collections();
                let protected_org_keys = sync_res
                    .profile
                    .organizations
                    .iter()
                    .map(|org| (org.id.clone(), org.key.clone()))
                    .collect();
                let account_keys = sync_res.profile.account_keys();
                Ok(SyncData {
                    account_keys,
                    protected_key: sync_res.profile.key,
                    protected_private_key: sync_res.profile.private_key,
                    protected_org_keys,
                    user_id: sync_res.profile.id,
                    entries,
                    folders: sync_res
                        .folders
                        .into_iter()
                        .map(|folder| crate::db::Folder {
                            id: folder.id,
                            name: folder.name,
                        })
                        .collect(),
                    organizations,
                    collections,
                    left_out_keys,
                    unknown_items,
                })
            }
            reqwest::StatusCode::UNAUTHORIZED => {
                Err(Error::RequestUnauthorized)
            }
            _ => Err(res.refused().await),
        }
    }

    pub fn add(
        &self,
        access_token: &str,
        user_id: &str,
        name: &str,
        data: &crate::db::EntryData,
        fields: &[crate::db::Field],
        notes: Option<&str>,
        folder_id: Option<&str>,
        favorite: bool,
        org: Option<&InOrganization>,
        sealed: Option<&SealedCipher>,
    ) -> Result<SavedCipher> {
        let req = ciphers_post_req(
            user_id,
            org.map(|org| org.org_id.as_str()),
            name,
            data,
            fields,
            notes,
            folder_id,
            favorite,
        );
        let client = self.blocking_reqwest_client()?;
        let post = client.post(self.api_url(if org.is_some() {
            "/ciphers/create"
        } else {
            "/ciphers"
        }));
        let collection_ids = org
            .map(|org| org.collection_ids.clone())
            .unwrap_or_default();
        let req = match sealed {
            None if org.is_some() => post.json(&CiphersCreateReq {
                cipher: req,
                collection_ids,
            }),
            None => post.json(&req),
            Some(sealed) => {
                // serializing these structs can't fail
                let mut req = serde_json::to_value(&req).unwrap_or_default();
                seal_request(&mut req, sealed);
                if org.is_some() {
                    post.json(&CiphersCreateReq {
                        cipher: req,
                        collection_ids,
                    })
                } else {
                    post.json(&req)
                }
            }
        };
        let res = req
            .header("Authorization", format!("Bearer {access_token}"))
            .send()
            .map_err(|source| Error::Reqwest { source })?;
        match res.status() {
            reqwest::StatusCode::OK => {
                let json = res.json_with_path().map_err(|source| {
                    Error::ResponseAfterWrite {
                        source: Box::new(source),
                    }
                })?;
                Ok(SavedCipher::from_response(&json))
            }
            reqwest::StatusCode::UNAUTHORIZED => {
                Err(Error::RequestUnauthorized)
            }
            _ => Err(res.refused()),
        }
    }

    // the cipher as the server has it, for keep_server_data
    fn cipher(
        &self,
        access_token: &str,
        id: &str,
    ) -> Result<serde_json::Value> {
        self.get_json(access_token, &cipher_path(id, &[])?)
    }

    // the cipher as the server has it, for the agent to seal a cipher that
    // wasn't sealed (see blob::Content::adopt_legacy)
    pub async fn cipher_async(
        &self,
        access_token: &str,
        id: &str,
    ) -> Result<serde_json::Value> {
        let client = self.reqwest_client().await?;
        let res = client
            .get(self.api_url(&cipher_path(id, &[])?))
            .header("Authorization", format!("Bearer {access_token}"))
            .send()
            .await
            .map_err(|source| Error::Reqwest { source })?;
        match res.status() {
            reqwest::StatusCode::OK => res.json_with_path().await,
            reqwest::StatusCode::UNAUTHORIZED => {
                Err(Error::RequestUnauthorized)
            }
            _ => Err(res.refused().await),
        }
    }

    fn get_json(
        &self,
        access_token: &str,
        path: &str,
    ) -> Result<serde_json::Value> {
        let client = self.blocking_reqwest_client()?;
        let res = client
            .get(self.api_url(path))
            .header("Authorization", format!("Bearer {access_token}"))
            .send()
            .map_err(|source| Error::Reqwest { source })?;
        match res.status() {
            reqwest::StatusCode::OK => res.json_with_path(),
            reqwest::StatusCode::UNAUTHORIZED => {
                Err(Error::RequestUnauthorized)
            }
            _ => Err(res.refused()),
        }
    }

    // `before_put` is called before the request that gives the cipher a key:
    // from then on until this returns, rbw must not end, as an attachment
    // that another client added can be unreadable until the edit is undone.
    pub fn edit(
        &self,
        access_token: &str,
        user_id: &str,
        id: &str,
        org_id: Option<&str>,
        name: &str,
        data: &crate::db::EntryData,
        fields: &[crate::db::Field],
        notes: Option<&str>,
        folder_uuid: Option<&str>,
        history: &[crate::db::HistoryEntry],
        key: Option<&str>,
        last_known_revision_date: Option<&str>,
        favorite: Option<bool>,
        sealed: Option<&SealedCipher>,
        before_put: &dyn Fn(),
    ) -> Result<SavedCipher> {
        let data_req = cipher_req_data(data);
        let req = CiphersPutReq {
            ty: cipher_type(data),
            folder_id: folder_uuid.map(std::string::ToString::to_string),
            organization_id: org_id.map(std::string::ToString::to_string),
            name: name.to_string(),
            notes: notes.map(std::string::ToString::to_string),
            login: data_req.login,
            card: data_req.card,
            identity: data_req.identity,
            secure_note: data_req.secure_note,
            ssh_key: data_req.ssh_key,
            fields: cipher_fields(fields),
            password_history: history
                .iter()
                .map(|entry| CiphersPutReqHistory {
                    last_used_date: entry.last_used_date.clone(),
                    password: entry.password.clone(),
                })
                .collect(),
            key: key.map(std::string::ToString::to_string),
            encrypted_for: user_id.to_string(),
        };
        // serializing these structs can't fail
        let mut req = serde_json::to_value(&req).unwrap_or_default();
        if let Some(sealed) = sealed {
            seal_request(&mut req, sealed);
        }
        let server = self.cipher(access_token, id)?;
        if strands_attachments(&req, &server) {
            return Err(Error::CipherOutOfDate);
        }
        keep_server_data(
            &mut req,
            &server,
            &format_rfc3339(std::time::SystemTime::now()),
        );
        if let (Some(favorite), Some(req)) = (favorite, req.as_object_mut()) {
            req.retain(|k, _| !k.eq_ignore_ascii_case("favorite"));
            req.insert(
                "favorite".to_string(),
                serde_json::Value::Bool(favorite),
            );
        }
        if let (Some(revision_date), Some(req)) =
            (last_known_revision_date, req.as_object_mut())
        {
            // the server refuses the edit if the cipher changed since
            req.insert(
                "lastKnownRevisionDate".to_string(),
                serde_json::Value::String(revision_date.to_string()),
            );
        }
        let gives_key = gives_key(&req, &server);
        if gives_key {
            before_put();
        }
        let saved = match self.put_cipher(access_token, id, &req) {
            // The server can have saved it all the same. An attachment that
            // it lists can be from before or from after, by a client that
            // knew the new key, so this undoes nothing.
            Err(
                error @ (Error::Reqwest { .. }
                | Error::ResponseAfterWrite { .. }
                | Error::RequestFailed { .. }),
            ) if gives_key => {
                return Err(match self.cipher(access_token, id) {
                    Ok(now)
                        if text(&now, "key") == text(&req, "key")
                            && attachments_of(&now).next().is_some() =>
                    {
                        attachments_unclear(&now, error)
                    }
                    _ => error,
                });
            }
            saved => saved?,
        };
        // an attachment that was added after the server was asked above
        if gives_key && attachments_of(&saved).next().is_some() {
            return self.undo_edit(access_token, id, &req, &server, &saved);
        }
        Ok(SavedCipher::from_response(&saved))
    }

    // Puts a cipher back as it was `before` the edit `req`, which gave it a
    // key while another client added attachments: they are readable again
    // then, and the edit can be made again without giving it a key. `saved`
    // is the server's answer to the edit.
    fn undo_edit(
        &self,
        access_token: &str,
        id: &str,
        req: &serde_json::Value,
        before: &serde_json::Value,
        saved: &serde_json::Value,
    ) -> Result<SavedCipher> {
        // Vaultwarden takes a change that knows of a revision a second or two
        // older than the last one, and would lose what another client saved
        // since
        let now = match self.cipher(access_token, id) {
            Ok(now) => now,
            Err(source) => return Err(attachments_unclear(saved, source)),
        };
        if !is_as_edited(saved, &now) {
            return after_failed_undo(
                saved,
                Some(&now),
                Error::CipherOutOfDate,
            );
        }
        match self.put_cipher(
            access_token,
            id,
            &undo_request(req, before, &now),
        ) {
            Ok(_) | Err(Error::ResponseAfterWrite { .. }) => {
                Err(Error::CipherOutOfDate)
            }
            // the server can have done it before the answer got lost
            Err(source) => after_failed_undo(
                saved,
                self.cipher(access_token, id).ok().as_ref(),
                source,
            ),
        }
    }

    // Replaces the cipher, and returns it as the server has it then.
    fn put_cipher(
        &self,
        access_token: &str,
        id: &str,
        req: &serde_json::Value,
    ) -> Result<serde_json::Value> {
        let client = self.blocking_reqwest_client()?;
        let res = client
            .put(self.api_url(&cipher_path(id, &[])?))
            .header("Authorization", format!("Bearer {access_token}"))
            .json(req)
            .send()
            .map_err(|source| Error::Reqwest { source })?;
        match res.status() {
            reqwest::StatusCode::OK => {
                res.json_with_path().map_err(|source| {
                    Error::ResponseAfterWrite {
                        source: Box::new(source),
                    }
                })
            }
            reqwest::StatusCode::UNAUTHORIZED => {
                Err(Error::RequestUnauthorized)
            }
            reqwest::StatusCode::BAD_REQUEST => {
                let body = res.refusal_body();
                if body.whole().is_some_and(is_out_of_date) {
                    Err(Error::CipherOutOfDate)
                } else {
                    Err(Error::request_failed(400, &body.text))
                }
            }
            _ => Err(res.refused()),
        }
    }

    // Puts an organization's cipher in other collections, refusing it if
    // it isn't in those the last sync saw anymore.
    pub fn set_collections(
        &self,
        access_token: &str,
        id: &str,
        change: &CollectionChange,
    ) -> Result<()> {
        // unlike /ciphers/{id} on Bitwarden's server, /details always has
        // the collections
        let server =
            self.get_json(access_token, &cipher_path(id, &["details"])?)?;
        if collections_changed(&server, change)? {
            return Err(Error::CipherOutOfDate);
        }
        let collection_ids = &change.collection_ids;
        let client = self.blocking_reqwest_client()?;
        let res = client
            .put(self.api_url(&cipher_path(id, &["collections"])?))
            .header("Authorization", format!("Bearer {access_token}"))
            .json(&CiphersCollectionsReq { collection_ids })
            .send()
            .map_err(|source| Error::Reqwest { source })?;
        match res.status() {
            reqwest::StatusCode::OK | reqwest::StatusCode::NO_CONTENT => {
                Ok(())
            }
            reqwest::StatusCode::UNAUTHORIZED => {
                Err(Error::RequestUnauthorized)
            }
            _ => Err(res.refused()),
        }
    }

    pub fn remove(&self, access_token: &str, id: &str) -> Result<()> {
        let client = self.blocking_reqwest_client()?;
        let res = client
            .delete(self.api_url(&cipher_path(id, &[])?))
            .header("Authorization", format!("Bearer {access_token}"))
            .send()
            .map_err(|source| Error::Reqwest { source })?;
        match res.status() {
            reqwest::StatusCode::OK => Ok(()),
            reqwest::StatusCode::UNAUTHORIZED => {
                Err(Error::RequestUnauthorized)
            }
            _ => Err(res.refused()),
        }
    }

    // moves the cipher to the trash, as the official clients do
    pub fn trash(&self, access_token: &str, id: &str) -> Result<()> {
        let client = self.blocking_reqwest_client()?;
        let res = client
            .put(self.api_url(&cipher_path(id, &["delete"])?))
            .header("Authorization", format!("Bearer {access_token}"))
            .send()
            .map_err(|source| Error::Reqwest { source })?;
        match res.status() {
            reqwest::StatusCode::OK | reqwest::StatusCode::NO_CONTENT => {
                Ok(())
            }
            reqwest::StatusCode::UNAUTHORIZED => {
                Err(Error::RequestUnauthorized)
            }
            _ => Err(res.refused()),
        }
    }

    // Bitwarden's partial update: the folder and favorite flag, which are
    // the account's own and not part of the encrypted entry, so it works
    // for entries the account can only read too.
    pub fn partial(
        &self,
        access_token: &str,
        id: &str,
        change: &PartialChange,
    ) -> Result<()> {
        let req =
            CiphersPartialReq::new(&self.cipher(access_token, id)?, change);
        let client = self.blocking_reqwest_client()?;
        let res = client
            .put(self.api_url(&cipher_path(id, &["partial"])?))
            .header("Authorization", format!("Bearer {access_token}"))
            .json(&req)
            .send()
            .map_err(|source| Error::Reqwest { source })?;
        match res.status() {
            reqwest::StatusCode::OK => Ok(()),
            reqwest::StatusCode::UNAUTHORIZED => {
                Err(Error::RequestUnauthorized)
            }
            _ => Err(res.refused()),
        }
    }

    // The icon service's image for a host, or None when it has none. Like
    // the official clients' request, it carries the host name only: no
    // token and no Bitwarden headers. It follows redirects itself: within
    // the server's origin with the extra headers and client certificate
    // that reaching the server takes, and elsewhere without them, only over
    // https and to no address of this computer or its network. A redirect
    // it won't follow means no icon.
    pub fn icon(
        &self,
        icons_url: &str,
        host: &str,
    ) -> Result<Option<Vec<u8>>> {
        let mut url =
            url::Url::parse(&format!("{icons_url}/{host}/icon.png"))
                .map_err(|source| Error::InvalidUrl { source })?;
        let server = url.origin();
        let to_server = self.blocking_reqwest_client_with(
            self.extra_headers.clone(),
            reqwest::redirect::Policy::none(),
        )?;
        // made only for a redirect off the server, which most icons don't
        // take: building a client loads the system's root certificates
        let mut elsewhere = None;
        let proxies = Proxies::from_env();
        let deadline = std::time::Instant::now() + ICON_TIMEOUT;
        for _ in 0..=ICON_REDIRECTS {
            proxies.to(&url)?;
            let client = if url.origin() == server {
                &to_server
            } else if let Some(elsewhere) = &elsewhere {
                elsewhere
            } else {
                elsewhere.insert(
                    reqwest::blocking::Client::builder()
                        .proxies(&proxies)
                        .user_agent(Self::user_agent())
                        .redirect(reqwest::redirect::Policy::none())
                        .connect_timeout(CONNECT_TIMEOUT)
                        .build()
                        .map_err(|source| Error::CreateReqwestClient {
                            source,
                        })?,
                )
            };
            let res = client
                .get(url.clone())
                .timeout(
                    deadline
                        .saturating_duration_since(std::time::Instant::now()),
                )
                .send()
                .map_err(|source| Error::Reqwest { source })?;
            match res.status() {
                reqwest::StatusCode::OK => {
                    let mut icon = vec![];
                    std::io::Read::read_to_end(
                        &mut std::io::Read::take(res, ICON_SIZE_LIMIT + 1),
                        &mut icon,
                    )
                    .map_err(|source| Error::IconRead { source })?;
                    if icon.len() as u64 > ICON_SIZE_LIMIT {
                        return Err(Error::IconTooLarge);
                    }
                    return Ok(Some(icon));
                }
                reqwest::StatusCode::NOT_FOUND => return Ok(None),
                status if status.is_redirection() => {
                    let next = res
                        .headers()
                        .get(reqwest::header::LOCATION)
                        .and_then(|location| location.to_str().ok())
                        .and_then(|location| url.join(location).ok());
                    match next {
                        Some(next)
                            if next.origin() == server
                                || icon_redirect_allowed(&next) =>
                        {
                            url = next;
                        }
                        _ => return Ok(None),
                    }
                }
                // without a message: after a redirect, this isn't the
                // account's server
                status => {
                    return Err(Error::RequestFailed {
                        status: status.as_u16(),
                        message: None,
                    })
                }
            }
        }
        Ok(None)
    }

    // Where the contents of an attachment are, for a minute or a few.
    pub fn attachment_link(
        &self,
        access_token: &str,
        id: &str,
        attachment_id: &str,
    ) -> Result<AttachmentLink> {
        let client = self.blocking_reqwest_client()?;
        let res =
            client
                .get(self.api_url(&cipher_path(
                    id,
                    &["attachment", attachment_id],
                )?))
                .header("Authorization", format!("Bearer {access_token}"))
                .send()
                .map_err(|source| Error::Reqwest { source })?;
        match res.status() {
            reqwest::StatusCode::OK => {
                let res: AttachmentRes = res.json_with_path()?;
                Ok(AttachmentLink {
                    url: url::Url::parse(&res.url).map_err(|source| {
                        Error::AttachmentAddress {
                            reason: format!(
                                "at an invalid address: {source}"
                            ),
                        }
                    })?,
                })
            }
            reqwest::StatusCode::UNAUTHORIZED => {
                Err(Error::RequestUnauthorized)
            }
            _ => Err(res.refused()),
        }
    }

    // The encrypted contents of an attachment, written to `to`.
    //
    // They can be on the server or elsewhere, such as at the storage of a
    // cloud provider, and the server says where, in an address that opens
    // the file to whoever knows it. So the address is in no error. The
    // request carries no access token, and what reaching the server takes,
    // the extra headers and the client certificate, only within the server's
    // origin. A server that means harm can name any address: see
    // storage_allowed for those rbw doesn't ask, redirects included.
    //
    // `announced` is the size that the last sync gave, not one that came with
    // the link: a server corrects it once the file is uploaded, and an
    // attachment never changes, so what the server says now can only be
    // wrong.
    pub fn attachment_file(
        &self,
        link: &AttachmentLink,
        announced: u64,
        to: &mut impl std::io::Write,
    ) -> Result<AttachmentFile> {
        use std::io::Read as _;

        let server = url::Url::parse(&self.base_url)
            .map_err(|source| Error::InvalidUrl { source })?;
        let mut url = link.url.clone();
        let proxies = Proxies::from_env();
        for _ in 0..=ATTACHMENT_REDIRECTS {
            storage_allowed(&server, &url, resolve)
                .map_err(|reason| Error::AttachmentAddress { reason })?;
            proxies.to(&url)?;
            let at_server = url.origin() == server.origin();
            let client = if at_server {
                self.blocking_client_builder(
                    self.extra_headers.clone(),
                    reqwest::redirect::Policy::none(),
                )?
            } else {
                reqwest::blocking::Client::builder()
                    .proxies(&proxies)
                    .user_agent(Self::user_agent())
                    .redirect(reqwest::redirect::Policy::none())
                    .connect_timeout(CONNECT_TIMEOUT)
                    .dns_resolver(std::sync::Arc::new(StorageLookup {
                        server: server.clone(),
                        url: url.clone(),
                        ipv4_first: proxies.want_ipv4(),
                    }))
                    // of each read, once the body comes
                    .timeout(REQUEST_TIMEOUT)
            }
            // the file as it is, which the sizes are of
            .no_gzip()
            .build()
            .map_err(|source| Error::CreateReqwestClient { source })?;
            let mut res =
                client.get(url.clone()).send().map_err(|source| {
                    if let Some(reason) = StorageRefused::of(&source) {
                        return Error::AttachmentAddress { reason };
                    }
                    Error::Reqwest {
                        source: source.without_url(),
                    }
                })?;
            match res.status() {
                reqwest::StatusCode::OK => {
                    let too_large =
                        || Error::AttachmentTooLarge { announced };
                    let limit = announced.saturating_add(ATTACHMENT_LEEWAY);
                    if res.content_length().is_some_and(|len| len > limit) {
                        return Err(too_large());
                    }
                    let mut left = limit;
                    let mut chunk = vec![0; 64 * 1024];
                    loop {
                        let n = match res.read(&mut chunk) {
                            Ok(0) => break,
                            Ok(n) => n,
                            Err(e)
                                if e.kind()
                                    == std::io::ErrorKind::Interrupted =>
                            {
                                continue;
                            }
                            Err(e) => {
                                return Err(Error::AttachmentDownload {
                                    source: without_url(e),
                                });
                            }
                        };
                        left = u64::try_from(n)
                            .ok()
                            .and_then(|n| left.checked_sub(n))
                            .ok_or_else(too_large)?;
                        to.write_all(&chunk[..n]).map_err(|source| {
                            Error::AttachmentFile { source }
                        })?;
                    }
                    return to
                        .flush()
                        .map(|()| AttachmentFile::Written)
                        .map_err(|source| Error::AttachmentFile { source });
                }
                status if status.is_redirection() => {
                    url = res
                        .headers()
                        .get(reqwest::header::LOCATION)
                        .and_then(|location| location.to_str().ok())
                        .and_then(|location| url.join(location).ok())
                        .ok_or_else(|| Error::AttachmentAddress {
                            reason: "at another address, which is missing \
                                     or invalid"
                                .to_string(),
                        })?;
                }
                status => {
                    let error = if at_server {
                        res.refused()
                    } else {
                        // what another host says of it isn't the server's
                        // reason
                        Error::RequestFailed {
                            status: status.as_u16(),
                            message: None,
                        }
                    };
                    // 403 at the storage of cloud providers, 404 at
                    // Vaultwarden. A host that the link redirected to got an
                    // address made just now.
                    let expired =
                        matches!(status.as_u16(), 401 | 403 | 404 | 410)
                            && url.host() == link.url.host();
                    return if expired {
                        Ok(AttachmentFile::LinkRefused(error))
                    } else {
                        Err(error)
                    };
                }
            }
        }
        Err(Error::AttachmentAddress {
            reason: "behind too many redirects".to_string(),
        })
    }

    // The key that a new attachment of the cipher must be encrypted with to
    // be readable, and the ids of the attachments that the cipher has. Fails
    // with a conflict if the cipher was deleted. Bitwarden refuses an
    // attachment by itself after any change, by the revision date that
    // create_attachment sends, which Vaultwarden doesn't look at.
    pub fn check_attachable(
        &self,
        access_token: &str,
        to: &AttachTo,
    ) -> Result<(CipherKey, Vec<String>)> {
        let server = self.cipher(access_token, to.id)?;
        if text(&server, "deletedDate").is_some() {
            return Err(Error::CipherOutOfDate);
        }
        Ok((
            CipherKey::of(&server),
            attachments_of(&server)
                .filter_map(|attachment| text(attachment, "id"))
                .map(str::to_string)
                .collect(),
        ))
    }

    // The key that opens an attachment once it is uploaded, if the server
    // lists it as this client encrypted it. Another client that gave the
    // cipher another key, and knew of the attachment, has encrypted the
    // attachment's own key again.
    pub fn check_attached(
        &self,
        access_token: &str,
        to: &AttachTo,
        attachment_id: &str,
        attachment: &NewAttachment,
    ) -> Result<Option<CipherKey>> {
        let server = self.cipher(access_token, to.id)?;
        let listed = attachments_of(&server).any(|listed| {
            text(listed, "id") == Some(attachment_id)
                && text(listed, "key") == Some(attachment.key)
        });
        Ok(listed.then(|| CipherKey::of(&server)))
    }

    // Announces a new attachment to the server, which then says where its
    // contents go. An error means that the server created none: for any
    // other than those that say so, whoever answered may have done it after
    // the server created one.
    pub fn create_attachment(
        &self,
        access_token: &str,
        to: &AttachTo,
        attachment: &NewAttachment,
    ) -> Result<CreatedAttachment> {
        let client = self.blocking_reqwest_client()?;
        let res = client
            .post(self.api_url(&cipher_path(to.id, &["attachment", "v2"])?))
            .header("Authorization", format!("Bearer {access_token}"))
            .json(&serde_json::json!({
                "key": attachment.key,
                "fileName": attachment.file_name,
                "fileSize": attachment.size,
                "adminRequest": false,
                "lastKnownRevisionDate": to.revision_date,
            }))
            .send();
        let res = match res {
            Ok(res) => res,
            Err(source) if source.is_connect() || source.is_builder() => {
                return Err(Error::Reqwest { source });
            }
            Err(source) => {
                return Ok(CreatedAttachment::Unsure(Error::Reqwest {
                    source,
                }));
            }
        };
        match res.status() {
            status if status.is_success() => {
                Ok(match res.json_with_path::<AttachmentUpload>() {
                    Ok(upload) if is_id(&upload.attachment_id) => {
                        CreatedAttachment::Created(upload)
                    }
                    Ok(upload) => {
                        CreatedAttachment::Unsure(Error::InvalidId {
                            id: upload.attachment_id,
                        })
                    }
                    Err(error) => CreatedAttachment::Unsure(error),
                })
            }
            reqwest::StatusCode::UNAUTHORIZED => {
                Err(Error::RequestUnauthorized)
            }
            reqwest::StatusCode::BAD_REQUEST => {
                let body = res.refusal_body();
                if body.whole().is_some_and(is_out_of_date) {
                    Err(Error::CipherOutOfDate)
                } else {
                    Ok(CreatedAttachment::Unsure(Error::request_failed(
                        400, &body.text,
                    )))
                }
            }
            _ => Ok(CreatedAttachment::Unsure(res.refused())),
        }
    }

    // Sends the encrypted contents of a new attachment, all of `file`, which
    // has `size` bytes. Never tries twice.
    //
    // They go to the server's API, or to the storage of a cloud provider at
    // an address that the server names, which opens the storage to whoever
    // knows it. So the address is in no error, and the rules of
    // attachment_file hold for it too: the storage gets no access token, and
    // the extra headers and the client certificate only within the server's
    // origin. No redirect is followed: where one leads, the contents would
    // go to too.
    //
    // There is no limit on how long it takes, only on how long nothing
    // moves (see while_moving). `interrupted` is asked several times a second
    // whether to give up.
    pub fn upload_attachment(
        &self,
        access_token: &str,
        id: &str,
        upload: &AttachmentUpload,
        file_name: &str,
        file: &std::fs::File,
        size: u64,
        interrupted: &dyn Fn() -> bool,
    ) -> Result<()> {
        use std::io::Seek as _;

        let mut file = file
            .try_clone()
            .map_err(|source| Error::AttachmentFile { source })?;
        file.rewind()
            .map_err(|source| Error::AttachmentFile { source })?;
        let sent = std::sync::Arc::new(std::sync::Mutex::new(Sent {
            last: std::time::Instant::now(),
            all: false,
            answer_within: UPLOAD_ANSWER_TIMEOUT,
        }));
        let mut body = UploadBody {
            before: axum::body::Bytes::new(),
            file,
            left: size,
            after: axum::body::Bytes::new(),
            sent: std::sync::Arc::clone(&sent),
        };
        let proxies = Proxies::from_env();
        let (client, request) = match upload.kind {
            UPLOAD_DIRECT => {
                let boundary = uuid::Uuid::new_v4().simple().to_string();
                // an encrypted name is base64, and needs no escaping
                body.before = format!(
                    "--{boundary}\r\nContent-Disposition: form-data; \
                     name=\"data\"; filename=\"{file_name}\"\r\n\
                     Content-Type: application/octet-stream\r\n\r\n"
                )
                .into();
                body.after = format!("\r\n--{boundary}--\r\n").into();
                self.upload_client(&proxies, Some(self.default_headers()))?
                    .post(self.api_url(&cipher_path(
                        id,
                        &["attachment", &upload.attachment_id],
                    )?))
                    .header("Authorization", format!("Bearer {access_token}"))
                    .header(
                        "Content-Type",
                        format!("multipart/form-data; boundary={boundary}"),
                    )
            }
            UPLOAD_AZURE => {
                let url = self.upload_url(upload)?;
                let limit = azure_limit(&url);
                if size > limit {
                    return Err(Error::UploadTooLarge { limit });
                }
                let server = url::Url::parse(&self.base_url)
                    .map_err(|source| Error::InvalidUrl { source })?;
                if server.origin() == url.origin() {
                    self.upload_client(
                        &proxies,
                        Some(self.extra_headers.clone()),
                    )?
                } else {
                    self.upload_client_builder(&proxies, None)?
                        .dns_resolver(std::sync::Arc::new(StorageLookup {
                            server,
                            url: url.clone(),
                            ipv4_first: proxies.want_ipv4(),
                        }))
                        .build()
                        .map_err(|source| Error::CreateReqwestClient {
                            source,
                        })?
                }
                .put(url)
                .header("x-ms-blob-type", "BlockBlob")
            }
            kind => {
                return Err(Error::UploadAddress {
                    reason: format!(
                        "in a way that rbw doesn't know ({kind})"
                    ),
                });
            }
        }
        .body(reqwest::Body::wrap(body))
        .build_split();
        let request = request.map_err(|source| Error::AttachmentUpload {
            source: source.without_url(),
        })?;
        let proxied = proxies.to(request.url())?.is_some();
        if let Ok(mut sent) = sent.lock() {
            sent.answer_within = answer_within(size, proxied);
        }
        let azure = upload.kind == UPLOAD_AZURE;
        let answer = async {
            let res = client.execute(request).await.map_err(|source| {
                if let Some(reason) = StorageRefused::of(&source) {
                    return Error::UploadAddress { reason };
                }
                Error::AttachmentUpload {
                    source: source.without_url(),
                }
            })?;
            match res.status() {
                // Azure answers nothing else to a file it stored
                reqwest::StatusCode::CREATED if azure => Ok(()),
                // what another host says of it isn't the server's reason
                status if azure => Err(Error::UploadRefused {
                    status: status.as_u16(),
                }),
                status if status.is_success() => Ok(()),
                // most often from a web server in front of it, without
                // a reason that a person would understand
                reqwest::StatusCode::PAYLOAD_TOO_LARGE => {
                    Err(Error::RequestFailed {
                        status: 413,
                        message: Some(
                            "the file is larger than the server, or a proxy \
                             in front of it, takes"
                                .to_string(),
                        ),
                    })
                }
                reqwest::StatusCode::UNAUTHORIZED => {
                    Err(Error::RequestUnauthorized)
                }
                _ => Err(crate::refusal::RefusedAsync::refused(res).await),
            }
        };
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|source| Error::AttachmentFile { source })?
            .block_on(while_moving(
                answer,
                &sent,
                &crate::unsent::bytes,
                interrupted,
            ))
    }

    // Where the storage of a cloud provider takes a file.
    fn upload_url(&self, upload: &AttachmentUpload) -> Result<url::Url> {
        let server = url::Url::parse(&self.base_url)
            .map_err(|source| Error::InvalidUrl { source })?;
        let url = url::Url::parse(upload.url.as_deref().unwrap_or_default())
            .map_err(|source| Error::UploadAddress {
                reason: format!("an invalid address: {source}"),
            })?;
        storage_allowed(&server, &url, resolve)
            .map_err(|reason| Error::UploadAddress { reason })?;
        Ok(url)
    }

    fn upload_client(
        &self,
        proxies: &Proxies,
        headers: Option<axum::http::HeaderMap>,
    ) -> Result<reqwest::Client> {
        self.upload_client_builder(proxies, headers)?
            .build()
            .map_err(|source| Error::CreateReqwestClient { source })
    }

    // With the headers, and the client certificate, only for requests to
    // the server.
    fn upload_client_builder(
        &self,
        proxies: &Proxies,
        headers: Option<axum::http::HeaderMap>,
    ) -> Result<reqwest::ClientBuilder> {
        let mut builder = reqwest::Client::builder()
            .proxies(proxies)
            .user_agent(Self::user_agent())
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(CONNECT_TIMEOUT);
        // while_moving says when to give up: by itself, reqwest has the
        // system do it after half a minute in which the server takes nothing
        #[cfg(target_os = "linux")]
        {
            builder = builder.tcp_user_timeout(None);
        }
        if let Some(headers) = headers {
            builder = builder.default_headers(headers);
            if let Some(file) = &self.client_cert_path {
                let buf = std::fs::read(file).map_err(|source| {
                    Error::LoadClientCert {
                        source,
                        file: file.clone(),
                    }
                })?;
                builder = builder.identity(Self::client_identity(&buf)?);
            }
        }
        Ok(builder)
    }

    // The attachments of a cipher as the server has them now: their ids and
    // encrypted names. An id that rbw can't use is an error, as leaving the
    // attachment out would say that it isn't there.
    pub fn attachments(
        &self,
        access_token: &str,
        id: &str,
    ) -> Result<Vec<(String, String)>> {
        attachments_of(&self.cipher(access_token, id)?)
            .map(|attachment| {
                let id = text(attachment, "id").unwrap_or_default();
                let name = text(attachment, "fileName").unwrap_or_default();
                if is_id(id) {
                    Ok((id.to_string(), name.to_string()))
                } else {
                    Err(Error::InvalidId { id: id.to_string() })
                }
            })
            .collect()
    }

    pub fn delete_attachment(
        &self,
        access_token: &str,
        id: &str,
        attachment_id: &str,
    ) -> Result<()> {
        let client = self.blocking_reqwest_client()?;
        let res =
            client
                .delete(self.api_url(&cipher_path(
                    id,
                    &["attachment", attachment_id],
                )?))
                .header("Authorization", format!("Bearer {access_token}"))
                .send()
                .map_err(|source| Error::Reqwest { source })?;
        match res.status() {
            reqwest::StatusCode::OK | reqwest::StatusCode::NO_CONTENT => {
                Ok(())
            }
            reqwest::StatusCode::UNAUTHORIZED => {
                Err(Error::RequestUnauthorized)
            }
            _ => Err(res.refused()),
        }
    }

    pub fn create_folder(
        &self,
        access_token: &str,
        name: &str,
    ) -> Result<String> {
        let req = FoldersPostReq {
            name: name.to_string(),
        };
        let client = self.blocking_reqwest_client()?;
        let res = client
            .post(self.api_url("/folders"))
            .header("Authorization", format!("Bearer {access_token}"))
            .json(&req)
            .send()
            .map_err(|source| Error::Reqwest { source })?;
        match res.status() {
            reqwest::StatusCode::OK => {
                let folders_res: FoldersResData = res
                    .json_with_path()
                    .map_err(|source| Error::ResponseAfterWrite {
                        source: Box::new(source),
                    })?;
                Ok(folders_res.id)
            }
            reqwest::StatusCode::UNAUTHORIZED => {
                Err(Error::RequestUnauthorized)
            }
            _ => Err(res.refused()),
        }
    }

    pub fn exchange_refresh_token(
        &self,
        refresh_token: &str,
    ) -> Result<(String, Option<String>)> {
        let connect_req = ConnectRefreshTokenReq {
            grant_type: "refresh_token".to_string(),
            client_id: "cli".to_string(),
            refresh_token: refresh_token.to_string(),
        };
        let client = self.blocking_reqwest_client()?;
        let res = client
            .post(self.identity_url("/connect/token"))
            .form(&connect_req)
            .send()
            .map_err(|source| Error::Reqwest { source })?;
        if !res.status().is_success() {
            let code = res.status().as_u16();
            return Err(classify_refresh_error_res(
                code,
                &res.refusal_body(),
            ));
        }
        let connect_res: ConnectRefreshTokenRes = res.json_with_path()?;
        Ok((connect_res.access_token, connect_res.refresh_token))
    }

    pub async fn exchange_refresh_token_async(
        &self,
        refresh_token: &str,
    ) -> Result<(String, Option<String>)> {
        let connect_req = ConnectRefreshTokenReq {
            grant_type: "refresh_token".to_string(),
            client_id: "cli".to_string(),
            refresh_token: refresh_token.to_string(),
        };
        let client = self.reqwest_client().await?;
        let res = client
            .post(self.identity_url("/connect/token"))
            .form(&connect_req)
            .send()
            .await
            .map_err(|source| Error::Reqwest { source })?;
        if !res.status().is_success() {
            let code = res.status().as_u16();
            return Err(classify_refresh_error_res(
                code,
                &res.refusal_body().await,
            ));
        }
        let connect_res: ConnectRefreshTokenRes =
            res.json_with_path().await?;
        Ok((connect_res.access_token, connect_res.refresh_token))
    }

    fn api_url(&self, path: &str) -> String {
        format!("{}{}", self.base_url, path)
    }

    fn identity_url(&self, path: &str) -> String {
        format!("{}{}", self.identity_url, path)
    }
}

// The listener for the browser's return from the SSO page, on the first
// free port of bottom..top: the server only redirects to the ports that
// Bitwarden's CLI uses.
async fn bind_sso_listener(
    bottom: u16,
    top: u16,
) -> Result<tokio::net::TcpListener> {
    for port in bottom..top {
        if let Ok(listener) =
            tokio::net::TcpListener::bind(("127.0.0.1", port)).await
        {
            return Ok(listener);
        }
    }

    Err(Error::FailedToFindFreePort {
        range: format!("({bottom}..{top})"),
    })
}

// How long an SSO login waits for the browser to come back.
const SSO_TIMEOUT: std::time::Duration =
    std::time::Duration::from_secs(10 * 60);

// The code that the browser brings back from the SSO page, within `limit`.
// The listener closes on every way out, as does dropping the wait when the
// client hangs up.
async fn wait_for_sso_code(
    listener: tokio::net::TcpListener,
    state: &str,
    limit: std::time::Duration,
) -> Result<String> {
    let callback = listener.local_addr().map_or_else(
        |_| "rbw-agent's address".to_string(),
        |address| format!("http://localhost:{}", address.port()),
    );
    tokio::time::timeout(limit, start_sso_callback_server(listener, state))
        .await
        .unwrap_or_else(|_| {
            Err(Error::SsoTimedOut {
                minutes: limit.as_secs().div_ceil(60),
                callback,
            })
        })
}

#[derive(Clone)]
struct SSOHandlerState {
    state: String,
    sender: tokio::sync::mpsc::Sender<Result<String>>,
}

// Serves the browser's return from the SSO page until the first one, and
// returns the code it brings. Every way out stops the server: the listener
// closes, and the connections it served end once answered.
async fn start_sso_callback_server(
    listener: tokio::net::TcpListener,
    state: &str,
) -> Result<String> {
    use std::future::IntoFuture as _;

    let (sender, mut receiver) = tokio::sync::mpsc::channel(1);

    let sso_handler_state = std::sync::Arc::new(SSOHandlerState {
        state: state.to_string(),
        sender,
    });

    let app = axum::Router::new()
        .route("/", axum::routing::get(handle_sso_callback))
        .with_state(sso_handler_state);

    // axum waits for the shutdown signal in a task of its own, which
    // outlives the server when this is dropped: dropping `stop` ends it
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let server = axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            let _ = stopped.await;
        })
        .into_future();

    let result = tokio::select! {
        received = receiver.recv() => received.unwrap_or_else(|| {
            Err(Error::FailedToProcessSSOCallback {
                msg: "the callback server stopped".to_string(),
            })
        }),
        served = server => Err(Error::FailedToProcessSSOCallback {
            msg: served.err().map_or_else(
                || "the callback server stopped".to_string(),
                |e| e.to_string(),
            ),
        }),
    };
    drop(stop);
    result
}

async fn handle_sso_callback(
    axum::extract::State(state): axum::extract::State<
        std::sync::Arc<SSOHandlerState>,
    >,
    axum::extract::Query(params): axum::extract::Query<
        std::collections::HashMap<String, String>,
    >,
) -> axum::http::Response<String> {
    let (status, body) = match sso_callback(&params, state.state.as_str()) {
        SsoCallback::Code(sso_code) => {
            // only the first request counts
            let _ = state.sender.try_send(Ok(sso_code));
            (
                axum::http::StatusCode::OK,
                "<html><head><title>Success | rbw</title></head><body> \
                 <h1>Successfully authenticated with rbw</h1> \
                 <p>You may now close this tab and return to the terminal.</p> \
                 </body></html>",
            )
        }
        SsoCallback::Failed(e) => {
            let _ = state.sender.try_send(Err(e));
            (
                axum::http::StatusCode::BAD_REQUEST,
                "<html><head><title>Failed | rbw</title></head><body> \
                 <h1>Something went wrong logging into the rbw</h1> \
                 <p>You may now close this tab and return to the terminal.</p> \
                 </body></html>",
            )
        }
        // the login goes on waiting
        SsoCallback::Stray => (
            axum::http::StatusCode::BAD_REQUEST,
            "<html><head><title>rbw</title></head><body> \
             <p>This address only takes the end of an SSO login.</p> \
             </body></html>",
        ),
    };
    let mut response = axum::http::Response::new(body.to_string());
    *response.status_mut() = status;
    response
}

// What a request to the callback port brings.
#[derive(Debug)]
enum SsoCallback {
    // the code to log in with
    Code(String),
    // the end of this login, without a code: the identity provider's error
    Failed(Error),
    // a request that isn't the end of this login: without its state, as
    // any page open in the browser or any program on this computer can
    // send, or with another one
    Stray,
}

fn sso_callback(
    params: &std::collections::HashMap<String, String>,
    state: &str,
) -> SsoCallback {
    // Bitwarden's web vault adds the organization to the state
    let ours = params.get("state").is_some_and(|received| {
        received.split("_identifier=").next() == Some(state)
    });
    if !ours {
        return SsoCallback::Stray;
    }
    if let Some(error) = params.get("error") {
        // whatever the browser was sent here with
        let error = crate::refusal::one_line(error);
        let description = params.get("error_description").map_or_else(
            String::new,
            |description| {
                format!(": {}", crate::refusal::one_line(description))
            },
        );
        return SsoCallback::Failed(Error::FailedToProcessSSOCallback {
            msg: format!("the SSO login failed with {error}{description}"),
        });
    }
    params.get("code").map_or_else(
        || {
            SsoCallback::Failed(Error::FailedToProcessSSOCallback {
                msg: "the browser came back without a code".to_string(),
            })
        },
        |code| SsoCallback::Code(code.clone()),
    )
}

// Whether the identity server's answer says that there is none at its
// address: the path doesn't exist, or doesn't take a POST.
fn not_identity(status: reqwest::StatusCode) -> bool {
    matches!(
        status,
        reqwest::StatusCode::NOT_FOUND
            | reqwest::StatusCode::METHOD_NOT_ALLOWED
    )
}

/// Classify a failed response from the `refresh_token` grant.
///
/// `invalid_grant` is unambiguous here in a way it is not during login: no
/// password or second factor is involved, so the only thing the server can be
/// rejecting is the refresh token itself. It will never become valid again, so
/// callers should stop retrying and require a fresh login.
fn classify_refresh_error_res(code: u16, body: &Body) -> Error {
    if reqwest::StatusCode::from_u16(code).is_ok_and(not_identity) {
        return Error::WrongServer;
    }
    if let Some(json) = connect_error(body) {
        // older Vaultwarden versions answered with an empty error and
        // put the reason in the ErrorModel message
        let old_vaultwarden_rejection = json.error.is_empty()
            && json.error_model.as_ref().is_some_and(|model| {
                model
                    .message
                    .starts_with("Unable to refresh login credentials")
            });
        if json.error == "invalid_grant" || old_vaultwarden_rejection {
            return Error::RefreshTokenInvalid;
        }
    }
    let error = Error::request_failed(code, &body.text);
    log::warn!("unexpected error received during token refresh: {error}");
    error
}

// The identity server's error, unless its response didn't arrive whole or is
// something else.
fn connect_error(body: &Body) -> Option<ConnectErrorRes> {
    body.whole()?.to_string().json_with_path().ok()
}

// Why the identity server refused a login or a registration.
fn login_error(code: u16, body: &Body) -> Error {
    connect_error(body)
        .and_then(|json| classify_login_error(&json))
        .unwrap_or_else(|| {
            let error = Error::request_failed(code, &body.text);
            log::warn!("unexpected error received during login: {error}");
            error
        })
}

// The error that rbw knows the identity server's answer for, if any.
fn classify_login_error(error_res: &ConnectErrorRes) -> Option<Error> {
    let error_desc = error_res.error_description.clone();
    let error_desc = error_desc.as_deref();
    match error_res.error.as_str() {
        "invalid_grant" => match error_desc {
            Some("invalid_username_or_password") => {
                if let Some(error_model) = error_res.error_model.as_ref() {
                    let message = one_line(&error_model.message);
                    return Some(Error::IncorrectPassword { message });
                }
            }
            Some("Two factor required.") => {
                let providers = error_res.provider_types();
                if let Some(providers) = providers {
                    return Some(Error::TwoFactorRequired {
                        providers,
                        webauthn: error_res
                            .two_factor_providers2
                            .as_ref()
                            .and_then(|providers| providers.get("7"))
                            .filter(|value| !value.is_null())
                            .cloned(),
                        sso_email_2fa_session_token: error_res
                            .sso_email_2fa_session_token
                            .clone(),
                    });
                }
            }
            Some("Captcha required.") => {
                return Some(Error::RegistrationRequired);
            }
            _ => {}
        },
        "invalid_client" => {
            return Some(Error::IncorrectApiKey);
        }
        // Bitwarden uses device_error for several unrelated failures and
        // tells them apart only through the ErrorModel message, which its
        // own clients match on as well.
        "device_error" => {
            let message = error_res
                .error_model
                .as_ref()
                .map(|error_model| error_model.message.as_str());
            return Some(match message {
                Some("new device verification required") => {
                    Error::NewDeviceVerificationRequired
                }
                Some("invalid new device otp") => Error::IncorrectPassword {
                    // the server doesn't say which of the two it is
                    message: "The verification code is incorrect, or older \
                              than 5 minutes"
                        .to_string(),
                },
                _ => Error::DeviceRejected {
                    message: one_line(
                        message
                            .or(error_desc)
                            .unwrap_or("unknown device error"),
                    ),
                },
            });
        }
        // bitwarden_rs returns an empty error and error_description for
        // this case, for some reason
        "" if error_desc.is_none() || error_desc == Some("") => {
            if let Some(error_model) = error_res.error_model.as_ref() {
                let incorrect = || {
                    Some(Error::IncorrectPassword {
                        message: one_line(&error_model.message),
                    })
                };
                match error_model.message.as_str() {
                    "Username or password is incorrect. Try again"
                    | "TOTP code is not a number"
                    // a security key's answer that Vaultwarden refuses
                    | "Webauthn"
                    | "Credential not present"
                    | "Can't recover login challenge"
                    // an emailed code that is too old
                    | "Token has expired" => {
                        return incorrect();
                    }
                    "Incorrect client_secret" | "Invalid client_id" => {
                        return Some(Error::IncorrectApiKey);
                    }
                    s => {
                        // Vaultwarden ends these with the client's address:
                        // a wrong authenticator code, a wrong emailed code,
                        // and an emailed code it has already taken or never
                        // sent
                        if [
                            "Invalid TOTP code! Server time: ",
                            "Token is invalid! IP: ",
                            "No token available! IP: ",
                        ]
                        .iter()
                        .any(|refusal| s.starts_with(refusal))
                        {
                            return incorrect();
                        }
                    }
                }
            }
        }
        _ => {}
    }

    None
}

// The answer to an upload, unless the upload stops moving or is interrupted.
// It moves when the system takes more of it, and also when the server
// confirms some of what the system took: that can be megabytes, for which a
// slow connection takes minutes. `unsent` says how much of it is left; behind
// a proxy, that is what the proxy hasn't taken. It runs on a runtime of the
// calling thread alone.
#[allow(clippy::future_not_send)]
async fn while_moving(
    answer: impl std::future::Future<Output = Result<()>>,
    sent: &std::sync::Mutex<Sent>,
    unsent: &dyn Fn() -> Option<u64>,
    interrupted: &dyn Fn() -> bool,
) -> Result<()> {
    let mut answer = std::pin::pin!(answer);
    let mut left = None;
    loop {
        tokio::select! {
            result = &mut answer => return result,
            () = tokio::time::sleep(std::time::Duration::from_millis(100)) => {}
        }
        if interrupted() {
            return Err(Error::Interrupted);
        }
        let before = std::mem::replace(&mut left, unsent());
        let stalled = sent.lock().is_ok_and(|mut sent| {
            if left.zip(before).is_some_and(|(left, before)| left < before) {
                sent.last = std::time::Instant::now();
            }
            sent.last.elapsed()
                > if sent.all {
                    sent.answer_within
                } else {
                    REQUEST_TIMEOUT
                }
        });
        if stalled {
            return Err(Error::UploadStalled);
        }
    }
}

// Whether a redirect stays on the server it comes from: at the same scheme,
// host and port, or from http to https on the same host, each at its usual
// port.
fn same_server(from: &url::Url, to: &url::Url) -> bool {
    from.origin() == to.origin()
        || (from.scheme() == "http"
            && to.scheme() == "https"
            && from.host() == to.host()
            && from.port().is_none()
            && to.port().is_none())
}

// Whether an icon may come from this address outside the server: an https
// one whose host isn't this computer or an address of a private network.
// A name can still resolve to such an address, but the server chose to send
// it there.
fn icon_redirect_allowed(url: &url::Url) -> bool {
    url.scheme() == "https" && place(url) == Some(Place::Public)
}

// Whether the contents of an attachment may be fetched from this address,
// and why not: never over a less safe connection than the server's, nor from
// an address of this computer or its network that the server isn't in too,
// nor from a link-local one, where clouds keep the secrets of their machines.
//
// A server is often reached by a name of the network that it is in, so
// `resolve` says where its own name leads. Where the name in a link leads is
// for StorageLookup, which looks it up for the connection itself: the answer
// could be another one by then.
fn storage_allowed(
    server: &url::Url,
    url: &url::Url,
    resolve: impl FnOnce(&url::Url) -> Vec<std::net::IpAddr>,
) -> std::result::Result<(), String> {
    match (server.scheme(), url.scheme()) {
        (_, "https") | ("http", "http") => {}
        (_, "http") => {
            return Err("over http, although the server itself uses https; \
                        a Vaultwarden does when its DOMAIN isn't set to its \
                        address"
                .to_string());
        }
        _ => {
            return Err("at an address that isn't one of the web".to_string())
        }
    }
    let there = place(url);
    if there == Some(Place::Public)
        || (url.host().is_some() && url.host() == server.host())
    {
        return Ok(());
    }
    let ip = match url.host() {
        Some(url::Host::Ipv4(ip)) => Some(ip.into()),
        Some(url::Host::Ipv6(ip)) => Some(ip.into()),
        _ => None,
    };
    if there.is_some_and(|there| {
        server_near(server, &server_addresses(server, resolve), there, ip)
    }) {
        return Ok(());
    }
    Err(not_near(server, &format!("at {},", host(url))))
}

// The addresses that the server has, or that its name leads to.
fn server_addresses(
    server: &url::Url,
    resolve: impl FnOnce(&url::Url) -> Vec<std::net::IpAddr>,
) -> Vec<std::net::IpAddr> {
    match server.host() {
        Some(url::Host::Ipv4(ip)) => vec![ip.into()],
        Some(url::Host::Ipv6(ip)) => vec![ip.into()],
        _ => resolve(server),
    }
}

// Whether the server is where something else is that isn't public: at the
// same address, or also on this computer or a private network.
fn server_near(
    server: &url::Url,
    addresses: &[std::net::IpAddr],
    there: Place,
    ip: Option<std::net::IpAddr>,
) -> bool {
    let near = |server| match there {
        Place::Loopback => server == Place::Loopback,
        Place::Private => server != Place::Public,
        Place::LinkLocal | Place::Public => false,
    };
    place(server).into_iter().any(near)
        || addresses.iter().any(|address| {
            Some(address.to_canonical()) == ip.map(|ip| ip.to_canonical())
                || near(place_of(*address))
        })
}

fn not_near(server: &url::Url, at: &str) -> String {
    format!(
        "{at} an address of this computer or a local network, where the \
         server, {}, isn't; a Vaultwarden does when its DOMAIN isn't set to \
         the address that rbw reaches it at",
        host(server),
    )
}

fn host(url: &url::Url) -> &str {
    url.host_str().unwrap_or("no host")
}

// Looks up the name in a link to the contents of an attachment, for the
// connection to it. It leaves out the addresses that storage_allowed refuses
// in a link: those of this computer, its network or its cloud, unless the
// server is there too. The names of proxies, which can well be there, are
// looked up as they are. A proxy that looks up names itself gets the name
// instead, and no such check.
struct StorageLookup {
    server: url::Url,
    url: url::Url,
    ipv4_first: bool,
}

impl reqwest::dns::Resolve for StorageLookup {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let server = self.server.clone();
        let url = self.url.clone();
        let ipv4_first = self.ipv4_first;
        Box::pin(async move {
            let mut addresses =
                crate::proxy::look_up(name.as_str(), ipv4_first).await?;
            if url.host_str() == Some(name.as_str())
                && url.host() != server.host()
            {
                addresses = tokio::task::spawn_blocking(move || {
                    storage_addresses(&server, &url, addresses, resolve)
                })
                .await??;
            }
            let addresses: reqwest::dns::Addrs =
                Box::new(addresses.into_iter());
            Ok(addresses)
        })
    }
}

// Those of the addresses that the name in the link leads to that rbw may
// connect to, or an error if there are none.
fn storage_addresses(
    server: &url::Url,
    url: &url::Url,
    mut addresses: Vec<std::net::SocketAddr>,
    resolve: impl FnOnce(&url::Url) -> Vec<std::net::IpAddr>,
) -> std::result::Result<Vec<std::net::SocketAddr>, StorageRefused> {
    let public = |ip: std::net::IpAddr| place_of(ip) == Place::Public;
    // most storage is public, whatever the server is
    if addresses.iter().all(|address| public(address.ip())) {
        return Ok(addresses);
    }
    let servers = server_addresses(server, resolve);
    addresses.retain(|address| {
        let ip = address.ip();
        public(ip) || server_near(server, &servers, place_of(ip), Some(ip))
    });
    if addresses.is_empty() {
        return Err(StorageRefused(not_near(
            server,
            &format!("at {}, whose name leads to", host(url)),
        )));
    }
    Ok(addresses)
}

// Why StorageLookup gives no address.
#[derive(Debug)]
struct StorageRefused(String);

impl StorageRefused {
    // The reason that is behind the error of a request, if it is this.
    fn of(error: &reqwest::Error) -> Option<String> {
        let mut error: Option<&(dyn std::error::Error + 'static)> =
            Some(error);
        while let Some(cause) = error {
            if let Some(Self(reason)) = cause.downcast_ref() {
                return Some(reason.clone());
            }
            error = cause.source();
        }
        None
    }
}

impl std::fmt::Display for StorageRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for StorageRefused {}

// The addresses that the name of the server leads to, none if it can't be
// looked up or if a proxy looks it up instead of rbw. The DNS server isn't
// to learn the name then, and what it leads to here says nothing of the
// proxy's network.
fn resolve(server: &url::Url) -> Vec<std::net::IpAddr> {
    if !looked_up_here(&Proxies::from_env(), server) {
        return vec![];
    }
    server
        .socket_addrs(|| None)
        .unwrap_or_default()
        .into_iter()
        .map(|address| address.ip())
        .collect()
}

// Whether requests to this address have its name looked up on this computer:
// without a proxy, and for one that only takes addresses.
fn looked_up_here(proxies: &Proxies, url: &url::Url) -> bool {
    proxies.to(url).is_ok_and(|proxy| {
        proxy.is_none_or(|proxy| {
            matches!(proxy.uri().scheme_str(), Some("socks4" | "socks5"))
        })
    })
}

// How long the answer to an upload of this size can take once all of it is
// sent. That a proxy took all of it says nothing of the server: the proxy can
// have it all in memory, and still be passing it on.
fn answer_within(size: u64, proxied: bool) -> std::time::Duration {
    let passing_on = if proxied { size / SLOWEST_PROXY } else { 0 };
    UPLOAD_ANSWER_TIMEOUT + std::time::Duration::from_secs(passing_on)
}

// Where an address is, seen from this computer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Place {
    // this computer
    Loopback,
    // the link this computer is on, or the cloud it runs in
    LinkLocal,
    // a private network, or an address that no server on the internet has
    Private,
    Public,
}

// Where the host of an address is, by the address or the name itself.
fn place(url: &url::Url) -> Option<Place> {
    Some(match url.host()? {
        url::Host::Domain(name) => {
            let name = name.trim_end_matches('.').to_lowercase();
            // the last ones are in many a hosts file
            if name == "localhost"
                || name.ends_with(".localhost")
                || matches!(
                    name.as_str(),
                    "localhost.localdomain"
                        | "localhost4"
                        | "localhost4.localdomain4"
                        | "localhost6"
                        | "localhost6.localdomain6"
                        | "ip6-localhost"
                        | "ip6-loopback"
                )
            {
                Place::Loopback
            } else {
                Place::Public
            }
        }
        url::Host::Ipv4(ip) => place_of(ip.into()),
        url::Host::Ipv6(ip) => place_of(ip.into()),
    })
}

fn place_of(ip: std::net::IpAddr) -> Place {
    match ip {
        std::net::IpAddr::V4(ip) => {
            let [a, b, c, _] = ip.octets();
            // 0.0.0.0/8 is this host on this network
            if ip.is_loopback() || a == 0 {
                Place::Loopback
            } else if ip.is_link_local() {
                Place::LinkLocal
            } else if ip.is_private()
                || ip.is_documentation()
                || ip.is_multicast()
                // shared address space, which carrier-grade NAT and
                // Tailscale use
                || (a == 100 && (64..128).contains(&b))
                // for benchmarks of networks
                || (a == 198 && (18..20).contains(&b))
                // of the IETF, and reserved, with broadcast
                || (a, b, c) == (192, 0, 0)
                || a >= 240
            {
                Place::Private
            } else {
                Place::Public
            }
        }
        std::net::IpAddr::V6(ip) => {
            if let Some(ip) = embedded_v4(ip) {
                return place_of(ip.into());
            }
            match ip.segments() {
                [first, ..] if first & 0xffc0 == 0xfe80 => Place::LinkLocal,
                // unique local, site-local and multicast addresses, those
                // for local translation to IPv4, Teredo and documentation
                [first, ..]
                    if first & 0xfe00 == 0xfc00
                        || first & 0xffc0 == 0xfec0
                        || first & 0xff00 == 0xff00 =>
                {
                    Place::Private
                }
                [0x64, 0xff9b, 1, ..] | [0x2001, 0 | 0xdb8, ..] => {
                    Place::Private
                }
                _ => Place::Public,
            }
        }
    }
}

// The IPv4 address that an IPv6 one leads to: mapped, compatible (which
// :: and ::1 look like, as addresses of 0.0.0.0/8), translated by NAT64, or
// through 6to4.
fn embedded_v4(ip: std::net::Ipv6Addr) -> Option<std::net::Ipv4Addr> {
    let ([0, 0, 0, 0, 0, 0 | 0xffff, high, low]
    | [0x64, 0xff9b, 0, 0, 0, 0, high, low]
    | [0x2002, high, low, ..]) = ip.segments()
    else {
        return None;
    };
    Some(((u32::from(high) << 16) | u32::from(low)).into())
}

// The error of reading a response, without the address of the request, which
// reqwest can put in it.
fn without_url(error: std::io::Error) -> std::io::Error {
    let kind = error.kind();
    let Some(inner) = error.into_inner() else {
        return kind.into();
    };
    match inner.downcast::<reqwest::Error>() {
        Ok(e) => std::io::Error::new(kind, e.without_url()),
        Err(e) => std::io::Error::new(kind, e),
    }
}

#[cfg(test)]
mod v2_fixture;

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn synced_entries_find_their_folder_by_id() {
        let cipher = |folder_id: &str| -> SyncResCipher {
            serde_json::from_str(&format!(
                r#"{{"id":"c","name":"2.n","reprompt":0,"folderId":{folder_id},"secureNote":{{"type":0}}}}"#
            ))
            .unwrap()
        };
        let folders: std::collections::HashMap<&str, &str> =
            [("f1", "2.one"), ("f2", "2.two")].into_iter().collect();
        let entry = cipher(r#""f2""#).to_entry(&folders).unwrap();
        assert_eq!(entry.folder.as_deref(), Some("2.two"));
        assert_eq!(entry.folder_id.as_deref(), Some("f2"));
        let entry = cipher(r#""gone""#).to_entry(&folders).unwrap();
        assert_eq!(entry.folder, None);
        assert_eq!(entry.folder_id.as_deref(), Some("gone"));
        let entry = cipher("null").to_entry(&folders).unwrap();
        assert_eq!((entry.folder, entry.folder_id), (None, None));
    }

    #[test]
    fn sync_keeps_organizations_and_collections() {
        let sync_res: SyncRes = serde_json::from_str(
            r#"{
                "profile": {"id": "u", "key": "2.k", "privateKey": "2.p",
                    "organizations": [
                        {"id": "o1", "key": "4.k1", "name": "Family"},
                        {"id": "o2", "key": "4.k2"},
                        {"id": "o3", "key": "4.k3", "name": ""}
                    ]},
                "folders": [],
                "collections": [
                    {"id": "c1", "organizationId": "o1", "name": "2.shared",
                     "readOnly": false, "hidePasswords": false, "manage": true},
                    {"id": "c2", "organizationId": "o1", "name": "2.ro",
                     "readOnly": true},
                    {"id": "c3", "organizationId": "o2", "name": 7},
                    {"id": "c4", "name": "2.orphan"},
                    {"id": "c5", "organizationId": "o2", "name": "2.bare"}
                ],
                "ciphers": [
                    {"id": "e1", "name": "2.n", "reprompt": 0,
                     "organizationId": "o1", "collectionIds": ["c1", "c2"],
                     "secureNote": {"type": 0}},
                    {"id": "e2", "name": "2.n", "reprompt": 0,
                     "secureNote": {"type": 0}}
                ]
            }"#,
        )
        .unwrap();
        let org = |id: &str, name: &str| crate::db::Organization {
            id: id.to_string(),
            name: name.to_string(),
        };
        assert_eq!(
            sync_res.organizations(),
            [org("o1", "Family"), org("o2", "o2"), org("o3", "o3")]
        );
        let collections = sync_res.collections();
        let ids: Vec<_> = collections.iter().map(|c| c.id.as_str()).collect();
        assert_eq!(ids, ["c1", "c2", "c5"]);
        assert!(collections[0].manage && !collections[0].read_only);
        assert!(collections[1].read_only && !collections[1].manage);
        assert_eq!(collections[2].name, "2.bare");
        assert_eq!(collections[2].org_id, "o2");
        assert!(!collections[2].read_only && !collections[2].hide_passwords);

        let folders = std::collections::HashMap::new();
        let entry = sync_res.ciphers[0].to_entry(&folders).unwrap();
        assert_eq!(entry.collection_ids, ["c1", "c2"]);
        let entry = sync_res.ciphers[1].to_entry(&folders).unwrap();
        assert_eq!(entry.collection_ids, Vec::<String>::new());
    }

    #[test]
    fn sync_takes_pascal_case_and_no_collections() {
        let sync_res: SyncRes = serde_json::from_str(
            r#"{
                "Profile": {"Id": "u", "Key": "2.k", "PrivateKey": "2.p",
                    "Organizations": [{"Id": "o1", "Key": "4.k", "Name": "Work"}]},
                "Folders": [],
                "Collections": [{"Id": "c1", "OrganizationId": "o1",
                    "Name": "2.c", "ReadOnly": true}],
                "Ciphers": [{"Id": "e1", "Name": "2.n", "Reprompt": 0,
                    "OrganizationId": "o1", "CollectionIds": ["c1"],
                    "SecureNote": {"Type": 0}}]
            }"#,
        )
        .unwrap();
        assert_eq!(sync_res.organizations()[0].name, "Work");
        assert!(sync_res.collections()[0].read_only);
        let entry = sync_res.ciphers[0]
            .to_entry(&std::collections::HashMap::new())
            .unwrap();
        assert_eq!(entry.collection_ids, ["c1"]);

        for collections in ["", r#""collections": null,"#] {
            let sync_res: SyncRes = serde_json::from_str(&format!(
                r#"{{{collections} "folders": [], "ciphers": [],
                    "profile": {{"id": "u", "key": "k", "privateKey": "p",
                        "organizations": []}}}}"#
            ))
            .unwrap();
            assert_eq!(sync_res.collections(), []);
        }
    }

    #[test]
    fn sealed_items_keep_their_blob() {
        let blob = r#"{\"format_version\":1,\"wrapped_cek\":\"7.x\",\"envelope\":\"x\"}"#;
        let sync_res: SyncRes = serde_json::from_str(&format!(
            r#"{{"folders": [{{"id": "f1", "name": "2.folder"}}],
                "profile": {{"id": "u", "key": "2.k", "privateKey": "7.p",
                    "organizations": [],
                    "accountKeys": {{
                        "publicKeyEncryptionKeyPair": {{
                            "wrappedPrivateKey": "7.p", "publicKey": "pk",
                            "signedPublicKey": "spk"}},
                        "signatureKeyPair": {{"wrappedSigningKey": "7.s",
                            "verifyingKey": "vk"}},
                        "securityState": {{"securityState": "ss",
                            "securityVersion": 2}}}}}},
                "ciphers": [
                    {{"id": "e1", "type": 1, "name": null, "reprompt": 1,
                      "folderId": "f1", "key": "7.k", "data": "{blob}"}},
                    {{"id": "e2", "type": 6, "name": null, "reprompt": 0,
                      "data": "{blob}"}},
                    {{"id": "e3", "type": 2, "name": "2.n", "reprompt": 0,
                      "data": "{{\"type\": 0}}",
                      "secureNote": {{"type": 0}}}}]}}"#
        ))
        .unwrap();
        assert_eq!(
            sync_res.profile.account_keys(),
            Some(crate::db::AccountKeys {
                wrapped_signing_key: "7.s".to_string(),
                signed_public_key: "spk".to_string(),
                security_state: "ss".to_string(),
            })
        );
        let folders = std::collections::HashMap::from([("f1", "2.folder")]);
        let entries: Vec<_> = sync_res
            .ciphers
            .iter()
            .filter_map(|cipher| cipher.to_entry(&folders))
            .collect();
        // a bank account is left out, sealed or not
        assert_eq!(entries.len(), 2);
        assert!(entries[0].blob.as_deref().is_some_and(crate::blob::is_blob));
        assert_eq!(entries[0].key.as_deref(), Some("7.k"));
        assert_eq!(entries[0].folder.as_deref(), Some("2.folder"));
        assert!(entries[0].master_password_reprompt());
        assert!(matches!(
            entries[0].data,
            crate::db::EntryData::Login { .. }
        ));
        // data that isn't a blob is the old form's
        assert_eq!(entries[1].blob, None);
        assert_eq!(entries[1].name, "2.n");

        // a V1 account has no signed keys
        let sync_res: SyncRes = serde_json::from_str(
            r#"{"folders": [], "ciphers": [], "profile": {"id": "u",
                "key": "2.k", "privateKey": "2.p", "organizations": [],
                "accountKeys": {"publicKeyEncryptionKeyPair": {
                    "wrappedPrivateKey": "2.p", "publicKey": "pk",
                    "signedPublicKey": null}, "signatureKeyPair": null,
                    "securityState": null}}}"#,
        )
        .unwrap();
        assert_eq!(sync_res.profile.account_keys(), None);
    }

    #[test]
    fn a_shared_http_client_is_for_the_same_settings_only() {
        let client = |cert: Option<&str>, header: Option<&'static str>| {
            let mut headers = axum::http::HeaderMap::new();
            if let Some(value) = header {
                headers.insert(
                    "x-token",
                    axum::http::HeaderValue::from_static(value),
                );
            }
            Client::new(
                "https://example.com/api",
                "https://example.com/identity",
                "https://example.com",
                cert.map(std::path::Path::new),
                headers,
            )
        };
        let mut cache = ClientCache(None);
        let plain = client(None, None);
        assert!(cache.get(&plain).is_none());
        cache.put(&plain, reqwest::Client::new());
        assert!(cache.get(&plain).is_some());
        assert!(cache.get(&client(None, None)).is_some());
        assert!(cache.get(&client(Some("/cert.pem"), None)).is_none());
        assert!(cache.get(&client(None, Some("a"))).is_none());

        let with_header = client(None, Some("a"));
        cache.put(&with_header, reqwest::Client::new());
        assert!(cache.get(&with_header).is_some());
        assert!(cache.get(&client(None, Some("b"))).is_none());
        assert!(cache.get(&plain).is_none());
    }

    fn device_error(message: &str) -> Error {
        let body = format!(
            r#"{{"error":"device_error","error_description":"x","ErrorModel":{{"Message":"{message}","Object":"error"}}}}"#
        );
        let res: ConnectErrorRes = serde_json::from_str(&body).unwrap();
        classify_login_error(&res).unwrap()
    }

    // Answers one request with the given status and body, like the identity
    // server would.
    fn mock_identity(status: u16, body: &'static str) -> Client {
        mock_server(status, body, axum::http::HeaderMap::new()).0
    }

    // Like mock_identity, and also hands over the request head it received.
    fn mock_server(
        status: u16,
        body: &'static str,
        extra_headers: axum::http::HeaderMap,
    ) -> (Client, std::sync::mpsc::Receiver<String>) {
        use std::io::{Read as _, Write as _};

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (head_tx, head_rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = Vec::new();
            let mut chunk = [0; 1024];
            while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = stream.read(&mut chunk).unwrap();
                if n == 0 {
                    break;
                }
                request.extend_from_slice(&chunk[..n]);
            }
            let _ = head_tx.send(String::from_utf8_lossy(&request).into());
            let response = format!(
                "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\n\
                 Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(response.as_bytes()).unwrap();
        });
        let url = format!("http://{addr}");
        (Client::new(&url, &url, &url, None, extra_headers), head_rx)
    }

    fn cloudflare_headers() -> axum::http::HeaderMap {
        let mut config = crate::config::Config::new();
        config.extra_headers.insert(
            "CF-Access-Client-Id".to_string(),
            "id.access".to_string(),
        );
        config.extra_headers.insert(
            "CF-Access-Client-Secret".to_string(),
            "secret".to_string(),
        );
        config.extra_headers().unwrap()
    }

    #[track_caller]
    fn assert_sends_extra_headers(head: &str) {
        let head = head.to_lowercase();
        assert!(head.contains("\r\ncf-access-client-id: id.access\r\n"));
        assert!(head.contains("\r\ncf-access-client-secret: secret\r\n"));
        // the headers rbw needs are still there
        assert!(head.contains("\r\nbitwarden-client-name: cli\r\n"));
        assert!(head.contains("\r\ndevice-type: 8\r\n"));
    }

    // An icon server: answers each path with a status, a Location and a
    // body, and hands over the head of each request it gets.
    fn mock_icons(
        answers: Vec<(&'static str, u16, String, &'static [u8])>,
    ) -> (String, std::sync::mpsc::Receiver<String>) {
        use std::io::{Read as _, Write as _};

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let (head_tx, head_rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                let mut request = Vec::new();
                let mut chunk = [0; 1024];
                while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                    let n = stream.read(&mut chunk).unwrap();
                    if n == 0 {
                        break;
                    }
                    request.extend_from_slice(&chunk[..n]);
                }
                let head = String::from_utf8_lossy(&request).to_string();
                let path = head.split(' ').nth(1).unwrap_or_default();
                let (_, status, location, body) = answers
                    .iter()
                    .find(|(known, ..)| *known == path)
                    .unwrap();
                let location = if location.is_empty() {
                    String::new()
                } else {
                    format!("Location: {location}\r\n")
                };
                let response = format!(
                    "HTTP/1.1 {status} X\r\nContent-Length: {}\r\n\
                     Connection: close\r\n{location}\r\n",
                    body.len()
                );
                stream.write_all(response.as_bytes()).unwrap();
                stream.write_all(body).unwrap();
                let _ = head_tx.send(head);
            }
        });
        (url, head_rx)
    }

    #[test]
    fn icons_follow_redirects_on_the_server_with_its_headers() {
        let (url, heads) = mock_icons(vec![
            ("/icons/a.example/icon.png", 302, "/cache/a.png".into(), b""),
            ("/cache/a.png", 200, String::new(), b"\x89PNG"),
        ]);
        let client =
            Client::new(&url, &url, &url, None, cloudflare_headers());
        assert_eq!(
            client.icon(&format!("{url}/icons"), "a.example").unwrap(),
            Some(b"\x89PNG".to_vec())
        );
        for _ in 0..2 {
            let head = heads.recv().unwrap().to_lowercase();
            assert!(head.contains("\r\ncf-access-client-secret: secret\r\n"));
        }
    }

    #[test]
    fn icons_dont_follow_redirects_to_the_local_network() {
        let (elsewhere, elsewhere_heads) =
            mock_icons(vec![("/a.png", 200, String::new(), b"\x89PNG")]);
        let (url, _) = mock_icons(vec![(
            "/icons/a.example/icon.png",
            307,
            format!("{elsewhere}/a.png"),
            b"",
        )]);
        let client =
            Client::new(&url, &url, &url, None, axum::http::HeaderMap::new());
        assert_eq!(
            client.icon(&format!("{url}/icons"), "a.example").unwrap(),
            None
        );
        assert!(elsewhere_heads.try_recv().is_err());
    }

    #[test]
    fn a_redirect_takes_no_headers_or_certificate_to_another_server() {
        let (elsewhere, elsewhere_heads) =
            mock_icons(vec![("/end", 200, String::new(), b"")]);
        let (url, _heads) = mock_icons(vec![
            ("/here", 302, "/end".into(), b""),
            ("/end", 200, String::new(), b""),
            // the same host, at another port
            ("/away", 302, format!("{elsewhere}/end"), b""),
        ]);
        let cert = std::path::Path::new("/cert.pem");
        let none = axum::http::HeaderMap::new;
        for (cert, headers, receives) in [
            (None, none(), None),
            (None, cloudflare_headers(), Some("the extra_headers")),
            (
                Some(cert),
                none(),
                Some("the certificate of client_cert_path"),
            ),
            (
                Some(cert),
                cloudflare_headers(),
                Some("the extra_headers and"),
            ),
        ] {
            let client = Client::new(&url, &url, &url, cert, headers);
            let http = reqwest::blocking::Client::builder()
                .redirect(client.redirect_policy())
                .no_proxy()
                .build()
                .unwrap();
            let get = |path| http.get(format!("{url}{path}")).send();
            assert!(get("/here").unwrap().status().is_success());
            let Some(receives) = receives else {
                assert!(get("/away").unwrap().status().is_success());
                elsewhere_heads.recv().unwrap();
                continue;
            };
            let error = anyhow::Error::new(get("/away").unwrap_err());
            assert!(
                format!("{error:#}")
                    .contains(&format!("would receive {receives}")),
                "{error:#}"
            );
            assert!(elsewhere_heads.try_recv().is_err());
        }
    }

    #[test]
    fn a_redirect_stays_on_the_server_or_adds_tls_to_it() {
        for (from, to, same) in [
            ("https://v.example/a", "https://v.example/b", true),
            ("https://v.example", "https://v.example:443", true),
            ("http://v.example", "https://v.example", true),
            ("http://v.example:80", "https://v.example:443", true),
            ("https://v.example", "http://v.example", false),
            ("https://v.example", "https://v.example:8443", false),
            ("http://v.example", "https://v.example:8443", false),
            ("http://v.example:8080", "https://v.example", false),
            ("https://v.example", "https://w.v.example", false),
            ("http://v.example", "https://w.example", false),
        ] {
            let url = |url| url::Url::parse(url).unwrap();
            assert_eq!(
                same_server(&url(from), &url(to)),
                same,
                "{from} {to}"
            );
        }
    }

    #[test]
    fn a_sync_keeps_the_keys_of_the_items_it_leaves_out() {
        let sync: SyncRes = serde_json::from_value(json!({
            "profile": {
                "id": "u", "key": "2.k", "privateKey": "2.p",
                "organizations": [],
            },
            "folders": [],
            "ciphers": [
                {"id": "note", "name": "2.n", "reprompt": 0, "key": "2.a",
                 "secureNote": {"type": 0}},
                {"id": "trash", "name": "2.n", "reprompt": 1, "key": "2.b",
                 "secureNote": {"type": 0}, "deletedDate": "2026-12-22"},
                {"id": "passport", "name": "2.n", "reprompt": 0,
                 "key": "2.c", "organizationId": "o"},
                {"id": "keyless", "name": "2.n", "reprompt": 0},
            ],
        }))
        .unwrap();
        let (entries, left_out_keys) =
            sync.entries(&std::collections::HashMap::new());
        assert_eq!(entries.len(), 1);
        let key = |org_id: Option<&str>, key: &str| crate::db::ItemKey {
            org_id: org_id.map(ToString::to_string),
            key: key.to_string(),
        };
        assert_eq!(left_out_keys, [key(None, "2.b"), key(Some("o"), "2.c")]);
    }

    #[test]
    fn a_sync_tells_which_items_are_of_a_type_rbw_doesnt_know() {
        let sync: SyncRes = serde_json::from_value(json!({
            "profile": {
                "id": "u", "key": "2.k", "privateKey": "2.p",
                "organizations": [],
            },
            "folders": [],
            "ciphers": [
                {"id": "note", "name": "2.n", "reprompt": 0, "type": 2,
                 "secureNote": {"type": 0}},
                {"id": "passport", "name": "2.n", "reprompt": 1, "type": 8},
                {"id": "trash", "name": "2.n", "reprompt": 0, "type": 8,
                 "deletedDate": "2026-12-22"},
                {"id": "archived", "name": "2.n", "reprompt": 0, "type": 8,
                 "archivedDate": "2026-12-22"},
                {"id": "empty", "name": "2.n", "reprompt": 0},
            ],
        }))
        .unwrap();
        let (entries, _) = sync.entries(&std::collections::HashMap::new());
        let item = |id: &str, ty| crate::db::UnknownItem {
            id: id.to_string(),
            ty,
        };
        let unknown = sync.unknown_items(&entries);
        assert_eq!(unknown, [item("passport", Some(8)), item("empty", None)]);
        // the local copy has the id and the type, and nothing else
        assert_eq!(
            serde_json::to_value(&unknown[0]).unwrap(),
            json!({"id": "passport", "type": 8})
        );
    }

    #[test]
    fn synced_entries_have_their_attachments() {
        let entry = |attachments: serde_json::Value| {
            let cipher: SyncResCipher = serde_json::from_value(json!({
                "id": "c", "name": "2.n", "reprompt": 0,
                "secureNote": {"type": 0}, "attachments": attachments,
            }))
            .unwrap();
            let mut sealed = cipher.clone();
            sealed.ty = Some(2);
            let sealed = sealed
                .to_sealed_entry(&std::collections::HashMap::new(), "{}");
            let entry = cipher.to_entry(&std::collections::HashMap::new());
            assert_eq!(
                sealed.unwrap().attachments,
                entry.clone().unwrap().attachments
            );
            entry.unwrap()
        };
        let attachment =
            |id: &str, key: Option<&str>, size| crate::db::Attachment {
                id: id.to_string(),
                file_name: "2.f".to_string(),
                key: key.map(ToString::to_string),
                size,
            };
        let url = "https://vault.example/a?token=secret";
        let synced = entry(json!([
            {"id": "a", "fileName": "2.f", "key": "2.k", "size": "73",
             "sizeName": "73 Bytes", "url": url, "object": "attachment"},
            {"Id": "b", "FileName": "2.f", "Key": null, "Size": 5, "Url": url},
            // one that is wrong costs only itself
            {"id": "c", "fileName": null, "key": "2.k", "size": "73"},
            {"id": "d", "fileName": "2.f", "key": "2.k", "size": "large"},
            {"id": "..", "fileName": "2.f", "key": "2.k", "size": "73"},
            "e",
        ]));
        assert_eq!(
            synced.attachments(),
            [attachment("a", Some("2.k"), 73), attachment("b", None, 5)]
        );
        // the local copy doesn't keep the address
        let saved = serde_json::to_string(&synced).unwrap();
        assert!(!saved.contains("token"), "{saved}");
        for none in [json!(null), json!([]), json!("wrong")] {
            assert_eq!(entry(none).attachments, Some(vec![]));
        }
        // a local copy from before attachments
        let mut older: serde_json::Value =
            serde_json::from_str(&saved).unwrap();
        older
            .as_object_mut()
            .unwrap()
            .remove("attachments")
            .unwrap();
        let older: crate::db::Entry = serde_json::from_value(older).unwrap();
        assert_eq!(older.attachments, None);
        assert_eq!(older.attachments(), []);
    }

    fn link(url: &str) -> AttachmentLink {
        AttachmentLink {
            url: url::Url::parse(url).unwrap(),
        }
    }

    fn file(
        client: &Client,
        url: &str,
        announced: u64,
    ) -> std::result::Result<Vec<u8>, Error> {
        let mut file = vec![];
        client
            .attachment_file(&link(url), announced, &mut file)
            .and_then(|end| match end {
                AttachmentFile::Written => Ok(file),
                AttachmentFile::LinkRefused(error) => Err(error),
            })
    }

    #[test]
    fn the_server_says_where_an_attachment_is() {
        let (client, head) = mock_server(
            200,
            r#"{"id":"a","url":"https://storage.example/f?sig=secret","size":"73"}"#,
            cloudflare_headers(),
        );
        let link = client.attachment_link("access", "c-1", "a_2").unwrap();
        let head = head.recv().unwrap();
        assert!(
            head.starts_with("GET /ciphers/c-1/attachment/a_2 HTTP"),
            "{head}"
        );
        assert!(head.to_lowercase().contains("authorization: bearer access"));
        assert_eq!(link.url.as_str(), "https://storage.example/f?sig=secret");
        let debug = format!("{link:?}");
        assert!(!debug.contains("storage"), "{debug}");

        let (client, _) = mock_server(
            200,
            r#"{"url":"/f?sig=secret"}"#,
            axum::http::HeaderMap::new(),
        );
        let error = client.attachment_link("access", "c", "a").unwrap_err();
        assert!(!format!("{error:?}").contains("secret"));
        assert_eq!(
            code_of(error),
            crate::protocol::ErrorCode::Server { status: None }
        );
    }

    #[test]
    fn a_file_comes_from_the_server_without_the_access_token() {
        let (url, heads) = mock_icons(vec![
            ("/f?token=secret", 302, "/g?token=secret".into(), b""),
            ("/g?token=secret", 200, String::new(), b"contents"),
        ]);
        let client =
            Client::new(&url, &url, &url, None, cloudflare_headers());
        assert_eq!(
            file(&client, &format!("{url}/f?token=secret"), 8).unwrap(),
            b"contents"
        );
        for _ in 0..2 {
            let head = heads.recv().unwrap().to_lowercase();
            assert!(head.contains("\r\ncf-access-client-secret: secret\r\n"));
            assert!(!head.contains("authorization"), "{head}");
            assert!(!head.contains("accept-encoding"), "{head}");
        }
    }

    #[test]
    fn a_file_elsewhere_gets_nothing_of_the_server() {
        let (elsewhere, elsewhere_heads) =
            mock_icons(vec![("/f?sig=s", 200, String::new(), b"contents")]);
        let there = format!("{elsewhere}/f?sig=s");
        let (url, _) = mock_icons(vec![("/r", 307, there.clone(), b"")]);
        let client =
            Client::new(&url, &url, &url, None, cloudflare_headers());
        // at once, and after a redirect from the server
        for link in [there, format!("{url}/r")] {
            assert_eq!(file(&client, &link, 8).unwrap(), b"contents");
            let head = elsewhere_heads.recv().unwrap().to_lowercase();
            for header in ["cf-access", "authorization", "referer", "cookie"]
            {
                assert!(!head.contains(header), "{head}");
            }
        }
    }

    #[test]
    fn a_file_isnt_much_larger_than_announced() {
        let leeway = usize::try_from(ATTACHMENT_LEEWAY).unwrap();
        // what the server says it sends, or, without a Content-Length, what
        // it sends
        for announces_length in [true, false] {
            for (size, fits) in [(leeway + 10, true), (leeway + 11, false)] {
                let url = raw_server(move |stream| {
                    use std::io::Write as _;

                    let length = if announces_length {
                        format!("Content-Length: {size}\r\n")
                    } else {
                        String::new()
                    };
                    let head = format!(
                        "HTTP/1.1 200 X\r\nConnection: close\r\n{length}\r\n"
                    );
                    // rbw hangs up on the larger one
                    let _ = stream
                        .write_all(head.as_bytes())
                        .and_then(|()| stream.write_all(&vec![0; size]));
                });
                let client = Client::new(
                    &url,
                    &url,
                    &url,
                    None,
                    axum::http::HeaderMap::new(),
                );
                let result = file(&client, &url, 10);
                if fits {
                    assert_eq!(result.unwrap().len(), size);
                } else {
                    assert!(matches!(
                        result.unwrap_err(),
                        Error::AttachmentTooLarge { announced: 10 }
                    ));
                }
            }
        }
    }

    // Answers one request, once its head is read.
    fn raw_server(
        answer: impl Fn(&mut std::net::TcpStream) + Send + 'static,
    ) -> String {
        use std::io::Read as _;

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = vec![];
            let mut chunk = [0; 1024];
            while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = stream.read(&mut chunk).unwrap();
                request.extend_from_slice(&chunk[..n]);
            }
            answer(&mut stream);
        });
        url
    }

    // A connection that ends in the middle of an answer says nothing about
    // whose server it is, nor that the answer was a wrong one.
    #[test]
    fn an_answer_cut_off_is_a_network_error() {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        for answer in [
            "HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n{\"kdf\":",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n\
             7\r\n{\"kdf\":",
        ] {
            let client = || {
                let url = raw_server(move |stream| {
                    use std::io::Write as _;

                    stream.write_all(answer.as_bytes()).unwrap();
                });
                Client::new(
                    &url,
                    &url,
                    &url,
                    None,
                    axum::http::HeaderMap::new(),
                )
            };
            let errors = [
                runtime.block_on(client().prelogin("a@b.c")).unwrap_err(),
                runtime
                    .block_on(client().exchange_refresh_token_async("old"))
                    .unwrap_err(),
                client().exchange_refresh_token("old").unwrap_err(),
            ];
            for error in errors {
                assert_eq!(
                    crate::error::code(&anyhow::Error::new(error)),
                    crate::protocol::ErrorCode::Network
                );
            }
            let polled = runtime.block_on(async {
                let client =
                    client().device_approval_client("device").await.unwrap();
                let request = crate::device_approval::Request::new().unwrap();
                client.poll(&request, uuid::Uuid::new_v4()).await.err()
            });
            assert_eq!(
                crate::error::code(&polled.unwrap()),
                crate::protocol::ErrorCode::Network
            );
        }
    }

    const ATTACH_TO: AttachTo = AttachTo {
        id: "c",
        revision_date: "2026-01-02T03:04:05Z",
    };
    const NEW_ATTACHMENT: NewAttachment = NewAttachment {
        key: "2.key",
        file_name: "2.name",
        size: 65,
    };

    fn cipher_key(key: Option<&str>, org_id: Option<&str>) -> CipherKey {
        CipherKey {
            key: key.map(str::to_string),
            org_id: org_id.map(str::to_string),
        }
    }

    #[test]
    fn a_cipher_says_what_opens_its_attachments() {
        for (server, key, others) in [
            (
                r#"{"key":"2.k","organizationId":null}"#,
                cipher_key(Some("2.k"), None),
                &[][..],
            ),
            (
                r#"{"Key":"2.k","organizationId":"o",
                    "attachments":[{"id":"a"},{"Id":"b"}]}"#,
                cipher_key(Some("2.k"), Some("o")),
                &["a", "b"],
            ),
            (r#"{"attachments":null}"#, cipher_key(None, None), &[]),
        ] {
            assert_eq!(
                mock_answers(&[(200, server)], false)
                    .check_attachable("token", &ATTACH_TO)
                    .unwrap(),
                (key, others.iter().map(ToString::to_string).collect()),
                "{server}"
            );
        }
        assert!(matches!(
            mock_answers(&[(200, r#"{"deletedDate":"2026"}"#)], false)
                .check_attachable("token", &ATTACH_TO),
            Err(Error::CipherOutOfDate)
        ));
    }

    #[test]
    fn a_new_attachment_says_what_opens_it() {
        let key = |cipher: serde_json::Value| {
            serde_json::from_value::<AttachmentUpload>(
                json!({"attachmentId": "a", "cipherResponse": cipher}),
            )
            .unwrap()
            .cipher_key()
        };
        assert_eq!(
            key(json!({"Key": "2.k", "organizationId": "o"})),
            Some(cipher_key(Some("2.k"), Some("o")))
        );
        assert_eq!(key(json!({"key": null})), Some(cipher_key(None, None)));
        for unsaid in [json!(null), json!({}), json!([])] {
            assert_eq!(key(unsaid), None);
        }
    }

    // once it is uploaded
    #[test]
    fn a_cipher_can_get_another_key_with_its_attachments_or_without() {
        for (server, key) in [
            (
                r#"{"key":"2.o","attachments":[{"id":"a","key":"2.key"}]}"#,
                Some(cipher_key(Some("2.o"), None)),
            ),
            (
                r#"{"attachments":[{"Id":"a","Key":"2.key"}]}"#,
                Some(cipher_key(None, None)),
            ),
            // by a client that knew of the attachment
            (
                r#"{"key":"2.o","attachments":[{"id":"a","key":"2.new"}]}"#,
                None,
            ),
            (
                r#"{"key":"2.o","attachments":[{"id":"b","key":"2.key"}]}"#,
                None,
            ),
        ] {
            assert_eq!(
                mock_answers(&[(200, server)], false)
                    .check_attached("token", &ATTACH_TO, "a", &NEW_ATTACHMENT)
                    .unwrap(),
                key,
                "{server}"
            );
        }
    }

    #[test]
    fn creating_an_attachment_tells_whether_there_can_be_one() {
        let create = |status, body| {
            mock_answers(&[(status, body)], false).create_attachment(
                "token",
                &ATTACH_TO,
                &NEW_ATTACHMENT,
            )
        };
        let Ok(CreatedAttachment::Created(created)) = create(
            200,
            r#"{"attachmentId":"a","url":"https://s.example/?sig=secret",
                "fileUploadType":1,"cipherResponse":{}}"#,
        ) else {
            panic!("not created");
        };
        assert_eq!((created.attachment_id.as_str(), created.kind), ("a", 1));
        assert!(!format!("{created:?}").contains("secret"));
        // refused
        assert!(matches!(
            create(400, r#"{"message":"This item is out of date."}"#),
            Err(Error::CipherOutOfDate)
        ));
        assert!(matches!(create(401, ""), Err(Error::RequestUnauthorized)));
        // it may be there all the same
        for (status, body, reason) in [
            (200, "<html>", ""),
            (200, "{}", ""),
            // an id that leads to the cipher itself
            (200, r#"{"attachmentId":".."}"#, "\"..\""),
            (400, r#"{"message":"No storage."}"#, "400: No storage."),
            (404, "", "404"),
            (502, "", "502"),
        ] {
            let Ok(CreatedAttachment::Unsure(error)) = create(status, body)
            else {
                panic!("{status} {body}");
            };
            assert!(error.to_string().contains(reason), "{error}");
        }
        // nothing listens there
        let client = Client::new(
            "http://127.0.0.1:1",
            "",
            "",
            None,
            axum::http::HeaderMap::new(),
        );
        assert!(matches!(
            client.create_attachment("token", &ATTACH_TO, &NEW_ATTACHMENT),
            Err(Error::Reqwest { .. })
        ));
    }

    fn direct() -> AttachmentUpload {
        AttachmentUpload {
            attachment_id: "a".to_string(),
            // Vaultwarden's isn't a whole address
            url: Some("/ciphers/c/attachment/a".to_string()),
            kind: UPLOAD_DIRECT,
            cipher: None,
        }
    }

    fn azure(url: &str) -> AttachmentUpload {
        AttachmentUpload {
            attachment_id: "a".to_string(),
            url: Some(url.to_string()),
            kind: UPLOAD_AZURE,
            cipher: None,
        }
    }

    fn upload(
        client: &Client,
        to: &AttachmentUpload,
        contents: &[u8],
    ) -> Result<()> {
        use std::io::Write as _;

        let mut file = tempfile::tempfile().unwrap();
        file.write_all(contents).unwrap();
        client.upload_attachment(
            "token",
            "c",
            to,
            "2.name",
            &file,
            contents.len() as u64,
            &|| false,
        )
    }

    // Answers one request, once all of it is read, which it hands over: its
    // head and its body.
    fn takes_a_file(
        answer: &'static str,
    ) -> (String, std::sync::mpsc::Receiver<(String, Vec<u8>)>) {
        use std::io::{BufRead as _, Read as _, Write as _};

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut stream = std::io::BufReader::new(stream);
            let mut head = String::new();
            while !head.ends_with("\r\n\r\n") {
                assert_ne!(stream.read_line(&mut head).unwrap(), 0);
            }
            let head = head.to_lowercase();
            let size = head
                .lines()
                .find_map(|line| line.strip_prefix("content-length: "))
                .expect("the size is announced");
            let mut body = vec![0; size.parse().unwrap()];
            stream.read_exact(&mut body).unwrap();
            tx.send((head, body)).unwrap();
            stream.get_mut().write_all(answer.as_bytes()).unwrap();
        });
        (url, rx)
    }

    // larger than what the sockets hold
    fn large() -> Vec<u8> {
        (0..=250).cycle().take(20 * 1024 * 1024 + 7).collect()
    }

    #[test]
    fn a_file_goes_to_the_server_as_a_form() {
        for contents in [vec![], b"contents".to_vec(), large()] {
            let (url, received) =
                takes_a_file("HTTP/1.1 200 X\r\nContent-Length: 0\r\n\r\n");
            let client =
                Client::new(&url, &url, &url, None, cloudflare_headers());
            upload(&client, &direct(), &contents).unwrap();
            let (head, body) = received.recv().unwrap();
            assert!(
                head.starts_with("post /ciphers/c/attachment/a http"),
                "{head}"
            );
            assert!(head.contains("authorization: bearer token\r\n"));
            assert!(head.contains("cf-access-client-secret: secret\r\n"));
            assert!(!head.contains("transfer-encoding"), "{head}");
            let boundary = head
                .lines()
                .find_map(|line| {
                    line.strip_prefix(
                        "content-type: multipart/form-data; boundary=",
                    )
                })
                .unwrap();
            let form = [
                format!(
                    "--{boundary}\r\nContent-Disposition: form-data; \
                     name=\"data\"; filename=\"2.name\"\r\n\
                     Content-Type: application/octet-stream\r\n\r\n"
                )
                .as_bytes(),
                &contents,
                format!("\r\n--{boundary}--\r\n").as_bytes(),
            ]
            .concat();
            assert!(body == form, "{}", contents.len());
        }
    }

    #[test]
    fn a_file_goes_to_azure_as_a_blob() {
        for contents in [b"contents".to_vec(), large()] {
            let (storage, received) =
                takes_a_file("HTTP/1.1 201 X\r\nContent-Length: 0\r\n\r\n");
            // the server is elsewhere
            let url = "http://localhost:1";
            let client =
                Client::new(url, url, url, None, cloudflare_headers());
            let to = azure(&format!("{storage}/blob?sv=2024-08-04&sig=s"));
            upload(&client, &to, &contents).unwrap();
            let (head, body) = received.recv().unwrap();
            assert!(
                head.starts_with("put /blob?sv=2024-08-04&sig=s http/1.1"),
                "{head}"
            );
            let mut names: Vec<_> = head
                .lines()
                .skip(1)
                .filter_map(|line| line.split_once(':'))
                .map(|(name, _)| name)
                .collect();
            names.sort_unstable();
            // nothing of the account
            assert_eq!(
                names,
                [
                    "accept",
                    "accept-encoding",
                    "content-length",
                    "host",
                    "user-agent",
                    "x-ms-blob-type"
                ]
            );
            assert!(head.contains("x-ms-blob-type: blockblob\r\n"));
            assert!(body == contents);
        }
    }

    #[test]
    fn storage_answers_201_or_it_didnt_take_the_file() {
        use crate::protocol::ErrorCode;

        for (answer, status) in [
            ("HTTP/1.1 200 X\r\nContent-Length: 0\r\n\r\n", 200),
            // not followed: the address would get the file
            (
                "HTTP/1.1 307 X\r\nLocation: http://127.0.0.1:1/?sig=secret\
                 \r\nContent-Length: 0\r\n\r\n",
                307,
            ),
            ("HTTP/1.1 403 X\r\nContent-Length: 6\r\n\r\nsecret", 403),
        ] {
            let (storage, _received) = takes_a_file(answer);
            let client = mock_answers(&[], false);
            let to = azure(&format!("{storage}/?sig=secret"));
            let error = upload(&client, &to, b"contents").unwrap_err();
            let text = format!("{:#}", anyhow::Error::new(error));
            assert_eq!(
                text,
                format!(
                    "the server's storage refused the attachment's file: \
                     {status}"
                )
            );
            let error = Error::UploadRefused { status };
            assert_eq!(
                code_of(error),
                ErrorCode::Server {
                    status: Some(status)
                }
            );
        }
        // one that hangs up, and one that isn't there
        let gone = raw_server(|_| {});
        for storage in [gone.as_str(), "http://127.0.0.1:1"] {
            let to = azure(&format!("{storage}/?sig=secret"));
            let error =
                upload(&mock_answers(&[], false), &to, &large()).unwrap_err();
            let error = anyhow::Error::new(error);
            assert_eq!(crate::error::code(&error), ErrorCode::Network);
            let text = format!("{error:#} {error:?}");
            assert!(!text.contains("secret"), "{text}");
        }
    }

    #[test]
    fn a_file_isnt_sent_just_anywhere() {
        use crate::protocol::ErrorCode;

        let url = "https://vault.example.com";
        let client =
            Client::new(url, url, url, None, axum::http::HeaderMap::new());
        for address in [
            "http://storage.example.com/?sig=secret",
            "https://169.254.169.254/?sig=secret",
            "https://127.0.0.1:1/?sig=secret",
            "file:///secret",
            "/ciphers/secret",
        ] {
            let error =
                upload(&client, &azure(address), b"contents").unwrap_err();
            assert!(!error.to_string().contains("secret"), "{error}");
            assert!(
                matches!(error, Error::UploadAddress { .. }),
                "{address}: {error}"
            );
            assert_eq!(code_of(error), ErrorCode::Server { status: None });
        }
        let unknown = AttachmentUpload {
            kind: 2,
            ..direct()
        };
        assert!(matches!(
            upload(&client, &unknown, b"contents").unwrap_err(),
            Error::UploadAddress { .. }
        ));
    }

    #[test]
    fn azure_takes_so_much_at_once() {
        const MIB: u64 = 1024 * 1024;
        for (query, limit) in [
            ("sv=2024-08-04&sig=a", 5000 * MIB),
            ("sig=a&sv=2019-12-12", 5000 * MIB),
            ("sv=2019-07-07", 256 * MIB),
            ("sv=2016-05-31", 256 * MIB),
            ("sv=2015-12-11", 64 * MIB),
            ("sig=a", 256 * MIB),
        ] {
            // nothing listens there: a file that is too large isn't sent
            let to = format!("http://127.0.0.1:1/?{query}");
            assert_eq!(azure_limit(&url::Url::parse(&to).unwrap()), limit);
            let send = |size| {
                mock_answers(&[], false).upload_attachment(
                    "token",
                    "c",
                    &azure(&to),
                    "2.name",
                    &tempfile::tempfile().unwrap(),
                    size,
                    &|| false,
                )
            };
            assert!(matches!(
                send(limit + 1).unwrap_err(),
                Error::UploadTooLarge { .. }
            ));
            assert!(matches!(
                send(limit).unwrap_err(),
                Error::AttachmentUpload { .. }
            ));
        }
    }

    fn almost(limit: std::time::Duration) -> std::time::Duration {
        limit.saturating_sub(std::time::Duration::from_millis(300))
    }

    #[test]
    fn an_upload_ends_once_interrupted_or_stuck() {
        use std::time::{Duration, Instant};

        // takes the head and nothing else
        let stuck = raw_server(|_| {
            std::thread::sleep(Duration::from_secs(30));
        });
        let contents = large();
        let mut file = tempfile::tempfile().unwrap();
        std::io::Write::write_all(&mut file, &contents).unwrap();
        let start = Instant::now();
        let error = mock_answers(&[], false)
            .upload_attachment(
                "token",
                "c",
                &azure(&stuck),
                "2.name",
                &file,
                contents.len() as u64,
                &|| start.elapsed() > Duration::from_millis(300),
            )
            .unwrap_err();
        assert!(matches!(error, Error::Interrupted), "{error}");
        assert!(start.elapsed() < Duration::from_secs(10));

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let left = std::cell::Cell::new(1000);
        let arrives = || {
            left.set(left.get() - 1);
            Some(left.get())
        };
        let (stuck, unsaid) = (|| Some(1000), || None);
        // 100 MiB, straight to the server and through a proxy
        let direct = answer_within(100 * 1024 * 1024, false);
        let proxied = answer_within(100 * 1024 * 1024, true);
        assert_eq!(direct, UPLOAD_ANSWER_TIMEOUT);
        assert_eq!(proxied, direct + Duration::from_secs(6400));
        let cases: [(
            bool,
            Duration,
            Duration,
            &dyn Fn() -> Option<u64>,
            bool,
        ); 8] = [
            (false, direct, REQUEST_TIMEOUT, &stuck, true),
            (false, proxied, REQUEST_TIMEOUT, &stuck, true),
            (false, direct, REQUEST_TIMEOUT, &unsaid, true),
            (true, direct, REQUEST_TIMEOUT, &stuck, false),
            (true, direct, direct, &stuck, true),
            // a proxy that took it all may not have passed it on
            (true, proxied, direct, &stuck, false),
            // what the system took of it is still on its way
            (false, direct, almost(REQUEST_TIMEOUT), &arrives, false),
            (true, direct, almost(direct), &arrives, false),
        ];
        for (all, answer_within, quiet, unsent, stalled) in cases {
            let sent = std::sync::Mutex::new(Sent {
                last: Instant::now().checked_sub(quiet).unwrap(),
                all,
                answer_within,
            });
            let answer = async {
                tokio::time::sleep(Duration::from_millis(500)).await;
                Ok(())
            };
            let result = runtime.block_on(while_moving(
                answer,
                &sent,
                unsent,
                &|| false,
            ));
            assert_eq!(
                matches!(result, Err(Error::UploadStalled)),
                stalled,
                "{result:?}"
            );
        }
    }

    #[test]
    fn the_attachments_that_the_server_has() {
        let has = |body| {
            mock_answers(&[(200, body)], false)
                .attachments("token", "c")
                .unwrap()
        };
        assert_eq!(
            has(
                r#"{"attachments":[{"id":"a","fileName":"2.n"},{"id":"b"}]}"#
            ),
            [
                ("a".to_string(), "2.n".to_string()),
                ("b".to_string(), String::new())
            ]
        );
        assert_eq!(has(r#"{"attachments":null}"#), []);
        assert_eq!(has("{}"), []);
        // not as if it weren't there
        for body in [
            r#"{"attachments":[{"id":"a"},{"id":".."}]}"#,
            r#"{"attachments":[{"fileName":"2.n"}]}"#,
        ] {
            let error = mock_answers(&[(200, body)], false)
                .attachments("token", "c")
                .unwrap_err();
            assert!(matches!(error, Error::InvalidId { .. }), "{error}");
        }
    }

    // the address opens the file to whoever reads it in an error or a log
    #[test]
    fn errors_dont_have_the_address_of_a_file() {
        use crate::protocol::ErrorCode;

        let (refuses, _heads) = mock_icons(vec![
            ("/403?sig=secret", 403, String::new(), b"sig=secret"),
            (
                "/404?sig=secret",
                404,
                String::new(),
                br#"{"message":"Gone."}"#,
            ),
            ("/loop?sig=secret", 302, "/loop?sig=secret".into(), b""),
            ("/file?sig=secret", 302, "file:///f?sig=secret".into(), b""),
            ("/local?sig=secret", 302, String::new(), b""),
        ]);
        let cut_short = raw_server(|stream| {
            use std::io::Write as _;

            stream
                .write_all(
                    b"HTTP/1.1 200 X\r\nContent-Length: 100\r\n\r\nhalf",
                )
                .unwrap();
        });
        // nothing listens there any more
        let gone = {
            let listener =
                std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            format!("http://{}", listener.local_addr().unwrap())
        };
        let server = |status| ErrorCode::Server { status };
        for (at, code, message) in [
            (format!("{refuses}/403"), ErrorCode::Forbidden, "error: 403"),
            (format!("{refuses}/404"), ErrorCode::NotFound, "404: Gone."),
            (
                format!("{refuses}/loop"),
                server(None),
                "too many redirects",
            ),
            (format!("{refuses}/file"), server(None), "one of the web"),
            (format!("{refuses}/local"), server(None), "is missing"),
            (cut_short, ErrorCode::Network, "download"),
            (gone, ErrorCode::Network, "api request"),
        ] {
            let client = Client::new(
                &refuses,
                &refuses,
                &refuses,
                None,
                axum::http::HeaderMap::new(),
            );
            let error =
                file(&client, &format!("{at}?sig=secret"), 200).unwrap_err();
            let error = anyhow::Error::new(error);
            for shown in [format!("{error:#}"), format!("{error:?}")] {
                assert!(!shown.contains("secret"), "{shown}");
            }
            assert!(format!("{error:#}").contains(message), "{error:#}");
            assert_eq!(crate::error::code(&error), code, "{at}");
        }
    }

    #[test]
    fn where_a_file_may_come_from() {
        let allowed = |server: &str, url: &str| {
            storage_allowed(
                &url::Url::parse(server).unwrap(),
                &url::Url::parse(url).unwrap(),
                |_| vec![],
            )
            .is_ok()
        };
        let public = "https://vault.example.com";
        for url in [
            "https://vault.example.com/f",
            "https://vault.example.com:8443/f",
            "https://account.blob.core.windows.net/f?sig=x",
            "https://1.1.1.1/f",
            "https://198.20.0.1/f",
            "https://[2606:4700::1111]/f",
            "https://[64:ff9b::1.1.1.1]/f",
            "https://[2002:101:101::1]/f",
        ] {
            assert!(allowed(public, url), "{url}");
        }
        for url in [
            // less safe than the server
            "http://vault.example.com/f",
            "http://storage.example/f",
            // this computer and its network
            "https://localhost/f",
            "https://a.localhost./f",
            "https://127.0.0.1/f",
            "https://[::1]/f",
            "https://[::ffff:127.0.0.1]/f",
            "https://0.0.0.0/f",
            "https://192.168.1.1/f",
            "https://10.0.0.1/f",
            "https://169.254.169.254/latest",
            "https://100.100.100.100/f",
            "https://[fd00::1]/f",
            "https://[fe80::1]/f",
            "https://[fec0::1]/f",
            "https://[ff02::1]/f",
            "https://224.0.0.1/f",
            "https://198.19.0.1/f",
            "https://255.255.255.255/f",
            // IPv4 in IPv6
            "https://[64:ff9b::192.168.1.1]/f",
            "https://[64:ff9b:1::1]/f",
            "https://[2002:c0a8:0101::1]/f",
            "https://[::192.168.1.1]/f",
            "https://ip6-localhost/f",
            "https://localhost.localdomain/f",
            // the url crate reads these as 127.0.0.1
            "https://2130706433/f",
            "https://0x7f.1/f",
            "ftp://vault.example.com/f",
            "file:///etc/passwd",
            "data:,f",
        ] {
            assert!(!allowed(public, url), "{url}");
        }
        // a server on the network, whose storage can be there too, but not
        // on this computer
        for server in ["http://192.168.1.5:8080", "http://[fd00::5]"] {
            assert!(allowed(server, "http://192.168.1.6:9000/f"));
            assert!(allowed(server, "https://192.168.1.6/f"));
            assert!(allowed(server, "https://storage.example/f"));
            assert!(!allowed(server, "http://127.0.0.1:631/f"));
            assert!(!allowed(server, "http://localhost:631/f"));
            assert!(!allowed(server, "http://169.254.169.254/latest"));
            assert!(!allowed(server, "http://[fe80::1]/f"));
        }
        // a server on this computer
        for server in ["http://127.0.0.1:8080", "http://localhost:8080"] {
            for url in ["http://127.0.0.1:9000/f", "http://localhost/f"] {
                assert!(allowed(server, url), "{server} {url}");
            }
        }
        assert!(allowed("https://localhost", "https://192.168.1.6/f"));
        assert!(!allowed("https://localhost", "http://localhost/f"));
        // where a name leads is StorageLookup's to say
        assert!(allowed("http://vault.lan", "http://vault.lan:9000/f"));
        assert!(allowed("http://vault.lan", "http://minio.lan/f"));
    }

    #[test]
    fn a_name_may_lead_a_file_to_where_an_address_may() {
        let url = |url| url::Url::parse(url).unwrap();
        for (server, servers, at, left) in [
            // the storage of a cloud provider
            (
                "https://v.example",
                "1.1.1.1",
                "8.8.8.8 9.9.9.9",
                "8.8.8.8 9.9.9.9",
            ),
            // what a server on the internet has no business with
            ("https://v.example", "1.1.1.1", "127.0.0.1 ::1", ""),
            ("https://v.example", "1.1.1.1", "192.168.1.1", ""),
            ("https://v.example", "1.1.1.1", "169.254.169.254", ""),
            (
                "https://v.example",
                "1.1.1.1",
                "::ffff:10.0.0.1 fd00::1",
                "",
            ),
            (
                "https://v.example",
                "1.1.1.1",
                "10.0.0.1 8.8.8.8",
                "8.8.8.8",
            ),
            // nothing is known of a server that a proxy looks up
            ("https://v.example", "", "192.168.1.1", ""),
            // a server on the network, by its address or its name
            ("https://10.0.0.5", "", "10.0.0.6", "10.0.0.6"),
            ("https://v.example", "10.0.0.5", "10.0.0.6", "10.0.0.6"),
            ("https://v.example", "10.0.0.5", "127.0.0.1", ""),
            ("https://v.example", "10.0.0.5", "169.254.169.254", ""),
            // and on this computer
            (
                "http://localhost",
                "127.0.0.1",
                "::1 10.0.0.6",
                "::1 10.0.0.6",
            ),
            // at the same address, whichever it is
            ("https://v.example", "fe80::1", "fe80::1 fe80::2", "fe80::1"),
        ] {
            let ips = |ips: &str| -> Vec<std::net::IpAddr> {
                ips.split_whitespace()
                    .map(|ip| ip.parse().unwrap())
                    .collect()
            };
            let found = storage_addresses(
                &url(server),
                &url("https://files.example/f?sig=secret"),
                ips(at).into_iter().map(|ip| (ip, 0).into()).collect(),
                |_| ips(servers),
            );
            match found {
                Ok(found) => {
                    let found: Vec<_> =
                        found.iter().map(std::net::SocketAddr::ip).collect();
                    assert_eq!(found, ips(left), "{server} {servers} {at}");
                }
                Err(StorageRefused(reason)) => {
                    assert_eq!(left, "", "{server} {servers} {at}");
                    assert!(
                        reason.starts_with(
                            "at files.example, whose name leads to an \
                             address of this computer or a local network, \
                             where the server, v.example, isn't"
                        ),
                        "{reason}"
                    );
                    assert!(!reason.contains("secret"), "{reason}");
                }
            }
        }
    }

    // as a Vaultwarden that is reached by a name of the network, with its
    // address as its DOMAIN
    #[test]
    fn a_file_may_come_from_where_the_servers_name_leads() {
        let allowed = |server: &str, at: &[&str], url: &str| {
            let at: Vec<_> =
                at.iter().map(|ip| ip.parse().unwrap()).collect();
            storage_allowed(
                &url::Url::parse(server).unwrap(),
                &url::Url::parse(url).unwrap(),
                |_| at,
            )
        };
        for (server, at, url) in [
            ("http://nas", "192.168.1.5", "http://192.168.1.5/f"),
            ("https://vault.lan", "192.168.1.5", "https://192.168.1.6/f"),
            ("https://vault.lan", "fd00::5", "https://192.168.1.5/f"),
            // Tailscale
            (
                "https://vault.example.com",
                "100.64.1.2",
                "https://100.64.1.2/f",
            ),
            // on the link, as a name of mDNS can lead to
            ("http://nas.local", "fe80::5", "http://192.168.1.5/f"),
            ("http://nas.local", "169.254.3.4", "http://169.254.3.4/f"),
            ("http://vault.test", "127.0.0.1", "http://127.0.0.1:9000/f"),
        ] {
            allowed(server, &[at], url).unwrap();
            allowed(server, &["1.1.1.1", at], url).unwrap();
            let error = allowed(server, &["1.1.1.1"], url).unwrap_err();
            assert!(error.contains("DOMAIN"), "{error}");
            allowed(server, &[], url).unwrap_err();
        }
        for (at, url) in [
            ("192.168.1.5", "http://127.0.0.1/f"),
            ("192.168.1.5", "http://169.254.169.254/latest"),
            ("169.254.3.4", "http://169.254.169.254/latest"),
            ("127.0.0.1", "http://169.254.169.254/latest"),
        ] {
            allowed("http://nas", &[at], url).unwrap_err();
        }
        assert_eq!(
            resolve(&url::Url::parse("http://127.0.0.1").unwrap()),
            [std::net::Ipv4Addr::LOCALHOST]
        );
    }

    #[test]
    fn a_proxy_looks_up_the_servers_name_itself() {
        for (proxy, here) in [
            ("", true),
            ("socks5://127.0.0.1:1080", true),
            ("socks4://127.0.0.1:1080", true),
            ("socks5h://user:pass@127.0.0.1:1080", false),
            ("socks4a://127.0.0.1:1080", false),
            ("http://127.0.0.1:3128", false),
            ("https://127.0.0.1:3128", false),
            ("127.0.0.1:3128", false),
            // SOCKS4
            ("socks://127.0.0.1:1080", true),
            // no request goes out
            ("nonsense://127.0.0.1:1080", false),
        ] {
            let proxies = Proxies::read(|name| match name {
                "ALL_PROXY" => Some(proxy.into()),
                "NO_PROXY" => Some("nas.lan".into()),
                _ => None,
            });
            for scheme in ["http", "https"] {
                let looked_up = |host| {
                    let url = format!("{scheme}://{host}:8080/vault");
                    looked_up_here(&proxies, &url::Url::parse(&url).unwrap())
                };
                assert_eq!(looked_up("vault.example"), here, "{proxy}");
                assert!(looked_up("nas.lan"), "{proxy}");
            }
        }
    }

    // at the address of the link itself, which can have expired; not where
    // it redirects to
    #[test]
    fn only_a_link_that_is_refused_is_worth_another() {
        let (elsewhere, _heads) = mock_icons(vec![
            ("/403", 403, String::new(), b""),
            ("/500", 500, String::new(), b""),
            ("/r", 302, "/403".into(), b""),
        ]);
        // another host than the server's, by its name
        let elsewhere = elsewhere.replace("127.0.0.1", "localhost");
        let (url, _heads) = mock_icons(vec![
            ("/404", 404, String::new(), b""),
            ("/away", 302, format!("{elsewhere}/403"), b""),
        ]);
        let client =
            Client::new(&url, &url, &url, None, axum::http::HeaderMap::new());
        for (at, refused) in [
            (format!("{url}/404"), true),
            (format!("{elsewhere}/403"), true),
            (format!("{elsewhere}/r"), true),
            (format!("{elsewhere}/500"), false),
            (format!("{url}/away"), false),
        ] {
            let end = client.attachment_file(&link(&at), 1, &mut vec![]);
            assert_eq!(
                matches!(end, Ok(AttachmentFile::LinkRefused(_))),
                refused,
                "{at}"
            );
            assert!(!matches!(end, Ok(AttachmentFile::Written)));
        }
    }

    #[test]
    fn icons_come_from_public_https_addresses_only() {
        for (url, allowed) in [
            ("https://icons.duckduckgo.com/ip3/a.example.ico", true),
            ("https://www.google.com/s2/favicons?domain=a.example", true),
            ("https://8.8.8.8/a.png", true),
            ("https://[2606:4700::1111]/a.png", true),
            ("http://icons.example/a.png", false),
            ("https://localhost/a.png", false),
            ("https://icons.localhost./a.png", false),
            ("https://127.0.0.1/a.png", false),
            ("https://10.0.0.1/a.png", false),
            ("https://192.168.1.1/a.png", false),
            ("https://169.254.169.254/latest/meta-data", false),
            ("https://100.100.100.100/a.png", false),
            ("https://[::1]/a.png", false),
            ("https://[fd00::1]/a.png", false),
            ("https://[fe80::1]/a.png", false),
            ("https://[::ffff:127.0.0.1]/a.png", false),
        ] {
            let url = url::Url::parse(url).unwrap();
            assert_eq!(icon_redirect_allowed(&url), allowed, "{url}");
        }
    }

    #[test]
    fn a_refresh_from_an_address_without_a_server_names_it() {
        let not_found = mock_identity(404, "");
        assert!(matches!(
            not_found.exchange_refresh_token("old"),
            Err(Error::WrongServer)
        ));
        let error = anyhow::Error::new(Error::WrongServer);
        assert_eq!(
            crate::error::code(&error),
            crate::protocol::ErrorCode::WrongServer
        );
    }

    #[tokio::test]
    async fn an_address_that_isnt_a_bitwarden_server_is_named() {
        let web_page = mock_identity(200, "<!doctype html><html></html>");
        assert!(matches!(
            web_page.prelogin("me@example.com").await,
            Err(Error::WrongServer)
        ));
        let static_site = mock_identity(405, "Method Not Allowed");
        assert!(matches!(
            static_site.prelogin("me@example.com").await,
            Err(Error::WrongServer)
        ));
    }

    #[test]
    fn blocking_requests_send_extra_headers() {
        let (client, head) =
            mock_server(200, r#"{"access_token":"a"}"#, cloudflare_headers());
        client.exchange_refresh_token("old").unwrap();
        assert_sends_extra_headers(&head.recv().unwrap());
    }

    #[tokio::test]
    async fn async_requests_send_extra_headers() {
        let (client, head) =
            mock_server(200, r#"{"access_token":"a"}"#, cloudflare_headers());
        client.exchange_refresh_token_async("old").await.unwrap();
        assert_sends_extra_headers(&head.recv().unwrap());
    }

    #[test]
    fn refresh_keeps_a_rotated_refresh_token() {
        let client = mock_identity(
            200,
            r#"{"access_token":"new-access","refresh_token":"new-refresh"}"#,
        );
        let (access, refresh) = client.exchange_refresh_token("old").unwrap();
        assert_eq!(access, "new-access");
        assert_eq!(refresh.as_deref(), Some("new-refresh"));
    }

    #[test]
    fn refresh_without_rotation_returns_no_refresh_token() {
        let client = mock_identity(200, r#"{"access_token":"new-access"}"#);
        let (_, refresh) = client.exchange_refresh_token("old").unwrap();
        assert_eq!(refresh, None);
    }

    #[test]
    fn rejected_refresh_token_is_reported() {
        let client = mock_identity(400, r#"{"error":"invalid_grant"}"#);
        assert!(matches!(
            client.exchange_refresh_token("old"),
            Err(Error::RefreshTokenInvalid)
        ));
    }

    #[tokio::test]
    async fn rejected_refresh_token_is_reported_async() {
        let client = mock_identity(401, r#"{"error":"invalid_grant"}"#);
        assert!(matches!(
            client.exchange_refresh_token_async("old").await,
            Err(Error::RefreshTokenInvalid)
        ));
    }

    #[test]
    fn old_vaultwarden_rejection_is_reported() {
        let client = mock_identity(
            401,
            r#"{"error":"","error_description":"","errorModel":{"message":"Unable to refresh login credentials: Invalid claim","object":"error"}}"#,
        );
        assert!(matches!(
            client.exchange_refresh_token("old"),
            Err(Error::RefreshTokenInvalid)
        ));
    }

    #[test]
    fn other_refresh_failures_keep_the_token() {
        let client = mock_identity(502, "Bad Gateway");
        assert!(matches!(
            client.exchange_refresh_token("old"),
            Err(Error::RequestFailed {
                status: 502,
                message: None
            })
        ));
    }

    #[test]
    fn an_id_cannot_leave_its_place_in_an_address() {
        assert_eq!(
            cipher_path("5a1d0b70-94b2-4a4b", &["collections"]).unwrap(),
            "/ciphers/5a1d0b70-94b2-4a4b/collections"
        );
        let runtime = tokio::runtime::Runtime::new().unwrap();
        for id in [
            "",
            ".",
            "..",
            "../folders/f",
            "a/b",
            "a%2fb",
            "a?b",
            "a#b",
            "é",
        ] {
            // asks no server, as there is none
            let client = Client::new(
                "http://127.0.0.1:1",
                "http://127.0.0.1:1",
                "http://127.0.0.1:1",
                None,
                axum::http::HeaderMap::new(),
            );
            let change = CollectionChange {
                writable: vec![],
                known: vec![],
                collection_ids: vec![],
            };
            for error in [
                client.cipher("token", id).unwrap_err(),
                runtime
                    .block_on(client.cipher_async("token", id))
                    .unwrap_err(),
                client.set_collections("token", id, &change).unwrap_err(),
                client.remove("token", id).unwrap_err(),
                client.trash("token", id).unwrap_err(),
                client
                    .partial("token", id, &PartialChange::Favorite(true))
                    .unwrap_err(),
            ] {
                assert!(
                    matches!(&error, Error::InvalidId { id: named }
                        if named == id),
                    "{id}: {error}"
                );
            }
        }
        // whose text can't write to the terminal
        let error = cipher_path("\u{1b}[2J", &[]).unwrap_err();
        assert_eq!(
            error.to_string(),
            r#"the id "\u{1b}[2J" isn't one that a Bitwarden server gives"#
        );
    }

    // where one of `..` would name the cipher itself
    #[test]
    fn nor_can_the_id_of_an_attachment() {
        let client = || mock_answers(&[], false);
        for id in ["", "..", "a/..", "a%2f"] {
            let to = AttachmentUpload {
                attachment_id: id.to_string(),
                ..direct()
            };
            for error in [
                client().attachment_link("token", "c", id).unwrap_err(),
                client().attachment_link("token", id, "a").unwrap_err(),
                client().delete_attachment("token", "c", id).unwrap_err(),
                client().delete_attachment("token", id, "a").unwrap_err(),
                upload(&client(), &to, b"").unwrap_err(),
            ] {
                assert!(matches!(error, Error::InvalidId { .. }), "{error}");
            }
        }
    }

    // Answers one request after the other with these statuses and bodies, of
    // which the last can be cut short.
    fn mock_answers(answers: &[(u16, &str)], cut: bool) -> Client {
        use std::io::{Read as _, Write as _};

        let answers: Vec<String> = answers
            .iter()
            .enumerate()
            .map(|(i, (status, body))| {
                let missing =
                    if cut && i + 1 == answers.len() { 10 } else { 0 };
                format!(
                    "HTTP/1.1 {status} X\r\nContent-Length: {}\r\n\
                     Connection: close\r\n\r\n{body}",
                    body.len() + missing
                )
            })
            .collect();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            for answer in answers {
                let (mut stream, _) = listener.accept().unwrap();
                // the whole request, as closing with some of it unread
                // resets the connection
                let mut request = Vec::new();
                let mut chunk = [0; 1024];
                loop {
                    let head =
                        request.windows(4).position(|w| w == b"\r\n\r\n");
                    if let Some(head) = head {
                        let length =
                            String::from_utf8_lossy(&request[..head])
                                .to_lowercase()
                                .split("content-length: ")
                                .nth(1)
                                .map_or(0, |rest| {
                                    rest.lines()
                                        .next()
                                        .unwrap()
                                        .parse::<usize>()
                                        .unwrap()
                                });
                        if request.len() >= head + 4 + length {
                            break;
                        }
                    }
                    let n = stream.read(&mut chunk).unwrap();
                    if n == 0 {
                        break;
                    }
                    request.extend_from_slice(&chunk[..n]);
                }
                stream.write_all(answer.as_bytes()).unwrap();
            }
        });
        Client::new(&url, &url, &url, None, axum::http::HeaderMap::new())
    }

    fn code_of(error: Error) -> crate::protocol::ErrorCode {
        crate::error::code(&anyhow::Error::new(error))
    }

    fn edit(client: &Client) -> Error {
        client
            .edit(
                "token",
                "u",
                "c",
                None,
                "2.n",
                &crate::db::EntryData::SecureNote,
                &[],
                None,
                None,
                &[],
                None,
                None,
                None,
                None,
                &|| (),
            )
            .unwrap_err()
    }

    fn note(client: &Client, sealed: &SealedCipher) -> Result<SavedCipher> {
        client.edit(
            "token",
            "u",
            "c",
            None,
            "2.new",
            &crate::db::EntryData::SecureNote,
            &[],
            None,
            None,
            &[],
            None,
            None,
            None,
            Some(sealed),
            &|| (),
        )
    }

    // What the server answers when an attachment comes between asking it for
    // the cipher and changing it, and when something else happens then.
    const BEFORE: (u16, &str) =
        (200, r#"{"name":"2.old","attachments":null}"#);
    const STRANDED: (u16, &str) =
        (200, r#"{"id":"c","key":"2.k","attachments":[{"id":"a"}]}"#);
    const SAVED: (u16, &str) = (200, r#"{"id":"c","key":"2.k"}"#);
    const FAILED: (u16, &str) = (500, "");
    const REWRAPPED: (u16, &str) =
        (200, r#"{"id":"c","key":"2.j","attachments":[{"id":"a"}]}"#);
    const TAKEN_ALONG: (u16, &str) = (
        200,
        r#"{"id":"c","key":"2.k","attachments":[{"id":"a","key":"2.b"}]}"#,
    );
    const MORE: (u16, &str) = (
        200,
        r#"{"id":"c","key":"2.k","attachments":[{"id":"a"},{"id":"b"}]}"#,
    );
    const CHANGED: (u16, &str) = (
        200,
        r#"{"id":"c","key":"2.k","notes":"2.n",
            "attachments":[{"id":"a"}]}"#,
    );

    fn sealed_with_key() -> SealedCipher {
        SealedCipher {
            data: "blob".to_string(),
            key: Some("2.k".to_string()),
            key_id: None,
        }
    }

    #[test]
    fn an_edit_that_strands_an_attachment_is_undone() {
        let with_key = sealed_with_key();
        let without = SealedCipher {
            key: None,
            ..with_key.clone()
        };
        let edit = |answers: &[(u16, &str)], sealed| {
            note(&mock_answers(answers, false), sealed)
        };
        assert_eq!(edit(&[BEFORE, SAVED], &with_key).unwrap().id, "c");
        assert_eq!(edit(&[BEFORE, STRANDED], &without).unwrap().id, "c");
        for undone in [(200, "{}"), (200, "<html>")] {
            assert!(matches!(
                edit(&[BEFORE, STRANDED, STRANDED, undone], &with_key),
                Err(Error::CipherOutOfDate)
            ));
        }
    }

    #[test]
    fn an_edit_that_isnt_undone_says_what_is_known() {
        let edit = |answers: &[(u16, &str)]| {
            note(&mock_answers(answers, false), &sealed_with_key())
        };
        let after = |more: &[(u16, &str)]| {
            edit(&[&[BEFORE, STRANDED], more].concat())
        };
        for undone in [
            &[STRANDED, FAILED, BEFORE][..],
            // by another client
            &[BEFORE],
        ] {
            assert!(
                matches!(after(undone), Err(Error::CipherOutOfDate)),
                "{undone:?}"
            );
        }
        for stranded in [
            &[STRANDED, FAILED, STRANDED][..],
            &[STRANDED, FAILED, CHANGED],
            // another client changed the cipher since the edit
            &[CHANGED],
        ] {
            let error = after(stranded).unwrap_err();
            assert!(
                matches!(&error, Error::AttachmentsStranded { attachments, .. }
                    if attachments == "\"a\""),
                "{stranded:?} {error}"
            );
            assert_eq!(
                code_of(error),
                crate::protocol::ErrorCode::LocalState
            );
        }
        for unclear in [
            &[STRANDED, FAILED, FAILED][..],
            &[STRANDED, FAILED, REWRAPPED],
            &[FAILED],
            &[REWRAPPED],
        ] {
            let error = after(unclear).unwrap_err();
            assert!(
                matches!(&error, Error::AttachmentsUnclear { attachments, .. }
                    if attachments == "\"a\""),
                "{unclear:?} {error}"
            );
            assert_eq!(
                code_of(error),
                crate::protocol::ErrorCode::LocalState
            );
        }
        assert!(after(&[MORE])
            .unwrap_err()
            .to_string()
            .contains(r#"("a", "b")"#));
        // nothing is unreadable
        for fine in [TAKEN_ALONG, SAVED] {
            assert_eq!(after(&[fine]).unwrap().id, "c", "{fine:?}");
        }

        // the answer to the edit itself got lost
        for (now, unclear) in [
            (STRANDED, true),
            (SAVED, false),
            (BEFORE, false),
            (FAILED, false),
        ] {
            let error = edit(&[BEFORE, FAILED, now]).unwrap_err();
            assert_eq!(
                matches!(error, Error::AttachmentsUnclear { .. }),
                unclear,
                "{now:?} {error}"
            );
        }
    }

    #[test]
    fn undoing_an_edit_puts_everything_back() {
        let req = json!({
            "name": "2.new", "notes": "2.new", "key": "2.k",
            "encryptedFor": "u", "encryptedByKeyId": "id",
            "lastKnownRevisionDate": "1", "data": "blob",
        });
        let now = json!({"revisionDate": "2", "key": "2.k"});
        let before = json!({
            "object": "cipher", "id": "c", "type": 1, "folderId": "f",
            "organizationId": "o", "favorite": true, "reprompt": 1,
            "archivedDate": "0", "name": "2.old", "notes": null,
            "login": {"username": "2.u", "fido2Credentials": [1]},
            "fields": [{"name": "2.f"}],
            "passwordHistory": [{"password": "2.p", "lastUsedDate": "0"}],
            "revisionDate": "1", "key": null, "data": {"name": "2.old"},
        });
        assert_eq!(
            undo_request(&req, &before, &now),
            json!({
                "type": 1, "folderId": "f", "organizationId": "o",
                "favorite": true, "reprompt": 1, "archivedDate": "0",
                "name": "2.old", "notes": null, "login":
                    {"username": "2.u", "fido2Credentials": [1]},
                "card": null, "identity": null, "secureNote": null,
                "sshKey": null, "fields": [{"name": "2.f"}],
                "passwordHistory":
                    [{"password": "2.p", "lastUsedDate": "0"}],
                "key": null, "encryptedFor": "u",
                "lastKnownRevisionDate": "2",
            })
        );
    }

    // forgetting the login takes a RefreshTokenInvalid (see
    // crate::actions::exchange_refresh_token)
    #[test]
    fn a_refresh_token_is_refused_only_by_a_whole_response() {
        let refused = r#"{"error":"invalid_grant"}"#;
        let old_vaultwarden = r#"{"error":"","errorModel":{"message":"Unable to refresh login credentials"}}"#;
        let runtime = tokio::runtime::Runtime::new().unwrap();
        for body in [refused, old_vaultwarden] {
            for cut in [false, true] {
                let client = || mock_answers(&[(400, body)], cut);
                for error in [
                    client().exchange_refresh_token("old").unwrap_err(),
                    runtime
                        .block_on(
                            client().exchange_refresh_token_async("old"),
                        )
                        .unwrap_err(),
                ] {
                    assert_eq!(
                        code_of(error),
                        if cut {
                            crate::protocol::ErrorCode::Server {
                                status: Some(400),
                            }
                        } else {
                            crate::protocol::ErrorCode::NotLoggedIn
                        }
                    );
                }
            }
            // as one that stalls ends up
            assert!(matches!(
                classify_refresh_error_res(400, &Body::from_part(body)),
                Error::RequestFailed { status: 400, .. }
            ));
        }
    }

    #[test]
    fn an_edit_gives_no_key_to_a_cipher_with_attachments() {
        fn cipher(
            key: Option<&str>,
            attachments: &serde_json::Value,
        ) -> serde_json::Value {
            json!({"key": key, "attachments": attachments})
        }
        let some = json!([{"id": "a"}]);
        for (req, server, strands) in [
            (Some("2.k"), cipher(None, &some), true),
            (Some("2.k"), json!({"Attachments": some}), true),
            (Some("2.k"), cipher(None, &json!([])), false),
            (Some("2.k"), cipher(None, &json!(null)), false),
            (Some("2.k"), cipher(Some("2.k"), &some), false),
            (None, cipher(None, &some), false),
        ] {
            assert_eq!(
                strands_attachments(&json!({"key": req}), &server),
                strands,
                "{req:?} {server}"
            );
        }
    }

    #[test]
    fn an_edit_is_out_of_date_only_by_a_whole_response() {
        let body = r#"{"message":"The client copy of this cipher is out of date. Resync the client and try again."}"#;
        let answers = [(200, "{}"), (400, body)];
        assert!(matches!(
            edit(&mock_answers(&answers, false)),
            Error::CipherOutOfDate
        ));
        // the message is there all the same
        let error = edit(&mock_answers(&answers, true));
        assert!(
            error.to_string().contains("400: The client copy"),
            "{error}"
        );
        assert_eq!(
            code_of(error),
            crate::protocol::ErrorCode::Server { status: Some(400) }
        );
    }

    #[test]
    fn a_login_is_told_apart_only_by_a_whole_response() {
        for body in [
            r#"{"error":"invalid_grant","error_description":"invalid_username_or_password","ErrorModel":{"Message":"Wrong"}}"#,
            r#"{"error":"invalid_grant","error_description":"Two factor required.","TwoFactorProviders":["0"]}"#,
            r#"{"error":"invalid_grant","error_description":"Captcha required."}"#,
            r#"{"error":"invalid_client"}"#,
            r#"{"error":"device_error","ErrorModel":{"Message":"new device verification required"}}"#,
        ] {
            assert!(!matches!(
                login_error(400, &Body::from_whole(body)),
                Error::RequestFailed { .. }
            ));
            assert!(matches!(
                login_error(400, &Body::from_part(body)),
                Error::RequestFailed { status: 400, .. }
            ));
        }
    }

    #[test]
    fn every_endpoint_says_why_it_refused() {
        const NO: (u16, &str) = (409, r#"{"message":"Not today."}"#);
        // some ask for the cipher first
        const CIPHER: (u16, &str) = (200, r#"{"collectionIds":[]}"#);
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let once = || mock_answers(&[NO], false);
        let after = || mock_answers(&[CIPHER, NO], false);
        let add = |client: Client| {
            client.add(
                "token",
                "u",
                "2.n",
                &crate::db::EntryData::SecureNote,
                &[],
                None,
                None,
                false,
                None,
                None,
            )
        };
        let collections = CollectionChange {
            writable: vec![],
            known: vec![],
            collection_ids: vec![],
        };
        let mut hash = crate::locked::Vec::new();
        hash.extend(std::iter::repeat_n(0, 32));
        let hash = crate::locked::PasswordHash::new(hash);
        let favorite = PartialChange::Favorite(true);
        for (name, error) in [
            ("sync", runtime.block_on(once().sync("token")).err()),
            ("prelogin", runtime.block_on(once().prelogin("me")).err()),
            (
                "send_email_login",
                runtime
                    .block_on(once().send_email_login("me", "d", &hash, None))
                    .err(),
            ),
            (
                "cipher_async",
                runtime.block_on(once().cipher_async("token", "c")).err(),
            ),
            ("cipher", once().cipher("token", "c").err()),
            (
                "attachment_link",
                once().attachment_link("token", "c", "a").err(),
            ),
            (
                "check_attachable",
                once().check_attachable("token", &ATTACH_TO).err(),
            ),
            (
                "create_attachment",
                match once().create_attachment(
                    "token",
                    &ATTACH_TO,
                    &NEW_ATTACHMENT,
                ) {
                    Ok(CreatedAttachment::Unsure(error)) => Some(error),
                    result => result.err(),
                },
            ),
            ("upload_attachment", upload(&once(), &direct(), b"").err()),
            ("attachments", once().attachments("token", "c").err()),
            (
                "delete_attachment",
                once().delete_attachment("token", "c", "a").err(),
            ),
            ("add", add(once()).err()),
            ("edit", Some(edit(&after()))),
            (
                "set_collections",
                after().set_collections("token", "c", &collections).err(),
            ),
            ("remove", once().remove("token", "c").err()),
            ("trash", once().trash("token", "c").err()),
            ("partial", after().partial("token", "c", &favorite).err()),
            ("create_folder", once().create_folder("token", "2.n").err()),
        ] {
            let error = error.unwrap();
            assert_eq!(
                error.to_string(),
                "api request returned error: 409: Not today.",
                "{name}"
            );
            assert_eq!(
                code_of(error),
                crate::protocol::ErrorCode::Server { status: Some(409) },
                "{name}"
            );
        }
    }

    // the answer may come from another server
    #[test]
    fn a_refused_icon_shows_the_status_only() {
        let (url, _heads) = mock_icons(vec![(
            "/icons/a.example/icon.png",
            403,
            String::new(),
            br#"{"message":"Not today."}"#,
        )]);
        let client =
            Client::new(&url, &url, &url, None, axum::http::HeaderMap::new());
        let error = client
            .icon(&format!("{url}/icons"), "a.example")
            .unwrap_err();
        assert_eq!(error.to_string(), "api request returned error: 403");
        assert_eq!(code_of(error), crate::protocol::ErrorCode::Forbidden);
    }

    #[test]
    fn a_failed_refresh_says_the_servers_message() {
        let client = mock_identity(
            400,
            r#"{"message":"Try later","error":"","error_description":"","errorModel":{"message":"Try later","object":"error"}}"#,
        );
        let error = client.exchange_refresh_token("old").unwrap_err();
        assert_eq!(
            error.to_string(),
            "api request returned error: 400: Try later"
        );
    }

    #[test]
    fn a_login_that_fails_otherwise_says_the_servers_message() {
        // Vaultwarden, and Bitwarden's OAuth errors
        for (body, message) in [
            (
                r#"{"message":"This user has been disabled","error":"","error_description":"","errorModel":{"message":"This user has been disabled","object":"error"}}"#,
                ": This user has been disabled",
            ),
            (
                r#"{"error":"unsupported_grant_type"}"#,
                ": unsupported_grant_type",
            ),
            ("<html>Bad Request</html>", ""),
            ("", ""),
        ] {
            let error = login_error(400, &Body::from_whole(body));
            assert_eq!(
                error.to_string(),
                format!("api request returned error: 400{message}")
            );
            assert_eq!(
                crate::error::code(&anyhow::Error::new(error)),
                crate::protocol::ErrorCode::Server { status: Some(400) }
            );
        }
    }

    // these messages go to a prompt, to try again
    #[test]
    fn a_login_error_has_nothing_a_terminal_acts_on() {
        for body in [
            r#"{"error":"invalid_grant","error_description":"invalid_username_or_password","ErrorModel":{"Message":"Wrong\u001b[2K\npassword"}}"#,
            r#"{"error":"","errorModel":{"message":"Token is invalid! IP: \u001b[2K\npassword"}}"#,
            r#"{"error":"device_error","ErrorModel":{"Message":"Wrong\u001b[2K\npassword"}}"#,
        ] {
            let message = match login_error(400, &Body::from_whole(body)) {
                Error::IncorrectPassword { message }
                | Error::DeviceRejected { message } => message,
                error => panic!("{error}"),
            };
            assert!(message.ends_with("?[2K password"), "{message:?}");
        }
    }

    #[test]
    fn vaultwarden_refuses_a_wrong_api_key_in_its_error_model() {
        let res: ConnectErrorRes = serde_json::from_str(
            r#"{"error":"","error_description":"","errorModel":{"message":"Incorrect client_secret","object":"error"}}"#,
        )
        .unwrap();
        assert!(matches!(
            classify_login_error(&res).unwrap(),
            Error::IncorrectApiKey
        ));
    }

    #[test]
    fn a_captcha_means_registering_with_the_api_key() {
        // what Bitwarden servers before mid-2025 answered to a password
        // login from a device they didn't know
        let res: ConnectErrorRes = serde_json::from_str(
            r#"{"error":"invalid_grant","error_description":"Captcha required.","HCaptcha_SiteKey":"x"}"#,
        )
        .unwrap();
        let error = classify_login_error(&res).unwrap();
        assert!(matches!(error, Error::RegistrationRequired));
        assert_eq!(
            crate::error::code(&anyhow::Error::new(error)),
            crate::protocol::ErrorCode::RegistrationRequired
        );
    }

    #[test]
    fn device_errors_are_told_apart() {
        assert!(matches!(
            device_error("new device verification required"),
            Error::NewDeviceVerificationRequired
        ));
        assert!(matches!(
            device_error("invalid new device otp"),
            Error::IncorrectPassword { .. }
        ));
        assert!(matches!(
            device_error("no device information provided"),
            Error::DeviceRejected { message }
                if message == "no device information provided"
        ));
    }

    #[test]
    fn partial_update_sends_only_the_folder_and_flag() {
        let req = CiphersPartialReq {
            folder_id: None,
            favorite: true,
        };
        assert_eq!(
            serde_json::to_value(&req).unwrap(),
            serde_json::json!({ "folderId": null, "favorite": true })
        );
    }

    #[test]
    fn partial_update_keeps_the_servers_other_value() {
        let server = serde_json::json!({
            "id": "a", "folderId": "on-the-server", "favorite": true,
        });
        let req =
            CiphersPartialReq::new(&server, &PartialChange::Favorite(false));
        assert_eq!(req.folder_id.as_deref(), Some("on-the-server"));
        assert!(!req.favorite);
        let req = CiphersPartialReq::new(
            &server,
            &PartialChange::Folder(Some("new".to_string())),
        );
        assert_eq!(req.folder_id.as_deref(), Some("new"));
        assert!(req.favorite);
        let old_vaultwarden =
            serde_json::json!({ "FolderId": "f", "Favorite": true });
        let req = CiphersPartialReq::new(
            &old_vaultwarden,
            &PartialChange::Folder(None),
        );
        assert_eq!((req.folder_id, req.favorite), (None, true));
    }

    #[test]
    fn login_code_fills_the_matching_form_fields() {
        let form = |two_factor_token, two_factor_provider, new_device_otp| {
            let req = ConnectTokenReq {
                auth: ConnectTokenAuth::Password(ConnectTokenPassword {
                    username: "u".to_string(),
                    password: "p".to_string(),
                }),
                grant_type: "password".to_string(),
                scope: "api".to_string(),
                client_id: "cli".to_string(),
                device_type: 8,
                device_identifier: "d".to_string(),
                device_name: "rbw".to_string(),
                device_push_token: String::new(),
                two_factor_token,
                two_factor_provider,
                new_device_otp,
            };
            // the same encoding the login request uses
            let request = reqwest::Client::new()
                .post("http://localhost/connect/token")
                .form(&req)
                .build()
                .unwrap();
            String::from_utf8(
                request.body().unwrap().as_bytes().unwrap().to_vec(),
            )
            .unwrap()
        };
        assert!(!form(None, None, None).contains("newDeviceOtp"));
        assert!(form(None, None, Some("123456".to_string()))
            .contains("newDeviceOtp=123456"));
    }

    #[test]
    fn test_format_rfc3339() {
        let at = |secs| {
            format_rfc3339(
                std::time::UNIX_EPOCH + std::time::Duration::from_secs(secs),
            )
        };
        assert_eq!(at(0), "1970-01-01T00:00:00Z");
        assert_eq!(at(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(at(1_709_164_799), "2024-02-28T23:59:59Z");
        assert_eq!(at(1_795_513_267), "2026-11-24T09:41:07Z");
        assert_eq!(at(4_102_444_800), "2100-01-01T00:00:00Z");
    }

    #[test]
    fn edit_keeps_server_data() {
        let mut req = serde_json::json!({
            "type": 1,
            "name": "2.name",
            "login": {
                "Username": "2.user",
                "Password": "2.same-password",
                "Totp": null,
                "Uris": [
                    { "Uri": "2.kept", "Match": null, "UriChecksum": null },
                    { "Uri": "2.new", "Match": 3, "UriChecksum": "2.new-sum" },
                    { "Uri": "2.unknown", "Match": null, "UriChecksum": null },
                ],
            },
            "card": null,
            "fields": [],
        });
        let server = serde_json::json!({
            "id": "id",
            "type": 1,
            "favorite": true,
            "reprompt": 1,
            "archivedDate": null,
            "attachments": [{ "id": "a" }],
            "login": {
                "username": "2.user",
                "password": "2.same-password",
                "passwordRevisionDate": "2020-01-01T00:00:00Z",
                "totp": "2.totp",
                "uri": "2.kept",
                "uris": [
                    { "uri": "2.kept", "match": null, "uriChecksum": "2.kept-sum" },
                    { "uri": "2.gone", "match": null, "uriChecksum": "2.gone-sum" },
                ],
                "autofillOnPageLoad": false,
                "fido2Credentials": [{ "credentialId": "2.cred" }],
            },
        });
        keep_server_data(&mut req, &server, "2026-11-23T00:00:00Z");
        assert_eq!(
            req,
            serde_json::json!({
                "type": 1,
                "name": "2.name",
                "favorite": true,
                "reprompt": 1,
                "archivedDate": null,
                "login": {
                    "Username": "2.user",
                    "Password": "2.same-password",
                    // a value rbw clears stays cleared
                    "Totp": null,
                    "Uris": [
                        {
                            "Uri": "2.kept",
                            "Match": null,
                            "UriChecksum": "2.kept-sum",
                        },
                        {
                            "Uri": "2.new",
                            "Match": 3,
                            "UriChecksum": "2.new-sum",
                        },
                        {
                            "Uri": "2.unknown",
                            "Match": null,
                            "UriChecksum": null,
                        },
                    ],
                    "passwordRevisionDate": "2020-01-01T00:00:00Z",
                    "autofillOnPageLoad": false,
                    "fido2Credentials": [{ "credentialId": "2.cred" }],
                },
                "card": null,
                "fields": [],
            })
        );
    }

    #[test]
    fn edit_sets_password_revision_date() {
        let server = serde_json::json!({
            "Login": {
                "Password": "2.old",
                "PasswordRevisionDate": "2020-01-01T00:00:00Z",
            },
        });
        for password in [serde_json::json!("2.new"), serde_json::Value::Null]
        {
            let mut req = serde_json::json!({
                "login": { "Password": password, "Uris": null },
            });
            keep_server_data(&mut req, &server, "2026-11-23T00:00:00Z");
            assert_eq!(
                req["login"],
                serde_json::json!({
                    "Password": password,
                    "Uris": null,
                    "passwordRevisionDate": "2026-11-23T00:00:00Z",
                })
            );
        }
    }

    #[test]
    fn edit_keeps_other_types_data() {
        let mut req = serde_json::json!({
            "identity": { "Title": "2.title" },
            "secureNote": null,
        });
        let server = serde_json::json!({
            "identity": {
                "title": "2.old-title",
                "company": "2.company",
                "newField": "2.new",
            },
            "secureNote": { "type": 0 },
        });
        keep_server_data(&mut req, &server, "now");
        assert_eq!(
            req,
            serde_json::json!({
                "identity": {
                    "Title": "2.title",
                    "company": "2.company",
                    "newField": "2.new",
                },
                "secureNote": null,
            })
        );
    }

    #[test]
    fn add_request_payload() {
        let fields = [crate::db::Field {
            ty: Some(FieldType::Hidden),
            name: Some("2.name".to_string()),
            value: Some("2.value".to_string()),
            linked_id: None,
        }];
        let req = ciphers_post_req(
            "user-id",
            None,
            "2.entry",
            &crate::db::EntryData::SecureNote,
            &fields,
            Some("2.notes"),
            Some("folder-id"),
            false,
        );
        assert_eq!(
            serde_json::to_value(&req).unwrap(),
            serde_json::json!({
                "type": 2,
                "folderId": "folder-id",
                "name": "2.entry",
                "notes": "2.notes",
                "login": null,
                "card": null,
                "identity": null,
                "secureNote": { "type": 0 },
                "sshKey": null,
                "favorite": false,
                "encryptedFor": "user-id",
                "fields": [{
                    "Type": 1,
                    "Name": "2.name",
                    "Value": "2.value",
                    "LinkedId": null,
                }],
            })
        );

        let req = ciphers_post_req(
            "user-id",
            None,
            "2.entry",
            &crate::db::EntryData::Login {
                username: Some("2.user".to_string()),
                password: None,
                totp: None,
                uris: vec![crate::db::Uri {
                    uri: "2.uri".to_string(),
                    match_type: None,
                    uri_checksum: Some("2.checksum".to_string()),
                }],
            },
            &[],
            None,
            None,
            true,
        );
        let req = serde_json::to_value(&req).unwrap();
        assert_eq!(req["type"], 1);
        assert_eq!(req["favorite"], true);
        assert_eq!(req["secureNote"], serde_json::Value::Null);
        assert_eq!(req["fields"], serde_json::json!([]));
        assert_eq!(
            req["login"],
            serde_json::json!({
                "Username": "2.user",
                "Password": null,
                "Totp": null,
                "Uris": [{
                    "Uri": "2.uri",
                    "Match": null,
                    "UriChecksum": "2.checksum",
                }],
            })
        );
    }

    #[test]
    fn a_cipher_for_an_organization_goes_with_its_collections() {
        let req = CiphersCreateReq {
            cipher: ciphers_post_req(
                "user-id",
                Some("org-id"),
                "2.entry",
                &crate::db::EntryData::SecureNote,
                &[],
                None,
                None,
                false,
            ),
            collection_ids: vec!["c1".to_string(), "c2".to_string()],
        };
        let req = serde_json::to_value(&req).unwrap();
        assert_eq!(req["collectionIds"], serde_json::json!(["c1", "c2"]));
        assert_eq!(req["cipher"]["organizationId"], "org-id");
        assert_eq!(req["cipher"]["encryptedFor"], "user-id");
        assert_eq!(req["cipher"]["name"], "2.entry");
    }

    #[test]
    fn a_collection_change_elsewhere_is_seen() {
        let strings = |ids: &[&str]| -> Vec<String> {
            ids.iter().map(|id| (*id).to_string()).collect()
        };
        // c3 is read-only
        let mut change = CollectionChange {
            writable: strings(&["C1", "c2", "c4"]),
            known: strings(&["c1", "C2", "c3"]),
            collection_ids: vec![],
        };
        let changed = |server: &serde_json::Value,
                       change: &CollectionChange| {
            collections_changed(server, change).unwrap()
        };
        let server =
            |ids: &[&str]| serde_json::json!({ "collectionIds": ids });
        assert!(!changed(&server(&["c2", "c1", "c3"]), &change));
        assert!(!changed(&server(&["c2", "c1"]), &change));
        assert!(!changed(
            &serde_json::json!({ "CollectionIds": ["c1", "c2"] }),
            &change
        ));
        assert!(changed(&server(&["c1", "c3"]), &change));
        assert!(changed(&server(&["c1", "c2", "c4"]), &change));
        // a collection made since the sync
        assert!(changed(&server(&["c1", "c2", "c9"]), &change));
        assert!(changed(&server(&[]), &change));
        assert!(changed(
            &serde_json::json!({ "collectionIds": ["c1", "c2", 2] }),
            &change
        ));
        assert!(matches!(
            collections_changed(&serde_json::json!({}), &change),
            Err(Error::CollectionsUnknown)
        ));
        // the read-only one, which the sync didn't see it in
        change.known = strings(&["c1", "c2"]);
        assert!(!changed(&server(&["c1", "c2"]), &change));
        assert!(changed(&server(&["c1", "c2", "c3"]), &change));
    }

    #[test]
    fn test_cipher_type() {
        let login = crate::db::EntryData::Login {
            username: None,
            password: None,
            totp: None,
            uris: vec![],
        };
        assert_eq!(cipher_type(&login), 1);
        assert_eq!(cipher_type(&crate::db::EntryData::SecureNote), 2);
    }

    #[test]
    fn test_secure_note_serialization() {
        assert_eq!(
            serde_json::to_value(CipherSecureNote { ty: Some(0) }).unwrap(),
            serde_json::json!({ "type": 0 })
        );
        let note: CipherSecureNote = serde_json::from_str("{}").unwrap();
        assert_eq!(note.ty, None);
        let note: CipherSecureNote =
            serde_json::from_str(r#"{"type": null}"#).unwrap();
        assert_eq!(note.ty, None);
    }

    #[test]
    fn supports_camel_case_metadata_without_legacy_provider_list() {
        let response: ConnectErrorRes = serde_json::from_value(json!({
            "error": "invalid_grant",
            "error_description": "Two factor required.",
            "twoFactorProviders2": {"7": {"challenge": "AQID"}, "0": null, "99": null},
        })).unwrap();
        let Error::TwoFactorRequired {
            providers,
            webauthn,
            ..
        } = classify_login_error(&response).unwrap()
        else {
            panic!("expected two-factor challenge");
        };
        assert_eq!(
            providers,
            [
                TwoFactorProviderType::Authenticator,
                TwoFactorProviderType::WebAuthn
            ]
        );
        assert!(webauthn.is_some());
    }

    #[test]
    fn retains_legacy_otp_login_without_metadata() {
        let response: ConnectErrorRes = serde_json::from_value(json!({
            "error": "invalid_grant",
            "error_description": "Two factor required.",
            "TwoFactorProviders": [0, 1, 3],
        }))
        .unwrap();
        let Error::TwoFactorRequired {
            providers,
            webauthn,
            ..
        } = classify_login_error(&response).unwrap()
        else {
            panic!("expected two-factor challenge");
        };
        assert_eq!(
            providers,
            [
                TwoFactorProviderType::Authenticator,
                TwoFactorProviderType::Email,
                TwoFactorProviderType::Yubikey
            ]
        );
        assert!(webauthn.is_none());
    }

    #[test]
    fn keeps_the_challenge_vaultwarden_sends() {
        // Vaultwarden 1.37.5 with DOMAIN=http://localhost:8081
        let response: ConnectErrorRes = serde_json::from_str(
            r#"{"MasterPasswordPolicy":{"Object":"masterPasswordPolicy"},"TwoFactorProviders":["7"],"TwoFactorProviders2":{"7":{"allowCredentials":[{"id":"3da-np0cbrIrrbi3tSN7IJtrURkwbf--rsWWGU372Y836YfKhDBc60Z1VGhO6Z5DmxmWkXEHPYSq6m2lWsqO6w","type":"public-key"}],"challenge":"Pf_UKhLrSTdIlWvFUIcATXd_p2d5CuZKYa2jJzE8M4c","extensions":{"appid":"http://localhost:8081/app-id.json"},"rpId":"localhost","timeout":60000,"userVerification":"discouraged"}},"error":"invalid_grant","error_description":"Two factor required."}"#,
        )
        .unwrap();
        let Error::TwoFactorRequired {
            providers,
            webauthn,
            ..
        } = classify_login_error(&response).unwrap()
        else {
            panic!("expected two-factor challenge");
        };
        assert_eq!(providers, [TwoFactorProviderType::WebAuthn]);
        let webauthn = webauthn.unwrap();
        assert_eq!(webauthn["rpId"], "localhost");
        assert_eq!(
            webauthn["challenge"],
            "Pf_UKhLrSTdIlWvFUIcATXd_p2d5CuZKYa2jJzE8M4c"
        );
    }

    #[test]
    fn a_two_step_method_rbw_does_not_know_leaves_the_others() {
        let response: ConnectErrorRes =
            serde_json::from_value(serde_json::json!({
                "error": "invalid_grant",
                "error_description": "Two factor required.",
                "TwoFactorProviders": ["0", "42", 1],
                "TwoFactorProviders2": { "0": null, "42": null, "1": null },
            }))
            .unwrap();
        let Error::TwoFactorRequired { providers, .. } =
            classify_login_error(&response).unwrap()
        else {
            panic!("not a two-step login")
        };
        assert_eq!(
            providers,
            [
                TwoFactorProviderType::Authenticator,
                TwoFactorProviderType::Email
            ]
        );
    }

    #[test]
    fn a_refused_emailed_code_is_an_incorrect_code() {
        for message in [
            "Token is invalid! IP: 203.0.113.7",
            "No token available! IP: 203.0.113.7",
            "Token has expired",
        ] {
            let response: ConnectErrorRes =
                serde_json::from_value(serde_json::json!({
                    "error": "",
                    "error_description": "",
                    "errorModel": { "message": message, "object": "error" },
                }))
                .unwrap();
            assert!(
                matches!(
                    classify_login_error(&response).unwrap(),
                    Error::IncorrectPassword { .. }
                ),
                "{message}"
            );
        }
    }

    #[test]
    fn a_refused_security_key_is_an_incorrect_code() {
        for message in [
            "Webauthn",
            "Credential not present",
            "Can't recover login challenge",
        ] {
            let response: ConnectErrorRes = serde_json::from_value(json!({
                "error": "",
                "error_description": "",
                "ErrorModel": {"Message": message},
            }))
            .unwrap();
            assert!(
                matches!(
                    classify_login_error(&response).unwrap(),
                    Error::IncorrectPassword { .. }
                ),
                "{message}"
            );
        }
    }

    async fn callback_listener() -> (tokio::net::TcpListener, u16) {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let port = listener.local_addr().unwrap().port();
        (listener, port)
    }

    // The browser, back from the SSO page.
    async fn come_back(port: u16, query: &str) -> reqwest::StatusCode {
        reqwest::Client::builder()
            .no_proxy()
            .build()
            .unwrap()
            .get(format!("http://127.0.0.1:{port}/?{query}"))
            .send()
            .await
            .unwrap()
            .status()
    }

    // Another test that starts a program at the same time holds a copy of
    // the listener until the program runs, so the port can take a moment.
    async fn port_is_free(port: u16) -> bool {
        for _ in 0..100 {
            if tokio::net::TcpListener::bind(("127.0.0.1", port))
                .await
                .is_ok()
            {
                return true;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        false
    }

    const LONG: std::time::Duration = std::time::Duration::from_secs(60);

    #[tokio::test]
    async fn the_sso_code_comes_back_from_the_browser() {
        let (listener, port) = callback_listener().await;
        let wait = tokio::spawn(async move {
            wait_for_sso_code(listener, "st4te", LONG).await
        });
        // Bitwarden's web vault adds the organization to the state
        assert_eq!(
            come_back(port, "code=c0de&state=st4te_identifier=org").await,
            reqwest::StatusCode::OK
        );
        assert_eq!(wait.await.unwrap().unwrap(), "c0de");
        assert!(port_is_free(port).await);
    }

    #[tokio::test]
    async fn a_stray_request_to_the_sso_port_doesnt_end_the_login() {
        let (listener, port) = callback_listener().await;
        let wait = tokio::spawn(async move {
            wait_for_sso_code(listener, "st4te", LONG).await
        });
        for query in [
            // as an <img> on any page in the browser could ask
            "",
            "code=c0de",
            "code=c0de&state=forged",
            "error=access_denied&state=forged",
            "code=c0de&state=st4tes",
        ] {
            assert_eq!(
                come_back(port, query).await,
                reqwest::StatusCode::BAD_REQUEST,
                "{query}"
            );
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        assert!(!wait.is_finished());
        assert_eq!(
            come_back(port, "code=c0de&state=st4te").await,
            reqwest::StatusCode::OK
        );
        assert_eq!(wait.await.unwrap().unwrap(), "c0de");
        assert!(port_is_free(port).await);
    }

    #[tokio::test]
    async fn the_sso_providers_error_ends_the_login() {
        for (query, message) in [
            (
                "error=access_denied&error_description=Denied&state=st4te",
                "the SSO login failed with access_denied: Denied",
            ),
            // the address can be anyone's words
            (
                "error=a%0Ab%1B%5B2J&error_description=x%0D%0Ay%07&state=st4te",
                "the SSO login failed with a b?[2J: x y?",
            ),
            ("state=st4te", "the browser came back without a code"),
        ] {
            let (listener, port) = callback_listener().await;
            let wait = tokio::spawn(async move {
                wait_for_sso_code(listener, "st4te", LONG).await
            });
            assert_eq!(
                come_back(port, query).await,
                reqwest::StatusCode::BAD_REQUEST
            );
            let result = wait.await.unwrap();
            let Err(Error::FailedToProcessSSOCallback { msg }) = &result
            else {
                panic!("{result:?}");
            };
            assert_eq!(msg, message);
            assert!(port_is_free(port).await);
        }
    }

    #[tokio::test]
    async fn a_browser_that_never_comes_back_times_out() {
        let (listener, port) = callback_listener().await;
        let started = std::time::Instant::now();
        let result = wait_for_sso_code(
            listener,
            "st4te",
            std::time::Duration::from_millis(100),
        )
        .await;
        assert!(started.elapsed() < std::time::Duration::from_secs(10));
        let Err(Error::SsoTimedOut { callback, .. }) = result else {
            panic!("{result:?}");
        };
        assert_eq!(callback, format!("http://localhost:{port}"));
        assert!(port_is_free(port).await);
    }

    // what the agent does when its client hangs up
    #[tokio::test]
    async fn a_dropped_sso_wait_closes_its_port() {
        let (listener, port) = callback_listener().await;
        tokio::select! {
            result = wait_for_sso_code(listener, "st4te", LONG) => {
                panic!("{result:?}");
            }
            () = tokio::time::sleep(std::time::Duration::from_millis(100)) => {}
        }
        assert!(port_is_free(port).await);
    }
}
