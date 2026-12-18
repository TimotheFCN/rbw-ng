// The items of V2 accounts: all of an item's encrypted values in one CBOR
// document, sealed with a key of its own (the content-encryption key, which
// the item key or the account key encrypts) and kept in the cipher's
// `data` as JSON:
//
//     {"format_version": 1, "wrapped_cek": "<cipherstring>",
//      "envelope": "<base64 COSE_Encrypt0>"}
//
// The document is {"version": "1", "content": {...}}, the content having
// the item's name, notes, type data (with a "type" tag), custom fields and
// password history in camelCase, as Bitwarden's clients write them.
//
// rbw-ng changes the document as a CBOR value, so that what it doesn't
// model (passkeys, autofill settings, the company of an identity, types of
// items it doesn't show...) stays as it was.

use crate::prelude::*;

use ciborium::Value;
use sha2::Digest as _;
use zeroize::Zeroize as _;

// the security version of an account from which Bitwarden's clients seal
// the account's own items
pub const SECURITY_VERSION: u64 = 2;
const FORMAT_VERSION: u64 = 1;
const CONTENT_VERSION: &str = "1";
// the namespaces of a data envelope that holds a vault item
const OBJECT_NAMESPACE_DATA_ENVELOPE: i64 = 2;
const CONTENT_NAMESPACE_VAULT_ITEM: i64 = 1;
// the CBOR is padded to at least this length
const PAD_LEN: usize = 64;

fn invalid(reason: impl Into<String>) -> Error {
    Error::InvalidBlob {
        reason: reason.into(),
    }
}

// Whether a cipher's `data` is a blob, as Bitwarden's clients and servers
// tell: a JSON object with a format version. The `data` of other ciphers
// may be anything else.
pub fn is_blob(data: &str) -> bool {
    serde_json::from_str::<serde_json::Value>(data)
        .is_ok_and(|data| data.get("format_version").is_some())
}

#[derive(serde::Serialize, serde::Deserialize)]
struct SealedJson {
    format_version: u64,
    wrapped_cek: String,
    envelope: String,
}

// A blob as a cipher keeps it.
pub struct Sealed {
    wrapped_cek: crate::cipherstring::CipherString,
    envelope: crate::cose::Encrypt0,
}

impl Sealed {
    pub fn parse(data: &str) -> Result<Self> {
        let json: SealedJson = serde_json::from_str(data)
            .map_err(|_| invalid("not a sealed item"))?;
        if json.format_version != FORMAT_VERSION {
            return Err(Error::UnsupportedEncryption {
                what: format!(
                    "items stored in format version {}",
                    json.format_version
                ),
            });
        }
        let envelope = crate::base64::decode(&json.envelope)
            .map_err(|source| Error::InvalidBase64 { source })?;
        Ok(Self {
            wrapped_cek: crate::cipherstring::CipherString::new(
                &json.wrapped_cek,
            )?,
            envelope: crate::cose::Encrypt0::parse(&envelope)?,
        })
    }

    // Identifies the sealed item, like CipherString::fingerprint does a
    // value: the same envelope opens to the same content.
    pub fn fingerprint(&self) -> [u8; 32] {
        let mut digest = sha2::Sha256::new();
        digest.update(b"blob");
        self.envelope.fingerprint(&mut digest);
        digest.finalize().into()
    }

    // The content, with the key that wraps the content-encryption key: the
    // item key, or else the account's (or organization's) key.
    pub fn open(&self, key: &crate::locked::Keys) -> Result<Content> {
        let cek = self.wrapped_cek.decrypt_key(key)?;
        if cek.kind() == crate::locked::KeyKind::AesCbcHmac {
            return Err(invalid("a content key of another kind"));
        }
        if self.envelope.content() != Some(crate::cose::Content::PaddedCbor) {
            return Err(invalid("an envelope of another content type"));
        }
        crate::cose::check_namespaces(
            &self.envelope,
            OBJECT_NAMESPACE_DATA_ENVELOPE,
            CONTENT_NAMESPACE_VAULT_ITEM,
        )?;
        let plaintext = self.envelope.decrypt(&cek)?;
        let cbor = crate::cose::unpad(&plaintext)?;
        let document: Value = ciborium::from_reader(cbor)
            .map_err(|_| invalid("the content isn't CBOR"))?;
        let mut document = Content(document);
        let version = document
            .top()?
            .iter()
            .find(|(key, _)| key.as_text() == Some("version"))
            .and_then(|(_, version)| version.as_text());
        if version != Some(CONTENT_VERSION) {
            return Err(Error::UnsupportedEncryption {
                what: format!(
                    "items of content version {}",
                    version.unwrap_or("(none)")
                ),
            });
        }
        // a content that isn't a map fails here rather than later
        document.content_mut()?;
        Ok(document)
    }

    // Seals a content with a new content-encryption key, which `key`
    // wraps: the item key, as Bitwarden's clients do.
    pub fn seal(
        content: &Content,
        key: &crate::locked::Keys,
    ) -> Result<String> {
        let mut cbor = vec![];
        ciborium::into_writer(&content.0, &mut cbor)
            .map_err(|_| invalid("the content doesn't encode"))?;
        let padded = crate::cose::pad(&mut cbor, PAD_LEN);
        let cek =
            crate::locked::Keys::generate(crate::locked::KeyKind::Aes256Gcm);
        let envelope = padded.and_then(|()| {
            crate::cose::Encrypt0::seal(
                &cek,
                crate::cose::Content::PaddedCbor,
                &[
                    (
                        crate::cose::SAFE_OBJECT_NAMESPACE,
                        OBJECT_NAMESPACE_DATA_ENVELOPE,
                    ),
                    (
                        crate::cose::SAFE_CONTENT_NAMESPACE,
                        CONTENT_NAMESPACE_VAULT_ITEM,
                    ),
                ],
                &cbor,
            )
        });
        cbor.zeroize();
        let json = SealedJson {
            format_version: FORMAT_VERSION,
            wrapped_cek: crate::cipherstring::CipherString::encrypt_key(
                key, &cek,
            )?
            .to_string(),
            envelope: crate::base64::encode(envelope?.to_bytes()),
        };
        Ok(serde_json::to_string(&json).expect("the JSON of a blob encodes"))
    }
}

// The decrypted document of a sealed item. Its text is wiped when it is
// dropped.
pub struct Content(Value);

impl Drop for Content {
    fn drop(&mut self) {
        wipe(&mut self.0);
    }
}

fn wipe(value: &mut Value) {
    match value {
        Value::Text(text) => text.zeroize(),
        Value::Bytes(bytes) => bytes.zeroize(),
        Value::Array(values) => values.iter_mut().for_each(wipe),
        Value::Map(entries) => {
            for (key, value) in entries {
                wipe(key);
                wipe(value);
            }
        }
        Value::Tag(_, value) => wipe(value),
        _ => {}
    }
}

type Map = Vec<(Value, Value)>;

fn get<'a>(map: &'a Map, key: &str) -> Option<&'a Value> {
    map.iter()
        .find(|(k, _)| k.as_text() == Some(key))
        .map(|(_, value)| value)
}

fn get_mut<'a>(map: &'a mut Map, key: &str) -> Option<&'a mut Value> {
    map.iter_mut()
        .find(|(k, _)| k.as_text() == Some(key))
        .map(|(_, value)| value)
}

fn set(map: &mut Map, key: &str, value: Value) {
    if let Some(old) = get_mut(map, key) {
        wipe(old);
        *old = value;
    } else {
        map.push((Value::Text(key.to_string()), value));
    }
}

// The maps of the list `key` of `map`, taken out of it for an update.
// Anything else in the list is wiped.
fn take_maps(map: &mut Map, key: &str) -> Vec<Option<Map>> {
    let Some(Value::Array(list)) = get_mut(map, key) else {
        return vec![];
    };
    std::mem::take(list)
        .into_iter()
        .map(|value| match value {
            Value::Map(map) => Some(map),
            mut other => {
                wipe(&mut other);
                None
            }
        })
        .collect()
}

// The first map of `maps` that `matches`, taken out, or a new one.
fn take_matching(
    maps: &mut [Option<Map>],
    matches: impl Fn(&Map) -> bool,
) -> Map {
    maps.iter_mut()
        .find(|map| map.as_ref().is_some_and(&matches))
        .and_then(Option::take)
        .unwrap_or_default()
}

fn wipe_maps(maps: Vec<Option<Map>>) {
    for map in maps.into_iter().flatten() {
        wipe(&mut Value::Map(map));
    }
}

fn remove(map: &mut Map, key: &str) {
    map.retain_mut(|(k, value)| {
        let keep = k.as_text() != Some(key);
        if !keep {
            wipe(value);
        }
        keep
    });
}

fn text(map: &Map, key: &str) -> Result<Option<String>> {
    match get(map, key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Text(text)) => Ok(Some(text.clone())),
        Some(_) => Err(invalid(format!("{key} isn't text"))),
    }
}

fn opt_text(value: Option<&str>) -> Value {
    value.map_or(Value::Null, |value| Value::Text(value.to_string()))
}

fn number<T: serde::de::DeserializeOwned>(
    map: &Map,
    key: &str,
) -> Result<Option<T>> {
    match get(map, key) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => value
            .deserialized()
            .map(Some)
            .map_err(|_| invalid(format!("{key} has an unknown value"))),
    }
}

fn serialized<T: serde::Serialize>(value: Option<&T>) -> Value {
    value.map_or(Value::Null, |value| {
        Value::serialized(value).expect("a number serializes")
    })
}

fn json_get_map<'a>(
    map: &'a serde_json::Map<String, serde_json::Value>,
    key: &str,
) -> Option<&'a serde_json::Value> {
    map.iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(key))
        .map(|(_, value)| value)
        .filter(|value| !value.is_null())
}

fn json_get<'a>(
    value: &'a serde_json::Value,
    key: &str,
) -> Option<&'a serde_json::Value> {
    json_get_map(value.as_object()?, key)
}

// A passkey of a cipher that isn't sealed, as a sealed item has it: its
// values decrypted, the counter a number and whether it is discoverable a
// boolean, as Bitwarden's clients convert them. None if it has a value
// this doesn't know, or lacks one that a sealed passkey needs.
fn fido2_credential(
    credential: &serde_json::Map<String, serde_json::Value>,
    decrypt: &mut dyn FnMut(&str) -> Result<String>,
) -> Result<Option<Value>> {
    const REQUIRED: &[&str] = &[
        "credentialId",
        "keyType",
        "keyAlgorithm",
        "keyCurve",
        "keyValue",
        "rpId",
    ];
    const OPTIONAL: &[&str] =
        &["userHandle", "userName", "rpName", "userDisplayName"];
    if credential.iter().any(|(key, value)| {
        !value.is_null()
            && !REQUIRED
                .iter()
                .chain(OPTIONAL)
                .chain(&["counter", "discoverable", "creationDate"])
                .any(|known| known.eq_ignore_ascii_case(key))
    }) {
        return Ok(None);
    }
    let mut map = vec![];
    for key in REQUIRED.iter().chain(OPTIONAL) {
        let value = match json_get_map(credential, key) {
            Some(serde_json::Value::String(value)) => {
                Value::Text(decrypt(value)?)
            }
            Some(_) => return Ok(None),
            None if REQUIRED.contains(key) => return Ok(None),
            None => Value::Null,
        };
        map.push((Value::Text((*key).to_string()), value));
    }
    let (Some(counter), Some(discoverable), Some(creation_date)) = (
        json_get_map(credential, "counter").and_then(|v| v.as_str()),
        json_get_map(credential, "discoverable").and_then(|v| v.as_str()),
        json_get_map(credential, "creationDate").and_then(|v| v.as_str()),
    ) else {
        return Ok(None);
    };
    let mut counter = decrypt(counter)?;
    let mut discoverable = decrypt(discoverable)?;
    map.push((
        Value::Text("counter".to_string()),
        Value::Integer(counter.parse::<u64>().unwrap_or(0).into()),
    ));
    map.push((
        Value::Text("discoverable".to_string()),
        Value::Bool(discoverable == "true"),
    ));
    counter.zeroize();
    discoverable.zeroize();
    map.push((
        Value::Text("creationDate".to_string()),
        Value::Text(creation_date.to_string()),
    ));
    Ok(Some(Value::Map(map)))
}

fn as_map<'a>(value: &'a Value, what: &str) -> Result<&'a Map> {
    value
        .as_map()
        .ok_or_else(|| invalid(format!("{what} isn't a map")))
}

// The "type" tag of type data, for an entry.
fn type_tag(data: &crate::db::EntryData) -> &'static str {
    match data {
        crate::db::EntryData::Login { .. } => "login",
        crate::db::EntryData::Card { .. } => "card",
        crate::db::EntryData::Identity { .. } => "identity",
        crate::db::EntryData::SecureNote => "secureNote",
        crate::db::EntryData::SshKey { .. } => "sshKey",
    }
}

// The text values of each type, by their key in the type data and their
// value in an entry.
fn card_values(
    data: &crate::db::EntryData,
) -> Vec<(&'static str, Option<&str>)> {
    let crate::db::EntryData::Card {
        cardholder_name,
        number,
        brand,
        exp_month,
        exp_year,
        code,
    } = data
    else {
        return vec![];
    };
    vec![
        ("cardholderName", cardholder_name.as_deref()),
        ("expMonth", exp_month.as_deref()),
        ("expYear", exp_year.as_deref()),
        ("code", code.as_deref()),
        ("brand", brand.as_deref()),
        ("number", number.as_deref()),
    ]
}

fn identity_values(
    data: &crate::db::EntryData,
) -> Vec<(&'static str, Option<&str>)> {
    let crate::db::EntryData::Identity {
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
    } = data
    else {
        return vec![];
    };
    vec![
        ("title", title.as_deref()),
        ("firstName", first_name.as_deref()),
        ("middleName", middle_name.as_deref()),
        ("lastName", last_name.as_deref()),
        ("address1", address1.as_deref()),
        ("address2", address2.as_deref()),
        ("address3", address3.as_deref()),
        ("city", city.as_deref()),
        ("state", state.as_deref()),
        ("postalCode", postal_code.as_deref()),
        ("country", country.as_deref()),
        ("email", email.as_deref()),
        ("phone", phone.as_deref()),
        ("ssn", ssn.as_deref()),
        ("username", username.as_deref()),
        ("passportNumber", passport_number.as_deref()),
        ("licenseNumber", license_number.as_deref()),
    ]
}

fn ssh_key_values(
    data: &crate::db::EntryData,
) -> Vec<(&'static str, Option<&str>)> {
    let crate::db::EntryData::SshKey {
        private_key,
        public_key,
        fingerprint,
    } = data
    else {
        return vec![];
    };
    vec![
        ("privateKey", private_key.as_deref()),
        ("publicKey", public_key.as_deref()),
        ("fingerprint", fingerprint.as_deref()),
    ]
}

impl Content {
    fn top(&mut self) -> Result<&mut Map> {
        match &mut self.0 {
            Value::Map(map) => Ok(map),
            _ => Err(invalid("the document isn't a map")),
        }
    }

    fn content_mut(&mut self) -> Result<&mut Map> {
        match get_mut(self.top()?, "content") {
            Some(Value::Map(map)) => Ok(map),
            _ => Err(invalid("the content isn't a map")),
        }
    }

    fn content(&self) -> Result<&Map> {
        let Value::Map(top) = &self.0 else {
            return Err(invalid("the document isn't a map"));
        };
        as_map(
            get(top, "content")
                .ok_or_else(|| invalid("the document has no content"))?,
            "the content",
        )
    }

    // The "type" tag of the type data.
    pub fn type_tag(&self) -> Result<String> {
        let type_data = as_map(
            get(self.content()?, "typeData")
                .ok_or_else(|| invalid("the item has no type data"))?,
            "the type data",
        )?;
        text(type_data, "type")?
            .ok_or_else(|| invalid("the type data has no type"))
    }

    // The item as an entry whose values are plaintext: the entry's own
    // fields (id, folder, flags...) come from `entry`.
    pub fn to_entry(
        &self,
        entry: &crate::db::Entry,
    ) -> Result<crate::db::Entry> {
        let content = self.content()?;
        let type_data = as_map(
            get(content, "typeData")
                .ok_or_else(|| invalid("the item has no type data"))?,
            "the type data",
        )?;
        let value = |key| text(type_data, key);
        let data = match text(type_data, "type")?.as_deref() {
            Some("login") => crate::db::EntryData::Login {
                username: value("username")?,
                password: value("password")?,
                totp: value("totp")?,
                uris: match get(type_data, "uris") {
                    None | Some(Value::Null) => vec![],
                    Some(Value::Array(uris)) => uris
                        .iter()
                        .map(|uri| {
                            let uri = as_map(uri, "a URI")?;
                            let match_type = number(uri, "match")?;
                            Ok(text(uri, "uri")?.map(|text| crate::db::Uri {
                                uri: text,
                                match_type,
                                uri_checksum: None,
                            }))
                        })
                        .filter_map(Result::transpose)
                        .collect::<Result<_>>()?,
                    Some(_) => return Err(invalid("uris isn't a list")),
                },
            },
            Some("card") => crate::db::EntryData::Card {
                cardholder_name: value("cardholderName")?,
                number: value("number")?,
                brand: value("brand")?,
                exp_month: value("expMonth")?,
                exp_year: value("expYear")?,
                code: value("code")?,
            },
            Some("identity") => crate::db::EntryData::Identity {
                title: value("title")?,
                first_name: value("firstName")?,
                middle_name: value("middleName")?,
                last_name: value("lastName")?,
                address1: value("address1")?,
                address2: value("address2")?,
                address3: value("address3")?,
                city: value("city")?,
                state: value("state")?,
                postal_code: value("postalCode")?,
                country: value("country")?,
                phone: value("phone")?,
                email: value("email")?,
                ssn: value("ssn")?,
                license_number: value("licenseNumber")?,
                passport_number: value("passportNumber")?,
                username: value("username")?,
            },
            Some("secureNote") => crate::db::EntryData::SecureNote,
            Some("sshKey") => crate::db::EntryData::SshKey {
                private_key: value("privateKey")?,
                public_key: value("publicKey")?,
                fingerprint: value("fingerprint")?,
            },
            Some(other) => {
                return Err(Error::UnsupportedEncryption {
                    what: format!("items of type {other}"),
                });
            }
            None => return Err(invalid("the type data has no type")),
        };
        let list = |key| match get(content, key) {
            None | Some(Value::Null) => Ok(&[][..]),
            Some(Value::Array(values)) => Ok(values.as_slice()),
            Some(_) => Err(invalid(format!("{key} isn't a list"))),
        };
        let fields = list("fields")?
            .iter()
            .map(|field| {
                let field = as_map(field, "a field")?;
                Ok(crate::db::Field {
                    ty: number(field, "type")?,
                    name: text(field, "name")?,
                    value: text(field, "value")?,
                    linked_id: number(field, "linkedId")?,
                })
            })
            .collect::<Result<_>>()?;
        let history = list("passwordHistory")?
            .iter()
            .map(|entry| {
                let entry = as_map(entry, "a password history entry")?;
                Ok(crate::db::HistoryEntry {
                    last_used_date: text(entry, "lastUsedDate")?
                        .unwrap_or_default(),
                    password: text(entry, "password")?.unwrap_or_default(),
                })
            })
            .collect::<Result<_>>()?;
        Ok(crate::db::Entry {
            name: text(content, "name")?.unwrap_or_default(),
            notes: text(content, "notes")?,
            data,
            fields,
            history,
            blob: None,
            ..entry.clone()
        })
    }

    // A new item, as Bitwarden's clients write one, from an entry whose
    // values are plaintext.
    pub fn new(entry: &crate::db::Entry) -> Self {
        let type_data = Value::Map(vec![(
            Value::Text("type".to_string()),
            Value::Text(type_tag(&entry.data).to_string()),
        )]);
        let content = Value::Map(vec![
            (Value::Text("name".to_string()), Value::Text(String::new())),
            (Value::Text("notes".to_string()), Value::Null),
            (Value::Text("typeData".to_string()), type_data),
        ]);
        let mut document = Self(Value::Map(vec![
            (
                Value::Text("version".to_string()),
                Value::Text(CONTENT_VERSION.to_string()),
            ),
            (Value::Text("content".to_string()), content),
        ]));
        let content = document.content_mut().unwrap();
        let Some(Value::Map(type_data)) = get_mut(content, "typeData") else {
            unreachable!("the type data was just set")
        };
        // the values that update leaves alone
        match &entry.data {
            crate::db::EntryData::Login { .. } => {
                for key in ["username", "password", "passwordRevisionDate"] {
                    set(type_data, key, Value::Null);
                }
                set(type_data, "totp", Value::Null);
                set(type_data, "autofillOnPageLoad", Value::Null);
                set(
                    type_data,
                    "httpAuthenticationEnabled",
                    Value::Bool(false),
                );
            }
            crate::db::EntryData::Identity { .. } => {
                for (key, _) in identity_values(&entry.data) {
                    set(type_data, key, Value::Null);
                    if key == "country" {
                        set(type_data, "company", Value::Null);
                    }
                }
            }
            crate::db::EntryData::SecureNote => {
                set(type_data, "secureNoteType", Value::Integer(0.into()));
            }
            crate::db::EntryData::Card { .. }
            | crate::db::EntryData::SshKey { .. } => {}
        }
        document
            .update(entry, None)
            .expect("a new item's content is a map");
        document
    }

    // Carries what an entry doesn't model from the server's copy of a
    // cipher that isn't sealed (GET /ciphers/{id}) into this item, which
    // `new` made from the same cipher's entry, as Bitwarden's clients do
    // when they seal such a cipher on an edit: passkeys, a login's autofill
    // settings and password date, an identity's company, a note's type.
    // `decrypt` decrypts one of the cipher's values. Returns false, leaving
    // the item as it was, if the copy has a value that this doesn't know
    // how to carry: the cipher is then better written as it was, unsealed.
    pub fn adopt_legacy(
        &mut self,
        server: &serde_json::Value,
        decrypt: &mut dyn FnMut(&str) -> Result<String>,
    ) -> Result<bool> {
        let tag = self.type_tag()?;
        let (object, known): (&str, &[&str]) = match tag.as_str() {
            "login" => (
                "login",
                &[
                    "username",
                    "password",
                    "totp",
                    "uris",
                    "uri",
                    "passwordRevisionDate",
                    "autofillOnPageLoad",
                    "httpAuthenticationEnabled",
                    "fido2Credentials",
                ],
            ),
            "card" => (
                "card",
                &[
                    "cardholderName",
                    "brand",
                    "number",
                    "expMonth",
                    "expYear",
                    "code",
                ],
            ),
            "identity" => (
                "identity",
                &[
                    "title",
                    "firstName",
                    "middleName",
                    "lastName",
                    "address1",
                    "address2",
                    "address3",
                    "city",
                    "state",
                    "postalCode",
                    "country",
                    "company",
                    "email",
                    "phone",
                    "ssn",
                    "username",
                    "passportNumber",
                    "licenseNumber",
                ],
            ),
            "secureNote" => ("secureNote", &["type"]),
            "sshKey" => {
                ("sshKey", &["privateKey", "publicKey", "keyFingerprint"])
            }
            _ => return Ok(false),
        };
        let empty = serde_json::Map::new();
        let server_data = match json_get(server, object) {
            None | Some(serde_json::Value::Null) => &empty,
            Some(serde_json::Value::Object(map)) => map,
            Some(_) => return Ok(false),
        };
        // something new that a later client added
        if server_data.iter().any(|(key, value)| {
            !value.is_null()
                && !known.iter().any(|known| known.eq_ignore_ascii_case(key))
        }) {
            return Ok(false);
        }

        let mut carried = vec![];
        match tag.as_str() {
            "login" => {
                if let Some(date) =
                    json_get_map(server_data, "passwordRevisionDate")
                {
                    let Some(date) = date.as_str() else {
                        return Ok(false);
                    };
                    carried.push((
                        "passwordRevisionDate",
                        Value::Text(date.to_string()),
                    ));
                }
                for key in ["autofillOnPageLoad", "httpAuthenticationEnabled"]
                {
                    if let Some(value) = json_get_map(server_data, key) {
                        let Some(value) = value.as_bool() else {
                            return Ok(false);
                        };
                        carried.push((key, Value::Bool(value)));
                    }
                }
                if let Some(credentials) =
                    json_get_map(server_data, "fido2Credentials")
                {
                    let Some(credentials) = credentials.as_array() else {
                        return Ok(false);
                    };
                    let mut values = vec![];
                    for credential in credentials {
                        let Some(credential) = credential.as_object() else {
                            return Ok(false);
                        };
                        let Some(value) =
                            fido2_credential(credential, decrypt)?
                        else {
                            return Ok(false);
                        };
                        values.push(value);
                    }
                    if !values.is_empty() {
                        carried
                            .push(("fido2Credentials", Value::Array(values)));
                    }
                }
            }
            "identity" => {
                if let Some(company) = json_get_map(server_data, "company") {
                    let Some(company) = company.as_str() else {
                        return Ok(false);
                    };
                    carried.push(("company", Value::Text(decrypt(company)?)));
                }
            }
            "secureNote" => {
                if let Some(ty) = json_get_map(server_data, "type") {
                    let Some(ty) = ty.as_u64() else {
                        return Ok(false);
                    };
                    carried
                        .push(("secureNoteType", Value::Integer(ty.into())));
                }
            }
            _ => {}
        }

        let content = self.content_mut()?;
        let Some(Value::Map(type_data)) = get_mut(content, "typeData") else {
            return Err(invalid("the type data isn't a map"));
        };
        for (key, value) in carried {
            set(type_data, key, value);
        }
        Ok(true)
    }

    // Sets the values of an entry whose values are plaintext, leaving what
    // it doesn't model as it was. `now` is when the password changed, if
    // the change is to note it.
    pub fn update(
        &mut self,
        entry: &crate::db::Entry,
        now: Option<&str>,
    ) -> Result<()> {
        let content = self.content_mut()?;
        set(content, "name", Value::Text(entry.name.clone()));
        set(content, "notes", opt_text(entry.notes.as_deref()));

        let tag = type_tag(&entry.data);
        let same_type = get(content, "typeData")
            .and_then(Value::as_map)
            .is_some_and(|type_data| {
                text(type_data, "type").ok().flatten().as_deref() == Some(tag)
            });
        if !same_type {
            set(
                content,
                "typeData",
                Value::Map(vec![(
                    Value::Text("type".to_string()),
                    Value::Text(tag.to_string()),
                )]),
            );
        }
        let Some(Value::Map(type_data)) = get_mut(content, "typeData") else {
            unreachable!("the type data was just set");
        };
        match &entry.data {
            crate::db::EntryData::Login {
                username,
                password,
                totp,
                uris,
            } => {
                let changed =
                    text(type_data, "password").ok().flatten() != *password;
                set(type_data, "username", opt_text(username.as_deref()));
                set(type_data, "password", opt_text(password.as_deref()));
                set(type_data, "totp", opt_text(totp.as_deref()));
                if let (true, Some(now)) = (changed, now) {
                    set(
                        type_data,
                        "passwordRevisionDate",
                        Value::Text(now.to_string()),
                    );
                }
                let mut old_uris = take_maps(type_data, "uris");
                let mut new_uris: Vec<_> = uris
                    .iter()
                    .map(|uri| {
                        // a URI that was there keeps what rbw doesn't model
                        let mut map = take_matching(&mut old_uris, |old| {
                            text(old, "uri").ok().flatten().as_deref()
                                == Some(uri.uri.as_str())
                        });
                        set(&mut map, "uri", Value::Text(uri.uri.clone()));
                        set(
                            &mut map,
                            "match",
                            serialized(uri.match_type.as_ref()),
                        );
                        Value::Map(map)
                    })
                    .collect();
                // one without an address, which rbw doesn't show and so
                // can't have removed, stays
                for old in &mut old_uris {
                    if old.as_ref().is_some_and(|old| {
                        matches!(get(old, "uri"), None | Some(Value::Null))
                    }) {
                        new_uris.extend(old.take().map(Value::Map));
                    }
                }
                wipe_maps(old_uris);
                if new_uris.is_empty() {
                    remove(type_data, "uris");
                } else {
                    set(type_data, "uris", Value::Array(new_uris));
                }
            }
            crate::db::EntryData::Card { .. } => {
                for (key, value) in card_values(&entry.data) {
                    set(type_data, key, opt_text(value));
                }
            }
            crate::db::EntryData::Identity { .. } => {
                for (key, value) in identity_values(&entry.data) {
                    set(type_data, key, opt_text(value));
                }
            }
            crate::db::EntryData::SecureNote => {
                if get(type_data, "secureNoteType").is_none() {
                    set(
                        type_data,
                        "secureNoteType",
                        Value::Integer(0.into()),
                    );
                }
            }
            crate::db::EntryData::SshKey { .. } => {
                // text, never null, in an SSH key
                for (key, value) in ssh_key_values(&entry.data) {
                    set(
                        type_data,
                        key,
                        Value::Text(value.unwrap_or_default().to_string()),
                    );
                }
            }
        }

        // a field or a password of the history that was there keeps what
        // rbw doesn't model
        let mut old_fields = take_maps(content, "fields");
        let fields: Vec<_> = entry
            .fields
            .iter()
            .map(|field| {
                let mut map = take_matching(&mut old_fields, |old| {
                    text(old, "name").ok().flatten() == field.name
                });
                set(&mut map, "name", opt_text(field.name.as_deref()));
                set(&mut map, "value", opt_text(field.value.as_deref()));
                set(
                    &mut map,
                    "type",
                    serialized(Some(
                        &field.ty.unwrap_or(crate::api::FieldType::Text),
                    )),
                );
                set(
                    &mut map,
                    "linkedId",
                    serialized(field.linked_id.as_ref()),
                );
                Value::Map(map)
            })
            .collect();
        wipe_maps(old_fields);
        if fields.is_empty() {
            remove(content, "fields");
        } else {
            set(content, "fields", Value::Array(fields));
        }
        let mut old_history = take_maps(content, "passwordHistory");
        let history: Vec<_> = entry
            .history
            .iter()
            .map(|entry| {
                let mut map = take_matching(&mut old_history, |old| {
                    text(old, "password").ok().flatten().as_deref()
                        == Some(entry.password.as_str())
                        && text(old, "lastUsedDate").ok().flatten().as_deref()
                            == Some(entry.last_used_date.as_str())
                });
                set(
                    &mut map,
                    "password",
                    Value::Text(entry.password.clone()),
                );
                set(
                    &mut map,
                    "lastUsedDate",
                    Value::Text(entry.last_used_date.clone()),
                );
                Value::Map(map)
            })
            .collect();
        wipe_maps(old_history);
        if history.is_empty() {
            remove(content, "passwordHistory");
        } else {
            set(content, "passwordHistory", Value::Array(history));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
