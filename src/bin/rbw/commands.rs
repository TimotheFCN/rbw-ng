use std::{
    borrow::Cow,
    fmt::Write as _,
    io::{IsTerminal as _, Write as _},
};

use anyhow::Context as _;

use crate::text::{
    in_error, list_field, printable, printable_value, stderr_is_terminal,
    stdout_is_terminal,
};

const MISSING_CONFIG_HELP: &str =
    "Before using rbw, you must configure the email address you would like to \
    use to log in to the server by running:\n\n    \
        rbw config set email <email>\n\n\
    Additionally, if you are using a self-hosted installation, you should \
    run:\n\n    \
        rbw config set base_url <url>\n\n\
    and, if your server has a non-default identity url:\n\n    \
        rbw config set identity_url <url>\n";

#[derive(Debug, Clone)]
pub enum Needle {
    Name(String),
    Uri(url::Url),
    Uuid(uuid::Uuid, String),
}

impl std::fmt::Display for Needle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let value = match &self {
            Self::Name(name) => name.clone(),
            Self::Uri(uri) => uri.to_string(),
            Self::Uuid(_, s) => s.clone(),
        };
        write!(f, "{value}")
    }
}

#[allow(clippy::unnecessary_wraps)]
pub fn parse_needle(arg: &str) -> Result<Needle, std::convert::Infallible> {
    if let Ok(uuid) = uuid::Uuid::parse_str(arg) {
        return Ok(Needle::Uuid(uuid, arg.to_string()));
    }
    if let Ok(url) = url::Url::parse(arg) {
        if url.is_special() {
            return Ok(Needle::Uri(url));
        }
    }

    Ok(Needle::Name(arg.to_string()))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Field {
    Notes,
    Username,
    Password,
    Totp,
    Uris,
    IdentityName,
    City,
    State,
    PostalCode,
    Country,
    Phone,
    Ssn,
    License,
    Passport,
    CardNumber,
    Expiration,
    ExpMonth,
    ExpYear,
    Cvv,
    Cardholder,
    Brand,
    Name,
    Email,
    Address,
    Address1,
    Address2,
    Address3,
    Fingerprint,
    PublicKey,
    PrivateKey,
    Title,
    FirstName,
    MiddleName,
    LastName,
}

impl std::str::FromStr for Field {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(match s.to_lowercase().as_str() {
            "notes" | "note" => Self::Notes,
            "username" | "user" => Self::Username,
            "password" => Self::Password,
            "totp" | "code" => Self::Totp,
            "uris" | "urls" | "sites" => Self::Uris,
            "identityname" => Self::IdentityName,
            "city" => Self::City,
            "state" => Self::State,
            "postcode" | "zipcode" | "zip" => Self::PostalCode,
            "country" => Self::Country,
            "phone" => Self::Phone,
            "ssn" => Self::Ssn,
            "license" => Self::License,
            "passport" => Self::Passport,
            "number" | "card" => Self::CardNumber,
            "exp" => Self::Expiration,
            "exp_month" | "month" => Self::ExpMonth,
            "exp_year" | "year" => Self::ExpYear,
            // the word "code" got preceeded by Totp
            "cvv" => Self::Cvv,
            "cardholder" | "cardholder_name" => Self::Cardholder,
            "brand" | "type" => Self::Brand,
            "name" => Self::Name,
            "email" => Self::Email,
            "address1" => Self::Address1,
            "address2" => Self::Address2,
            "address3" => Self::Address3,
            "address" => Self::Address,
            "fingerprint" => Self::Fingerprint,
            "public_key" => Self::PublicKey,
            "private_key" => Self::PrivateKey,
            "title" => Self::Title,
            "first_name" => Self::FirstName,
            "middle_name" => Self::MiddleName,
            "last_name" => Self::LastName,
            _ => anyhow::bail!("unknown field {s}"),
        })
    }
}

impl Field {
    fn as_str(&self) -> &str {
        match self {
            Self::Notes => "notes",
            Self::Username => "username",
            Self::Password => "password",
            Self::Totp => "totp",
            Self::Uris => "uris",
            Self::IdentityName => "identityname",
            Self::City => "city",
            Self::State => "state",
            Self::PostalCode => "postcode",
            Self::Country => "country",
            Self::Phone => "phone",
            Self::Ssn => "ssn",
            Self::License => "license",
            Self::Passport => "passport",
            Self::CardNumber => "number",
            Self::Expiration => "exp",
            Self::ExpMonth => "exp_month",
            Self::ExpYear => "exp_year",
            Self::Cvv => "cvv",
            Self::Cardholder => "cardholder",
            Self::Brand => "brand",
            Self::Name => "name",
            Self::Email => "email",
            Self::Address1 => "address1",
            Self::Address2 => "address2",
            Self::Address3 => "address3",
            Self::Address => "address",
            Self::Fingerprint => "fingerprint",
            Self::PublicKey => "public_key",
            Self::PrivateKey => "private_key",
            Self::Title => "title",
            Self::FirstName => "first_name",
            Self::MiddleName => "middle_name",
            Self::LastName => "last_name",
        }
    }
}

impl std::fmt::Display for Field {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, serde::Serialize)]
struct DecryptedListCipher {
    id: String,
    name: Option<String>,
    user: Option<String>,
    folder: Option<String>,
    org: Option<String>,
    collections: Option<Vec<String>>,
    uris: Option<Vec<String>>,
    #[serde(rename = "type")]
    entry_type: Option<String>,
}

#[derive(Debug, Clone, serde::Serialize)]
#[cfg_attr(test, derive(Eq, PartialEq))]
struct DecryptedSearchCipher {
    id: String,
    #[serde(rename = "type")]
    entry_type: String,
    folder: Option<String>,
    name: String,
    user: Option<String>,
    uris: Vec<(String, Option<rbw::api::UriMatchType>)>,
    fields: Vec<String>,
    notes: Option<String>,
    // the entry has a folder, a username or an address that rbw can't
    // read, with the code of the failure: a lookup that asks for one can't
    // tell whether the entry matches
    #[serde(skip)]
    folder_unknown: Option<rbw::protocol::ErrorCode>,
    #[serde(skip)]
    user_unknown: Option<rbw::protocol::ErrorCode>,
    #[serde(skip)]
    uris_unknown: Option<rbw::protocol::ErrorCode>,
}

impl DecryptedSearchCipher {
    fn display_name(&self) -> String {
        self.user.as_ref().map_or_else(
            || self.name.clone(),
            |user| format!("{user}@{}", self.name),
        )
    }

    fn matches(
        &self,
        needle: &Needle,
        username: Option<&str>,
        folder: Option<&str>,
        ignore_case: bool,
        strict_username: bool,
        strict_folder: bool,
        exact: bool,
    ) -> bool {
        let match_str = match (ignore_case, exact) {
            (true, true) => |field: &str, search_term: &str| {
                field.to_lowercase() == search_term.to_lowercase()
            },
            (true, false) => |field: &str, search_term: &str| {
                field.to_lowercase().contains(&search_term.to_lowercase())
            },
            (false, true) => {
                |field: &str, search_term: &str| field == search_term
            }
            (false, false) => {
                |field: &str, search_term: &str| field.contains(search_term)
            }
        };

        // a folder or username rbw can't read matches none that is asked
        // for, and isn't taken for none either
        if self.folder_unknown.is_some()
            && (folder.is_some() || strict_folder)
        {
            return false;
        }
        if self.user_unknown.is_some()
            && (username.is_some() || strict_username)
        {
            return false;
        }

        match (self.folder.as_deref(), folder) {
            (Some(folder), Some(given_folder)) => {
                if !match_str(folder, given_folder) {
                    return false;
                }
            }
            (Some(_), None) => {
                if strict_folder {
                    return false;
                }
            }
            (None, Some(_)) => {
                return false;
            }
            (None, None) => {}
        }

        match (&self.user, username) {
            (Some(username), Some(given_username)) => {
                if !match_str(username, given_username) {
                    return false;
                }
            }
            (Some(_), None) => {
                if strict_username {
                    return false;
                }
            }
            (None, Some(_)) => {
                return false;
            }
            (None, None) => {}
        }

        match needle {
            Needle::Uuid(uuid, s) => {
                if uuid::Uuid::parse_str(&self.id) != Ok(*uuid)
                    && !match_str(&self.name, s)
                {
                    return false;
                }
            }
            Needle::Name(name) => {
                if !match_str(&self.name, name) {
                    return false;
                }
            }
            Needle::Uri(given_uri) => {
                if self.uris.iter().all(|(uri, match_type)| {
                    !rbw::uri_match::matches(uri, *match_type, given_uri)
                }) {
                    return false;
                }
            }
        }

        true
    }

    // Whether the entry might match at a tier, for all rbw can tell, though
    // it doesn't match: it would with the folder, the username or the
    // address that rbw can't read left out. Gives the code of the failure.
    fn might_match(
        &self,
        needle: &Needle,
        username: Option<&str>,
        folder: Option<&str>,
        ignore_case: bool,
        exact: bool,
    ) -> Option<rbw::protocol::ErrorCode> {
        let folder_code = folder.and_then(|_| self.folder_unknown.clone());
        let user_code = username.and_then(|_| self.user_unknown.clone());
        let uri_code = matches!(needle, Needle::Uri(_))
            .then(|| self.uris_unknown.clone())
            .flatten();
        let code = folder_code
            .clone()
            .or_else(|| user_code.clone())
            .or_else(|| uri_code.clone())?;
        // an address it can't read might be the one, which the entry's own
        // name stands in for
        let needle = if uri_code.is_some() {
            Needle::Name(self.name.clone())
        } else {
            needle.clone()
        };
        self.matches(
            &needle,
            username.filter(|_| user_code.is_none()),
            folder.filter(|_| folder_code.is_none()),
            ignore_case,
            false,
            false,
            exact,
        )
        .then_some(code)
    }

    fn search_match(&self, term: &str, folder: Option<&str>) -> bool {
        if let Some(folder) = folder {
            if self.folder.as_deref() != Some(folder) {
                return false;
            }
        }

        let mut fields = vec![self.name.clone()];
        if let Some(notes) = &self.notes {
            fields.push(notes.clone());
        }
        if let Some(user) = &self.user {
            fields.push(user.clone());
        }
        fields.extend(self.uris.iter().map(|(uri, _)| uri).cloned());
        fields.extend(self.fields.iter().cloned());

        for field in fields {
            if field.to_lowercase().contains(&term.to_lowercase()) {
                return true;
            }
        }

        false
    }
}

impl From<DecryptedSearchCipher> for DecryptedListCipher {
    fn from(value: DecryptedSearchCipher) -> Self {
        Self {
            id: value.id,
            entry_type: Some(value.entry_type),
            name: Some(value.name),
            user: value.user,
            folder: value.folder,
            org: None,
            collections: None,
            uris: Some(value.uris.into_iter().map(|(s, _)| s).collect()),
        }
    }
}

#[derive(Debug, Clone, serde::Serialize)]
#[cfg_attr(test, derive(Eq, PartialEq))]
struct DecryptedCipher {
    id: String,
    folder: Option<String>,
    name: String,
    data: DecryptedData,
    fields: Vec<DecryptedField>,
    notes: Option<String>,
    history: Vec<DecryptedHistoryEntry>,
    // the values that failed to decrypt, which are None or left out above
    #[serde(skip)]
    failed: Vec<Undecrypted>,
}

// The values that make up an identity's name, as `rbw get` shows it.
const IDENTITY_NAME: [Field; 4] = [
    Field::Title,
    Field::FirstName,
    Field::MiddleName,
    Field::LastName,
];

// A value of an entry that the agent didn't decrypt, other than a closed
// one (see is_closed). A command that outputs it fails with this error,
// rather than printing nothing or an empty value as if the entry didn't
// have it; one that doesn't output it goes on.
#[derive(Debug, Clone)]
#[cfg_attr(test, derive(Eq, PartialEq))]
struct Undecrypted {
    value: EntryValue,
    code: rbw::protocol::ErrorCode,
    error: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum EntryValue {
    Field(Field),
    // the name of the custom field at this place in DecryptedCipher.fields
    CustomName(usize),
    // the value of that custom field, and its name if that decrypted
    Custom(usize, Option<String>),
    History,
    Folder,
}

impl Undecrypted {
    fn message(&self, desc: Option<&str>) -> String {
        let of = desc.map_or_else(String::new, |desc| {
            format!(" of '{}'", in_error(desc))
        });
        format!(
            "the {}{of} couldn't be decrypted: {}",
            self.value, self.error
        )
    }
}

impl std::fmt::Display for EntryValue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Field(field) => write!(f, "{field}"),
            Self::CustomName(i) => {
                write!(f, "name of custom field {}", i + 1)
            }
            Self::Custom(_, Some(name)) => {
                write!(f, "custom field '{}'", in_error(name))
            }
            Self::Custom(i, None) => write!(f, "custom field {}", i + 1),
            Self::History => write!(f, "password history"),
            Self::Folder => write!(f, "folder name"),
        }
    }
}

// Collects the values of an entry that fail to decrypt, for
// DecryptedCipher.failed.
#[derive(Default)]
struct Failures(std::cell::RefCell<Vec<Undecrypted>>);

impl Failures {
    // The value, or None after keeping why it failed. A closed value is
    // left out without a failure.
    fn record<T>(
        &self,
        value: EntryValue,
        result: anyhow::Result<T>,
    ) -> Option<T> {
        result
            .inspect_err(|e| {
                if !is_closed(e) {
                    self.0.borrow_mut().push(Undecrypted {
                        value,
                        code: rbw::error::code(e),
                        error: e.root_cause().to_string(),
                    });
                }
            })
            .ok()
    }

    // decrypt_field, keeping the failure.
    fn field(
        &self,
        name: Field,
        field: Option<&str>,
        entry_key: Option<&str>,
        org_id: Option<&str>,
        decryptor: &dyn EntryDecryptor,
    ) -> Option<String> {
        field.and_then(|field| {
            self.record(
                EntryValue::Field(name),
                decryptor.decrypt(field, entry_key, org_id),
            )
        })
    }
}

impl DecryptedCipher {
    // What a command does with the values that didn't decrypt, once it
    // knows which it needs: it fails with the first one that `wanted` picks,
    // under that failure's error code, and only warns about the others.
    fn require(
        &self,
        desc: &str,
        wanted: impl Fn(&EntryValue) -> bool,
    ) -> anyhow::Result<()> {
        for failed in self.failed.iter().filter(|f| !wanted(&f.value)) {
            log::warn!("{}", failed.message(Some(desc)));
        }
        self.check(Some(desc), wanted)
    }

    // The failure of require, without the warnings. Without desc, the
    // error doesn't name the entry.
    fn check(
        &self,
        desc: Option<&str>,
        wanted: impl Fn(&EntryValue) -> bool,
    ) -> anyhow::Result<()> {
        self.failed
            .iter()
            .find(|failed| wanted(&failed.value))
            .map_or(Ok(()), |failed| {
                Err(rbw::error::coded(
                    failed.code.clone(),
                    failed.message(desc),
                ))
            })
    }

    // Every value: what `rbw get --raw` prints.
    fn require_all(&self, desc: &str) -> anyhow::Result<()> {
        self.require(desc, |_| true)
    }

    // The values display_long prints, for `rbw get --full`: not the folder
    // name, the password history or an SSH key's private key.
    fn require_full(&self, desc: &str) -> anyhow::Result<()> {
        self.require(desc, |value| {
            !matches!(
                value,
                EntryValue::Folder
                    | EntryValue::History
                    | EntryValue::Field(Field::PrivateKey)
            )
        })
    }

    // The values display_short prints.
    fn require_short(&self, desc: &str) -> anyhow::Result<()> {
        let fields = self.short_fields();
        self.require(desc, |value| {
            matches!(value, EntryValue::Field(field) if fields.contains(field))
        })
    }

    fn short_fields(&self) -> Vec<Field> {
        match &self.data {
            DecryptedData::Login { .. } => vec![Field::Password],
            DecryptedData::Card { .. } => vec![Field::CardNumber],
            DecryptedData::Identity { .. } => IDENTITY_NAME.to_vec(),
            DecryptedData::SecureNote => vec![Field::Notes],
            DecryptedData::SshKey { .. } => vec![Field::PublicKey],
        }
    }

    // The values display_field prints for `field`.
    fn require_field(&self, desc: &str, field: &str) -> anyhow::Result<()> {
        let field = field.to_lowercase();
        if let Some(fields) = self.builtin_fields(&field) {
            return self.require(desc, |value| {
                matches!(value, EntryValue::Field(f) if fields.contains(f))
            });
        }
        // display_field prints the first custom field whose name holds
        // `field`; one whose name didn't decrypt before it may be that one
        let found = self.find_custom_field(&field);
        let before = found.unwrap_or(self.fields.len());
        // and the value that a linked one shows
        let linked = found
            .and_then(|i| self.fields[i].links_to())
            .map_or_else(Vec::new, linked_fields);
        self.require(desc, |value| match value {
            EntryValue::CustomName(i) => *i < before,
            EntryValue::Custom(i, _) => Some(*i) == found,
            EntryValue::Field(f) => linked.contains(f),
            _ => false,
        })
    }

    // The names `rbw get --list-fields` prints: those of the custom fields.
    fn require_names(&self, desc: &str) -> anyhow::Result<()> {
        self.require(desc, |value| matches!(value, EntryValue::CustomName(_)))
    }

    // The built-in values that display_field prints for a lower-case
    // field name, or None when it looks for a custom field. Keep it in step
    // with display_field.
    fn builtin_fields(&self, field: &str) -> Option<Vec<Field>> {
        let field: Field = field.parse().ok()?;
        Some(match (&self.data, field) {
            (_, Field::Notes) => vec![Field::Notes],
            (
                DecryptedData::Login { .. },
                Field::Password | Field::Username | Field::Totp | Field::Uris,
            )
            | (
                DecryptedData::Card { .. },
                Field::CardNumber
                | Field::ExpMonth
                | Field::ExpYear
                | Field::Cvv
                | Field::Brand,
            )
            | (
                DecryptedData::Identity { .. },
                Field::Email
                | Field::City
                | Field::State
                | Field::PostalCode
                | Field::Country
                | Field::Phone
                | Field::Ssn
                | Field::License
                | Field::Passport
                | Field::Username,
            )
            | (
                DecryptedData::SshKey { .. },
                Field::Fingerprint | Field::PublicKey | Field::PrivateKey,
            ) => vec![field],
            (DecryptedData::Card { .. }, Field::Expiration) => {
                vec![Field::ExpMonth, Field::ExpYear]
            }
            (DecryptedData::Card { .. }, Field::Name | Field::Cardholder) => {
                vec![Field::Cardholder]
            }
            (DecryptedData::Identity { .. }, Field::Name) => {
                IDENTITY_NAME.to_vec()
            }
            (DecryptedData::Identity { .. }, Field::Address) => {
                vec![Field::Address1, Field::Address2, Field::Address3]
            }
            _ => return None,
        })
    }

    // Shows the value that `rbw get NAME` prints. Returns whether the entry
    // has it.
    fn display_short(&self, desc: &str, out: &mut Output) -> bool {
        // what it is, its value, and whether that is one line
        let (what, value, one_line) = match &self.data {
            DecryptedData::Login { password, .. } => {
                ("password", password.as_deref().map(Cow::from), false)
            }
            DecryptedData::Card { number, .. } => {
                ("card number", number.as_deref().map(Cow::from), true)
            }
            DecryptedData::Identity {
                title,
                first_name,
                middle_name,
                last_name,
                ..
            } => {
                let names: Vec<_> =
                    [title, first_name, middle_name, last_name]
                        .into_iter()
                        .flatten()
                        .map(String::as_str)
                        .collect();
                let name =
                    (!names.is_empty()).then(|| Cow::from(names.join(" ")));
                ("name", name, true)
            }
            DecryptedData::SecureNote => {
                ("notes", self.notes.as_deref().map(Cow::from), false)
            }
            DecryptedData::SshKey { public_key, .. } => {
                ("public key", public_key.as_deref().map(Cow::from), true)
            }
        };
        let Some(value) = value else {
            out.missing(desc, what);
            return false;
        };
        if one_line {
            out.line(&value);
        } else {
            out.value(&value);
        }
        true
    }

    // Shows the value of `rbw get --field`. Fails when it is a TOTP secret
    // that makes no code, as `rbw code` does.
    fn display_field(
        &self,
        desc: &str,
        field: &str,
        out: &mut Output,
    ) -> anyhow::Result<()> {
        let asked = field;
        let field = field.to_lowercase();
        let field = field.as_str();
        match &self.data {
            DecryptedData::Login {
                username,
                totp,
                uris,
                ..
            } => match field.parse() {
                Ok(Field::Notes) => {
                    if let Some(notes) = &self.notes {
                        out.value(notes);
                    }
                }
                Ok(Field::Username) => {
                    if let Some(username) = &username {
                        out.line(username);
                    }
                }
                Ok(Field::Totp) => {
                    if let Some(totp) = totp {
                        out.line(&rbw::totp::generate_totp(totp)?);
                    }
                }
                Ok(Field::Uris) => {
                    if let Some(uris) = uris {
                        for uri in uris {
                            out.list_line(&uri.uri);
                        }
                    }
                }
                Ok(Field::Password) => {
                    self.display_short(desc, out);
                }
                _ => self.display_custom_field(desc, field, out),
            },
            DecryptedData::Card {
                cardholder_name,
                brand,
                exp_month,
                exp_year,
                code,
                ..
            } => match field.parse() {
                Ok(Field::CardNumber) => {
                    self.display_short(desc, out);
                }
                Ok(Field::Expiration) => {
                    if let (Some(month), Some(year)) = (exp_month, exp_year) {
                        out.line(&format!("{month}/{year}"));
                    }
                }
                Ok(Field::ExpMonth) => {
                    if let Some(exp_month) = exp_month {
                        out.line(exp_month);
                    }
                }
                Ok(Field::ExpYear) => {
                    if let Some(exp_year) = exp_year {
                        out.line(exp_year);
                    }
                }
                Ok(Field::Cvv) => {
                    if let Some(code) = code {
                        out.line(code);
                    }
                }
                Ok(Field::Name | Field::Cardholder) => {
                    if let Some(cardholder_name) = cardholder_name {
                        out.line(cardholder_name);
                    }
                }
                Ok(Field::Brand) => {
                    if let Some(brand) = brand {
                        out.line(brand);
                    }
                }
                Ok(Field::Notes) => {
                    if let Some(notes) = &self.notes {
                        out.value(notes);
                    }
                }
                _ => self.display_custom_field(desc, field, out),
            },
            DecryptedData::Identity {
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
                ..
            } => match field.parse() {
                Ok(Field::Name) => {
                    self.display_short(desc, out);
                }
                Ok(Field::Email) => {
                    if let Some(email) = email {
                        out.line(email);
                    }
                }
                Ok(Field::Address) => {
                    for line in
                        [address1, address2, address3].into_iter().flatten()
                    {
                        out.list_line(line);
                    }
                }
                Ok(Field::City) => {
                    if let Some(city) = city {
                        out.line(city);
                    }
                }
                Ok(Field::State) => {
                    if let Some(state) = state {
                        out.line(state);
                    }
                }
                Ok(Field::PostalCode) => {
                    if let Some(postal_code) = postal_code {
                        out.line(postal_code);
                    }
                }
                Ok(Field::Country) => {
                    if let Some(country) = country {
                        out.line(country);
                    }
                }
                Ok(Field::Phone) => {
                    if let Some(phone) = phone {
                        out.line(phone);
                    }
                }
                Ok(Field::Ssn) => {
                    if let Some(ssn) = ssn {
                        out.line(ssn);
                    }
                }
                Ok(Field::License) => {
                    if let Some(license_number) = license_number {
                        out.line(license_number);
                    }
                }
                Ok(Field::Passport) => {
                    if let Some(passport_number) = passport_number {
                        out.line(passport_number);
                    }
                }
                Ok(Field::Username) => {
                    if let Some(username) = username {
                        out.line(username);
                    }
                }
                Ok(Field::Notes) => {
                    if let Some(notes) = &self.notes {
                        out.value(notes);
                    }
                }
                _ => self.display_custom_field(desc, field, out),
            },
            DecryptedData::SecureNote => match field.parse() {
                Ok(Field::Notes) => {
                    self.display_short(desc, out);
                }
                _ => self.display_custom_field(desc, field, out),
            },
            DecryptedData::SshKey {
                fingerprint,
                private_key,
                ..
            } => match field.parse() {
                Ok(Field::Fingerprint) => {
                    if let Some(fingerprint) = fingerprint {
                        out.line(fingerprint);
                    }
                }
                Ok(Field::PublicKey) => {
                    self.display_short(desc, out);
                }
                Ok(Field::PrivateKey) => {
                    if let Some(private_key) = private_key {
                        out.value(private_key);
                    }
                }
                Ok(Field::Notes) => {
                    if let Some(notes) = &self.notes {
                        out.value(notes);
                    }
                }
                _ => self.display_custom_field(desc, field, out),
            },
        }
        if out.silent {
            out.missing(desc, asked);
        }
        Ok(())
    }

    // The first custom field whose name holds `field`, which is in lower
    // case. A linked field shows the value of the entry it links to.
    fn display_custom_field(
        &self,
        desc: &str,
        field: &str,
        out: &mut Output,
    ) {
        let Some(found) = self.find_custom_field(field) else {
            return;
        };
        let found = &self.fields[found];
        let Some(linked) = found.links_to() else {
            out.line(found.value.as_deref().unwrap_or(""));
            return;
        };
        if linked == rbw::api::LinkedIdType::IdentityCompany {
            crate::text::warn(format_args!(
                "'{}' of '{}' is linked to the company, which rbw doesn't \
                 read",
                in_error(found.name.as_deref().unwrap_or(field)),
                in_error(desc)
            ));
        }
        let value = self.linked_value(linked).unwrap_or_default();
        // the only one that may span lines
        if linked == rbw::api::LinkedIdType::LoginPassword {
            out.value(&value);
        } else {
            out.line(&value);
        }
    }

    fn find_custom_field(&self, field: &str) -> Option<usize> {
        self.fields.iter().position(|f| {
            f.name
                .as_ref()
                .is_some_and(|name| name.to_lowercase().contains(field))
        })
    }

    // The value of the entry that a linked field shows, None if the entry
    // has none, as after a change of its type.
    fn linked_value(&self, id: rbw::api::LinkedIdType) -> Option<String> {
        use rbw::api::LinkedIdType as L;

        match &self.data {
            DecryptedData::Login {
                username, password, ..
            } => match id {
                L::LoginUsername => username.clone(),
                L::LoginPassword => password.clone(),
                _ => None,
            },
            DecryptedData::Card {
                cardholder_name,
                number,
                brand,
                exp_month,
                exp_year,
                code,
            } => match id {
                L::CardCardholderName => cardholder_name.clone(),
                L::CardExpMonth => exp_month.clone(),
                L::CardExpYear => exp_year.clone(),
                L::CardCode => code.clone(),
                L::CardBrand => brand.clone(),
                L::CardNumber => number.clone(),
                _ => None,
            },
            DecryptedData::Identity {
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
            } => match id {
                L::IdentityTitle => title.clone(),
                L::IdentityFirstName => first_name.clone(),
                L::IdentityMiddleName => middle_name.clone(),
                L::IdentityLastName => last_name.clone(),
                L::IdentityFullName => {
                    let names: Vec<_> =
                        [title, first_name, middle_name, last_name]
                            .into_iter()
                            .flatten()
                            .map(String::as_str)
                            .collect();
                    (!names.is_empty()).then(|| names.join(" "))
                }
                L::IdentityAddress1 => address1.clone(),
                L::IdentityAddress2 => address2.clone(),
                L::IdentityAddress3 => address3.clone(),
                L::IdentityCity => city.clone(),
                L::IdentityState => state.clone(),
                L::IdentityPostalCode => postal_code.clone(),
                L::IdentityCountry => country.clone(),
                L::IdentityPhone => phone.clone(),
                L::IdentityEmail => email.clone(),
                L::IdentitySsn => ssn.clone(),
                L::IdentityUsername => username.clone(),
                L::IdentityPassportNumber => passport_number.clone(),
                L::IdentityLicenseNumber => license_number.clone(),
                _ => None,
            },
            DecryptedData::SecureNote | DecryptedData::SshKey { .. } => None,
        }
    }

    fn display_long(&self, desc: &str, out: &mut Output) {
        match &self.data {
            DecryptedData::Login {
                username,
                totp,
                uris,
                ..
            } => {
                let mut displayed = self.display_short(desc, out);
                displayed |= out.field("Username", username.as_deref());
                displayed |= out.field("TOTP Secret", totp.as_deref());

                if let Some(uris) = uris {
                    for uri in uris {
                        displayed |= out.field("URI", Some(&uri.uri));
                        let match_type =
                            uri.match_type.map(|ty| format!("{ty}"));
                        displayed |=
                            out.field("Match type", match_type.as_deref());
                    }
                }

                displayed |= self.display_custom_fields(out);

                if let Some(notes) = &self.notes {
                    if displayed {
                        out.print("");
                    }
                    out.value(notes);
                }
            }
            DecryptedData::Card {
                cardholder_name,
                brand,
                exp_month,
                exp_year,
                code,
                ..
            } => {
                let mut displayed = false;

                displayed |= self.display_short(desc, out);
                if let (Some(exp_month), Some(exp_year)) =
                    (exp_month, exp_year)
                {
                    displayed |= out.field(
                        "Expiration",
                        Some(&format!("{exp_month}/{exp_year}")),
                    );
                }
                displayed |= out.field("CVV", code.as_deref());
                displayed |= out.field("Name", cardholder_name.as_deref());
                displayed |= out.field("Brand", brand.as_deref());
                displayed |= self.display_custom_fields(out);

                if let Some(notes) = &self.notes {
                    if displayed {
                        out.print("");
                    }
                    out.value(notes);
                }
            }
            DecryptedData::Identity {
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
                ..
            } => {
                let mut displayed = self.display_short(desc, out);

                displayed |= out.field("Address", address1.as_deref());
                displayed |= out.field("Address", address2.as_deref());
                displayed |= out.field("Address", address3.as_deref());
                displayed |= out.field("City", city.as_deref());
                displayed |= out.field("State", state.as_deref());
                displayed |= out.field("Postcode", postal_code.as_deref());
                displayed |= out.field("Country", country.as_deref());
                displayed |= out.field("Phone", phone.as_deref());
                displayed |= out.field("Email", email.as_deref());
                displayed |= out.field("SSN", ssn.as_deref());
                displayed |= out.field("License", license_number.as_deref());
                displayed |=
                    out.field("Passport", passport_number.as_deref());
                displayed |= out.field("Username", username.as_deref());
                displayed |= self.display_custom_fields(out);

                if let Some(notes) = &self.notes {
                    if displayed {
                        out.print("");
                    }
                    out.value(notes);
                }
            }
            DecryptedData::SecureNote => {
                // the custom fields, then the note as for the other kinds
                let displayed = self.display_custom_fields(out);
                if !displayed || self.notes.is_some() {
                    if displayed {
                        out.print("");
                    }
                    self.display_short(desc, out);
                }
            }
            DecryptedData::SshKey { fingerprint, .. } => {
                let mut displayed = self.display_short(desc, out);
                displayed |= out.field("Fingerprint", fingerprint.as_deref());

                displayed |= self.display_custom_fields(out);

                if let Some(notes) = &self.notes {
                    if displayed {
                        out.print("");
                    }
                    out.value(notes);
                }
            }
        }
    }

    // The custom fields of `rbw get --full`, one "name: value" line each. A
    // linked field has no value of its own, and says which value of the
    // entry it shows; a boolean without a value is false.
    fn display_custom_fields(&self, out: &mut Output) -> bool {
        let mut displayed = false;
        for field in &self.fields {
            let value = match field.ty {
                Some(rbw::api::FieldType::Linked) => {
                    field.linked_id.map_or_else(
                        || "(linked)".to_string(),
                        |id| format!("(linked to {})", linked_name(id)),
                    )
                }
                Some(rbw::api::FieldType::Boolean) => {
                    field.value.clone().unwrap_or_else(|| "false".to_string())
                }
                _ => field.value.clone().unwrap_or_default(),
            };
            displayed |= out.field(
                field.name.as_deref().unwrap_or("(null)"),
                Some(&value),
            );
        }
        displayed
    }

    /// This implementation mirror the `fn display_fied` method on which field to list
    fn display_fields_list(&self, out: &mut Output) {
        match &self.data {
            DecryptedData::Login {
                username,
                password,
                totp,
                uris,
                ..
            } => {
                if username.is_some() {
                    out.print(Field::Username);
                }
                if totp.is_some() {
                    out.print(Field::Totp);
                }
                if uris.is_some() {
                    out.print(Field::Uris);
                }
                if password.is_some() {
                    out.print(Field::Password);
                }
            }
            DecryptedData::Card {
                cardholder_name,
                number,
                brand,
                exp_month,
                exp_year,
                code,
                ..
            } => {
                if number.is_some() {
                    out.print(Field::CardNumber);
                }
                if exp_month.is_some() {
                    out.print(Field::ExpMonth);
                }
                if exp_year.is_some() {
                    out.print(Field::ExpYear);
                }
                if code.is_some() {
                    out.print(Field::Cvv);
                }
                if cardholder_name.is_some() {
                    out.print(Field::Cardholder);
                }
                if brand.is_some() {
                    out.print(Field::Brand);
                }
            }

            DecryptedData::Identity {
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
                title,
                first_name,
                middle_name,
                last_name,
                ..
            } => {
                if [title, first_name, middle_name, last_name]
                    .iter()
                    .any(|f| f.is_some())
                {
                    // the display_field combines all these fields together.
                    out.print("name");
                }
                if email.is_some() {
                    out.print(Field::Email);
                }
                if [address1, address2, address3].iter().any(|f| f.is_some())
                {
                    // the display_field combines all these fields together.
                    out.print("address");
                }
                if city.is_some() {
                    out.print(Field::City);
                }
                if state.is_some() {
                    out.print(Field::State);
                }
                if postal_code.is_some() {
                    out.print(Field::PostalCode);
                }
                if country.is_some() {
                    out.print(Field::Country);
                }
                if phone.is_some() {
                    out.print(Field::Phone);
                }
                if ssn.is_some() {
                    out.print(Field::Ssn);
                }
                if license_number.is_some() {
                    out.print(Field::License);
                }
                if passport_number.is_some() {
                    out.print(Field::Passport);
                }
                if username.is_some() {
                    out.print(Field::Username);
                }
            }

            DecryptedData::SecureNote => (), // handled at the end
            DecryptedData::SshKey {
                fingerprint,
                public_key,
                ..
            } => {
                if fingerprint.is_some() {
                    out.print(Field::Fingerprint);
                }
                if public_key.is_some() {
                    out.print(Field::PublicKey);
                }
            }
        }

        if self.notes.is_some() {
            out.print(Field::Notes);
        }
        for f in &self.fields {
            if let Some(name) = &f.name {
                out.list_line(name);
            }
        }
    }

    fn display_json(
        &self,
        desc: &str,
        org: Option<String>,
        collections: Vec<String>,
        out: &mut Output,
    ) -> anyhow::Result<()> {
        #[derive(serde::Serialize)]
        struct WithOrg<'a> {
            #[serde(flatten)]
            cipher: &'a DecryptedCipher,
            org: Option<String>,
            collections: Vec<String>,
        }

        serde_json::to_string_pretty(&WithOrg {
            cipher: self,
            org,
            collections,
        })
        .map_err(std::io::Error::from)
        .and_then(|json| out.try_print(&json))
        .with_context(|| {
            format!("failed to write entry '{}' to stdout", in_error(desc))
        })
    }
}

// Says that an entry doesn't have a value. `desc` names the entry the person
// asked for, which may have come back from a list in a pipe, so it can hold
// control characters.
fn had_no(desc: &str, what: &str, to_terminal: bool) -> String {
    format!(
        "entry for '{}' had no {}",
        printable(desc, to_terminal),
        printable(what, to_terminal)
    )
}

// Where `rbw get`, `rbw code` and `rbw history` show what they found: stdout,
// or the clipboard with --clipboard. Text printed to a terminal is made
// printable, and one of several values with a line each keeps to its line in
// a pipe too (see text.rs). The clipboard gets every value as it is, all of
// them in one copy, which `finish` makes. `replaced` remembers whether a
// value lost characters when it was printed, for `finish`. Tests print to a
// buffer.
struct Output<'a> {
    out: &'a mut dyn std::io::Write,
    to_terminal: bool,
    // with --clipboard, the lines to copy
    copy: Option<String>,
    // with --clipboard, the entry and the value that `missing` was told of,
    // which is said once the copy is made
    missing: Option<(String, String)>,
    // nothing was shown yet, nor said to be missing
    silent: bool,
    replaced: bool,
}

impl<'a> Output<'a> {
    fn new(
        out: &'a mut dyn std::io::Write,
        to_terminal: bool,
        clipboard: bool,
    ) -> Self {
        Self {
            out,
            to_terminal: to_terminal && !clipboard,
            copy: clipboard.then(String::new),
            missing: None,
            silent: true,
            replaced: false,
        }
    }

    // Prints a line the caller already made printable.
    fn print(&mut self, line: impl std::fmt::Display) {
        // stdout closing early, as a pipe into `head` does, isn't an error
        // worth reporting
        let _ = self.try_print(line);
    }

    fn try_print(
        &mut self,
        line: impl std::fmt::Display,
    ) -> std::io::Result<()> {
        use std::fmt::Write as _;

        self.silent = false;
        if let Some(copy) = &mut self.copy {
            return writeln!(copy, "{line}").map_err(std::io::Error::other);
        }
        writeln!(self.out, "{line}")
    }

    // Says that the entry doesn't have what was asked for. That is no
    // failure, unless it leaves --clipboard with nothing to copy.
    fn missing(&mut self, desc: &str, what: &str) {
        self.silent = false;
        if self.copy.is_some() {
            self.missing = Some((desc.to_string(), what.to_string()));
        } else {
            crate::text::to_stderr(had_no(desc, what, stderr_is_terminal()));
        }
    }

    // A value from the vault as the terminal will show it.
    fn shown<'t>(&mut self, value: &'t str, one_line: bool) -> Cow<'t, str> {
        let shown = if one_line {
            printable(value, self.to_terminal)
        } else {
            printable_value(value, self.to_terminal)
        };
        self.replaced |= matches!(shown, Cow::Owned(_));
        shown
    }

    // The same for one of several values that each have a line.
    fn shown_in_list<'t>(&mut self, value: &'t str) -> Cow<'t, str> {
        if self.copy.is_some() {
            return Cow::Borrowed(value);
        }
        let shown = list_field(value, self.to_terminal);
        self.replaced |= matches!(shown, Cow::Owned(_));
        shown
    }

    // A value that may span lines, such as a password or notes.
    fn value(&mut self, value: &str) {
        let shown = self.shown(value, false);
        self.print(&shown);
    }

    // A field that holds one line, such as a username or a URI.
    fn line(&mut self, value: &str) {
        let shown = self.shown(value, true);
        self.print(&shown);
    }

    // One of several values that each have a line, such as a login's URIs.
    fn list_line(&mut self, value: &str) {
        let shown = self.shown_in_list(value);
        self.print(&shown);
    }

    // One "name: value" line of `rbw get --full`, for a field that holds one
    // line. Returns whether the entry has the field.
    fn field(&mut self, name: &str, value: Option<&str>) -> bool {
        let Some(value) = value else {
            return false;
        };
        let name = printable(name, self.to_terminal);
        let value = self.shown(value, true);
        self.print(format_args!("{name}: {value}"));
        true
    }

    // One line of `rbw history`. An old password keeps to its line, or the
    // rest of it could pass for another one.
    fn history(&mut self, history: &DecryptedHistoryEntry) {
        let date = list_field(&history.last_used_date, self.to_terminal);
        let password = self.shown_in_list(&history.password);
        self.print(format_args!("{date}: {password}"));
    }

    // What --clipboard copies: what would be printed, without the last line
    // break, which a password that is pasted must not end with. Having
    // nothing to copy is an error: whoever pastes next would get what was on
    // the clipboard before.
    fn copied(&self) -> anyhow::Result<&str> {
        self.copy
            .as_deref()
            .and_then(|copy| copy.strip_suffix('\n'))
            .ok_or_else(|| {
                let mut message = "there is nothing to copy".to_string();
                if let Some((desc, what)) = &self.missing {
                    let to_terminal = crate::text::errors_to_terminal();
                    message = format!(
                        "{message}: {}",
                        had_no(desc, what, to_terminal)
                    );
                }
                rbw::error::coded(rbw::protocol::ErrorCode::NotFound, message)
            })
    }

    // After the output: makes the copy of --clipboard, or when a printed
    // value had characters replaced, says on stderr how to get the exact
    // one. `how` names the way.
    fn finish(self, how: &str) -> anyhow::Result<()> {
        if self.copy.is_some() {
            clipboard_store(self.copied()?)?;
            if let Some((desc, what)) = &self.missing {
                crate::text::to_stderr(had_no(
                    desc,
                    what,
                    stderr_is_terminal(),
                ));
            }
        } else if self.replaced {
            crate::text::note_replaced(how, self.to_terminal);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, serde::Serialize)]
#[serde(untagged)]
#[cfg_attr(test, derive(Eq, PartialEq))]
enum DecryptedData {
    Login {
        username: Option<String>,
        password: Option<String>,
        totp: Option<String>,
        uris: Option<Vec<DecryptedUri>>,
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
        public_key: Option<String>,
        fingerprint: Option<String>,
        private_key: Option<String>,
    },
}

#[derive(Debug, Clone, serde::Serialize)]
#[cfg_attr(test, derive(Eq, PartialEq))]
struct DecryptedField {
    name: Option<String>,
    value: Option<String>,
    #[serde(serialize_with = "serialize_field_type", rename = "type")]
    ty: Option<rbw::api::FieldType>,
    // the value of the entry that a linked field shows, as Bitwarden's
    // number for it
    linked_id: Option<rbw::api::LinkedIdType>,
}

impl DecryptedField {
    // What a linked field shows. Other fields show their own value.
    fn links_to(&self) -> Option<rbw::api::LinkedIdType> {
        self.linked_id
            .filter(|_| self.ty == Some(rbw::api::FieldType::Linked))
    }
}

// What a linked field shows, by the name `rbw get --field` gives it where
// there is one.
fn linked_name(id: rbw::api::LinkedIdType) -> &'static str {
    use rbw::api::LinkedIdType as L;
    match id {
        L::LoginUsername | L::IdentityUsername => "username",
        L::LoginPassword => "password",
        L::CardCardholderName => "cardholder",
        L::CardExpMonth => "exp_month",
        L::CardExpYear => "exp_year",
        L::CardCode => "cvv",
        L::CardBrand => "brand",
        L::CardNumber => "number",
        L::IdentityTitle => "title",
        L::IdentityMiddleName => "middle_name",
        L::IdentityAddress1 => "address1",
        L::IdentityAddress2 => "address2",
        L::IdentityAddress3 => "address3",
        L::IdentityCity => "city",
        L::IdentityState => "state",
        L::IdentityPostalCode => "postcode",
        L::IdentityCountry => "country",
        L::IdentityCompany => "company",
        L::IdentityEmail => "email",
        L::IdentityPhone => "phone",
        L::IdentitySsn => "ssn",
        L::IdentityPassportNumber => "passport",
        L::IdentityLicenseNumber => "license",
        L::IdentityFirstName => "first_name",
        L::IdentityLastName => "last_name",
        L::IdentityFullName => "name",
    }
}

// The values that make up what a linked field shows.
fn linked_fields(id: rbw::api::LinkedIdType) -> Vec<Field> {
    use rbw::api::LinkedIdType as L;
    match id {
        L::LoginUsername | L::IdentityUsername => vec![Field::Username],
        L::LoginPassword => vec![Field::Password],
        L::CardCardholderName => vec![Field::Cardholder],
        L::CardExpMonth => vec![Field::ExpMonth],
        L::CardExpYear => vec![Field::ExpYear],
        L::CardCode => vec![Field::Cvv],
        L::CardBrand => vec![Field::Brand],
        L::CardNumber => vec![Field::CardNumber],
        L::IdentityTitle => vec![Field::Title],
        L::IdentityFirstName => vec![Field::FirstName],
        L::IdentityMiddleName => vec![Field::MiddleName],
        L::IdentityLastName => vec![Field::LastName],
        L::IdentityFullName => IDENTITY_NAME.to_vec(),
        L::IdentityAddress1 => vec![Field::Address1],
        L::IdentityAddress2 => vec![Field::Address2],
        L::IdentityAddress3 => vec![Field::Address3],
        L::IdentityCity => vec![Field::City],
        L::IdentityState => vec![Field::State],
        L::IdentityPostalCode => vec![Field::PostalCode],
        L::IdentityCountry => vec![Field::Country],
        L::IdentityPhone => vec![Field::Phone],
        L::IdentityEmail => vec![Field::Email],
        L::IdentitySsn => vec![Field::Ssn],
        L::IdentityPassportNumber => vec![Field::Passport],
        L::IdentityLicenseNumber => vec![Field::License],
        // not among the values rbw reads
        L::IdentityCompany => vec![],
    }
}

#[allow(clippy::trivially_copy_pass_by_ref, clippy::ref_option)]
fn serialize_field_type<S>(
    ty: &Option<rbw::api::FieldType>,
    serializer: S,
) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    match ty {
        Some(ty) => {
            let s = match ty {
                rbw::api::FieldType::Text => "text",
                rbw::api::FieldType::Hidden => "hidden",
                rbw::api::FieldType::Boolean => "boolean",
                rbw::api::FieldType::Linked => "linked",
            };
            serializer.serialize_some(&Some(s))
        }
        None => serializer.serialize_none(),
    }
}

#[derive(Debug, Clone, serde::Serialize)]
#[cfg_attr(test, derive(Eq, PartialEq))]
struct DecryptedHistoryEntry {
    last_used_date: String,
    password: String,
}

#[derive(Debug, Clone, serde::Serialize)]
#[cfg_attr(test, derive(Eq, PartialEq))]
struct DecryptedUri {
    uri: String,
    match_type: Option<rbw::api::UriMatchType>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ListField {
    Id,
    Name,
    User,
    Folder,
    Org,
    Collections,
    Uri,
    EntryType,
}

impl ListField {
    fn all() -> Vec<Self> {
        vec![
            Self::Id,
            Self::Name,
            Self::User,
            Self::Folder,
            Self::Org,
            Self::Collections,
            Self::Uri,
            Self::EntryType,
        ]
    }
}

impl std::convert::TryFrom<&String> for ListField {
    type Error = anyhow::Error;

    fn try_from(s: &String) -> anyhow::Result<Self> {
        Ok(match s.as_str() {
            "name" => Self::Name,
            "id" => Self::Id,
            "user" => Self::User,
            "folder" => Self::Folder,
            "org" => Self::Org,
            "collection" => Self::Collections,
            "type" => Self::EntryType,
            _ => return Err(anyhow::anyhow!("unknown field {s}")),
        })
    }
}

const HELP_PW: &str = r"
# The first line of this file will be the password, and the remainder of the
# file (after any blank lines after the password) will be stored as a note.
# Only these help lines are removed before saving.
";

const HELP_NOTES: &str = r"
# The content of this file will be stored as a note.
# Only these help lines are removed before saving.
";

pub fn config_show() -> anyhow::Result<()> {
    let config = rbw::config::Config::load()?;
    serde_json::to_writer_pretty(std::io::stdout(), &config)
        .context("failed to write config to stdout")?;
    println!();

    Ok(())
}

pub fn config_set(key: &str, value: &str) -> anyhow::Result<()> {
    let mut config = rbw::config::Config::load()
        .unwrap_or_else(|_| rbw::config::Config::new());
    match key {
        "email" => config.email = Some(value.to_string()),
        "sso_id" => config.sso_id = Some(value.to_string()),
        "base_url" => config.base_url = Some(value.to_string()),
        "identity_url" => config.identity_url = Some(value.to_string()),
        "ui_url" => config.ui_url = Some(value.to_string()),
        "notifications_url" => {
            config.notifications_url = Some(value.to_string());
        }
        "client_cert_path" => {
            let file = Some(absolute(value)?);
            // a file that doesn't work would fail every request
            rbw::tls::Tls {
                client_cert_path: file.clone(),
                ..Default::default()
            }
            .client_config()?;
            config.client_cert_path = file;
        }
        "ca_cert_path" => {
            config.ca_cert_path = Some(absolute(value)?);
            // a file that doesn't work would fail every request
            config.tls().without_client_cert().client_config()?;
        }
        "lock_timeout" => {
            let timeout = value
                .parse()
                .context("failed to parse value for lock_timeout")?;
            if timeout == 0 {
                log::error!("lock_timeout must be greater than 0");
            } else {
                config.lock_timeout = timeout;
            }
        }
        "sync_interval" => {
            let interval = value
                .parse()
                .context("failed to parse value for sync_interval")?;
            config.sync_interval = interval;
        }
        "pinentry" => config.pinentry = value.to_string(),
        "pinentry_timeout" => {
            config.pinentry_timeout = value
                .parse()
                .context("failed to parse value for pinentry_timeout")?;
        }
        "device_approval_poll_interval" => {
            config.device_approval_poll_interval = value.parse().context(
                "device_approval_poll_interval must be a positive number of seconds",
            )?;
        }
        "touch_id_unlock" => {
            let enabled = value
                .parse()
                .context("failed to parse value for touch_id_unlock")?;
            #[cfg(not(target_os = "macos"))]
            if enabled {
                return Err(anyhow::anyhow!(
                    "touch_id_unlock is only supported on macOS"
                ));
            }
            config.touch_id_unlock = enabled;
        }
        "ssh_confirm" | "touch_id_ssh" => {
            let enabled = value.parse().with_context(|| {
                format!("failed to parse value for {key}")
            })?;
            if key == "touch_id_ssh" {
                eprintln!(
                    "touch_id_ssh is deprecated, setting ssh_confirm instead"
                );
            }
            config.set_ssh_confirm(enabled);
        }
        "ssh_confirm_ttl" => {
            config.ssh_confirm_ttl = value
                .parse()
                .context("failed to parse value for ssh_confirm_ttl")?;
        }
        "ssh_unlock_with_device" => {
            config.ssh_unlock_with_device = value.parse().context(
                "failed to parse value for ssh_unlock_with_device",
            )?;
        }
        "extra_headers" => return Err(extra_headers_key_error()),
        _ => {
            let Some(name) = key.strip_prefix(EXTRA_HEADERS_PREFIX) else {
                return Err(anyhow::anyhow!("invalid config key: {key}"));
            };
            rbw::config::parse_extra_header(name, value)?;
            // header names are case-insensitive: replace any spelling
            remove_extra_header(&mut config, name);
            config
                .extra_headers
                .insert(name.to_string(), value.to_string());
        }
    }
    config.save()?;
    apply_config(key)
}

// Settings that change only what the agent does: a running agent takes them
// over without locking.
const AGENT_SETTINGS: &[&str] = &[
    "lock_timeout",
    "sync_interval",
    "pinentry",
    "pinentry_timeout",
    "device_approval_poll_interval",
    "touch_id_unlock",
    "ssh_confirm",
    "ssh_confirm_ttl",
    "ssh_unlock_with_device",
    "touch_id_ssh",
];

fn apply_config(key: &str) -> anyhow::Result<()> {
    if AGENT_SETTINGS.contains(&key)
        && crate::actions::reload_config().is_ok()
    {
        return Ok(());
    }
    // drop in-memory keys, since they will be different if the email or url
    // changed. not using lock() because we don't want to require the agent to
    // be running (since this may be the user running `rbw config set
    // base_url` as the first operation), and stop_agent() already handles the
    // agent not running case gracefully.
    stop_agent()
}

pub fn config_unset(key: &str) -> anyhow::Result<()> {
    let mut config = rbw::config::Config::load()
        .unwrap_or_else(|_| rbw::config::Config::new());
    match key {
        "email" => config.email = None,
        "sso_id" => config.sso_id = None,
        "base_url" => config.base_url = None,
        "identity_url" => config.identity_url = None,
        "ui_url" => config.ui_url = None,
        "notifications_url" => config.notifications_url = None,
        "client_cert_path" => config.client_cert_path = None,
        "ca_cert_path" => config.ca_cert_path = None,
        "lock_timeout" => {
            config.lock_timeout = rbw::config::default_lock_timeout();
        }
        "pinentry" => config.pinentry = rbw::config::default_pinentry(),
        "pinentry_timeout" => {
            config.pinentry_timeout = rbw::config::default_pinentry_timeout();
        }
        "device_approval_poll_interval" => {
            config.device_approval_poll_interval =
                rbw::config::default_device_approval_poll_interval();
        }
        "touch_id_unlock" => config.touch_id_unlock = false,
        "ssh_confirm" | "touch_id_ssh" => config.set_ssh_confirm(false),
        "ssh_confirm_ttl" => config.ssh_confirm_ttl = 0,
        "ssh_unlock_with_device" => config.ssh_unlock_with_device = false,
        "extra_headers" => config.extra_headers.clear(),
        _ => {
            let Some(name) = key.strip_prefix(EXTRA_HEADERS_PREFIX) else {
                return Err(anyhow::anyhow!("invalid config key: {key}"));
            };
            remove_extra_header(&mut config, name);
        }
    }
    config.save()?;
    apply_config(key)
}

// The agent runs in another folder than the one that a path is relative to.
fn absolute(path: &str) -> anyhow::Result<std::path::PathBuf> {
    std::path::absolute(path).map_err(|e| {
        rbw::error::coded(
            rbw::protocol::ErrorCode::InvalidInput,
            format!("invalid path: {e}"),
        )
    })
}

// `rbw config set extra_headers.NAME VALUE` sets one header.
const EXTRA_HEADERS_PREFIX: &str = "extra_headers.";

fn extra_headers_key_error() -> anyhow::Error {
    anyhow::anyhow!(
        "set one header at a time with \
         `rbw config set extra_headers.<name> <value>`"
    )
}

fn remove_extra_header(config: &mut rbw::config::Config, name: &str) {
    config
        .extra_headers
        .retain(|existing, _| !existing.eq_ignore_ascii_case(name));
}

fn clipboard_store(val: &str) -> anyhow::Result<()> {
    ensure_agent()?;
    crate::actions::clipboard_store(val)?;

    Ok(())
}

pub fn register() -> anyhow::Result<()> {
    ensure_agent()?;
    crate::actions::register()?;

    Ok(())
}

pub fn login() -> anyhow::Result<()> {
    ensure_agent()?;
    crate::actions::login()?;

    Ok(())
}

pub fn unlock() -> anyhow::Result<()> {
    ensure_agent()?;
    if crate::scripting::unlock_for_program()? {
        return Ok(());
    }
    crate::actions::login()?;
    crate::actions::unlock()?;

    Ok(())
}

pub fn unlocked() -> anyhow::Result<()> {
    // not ensure_agent, because we don't want `rbw unlocked` to start the
    // agent if it's not running
    let _ = check_agent_version();
    crate::actions::unlocked()?;

    Ok(())
}

pub fn sync() -> anyhow::Result<()> {
    ensure_agent()?;
    if crate::scripting::noninteractive()
        && load_db_meta().map_or(true, |db| db.needs_login())
    {
        return Err(rbw::error::coded(
            rbw::protocol::ErrorCode::NotLoggedIn,
            "not logged in",
        ));
    }
    crate::actions::login()?;
    crate::actions::sync()?;

    Ok(())
}

// Which entries `rbw list` and `rbw search` show.
#[derive(Clone, Copy, Debug, Default)]
pub struct ListFilter {
    // only the archived entries, which are otherwise left out
    pub archived: bool,
    // only logins with an authenticator key
    pub has_totp: bool,
}

impl ListFilter {
    fn keeps(self, entry: &rbw::db::Entry) -> bool {
        let archived = if self.archived {
            entry.archived
        } else {
            entry.discoverable()
        };
        archived && (!self.has_totp || entry.has_totp())
    }
}

pub fn list(
    fields: &[String],
    raw: bool,
    filter: ListFilter,
) -> anyhow::Result<()> {
    let fields: Vec<ListField> = if raw {
        ListField::all()
    } else {
        fields
            .iter()
            .map(std::convert::TryFrom::try_from)
            .collect::<anyhow::Result<_>>()?
    };

    unlock()?;

    let db = load_db()?;
    let kept: Vec<rbw::db::Entry> = db
        .entries
        .iter()
        .filter(|entry| filter.keeps(entry))
        .cloned()
        .collect();
    let decrypted = batch_decrypt_readable(&kept, |entry, decryptor| {
        decrypt_list_cipher(entry, &fields, decryptor)
    })?
    .warned();
    let names = crate::orgs::Names::load(
        &db,
        fields.contains(&ListField::Collections),
    )?;
    let mut entries: Vec<DecryptedListCipher> = decrypted
        .into_iter()
        .map(|(entry, mut listed)| {
            add_org_names(&names, entry, &mut listed, &fields);
            listed
        })
        .collect();
    entries.sort_unstable_by(|a, b| a.name.cmp(&b.name));

    print_entry_list(&entries, &fields, raw)?;

    Ok(())
}

#[allow(clippy::fn_params_excessive_bools)]
pub fn get(
    needle: Needle,
    user: Option<&str>,
    folder: Option<&str>,
    org: Option<&str>,
    collection: Option<&str>,
    field: Option<&str>,
    full: bool,
    raw: bool,
    clipboard: bool,
    ignore_case: bool,
    list_fields: bool,
    list_editable_fields: bool,
) -> anyhow::Result<()> {
    unlock()?;

    let db = load_db()?;

    let desc = format!(
        "{}{}",
        user.map_or_else(String::new, |s| format!("{s}@")),
        needle
    );

    let names = crate::orgs::Names::load(&db, raw || collection.is_some())?;
    let scope =
        crate::orgs::Scope::new(&db, &names, org, collection, ignore_case)?;

    let mut stdout = std::io::stdout();
    let mut out = Output::new(&mut stdout, stdout_is_terminal(), clipboard);

    if list_editable_fields {
        let entry =
            find_db_entry(&db, needle, user, folder, &scope, ignore_case)
                .with_context(|| {
                    format!("couldn't find entry for '{}'", in_error(&desc))
                })?;
        for name in editable_field_names(&entry)? {
            out.list_line(&name);
        }
        return out.finish("use --clipboard or --raw");
    }

    let entry = find_db_entry(&db, needle, user, folder, &scope, ignore_case)
        .with_context(|| {
            format!("couldn't find entry for '{}'", in_error(&desc))
        })?;
    // a value that stays open while the entry is closed reads without the
    // master password, as with rbw item get --field
    let open_field = field.is_some_and(|field| {
        !(list_fields || raw || full)
            && entry.master_password_reprompt()
            && reads_open_value(&entry.data, field)
    });
    let decrypted = if open_field {
        decrypt_open_values(&entry)?
    } else {
        decrypt_cipher_batched(&entry)?
    };
    // a value asked for that didn't decrypt fails the command before it
    // prints or copies anything
    if list_fields {
        decrypted.require_names(&desc)?;
    } else if raw {
        decrypted.require_all(&desc)?;
    } else if full {
        decrypted.require_full(&desc)?;
    } else if let Some(field) = field {
        decrypted.require_field(&desc, field)?;
    } else {
        decrypted.require_short(&desc)?;
    }
    if list_fields {
        decrypted.display_fields_list(&mut out);
    } else if raw {
        decrypted.display_json(
            &desc,
            names.org_of(&entry),
            names.collections_of(&entry),
            &mut out,
        )?;
    } else if full {
        decrypted.display_long(&desc, &mut out);
    } else if let Some(field) = field {
        decrypted.display_field(&desc, field, &mut out)?;
    } else {
        decrypted.display_short(&desc, &mut out);
    }
    out.finish("use --clipboard or --raw")
}

// One line of `rbw list` and the like: the fields, separated by tabs. The
// fields come from the vault, where someone else can have written them, so
// none can make a line or a column of its own (see text.rs).
pub fn list_line(values: &[impl AsRef<str>], to_terminal: bool) -> String {
    values
        .iter()
        .map(|value| list_field(value.as_ref(), to_terminal))
        .collect::<Vec<_>>()
        .join("\t")
}

fn print_entry_list(
    entries: &[DecryptedListCipher],
    fields: &[ListField],
    raw: bool,
) -> anyhow::Result<()> {
    if raw {
        serde_json::to_writer_pretty(std::io::stdout(), &entries)
            .context("failed to write entries to stdout".to_string())?;
        println!();
    } else {
        let to_terminal = stdout_is_terminal();
        for entry in entries {
            let values: Vec<String> = fields
                .iter()
                .map(|field| match field {
                    ListField::Id => entry.id.clone(),
                    ListField::Name => entry.name.as_ref().map_or_else(
                        String::new,
                        std::string::ToString::to_string,
                    ),
                    ListField::User => entry.user.as_ref().map_or_else(
                        String::new,
                        std::string::ToString::to_string,
                    ),
                    ListField::Folder => entry.folder.as_ref().map_or_else(
                        String::new,
                        std::string::ToString::to_string,
                    ),
                    ListField::Org => entry.org.clone().unwrap_or_default(),
                    ListField::Collections => entry
                        .collections
                        .as_ref()
                        .map(|collections| collections.join(","))
                        .unwrap_or_default(),
                    ListField::Uri => {
                        // "uri" is not listed in the TryFrom
                        // implementation, so there's no way to try to
                        // print it (and it's not clear what that would
                        // look like, since it's a list and not a single
                        // string)
                        unreachable!()
                    }
                    ListField::EntryType => {
                        entry.entry_type.as_ref().map_or_else(
                            String::new,
                            std::string::ToString::to_string,
                        )
                    }
                })
                .collect();

            // write to stdout but don't panic when pipe get's closed
            // this happens when piping stdout in a shell
            match writeln!(
                &mut std::io::stdout(),
                "{}",
                list_line(&values, to_terminal),
            ) {
                Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => {
                    Ok(())
                }
                res => res,
            }?;
        }
    }

    Ok(())
}

pub fn search(
    term: &str,
    fields: &[String],
    folder: Option<&str>,
    org: Option<&str>,
    collection: Option<&str>,
    raw: bool,
    filter: ListFilter,
) -> anyhow::Result<()> {
    let fields: Vec<ListField> = if raw {
        ListField::all()
    } else {
        fields
            .iter()
            .map(std::convert::TryFrom::try_from)
            .collect::<anyhow::Result<_>>()?
    };

    unlock()?;

    let db = load_db()?;
    let names = crate::orgs::Names::load(
        &db,
        collection.is_some() || fields.contains(&ListField::Collections),
    )?;
    let scope = crate::orgs::Scope::new(&db, &names, org, collection, false)?;
    let in_scope: Vec<rbw::db::Entry> = db
        .entries
        .iter()
        .filter(|entry| scope.contains(entry) && filter.keeps(entry))
        .cloned()
        .collect();

    let mut entries: Vec<DecryptedListCipher> =
        batch_decrypt_readable(&in_scope, |entry, decryptor| {
            decrypt_search_cipher(entry, decryptor)
        })?
        .warned()
        .into_iter()
        .filter(|(_, decrypted)| decrypted.search_match(term, folder))
        .map(|(entry, decrypted)| {
            let mut listed = decrypted.into();
            add_org_names(&names, entry, &mut listed, &fields);
            listed
        })
        .collect();
    entries.sort_unstable_by(|a, b| a.name.cmp(&b.name));

    print_entry_list(&entries, &fields, raw)?;

    Ok(())
}

pub fn code(
    needle: Needle,
    user: Option<&str>,
    folder: Option<&str>,
    org: Option<&str>,
    collection: Option<&str>,
    clipboard: bool,
    ignore_case: bool,
) -> anyhow::Result<()> {
    unlock()?;

    let db = load_db()?;

    let desc = format!(
        "{}{}",
        user.map_or_else(String::new, |s| format!("{s}@")),
        needle
    );

    let scope = scope(&db, org, collection, ignore_case)?;
    let (_, decrypted) =
        find_entry(&db, needle, user, folder, &scope, ignore_case, &desc)?;
    decrypted
        .require(&desc, |value| *value == EntryValue::Field(Field::Totp))?;

    if let DecryptedData::Login { totp, .. } = decrypted.data {
        if let Some(totp) = totp {
            let mut stdout = std::io::stdout();
            let mut out =
                Output::new(&mut stdout, stdout_is_terminal(), clipboard);
            out.line(&rbw::totp::generate_totp(&totp)?);
            out.finish("use --clipboard")
        } else {
            Err(rbw::error::coded(
                rbw::protocol::ErrorCode::NotFound,
                "entry does not contain a totp secret",
            ))
        }
    } else {
        Err(rbw::error::coded(
            rbw::protocol::ErrorCode::NotFound,
            "not a login entry",
        ))
    }
}

// Runs everything left after the server accepted a write: the sync, and
// whatever the caller does with what the write returned, such as printing
// it. It takes that value, so it can't run before the write succeeded. Any
// failure in here means the write landed, so it's reported as local_state:
// retrying it could add a second entry, or save a second generated password.
pub fn after_server_write<T>(
    written: (Option<rbw::actions::RefreshedTokens>, T),
    local: impl FnOnce(T) -> anyhow::Result<()>,
) -> anyhow::Result<()> {
    // the refreshed tokens are already saved by exchange_refresh_token
    let (_tokens, value) = written;
    crate::actions::sync()
        .and_then(|()| local(value))
        .map_err(|err| {
            rbw::error::coded(
                rbw::protocol::ErrorCode::LocalState,
                format!(
                    "saved on the server, but a local step after it failed: \
                     {err:#}; run `rbw sync` and do not retry the write"
                ),
            )
        })
}

pub fn exit_status(err: &anyhow::Error) -> i32 {
    if rbw::error::code(err) == rbw::protocol::ErrorCode::LocalState {
        // not 2: clap uses 2 for a command line that never ran a write
        3
    } else {
        1
    }
}

// Creates the folder that a new entry goes in, and returns its id. When the
// server created the folder but its id couldn't be read back, the entry was
// never sent: running the command again is safe, and finds the folder.
fn create_folder_for_entry(
    access_token: &mut String,
    refresh_token: &mut String,
    folder_name: &str,
    run_again: &str,
) -> anyhow::Result<String> {
    match rbw::actions::create_folder(
        access_token,
        refresh_token,
        &crate::actions::encrypt(folder_name, None, None)?,
    ) {
        Ok((tokens, id)) => {
            update_tokens(tokens, access_token, refresh_token);
            Ok(id)
        }
        Err(rbw::error::Error::ResponseAfterWrite { source }) => {
            Err(anyhow::Error::from(*source).context(format!(
                "the folder was created, but reading the server's response \
                 failed, so the entry was not sent; {run_again}"
            )))
        }
        Err(err) => Err(err.into()),
    }
}

pub fn add(
    name: &str,
    username: Option<&str>,
    uris: &[(String, Option<rbw::api::UriMatchType>)],
    folder: Option<&str>,
    org: Option<&str>,
    collections: &[String],
    secure_note: bool,
    fields: &[(String, String, rbw::api::FieldType)],
) -> anyhow::Result<()> {
    check_new_field_names(fields.iter().map(|(name, _, _)| name.as_str()))?;

    let db = load_db_to_add(folder, "failed to sync before adding entry")?;

    // before the editor opens, so that what the person types isn't lost
    let user_id = user_id(&db)?;
    let target = org
        .map(|org| new_entry_target(&db, org, collections))
        .transpose()?;

    let (password, notes) = if secure_note {
        let contents = rbw::edit::edit("", HELP_NOTES)?;
        (
            None,
            parse_notes_editor(&without_help(&contents, HELP_NOTES)),
        )
    } else {
        let contents = rbw::edit::edit("", HELP_PW)?;
        parse_editor(&without_help(&contents, HELP_PW))
    };

    NewEntry {
        name,
        username,
        password: password.as_deref(),
        notes: notes.as_deref(),
        uris,
        fields,
        folder,
        secure_note,
        run_again: "run the command again to add it",
    }
    .add(&db, user_id, target.as_ref(), || ())
}

// The local copy of the vault, for a command that adds an entry to it.
fn load_db_to_add(
    folder: Option<&str>,
    sync_failed: &'static str,
) -> anyhow::Result<rbw::db::Db> {
    unlock()?;

    let db = load_db()?;
    // the folder is found among those the agent synced, whose names it
    // decrypts without asking for the master password again
    if db.user_id.is_none() || folder.is_some() {
        crate::actions::sync().context(sync_failed)?;
        return load_db();
    }
    Ok(db)
}

// An entry to add, in plaintext.
struct NewEntry<'a> {
    name: &'a str,
    username: Option<&'a str>,
    password: Option<&'a str>,
    notes: Option<&'a str>,
    uris: &'a [(String, Option<rbw::api::UriMatchType>)],
    fields: &'a [(String, String, rbw::api::FieldType)],
    folder: Option<&'a str>,
    // or a login
    secure_note: bool,
    // what to do when the folder was created but the entry wasn't sent
    run_again: &'a str,
}

impl NewEntry<'_> {
    // Encrypts the entry and sends it to the server, creating its folder if
    // there is none of that name. `on_server` runs once the server has it,
    // even if a later step fails.
    fn add(
        &self,
        db: &rbw::db::Db,
        user_id: &str,
        target: Option<&rbw::api::InOrganization>,
        on_server: impl FnOnce(),
    ) -> anyhow::Result<()> {
        // unwrap is safe here because the call to unlock in load_db_to_add
        // is guaranteed to populate these or error
        let mut access_token = db.access_token.as_ref().unwrap().clone();
        let mut refresh_token = db.refresh_token.as_ref().unwrap().clone();

        // the values of an entry in an organization are encrypted with the
        // organization's key
        let org_id = target.map(|target| target.org_id.as_str());
        let encrypt =
            |value: &str| crate::actions::encrypt(value, None, org_id);

        // encrypted once the editor is closed, right before the agent seals
        // them, which it does without asking only for a while
        let name = encrypt(self.name)?;
        let username = self.username.map(encrypt).transpose()?;
        let password = self.password.map(encrypt).transpose()?;
        let notes = self.notes.map(encrypt).transpose()?;
        let uris: Vec<_> = self
            .uris
            .iter()
            .map(|(uri, match_type)| {
                encrypt_uri(uri, *match_type, None, org_id)
            })
            .collect::<anyhow::Result<_>>()?;
        let fields: Vec<_> = self
            .fields
            .iter()
            .map(|(field_name, value, ty)| {
                Ok(rbw::db::Field {
                    ty: Some(*ty),
                    name: Some(encrypt(field_name)?),
                    // the official clients store an empty value as null
                    value: if value.is_empty() {
                        None
                    } else {
                        Some(encrypt(value)?)
                    },
                    linked_id: None,
                })
            })
            .collect::<anyhow::Result<_>>()?;

        let mut folder_id = None;
        if let Some(folder_name) = self.folder {
            let folders = decrypt_folder_names(&db.folders)?;

            for (id, name) in folders {
                if name == folder_name {
                    folder_id = Some(id);
                }
            }
            if folder_id.is_none() {
                folder_id = Some(create_folder_for_entry(
                    &mut access_token,
                    &mut refresh_token,
                    folder_name,
                    self.run_again,
                )?);
            }
        }

        let data = if self.secure_note {
            rbw::db::EntryData::SecureNote
        } else {
            rbw::db::EntryData::Login {
                username,
                password,
                uris,
                totp: None,
            }
        };

        let sealed = seal_entry(
            db,
            new_entry(
                &name,
                &data,
                &fields,
                notes.as_deref(),
                folder_id.as_deref(),
                false,
                target,
            ),
        )?;
        let written = rbw::actions::add(
            &access_token,
            &refresh_token,
            user_id,
            &name,
            &data,
            &fields,
            notes.as_deref(),
            folder_id.as_deref(),
            false,
            target,
            sealed.as_ref(),
        );
        if matches!(
            written,
            Ok(_) | Err(rbw::error::Error::ResponseAfterWrite { .. })
        ) {
            on_server();
        }
        after_server_write(written?, |_| Ok(()))
    }
}

// The organization and collections that --org and --collection name for a
// new entry.
fn new_entry_target(
    db: &rbw::db::Db,
    org: &str,
    collections: &[String],
) -> anyhow::Result<rbw::api::InOrganization> {
    let names = crate::orgs::Names::load(db, true)?;
    crate::orgs::target(db, &names, org, collections, false)
}

// `rbw get --field` and `rbw edit --field` can't tell two custom fields with
// the same name apart, so don't create them
fn check_new_field_names<'a>(
    names: impl IntoIterator<Item = &'a str>,
) -> anyhow::Result<()> {
    let mut seen = std::collections::HashSet::new();
    for name in names {
        if !seen.insert(name) {
            anyhow::bail!(
                "custom field '{}' is given more than once",
                in_error(name)
            );
        }
    }
    Ok(())
}

fn uri_checksum(uri: &str) -> String {
    use sha2::Digest as _;

    rbw::base64::encode(sha2::Sha256::digest(uri.as_bytes()))
}

// encrypts a uri together with its checksum (the base64 sha256 of the uri),
// which the official clients check before showing the uris of an entry
// that has its own key
pub fn encrypt_uri(
    uri: &str,
    match_type: Option<rbw::api::UriMatchType>,
    entry_key: Option<&str>,
    org_id: Option<&str>,
) -> anyhow::Result<rbw::db::Uri> {
    Ok(rbw::db::Uri {
        uri: crate::actions::encrypt(uri, entry_key, org_id)?,
        match_type,
        uri_checksum: Some(crate::actions::encrypt(
            &uri_checksum(uri),
            entry_key,
            org_id,
        )?),
    })
}

pub fn generate(
    name: Option<&str>,
    username: Option<&str>,
    uris: &[(String, Option<rbw::api::UriMatchType>)],
    folder: Option<&str>,
    org: Option<&str>,
    collections: &[String],
    options: &rbw::pwgen::Options,
) -> anyhow::Result<()> {
    let password = rbw::pwgen::pwgen(options)?;

    if let Some(name) = name {
        let db = load_db_to_add(
            folder,
            "failed to sync before generating a passphrase",
        )?;
        let target = org
            .map(|org| new_entry_target(&db, org, collections))
            .transpose()?;
        NewEntry {
            name,
            username,
            password: Some(&password),
            notes: None,
            uris,
            fields: &[],
            folder,
            secure_note: false,
            run_again: "run the command again to generate and add it",
        }
        // shown once the server has it, so that a password that wasn't
        // saved isn't used
        .add(&db, user_id(&db)?, target.as_ref(), || {
            println!("{password}");
        })?;
    } else {
        println!("{password}");
    }

    Ok(())
}

pub fn edit(
    name: Needle,
    username: Option<&str>,
    folder: Option<&str>,
    org: Option<&str>,
    collection: Option<&str>,
    field: Option<&str>,
    create: bool,
    set_collections: &[String],
    ignore_case: bool,
) -> anyhow::Result<()> {
    unlock()?;

    // the edit sends the rest of the entry from the local copy, so start
    // from the server's current version instead of overwriting changes made
    // elsewhere since the last sync. this also fetches the user id.
    crate::actions::sync().context("failed to sync before editing entry")?;
    let db = load_db()?;
    let user_id = user_id(&db)?.to_string();

    let desc = format!(
        "{}{}",
        username.map_or_else(String::new, |s| format!("{s}@")),
        name
    );

    let names = crate::orgs::Names::load(
        &db,
        collection.is_some() || !set_collections.is_empty(),
    )?;
    let scope =
        crate::orgs::Scope::new(&db, &names, org, collection, ignore_case)?;
    if !set_collections.is_empty() {
        // no secret of the entry is needed
        let entry =
            find_db_entry(&db, name, username, folder, &scope, ignore_case)
                .with_context(|| {
                format!("couldn't find entry for '{}'", in_error(&desc))
            })?;
        let change = crate::orgs::new_collections(
            &db,
            &names,
            &entry,
            set_collections,
            ignore_case,
        )?;
        let (access_token, refresh_token) = crate::items::tokens(&db)?;
        return after_server_write(
            rbw::actions::set_collections(
                &access_token,
                &refresh_token,
                &entry.id,
                &change,
            )?,
            |()| Ok(()),
        );
    }
    let (entry, decrypted) =
        find_entry(&db, name, username, folder, &scope, ignore_case, &desc)?;
    decrypted.require(&desc, |value| edit_reads(&decrypted, field, value))?;
    // before the editor opens, so that what the person types isn't lost
    crate::items::check_writable(&entry)?;
    require_revision_date(entry.revision_date.as_deref())?;

    let (edited, typed) = if let Some(field) = field {
        edit_field(&entry, &decrypted, field, create, FieldInput::Read)?
    } else {
        edit_default(&entry, &decrypted)?
    };
    let Some(edited) = edited else {
        let what = printable(field.unwrap_or(&desc), stderr_is_terminal());
        eprintln!("'{what}' is unchanged, nothing to save");
        return Ok(());
    };

    match write_edit(&db, &user_id, &entry, &edited) {
        Ok(written) => after_server_write(written, |_| Ok(())),
        Err(err) if is_conflict(&err) => match typed {
            Some(typed) => retry_after_conflict(
                &desc, &user_id, &entry.id, field, create, &typed, err,
            ),
            // piped input can't be read again
            None => Err(err.context(
                "the entry changed on the server since this edit started; \
                 nothing was saved, re-run the command",
            )),
        },
        Err(err) => Err(err),
    }
}

// Whether `rbw edit` reads this value of the entry, to edit `field` or,
// without one, the password and notes in the editor. What it reads must
// have decrypted, so that a value that didn't can't be saved as emptied.
fn edit_reads(
    decrypted: &DecryptedCipher,
    field: Option<&str>,
    value: &EntryValue,
) -> bool {
    let Some(field) = field else {
        return matches!(
            value,
            EntryValue::Field(Field::Password | Field::Notes)
        );
    };
    match (field_target(field, &decrypted.data), value) {
        (FieldTarget::Builtin(target), EntryValue::Field(read)) => {
            target == *read
        }
        // as find_custom_field matches names
        (FieldTarget::Custom, EntryValue::CustomName(_)) => true,
        (FieldTarget::Custom, EntryValue::Custom(_, Some(name))) => {
            name == field || name.to_lowercase() == field.to_lowercase()
        }
        _ => false,
    }
}

fn write_edit(
    db: &rbw::db::Db,
    user_id: &str,
    entry: &rbw::db::Entry,
    edited: &EditedEntry,
) -> anyhow::Result<(
    Option<rbw::actions::RefreshedTokens>,
    rbw::api::SavedCipher,
)> {
    let (name, data, fields, notes, history) = edited;
    // the db was loaded again after a conflict, and could have been logged
    // out of meanwhile
    let (Some(access_token), Some(refresh_token)) =
        (db.access_token.as_deref(), db.refresh_token.as_deref())
    else {
        return Err(rbw::error::coded(
            rbw::protocol::ErrorCode::NotLoggedIn,
            "not logged in",
        ));
    };
    let revision_date =
        require_revision_date(entry.revision_date.as_deref())?;
    let sealed = seal_entry(
        db,
        rbw::db::Entry {
            name: name.clone(),
            data: data.clone(),
            fields: fields.clone(),
            notes: notes.clone(),
            history: history.clone(),
            ..entry.clone()
        },
    )?;
    save_edit(|before_put| {
        rbw::actions::edit(
            access_token,
            refresh_token,
            user_id,
            &entry.id,
            entry.org_id.as_deref(),
            name,
            data,
            fields,
            notes.as_deref(),
            entry.folder_id.as_deref(),
            history,
            entry.key.as_deref(),
            // the server refuses the edit if the entry changed since this
            // snapshot, instead of silently overwriting the other change
            Some(revision_date),
            None,
            sealed.as_ref(),
            before_put,
        )
    })
}

// Saves an edit with rbw::actions::edit. A signal ends rbw at once, but for
// the time in which the edit can have made an attachment unreadable that
// another client just added: rbw then ends once the edit is undone, or once
// main has printed that it isn't.
pub fn save_edit<T>(
    edit: impl FnOnce(&dyn Fn()) -> rbw::error::Result<T>,
) -> anyhow::Result<T> {
    // before the first request, which starts threads
    crate::signals::handle()?;
    let result = edit(&|| {
        crate::signals::hold(
            "interrupted: rbw ends once the server has the edit; interrupt \
             again to end it at once",
        );
    });
    if !matches!(
        result,
        Err(rbw::error::Error::AttachmentsStranded { .. }
            | rbw::error::Error::AttachmentsUnclear { .. })
    ) {
        crate::signals::finish();
    }
    Ok(result?)
}

// Without a revision date the server can't detect a concurrent change, so
// an edit would silently overwrite one. Refuse instead of sending it. A db
// from before rbw-ng 1.19 has no revision dates until the next sync.
pub fn require_revision_date(
    revision_date: Option<&str>,
) -> anyhow::Result<&str> {
    revision_date
        .filter(|date| !date.trim().is_empty())
        .ok_or_else(|| {
            rbw::error::coded(
                rbw::protocol::ErrorCode::MissingRevision,
                "rbw has no revision date for this entry, so it can't tell \
                 whether the entry changed on the server; run `rbw sync` and \
                 try again",
            )
        })
}

fn is_conflict(err: &anyhow::Error) -> bool {
    matches!(
        err.downcast_ref::<rbw::error::Error>(),
        Some(rbw::error::Error::CipherOutOfDate)
    )
}

// What the person typed in the editor, without its help text, kept so that
// a conflict can show it to them again. Piped input isn't kept: it can't be
// read a second time.
enum Typed {
    // the whole buffer of `rbw edit`: the password and the notes, or the
    // notes of a secure note
    Entry(String),
    // the value of `rbw edit --field`
    Field(Option<String>),
}

#[derive(Clone, Copy)]
enum FieldInput<'a> {
    Read,
    Supplied(Option<&'a str>),
}

// Removing this line and saving is the explicit decision to overwrite the
// change another client made. Closing the editor without removing it keeps
// the server's version and writes nothing.
const KEEP_SERVER_VERSION: &str = "# KEEP-SERVER-VERSION";

fn conflict_help(typed: &Typed) -> String {
    let replaces = match typed {
        Typed::Entry(_) => {
            "# Nothing has been saved. The text above replaces the whole \
             entry,\n# so a change the server saved meanwhile is overwritten \
             too."
        }
        Typed::Field(_) => {
            "# Nothing has been saved. Saving replaces this field with the \
             text\n# above."
        }
    };
    format!(
        "\n# The entry changed on the server after you started editing.\n\
         {replaces}\n\
         # To overwrite the server's change, delete the line below and \
         save.\n\
         # To keep the server's change, close without changing anything.\n\
         {KEEP_SERVER_VERSION}\n"
    )
}

fn overwrite_confirmed(replayed: &str) -> bool {
    !replayed
        .lines()
        .any(|line| line.trim() == KEEP_SERVER_VERSION)
}

// Removes the help text that rbw put in the editor buffer, and nothing else:
// a line of the person's own can start with '#', like a password or a
// markdown heading in the notes, and can even be the same as a help line.
// The help block goes where rbw put it, the last place where all of its
// lines follow each other, with the blank line rbw put before it. If the
// person changed the block, what is left of it goes: each line that is still
// one of its lines, and the blank line before the last of these.
fn without_help(contents: &str, help: &str) -> String {
    let help_lines: Vec<&str> =
        help.lines().filter(|line| !line.is_empty()).collect();
    // with their line breaks, to give back the rest as it was
    let lines: Vec<&str> = contents.split_inclusive('\n').collect();
    let bare_lines: Vec<&str> = contents.lines().collect();
    let mut keep = vec![true; lines.len()];

    let n = help_lines.len();
    let block = (0..=lines.len().saturating_sub(n)).rev().find(|&i| {
        i + n <= lines.len() && bare_lines[i..i + n] == help_lines
    });
    let start = if let Some(start) = block {
        keep[start..start + n].fill(false);
        Some(start)
    } else {
        for (keep, line) in keep.iter_mut().zip(&bare_lines) {
            if help_lines.contains(line) {
                *keep = false;
            }
        }
        keep.iter().rposition(|keep| !keep).map(|end| {
            keep[..end]
                .iter()
                .rposition(|keep| *keep)
                .map_or(0, |i| i + 1)
        })
    };
    if let Some(start) = start.filter(|&start| start > 0) {
        if bare_lines[start - 1].is_empty() {
            keep[start - 1] = false;
        }
    }

    lines
        .iter()
        .zip(keep)
        .filter_map(|(line, keep)| keep.then_some(*line))
        .collect()
}

// After the server refused an edit because the entry changed, shows the
// person what they typed once more, on top of the entry the server has now,
// and saves it only if they remove the KEEP_SERVER_VERSION line. If the
// entry changes yet again, nothing is saved.
fn retry_after_conflict(
    desc: &str,
    user_id: &str,
    entry_id: &str,
    field: Option<&str>,
    create: bool,
    typed: &Typed,
    conflict: anyhow::Error,
) -> anyhow::Result<()> {
    crate::actions::sync()
        .context("failed to sync after the entry changed on the server")?;
    let db = load_db()?;
    let entry = db
        .entries
        .iter()
        .find(|entry| entry.id == entry_id)
        .cloned()
        .ok_or_else(|| {
            anyhow::anyhow!("the entry was removed on the server meanwhile")
        })?;
    require_revision_date(entry.revision_date.as_deref())?;
    let decrypted = decrypt_cipher_batched(&entry)?;
    // what the edit reads must have decrypted in the server's version too;
    // the other values were warned about already
    decrypted
        .check(Some(desc), |value| edit_reads(&decrypted, field, value))?;

    // checks the entry the server has now before asking anything, so that
    // the person doesn't confirm an edit that then can't be made
    let build = |typed: &Typed| match (typed, field) {
        (Typed::Entry(contents), _) => {
            build_edit_default(&entry, &decrypted, contents)
        }
        (Typed::Field(value), Some(field)) => edit_field(
            &entry,
            &decrypted,
            field,
            create,
            FieldInput::Supplied(value.as_deref()),
        )
        .map(|(edited, _)| edited),
        (Typed::Field(_), None) => unreachable!("a field edit has a field"),
    };
    if build(typed)?.is_none() {
        // the other change saved the same value
        match field {
            Some(field) => eprintln!(
                "'{}' already has this value on the server, nothing to save",
                printable(field, stderr_is_terminal())
            ),
            None => eprintln!(
                "the entry already has this content on the server, nothing \
                 to save"
            ),
        }
        return Ok(());
    }

    let help = conflict_help(typed);
    let text = match typed {
        Typed::Entry(contents) if contents.ends_with('\n') => {
            contents.clone()
        }
        Typed::Entry(contents) => format!("{contents}\n"),
        Typed::Field(value) => {
            format!("{}\n", value.as_deref().unwrap_or(""))
        }
    };
    let (replayed, source) =
        crate::signals::let_through(|| rbw::edit::edit_from(&text, &help))?;
    if source != rbw::edit::Source::Editor || !overwrite_confirmed(&replayed)
    {
        return Err(conflict
            .context("nothing was saved; the server's version was kept"));
    }
    let replayed = match typed {
        Typed::Entry(_) => Typed::Entry(without_help(&replayed, &help)),
        Typed::Field(_) => Typed::Field(parse_field_value(&replayed, &help)),
    };

    let Some(edited) = build(&replayed)? else {
        match field {
            Some(field) => eprintln!(
                "'{}' is unchanged, nothing to save",
                printable(field, stderr_is_terminal())
            ),
            None => eprintln!("the entry is unchanged, nothing to save"),
        }
        return Ok(());
    };
    match write_edit(&db, user_id, &entry, &edited) {
        Ok(written) => after_server_write(written, |_| Ok(())),
        Err(err) if is_conflict(&err) => Err(err.context(
            "the entry changed on the server again; nothing was saved, \
             re-run the command",
        )),
        Err(err) => Err(err),
    }
}

// what an edit sends: the encrypted name, data, custom fields, notes and
// password history
type EditedEntry = (
    String,
    rbw::db::EntryData,
    Vec<rbw::db::Field>,
    Option<String>,
    Vec<rbw::db::HistoryEntry>,
);

// a value that exists but couldn't be decrypted (for example because a
// master password reprompt was cancelled) would show up empty in the editor,
// and saving would erase it
fn ensure_decrypted(
    encrypted: Option<&str>,
    decrypted: Option<&str>,
    what: &str,
) -> anyhow::Result<()> {
    if encrypted.is_some() && decrypted.is_none() {
        anyhow::bail!(
            "the entry's {what} couldn't be decrypted, so it can't be edited"
        );
    }
    Ok(())
}

// checks every value an edit will show, so a failed decryption can't look
// like an emptied field and get saved over the ciphertext
fn ensure_edit_decrypted(
    entry: &rbw::db::Entry,
    decrypted: &DecryptedCipher,
) -> anyhow::Result<()> {
    ensure_decrypted(
        entry.notes.as_deref(),
        decrypted.notes.as_deref(),
        "notes",
    )?;
    if let (
        DecryptedData::Login { password, .. },
        rbw::db::EntryData::Login {
            password: encrypted,
            ..
        },
    ) = (&decrypted.data, &entry.data)
    {
        ensure_decrypted(
            encrypted.as_deref(),
            password.as_deref(),
            "password",
        )?;
    }
    Ok(())
}

// Refuses zero-byte piped input for the whole-entry edit. A closed or
// redirected stdin would otherwise look like "clear the password and the
// notes", which is how doy/rbw#377 lost entries. A single newline is
// explicit and still clears them.
fn check_piped_edit(
    contents: &str,
    source: rbw::edit::Source,
) -> anyhow::Result<()> {
    if source == rbw::edit::Source::Pipe && contents.is_empty() {
        return Err(rbw::error::coded(
            rbw::protocol::ErrorCode::InvalidInput,
            "no input on stdin; run the command in a terminal to open the \
             editor, or pipe the new content",
        ));
    }
    Ok(())
}

// The text `rbw edit` shows for a login or a secure note, before its help
// text, and that help text. None is shown for a password of several lines:
// its first line would be taken for the password and the others for notes,
// so changing one of the two would damage it. Line breaks at its end only
// show as blank lines, and it keeps them unless the password is changed.
fn edit_template(
    decrypted: &DecryptedCipher,
) -> anyhow::Result<(String, &'static str)> {
    match &decrypted.data {
        DecryptedData::Login { password, .. } => {
            if password
                .as_deref()
                .is_some_and(|password| parse_editor(password).1.is_some())
            {
                anyhow::bail!(
                    "the entry's password has several lines, which can't be \
                     told from the notes here; edit one at a time, with \
                     --field password or --field notes"
                );
            }
            let mut contents =
                format!("{}\n", password.as_deref().unwrap_or(""));
            if let Some(notes) = decrypted.notes.clone() {
                write!(contents, "\n{notes}\n").unwrap();
            }
            Ok((contents, HELP_PW))
        }
        DecryptedData::SecureNote => {
            let contents = decrypted.notes.clone().map_or_else(
                || "\n".to_string(),
                |notes| format!("{notes}\n"),
            );
            Ok((contents, HELP_NOTES))
        }
        _ => Err(anyhow::anyhow!(
            "modifications are only supported for login and note entries"
        )),
    }
}

// The edit to send, none when the person changed nothing, and what they
// typed, if it was typed in the editor.
fn edit_default(
    entry: &rbw::db::Entry,
    decrypted: &DecryptedCipher,
) -> anyhow::Result<(Option<EditedEntry>, Option<Typed>)> {
    ensure_edit_decrypted(entry, decrypted)?;
    let (template, help) = edit_template(decrypted)?;
    let (contents, source) = rbw::edit::edit_from(&template, help)?;
    check_piped_edit(&contents, source)?;
    let contents = without_help(&contents, help);
    let edited = build_edit_default(entry, decrypted, &contents)?;
    let typed = (source == rbw::edit::Source::Editor)
        .then_some(Typed::Entry(contents));
    Ok((edited, typed))
}

// What the text of `rbw edit`, without its help text, changes.
#[derive(Debug, PartialEq, Eq)]
struct EditorChange {
    password: ValueChange,
    notes: ValueChange,
}

const UNCHANGED: EditorChange = EditorChange {
    password: ValueChange::Unchanged,
    notes: ValueChange::Unchanged,
};

#[derive(Debug, PartialEq, Eq)]
enum ValueChange {
    Unchanged,
    // the new value, or none to remove it
    To(Option<String>),
}

impl ValueChange {
    fn new(before: Option<&str>, after: Option<String>) -> Self {
        if before == after.as_deref() {
            Self::Unchanged
        } else {
            Self::To(after)
        }
    }
}

// The password and the notes are compared as the editor showed them, parsed
// the same way, not with what the server has: the parser trims blank lines
// around the notes, and a value the editor doesn't show as it is (a password
// of several lines) must not change by being saved as shown.
fn editor_change(
    decrypted: &DecryptedCipher,
    contents: &str,
) -> anyhow::Result<EditorChange> {
    let (template, _) = edit_template(decrypted)?;
    let (password, notes_before, notes_after) = match &decrypted.data {
        DecryptedData::Login { .. } => {
            let (password_before, notes_before) = parse_editor(&template);
            let (password_after, notes_after) = parse_editor(contents);
            // like the official clients, an empty password is none
            let non_empty = |password: Option<String>| {
                password.filter(|password| !password.is_empty())
            };
            let password = ValueChange::new(
                non_empty(password_before).as_deref(),
                non_empty(password_after),
            );
            (password, notes_before, notes_after)
        }
        _ => (
            ValueChange::Unchanged,
            parse_notes_editor(&template),
            parse_notes_editor(contents),
        ),
    };
    Ok(EditorChange {
        password,
        notes: ValueChange::new(notes_before.as_deref(), notes_after),
    })
}

// Parses an editor buffer, without its help text, and encrypts what it
// changes. Returns none when it changes nothing, so that nothing is sent.
// Kept apart from reading the editor, so that after a conflict the buffer
// can be applied to the entry the server has now. A value that didn't
// change keeps its ciphertext, so it stays exactly what the server had.
fn build_edit_default(
    entry: &rbw::db::Entry,
    decrypted: &DecryptedCipher,
    contents: &str,
) -> anyhow::Result<Option<EditedEntry>> {
    ensure_edit_decrypted(entry, decrypted)?;
    let change = editor_change(decrypted, contents)?;
    if change == UNCHANGED {
        return Ok(None);
    }
    let mut history = entry.history.clone();
    let data = match (&decrypted.data, &entry.data) {
        (
            DecryptedData::Login { password, .. },
            rbw::db::EntryData::Login {
                username,
                password: entry_password,
                uris,
                totp,
            },
        ) => {
            let password = match change.password {
                ValueChange::Unchanged => entry_password.clone(),
                ValueChange::To(new_password) => edit_password(
                    entry,
                    entry_password.as_deref(),
                    password.as_deref(),
                    new_password.as_deref(),
                    &mut history,
                )?,
            };
            rbw::db::EntryData::Login {
                username: username.clone(),
                password,
                uris: uris.clone(),
                totp: totp.clone(),
            }
        }
        (DecryptedData::SecureNote, rbw::db::EntryData::SecureNote) => {
            rbw::db::EntryData::SecureNote {}
        }
        _ => unreachable!("edit_template accepted the entry"),
    };
    let notes = match change.notes {
        ValueChange::Unchanged => entry.notes.clone(),
        ValueChange::To(notes) => notes
            .map(|notes| {
                crate::actions::encrypt(
                    &notes,
                    entry.key.as_deref(),
                    entry.org_id.as_deref(),
                )
            })
            .transpose()?,
    };
    Ok(Some((
        entry.name.clone(),
        data,
        entry.fields.clone(),
        notes,
        history,
    )))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FieldTarget {
    Builtin(Field),
    Custom,
}

fn field_target(field: &str, data: &DecryptedData) -> FieldTarget {
    builtin_field(field, matches!(data, DecryptedData::Login { .. }))
        .map_or(FieldTarget::Custom, FieldTarget::Builtin)
}

// The built-in field that `edit --field` edits for this name, if any. A
// custom field with such a name can't be reached. `rbw get
// --list-editable-fields` uses the same rule to leave those names out.
fn builtin_field(field: &str, is_login: bool) -> Option<Field> {
    match field.parse::<Field>().ok()? {
        f @ (Field::Name | Field::Notes) => Some(f),
        f @ (Field::Username
        | Field::Password
        | Field::Totp
        | Field::Uris)
            if is_login =>
        {
            Some(f)
        }
        _ => None,
    }
}

fn find_custom_field(
    names: &[Option<&str>],
    field: &str,
) -> anyhow::Result<Option<usize>> {
    let named = || {
        names
            .iter()
            .enumerate()
            .filter_map(|(i, name)| name.map(|name| (i, name)))
    };
    // unlike `rbw get --field`, don't match part of a name: that would
    // edit the wrong field when the one asked for doesn't exist, or update
    // an existing field instead of creating one with --create
    let lower = field.to_lowercase();
    let levels: [Vec<(usize, &str)>; 2] = [
        named().filter(|(_, name)| *name == field).collect(),
        named()
            .filter(|(_, name)| name.to_lowercase() == lower)
            .collect(),
    ];
    for matches in levels {
        match matches.as_slice() {
            [] => {}
            [(i, _)] => return Ok(Some(*i)),
            _ => {
                let candidates = matches
                    .iter()
                    .map(|(_, name)| format!("'{}'", in_error(name)))
                    .collect::<Vec<_>>()
                    .join(", ");
                anyhow::bail!(
                    "field '{}' is ambiguous, it matches {candidates}; \
                     use the exact field name",
                    in_error(field)
                );
            }
        }
    }
    Ok(None)
}

// The new value, and what was typed for it in the editor, if it was.
fn read_field_value(
    current: Option<&str>,
    help: &str,
) -> anyhow::Result<(Option<String>, Option<Typed>)> {
    if std::io::stdin().is_terminal() {
        let contents =
            rbw::edit::edit(&format!("{}\n", current.unwrap_or("")), help)?;
        let value = field_from_editor(current, &contents, help);
        Ok((value.clone(), Some(Typed::Field(value))))
    } else {
        // taken verbatim on purpose, not run through the editor parser
        let input = std::io::read_to_string(std::io::stdin())
            .context("failed to read field value from stdin")?;
        // empty input is more likely a mistake (a closed or redirected
        // stdin) than a request to clear the field, which is still possible
        // by saving an empty value in the editor
        if input.is_empty() {
            anyhow::bail!(
                "no value on stdin; to clear the field, run the command in \
                 a terminal and save an empty value"
            );
        }
        Ok((parse_piped_field_value(&input), None))
    }
}

// The value that an editor saved, or the current one if it was saved as the
// editor showed it: parsing drops the line breaks at its end and turns the
// ones of Windows into plain ones, which must not count as an edit.
fn field_from_editor(
    current: Option<&str>,
    contents: &str,
    help: &str,
) -> Option<String> {
    let value = parse_field_value(contents, help);
    let shown = current.and_then(|value| parse_field_value(value, help));
    if value == shown {
        current.map(str::to_string)
    } else {
        value
    }
}

fn parse_piped_field_value(input: &str) -> Option<String> {
    let value = input
        .strip_suffix('\n')
        .map_or(input, |v| v.strip_suffix('\r').unwrap_or(v));
    if value.is_empty() {
        None
    } else {
        Some(value.to_string())
    }
}

// what an edit does to the login password
#[derive(Debug, PartialEq, Eq)]
enum PasswordChange<'a> {
    // keep the current ciphertext
    Unchanged,
    // the new password, or none to remove it
    Changed(Option<&'a str>),
}

fn password_change<'a>(
    encrypted: Option<&str>,
    current: Option<&str>,
    new: Option<&'a str>,
) -> PasswordChange<'a> {
    // like the official clients, store an empty password as none
    let new = new.filter(|password| !password.is_empty());
    if encrypted.is_none() && new.is_none() {
        return PasswordChange::Unchanged;
    }
    // current is none with a ciphertext when it couldn't be decrypted, and
    // then it can't be compared
    if current.is_some() && current == new {
        return PasswordChange::Unchanged;
    }
    PasswordChange::Changed(new)
}

// returns the encrypted password to send. an unchanged password keeps its
// ciphertext, so that saving without changes adds nothing to the history and
// leaves the server's password revision date alone. a changed one moves the
// old one into the history, as the official clients do.
pub fn edit_password(
    entry: &rbw::db::Entry,
    encrypted: Option<&str>,
    current: Option<&str>,
    new: Option<&str>,
    history: &mut Vec<rbw::db::HistoryEntry>,
) -> anyhow::Result<Option<String>> {
    match password_change(encrypted, current, new) {
        PasswordChange::Unchanged => Ok(encrypted.map(str::to_string)),
        PasswordChange::Changed(new) => {
            if let Some(old) = encrypted {
                history.insert(
                    0,
                    rbw::db::HistoryEntry {
                        last_used_date: rbw::api::format_rfc3339(
                            std::time::SystemTime::now(),
                        ),
                        password: old.to_string(),
                    },
                );
            }
            new.map(|new| {
                crate::actions::encrypt(
                    new,
                    entry.key.as_deref(),
                    entry.org_id.as_deref(),
                )
            })
            .transpose()
        }
    }
}

// one uri per line, ignoring blank lines and surrounding whitespace
fn parse_uri_lines(value: Option<&str>) -> Vec<&str> {
    value
        .unwrap_or_default()
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect()
}

// checks a new value for a custom field of the given type
fn check_custom_field_value(
    field: &str,
    ty: Option<rbw::api::FieldType>,
    value: Option<&str>,
) -> anyhow::Result<()> {
    if ty == Some(rbw::api::FieldType::Boolean)
        && !matches!(value, Some("true" | "false"))
    {
        anyhow::bail!(
            "'{field}' is a boolean field, its value must be true or false"
        );
    }
    Ok(())
}

// edits one field of the entry. returns none when the value didn't change,
// so there is nothing to send.
fn edit_field(
    entry: &rbw::db::Entry,
    decrypted: &DecryptedCipher,
    field: &str,
    create: bool,
    input: FieldInput<'_>,
) -> anyhow::Result<(Option<EditedEntry>, Option<Typed>)> {
    if field.is_empty() {
        anyhow::bail!("the field name can't be empty");
    }
    if matches!(entry.data, rbw::db::EntryData::SshKey { .. }) {
        anyhow::bail!("editing SSH key entries is not supported");
    }

    let encrypt = |plain: &str| {
        crate::actions::encrypt(
            plain,
            entry.key.as_deref(),
            entry.org_id.as_deref(),
        )
    };

    let parsed = match field_target(field, &decrypted.data) {
        FieldTarget::Builtin(parsed) => parsed,
        FieldTarget::Custom => {
            // a name that didn't decrypt could be the one asked for (edit
            // and retry_after_conflict check this first, naming the entry)
            decrypted.check(None, |value| {
                matches!(value, EntryValue::CustomName(_))
            })?;
            // match decrypted names; indices line up with entry.fields
            let names: Vec<Option<&str>> =
                decrypted.fields.iter().map(|f| f.name.as_deref()).collect();
            let idx = find_custom_field(&names, field)?;
            let ty = match idx {
                Some(i) => entry.fields[i].ty,
                None if create => Some(rbw::api::FieldType::Hidden),
                None if field.parse::<Field>().is_ok() => anyhow::bail!(
                    "field '{field}' can't be edited on this entry type \
                     and no custom field with that name exists \
                     (use --create to add one)"
                ),
                None => anyhow::bail!(
                    "no field named '{field}' found on this entry \
                     (use --create to add it)"
                ),
            };
            if ty == Some(rbw::api::FieldType::Linked) {
                anyhow::bail!(
                    "'{field}' is a linked field, which shows another \
                     field of the entry and has no value of its own"
                );
            }

            let current =
                idx.and_then(|i| decrypted.fields[i].value.as_deref());
            if let Some(i) = idx {
                ensure_decrypted(
                    entry.fields[i].value.as_deref(),
                    current,
                    &format!("field '{field}'"),
                )?;
            }
            let (new_value, typed) = match input {
                FieldInput::Supplied(value) => {
                    (value.map(std::string::ToString::to_string), None)
                }
                FieldInput::Read => read_field_value(current, HELP_FIELD)?,
            };
            check_custom_field_value(field, ty, new_value.as_deref())?;
            if idx.is_some() && new_value.as_deref() == current {
                return Ok((None, typed));
            }
            let value = new_value.as_deref().map(encrypt).transpose()?;

            let mut fields = entry.fields.clone();
            if let Some(i) = idx {
                fields[i].value = value;
            } else {
                if value.is_none() {
                    anyhow::bail!(
                        "refusing to create field '{field}' with an empty \
                         value"
                    );
                }
                fields.push(rbw::db::Field {
                    ty,
                    name: Some(encrypt(field)?),
                    value,
                    linked_id: None,
                });
            }
            return Ok((
                Some((
                    entry.name.clone(),
                    entry.data.clone(),
                    fields,
                    entry.notes.clone(),
                    entry.history.clone(),
                )),
                typed,
            ));
        }
    };

    let encrypted = match (parsed, &entry.data) {
        (Field::Notes, _) => entry.notes.as_deref(),
        (
            Field::Username,
            rbw::db::EntryData::Login {
                username: value, ..
            },
        )
        | (
            Field::Password,
            rbw::db::EntryData::Login {
                password: value, ..
            },
        )
        | (Field::Totp, rbw::db::EntryData::Login { totp: value, .. }) => {
            value.as_deref()
        }
        _ => None,
    };
    let current = match (parsed, &decrypted.data) {
        (Field::Name, _) => Some(decrypted.name.clone()),
        (Field::Notes, _) => decrypted.notes.clone(),
        (Field::Username, DecryptedData::Login { username, .. }) => {
            username.clone()
        }
        (Field::Password, DecryptedData::Login { password, .. }) => {
            password.clone()
        }
        (Field::Totp, DecryptedData::Login { totp, .. }) => totp.clone(),
        (Field::Uris, DecryptedData::Login { uris, .. }) => {
            // a uri that can't be decrypted would be dropped from the
            // edited list
            let uris = uris.as_ref().context(
                "some of the entry's uris couldn't be decrypted, so they \
                 can't be edited",
            )?;
            if uris.is_empty() {
                None
            } else {
                Some(
                    uris.iter()
                        .map(|u| u.uri.clone())
                        .collect::<Vec<_>>()
                        .join("\n"),
                )
            }
        }
        _ => unreachable!("field_target only returns editable built-ins"),
    };

    ensure_decrypted(encrypted, current.as_deref(), &parsed.to_string())?;
    let help = if parsed == Field::Uris {
        HELP_URIS
    } else {
        HELP_FIELD
    };
    let (new_value, typed) = match input {
        FieldInput::Supplied(value) => {
            (value.map(std::string::ToString::to_string), None)
        }
        FieldInput::Read => read_field_value(current.as_deref(), help)?,
    };
    if parsed == Field::Name && new_value.is_none() {
        anyhow::bail!("the entry name can't be empty");
    }
    let unchanged = if parsed == Field::Uris {
        parse_uri_lines(new_value.as_deref())
            == parse_uri_lines(current.as_deref())
    } else {
        new_value == current
    };
    if unchanged {
        return Ok((None, typed));
    }

    let mut name = entry.name.clone();
    let mut notes = entry.notes.clone();
    let mut history = entry.history.clone();
    let mut data = entry.data.clone();

    match (parsed, &mut data) {
        (Field::Name, _) => {
            // checked above that there is a new name
            name = encrypt(new_value.as_deref().unwrap_or_default())?;
        }
        (Field::Notes, _) => {
            notes = new_value.as_deref().map(encrypt).transpose()?;
        }
        (
            Field::Password,
            rbw::db::EntryData::Login {
                password: entry_password,
                ..
            },
        ) => {
            *entry_password = edit_password(
                entry,
                entry_password.as_deref(),
                current.as_deref(),
                new_value.as_deref(),
                &mut history,
            )?;
        }
        (Field::Username, rbw::db::EntryData::Login { username, .. }) => {
            *username = new_value.as_deref().map(encrypt).transpose()?;
        }
        (Field::Totp, rbw::db::EntryData::Login { totp, .. }) => {
            *totp = new_value.as_deref().map(encrypt).transpose()?;
        }
        (Field::Uris, rbw::db::EntryData::Login { uris, .. }) => {
            let DecryptedData::Login {
                uris: Some(decrypted_uris),
                ..
            } = &decrypted.data
            else {
                unreachable!("checked above");
            };
            // the decrypted uris line up with the entry's. a uri that is
            // still in the list keeps its ciphertext and match type, so
            // the server's checksum for it stays valid.
            let old: Vec<(&str, &rbw::db::Uri)> = decrypted_uris
                .iter()
                .map(|u| u.uri.as_str())
                .zip(uris.iter())
                .collect();
            *uris = parse_uri_lines(new_value.as_deref())
                .into_iter()
                .map(|uri| {
                    old.iter().find(|(plain, _)| *plain == uri).map_or_else(
                        || {
                            encrypt_uri(
                                uri,
                                None,
                                entry.key.as_deref(),
                                entry.org_id.as_deref(),
                            )
                        },
                        |(_, old)| Ok((*old).clone()),
                    )
                })
                .collect::<anyhow::Result<Vec<_>>>()?;
        }
        _ => unreachable!("field_target only returns editable built-ins"),
    }

    Ok((
        Some((name, data, entry.fields.clone(), notes, history)),
        typed,
    ))
}

// removes the help text the editor was given, and nothing else: a value can
// start with '#', like a password or a markdown heading in the notes
fn parse_field_value(contents: &str, help: &str) -> Option<String> {
    let help_lines: Vec<&str> =
        help.lines().filter(|line| line.starts_with('#')).collect();
    let mut value = contents
        .lines()
        .filter(|line| !help_lines.contains(line))
        .fold(String::new(), |mut acc, line| {
            acc.push_str(line);
            acc.push('\n');
            acc
        });
    while value.ends_with('\n') {
        value.pop();
    }
    if value.is_empty() {
        None
    } else {
        Some(value)
    }
}

const HELP_FIELD: &str = r"
# The content of this file will be saved as the new field value.
# These two help lines are removed before saving.
";

const HELP_URIS: &str = r"
# Put one URI per line. Blank lines and lines with leading # will be
# ignored.
";

pub fn remove(
    name: Needle,
    username: Option<&str>,
    folder: Option<&str>,
    org: Option<&str>,
    collection: Option<&str>,
    ignore_case: bool,
) -> anyhow::Result<()> {
    unlock()?;

    let db = load_db()?;
    let access_token = db.access_token.as_ref().unwrap();
    let refresh_token = db.refresh_token.as_ref().unwrap();

    let desc = format!(
        "{}{}",
        username.map_or_else(String::new, |s| format!("{s}@")),
        name
    );

    let scope = scope(&db, org, collection, ignore_case)?;
    let (entry, decrypted) =
        find_entry(&db, name, username, folder, &scope, ignore_case, &desc)?;
    // nothing of the entry needs to be read to remove it
    decrypted.require(&desc, |_| false)?;
    crate::items::check_writable(&entry)?;

    let written =
        rbw::actions::remove(access_token, refresh_token, &entry.id)?;
    after_server_write(written, |()| Ok(()))?;

    Ok(())
}

pub fn history(
    name: Needle,
    username: Option<&str>,
    folder: Option<&str>,
    org: Option<&str>,
    collection: Option<&str>,
    ignore_case: bool,
) -> anyhow::Result<()> {
    unlock()?;

    let db = load_db()?;

    let desc = format!(
        "{}{}",
        username.map_or_else(String::new, |s| format!("{s}@")),
        name
    );

    let scope = scope(&db, org, collection, ignore_case)?;
    let (_, decrypted) =
        find_entry(&db, name, username, folder, &scope, ignore_case, &desc)?;
    decrypted.require(&desc, |value| *value == EntryValue::History)?;
    let mut stdout = std::io::stdout();
    let mut out = Output::new(&mut stdout, stdout_is_terminal(), false);
    for history in decrypted.history {
        out.history(&history);
    }
    out.finish("use `rbw get --raw`")
}

pub fn lock() -> anyhow::Result<()> {
    ensure_agent()?;
    crate::actions::lock()?;

    Ok(())
}

pub fn purge(all: bool) -> anyhow::Result<()> {
    // one thing that stays doesn't keep the others
    let mut errors = vec![];
    if all {
        errors.extend(crate::service::uninstall_if_installed().err());
        errors.extend(stop_agent().err());
        // before its folder, whose removal another process could cross. What
        // keeps the vault from being removed also keeps its folder.
        let _ = remove_db();
        for dir in rbw::dirs::profile_dirs() {
            remove_folder(&dir, &mut errors);
        }
    } else {
        errors.extend(stop_agent().err());
        errors.extend(remove_db().err());
        errors.extend(
            rbw::db::remove_with_temp_files(&rbw::dirs::session_file())
                .context("failed to remove the session")
                .err(),
        );
    }
    all_errors(errors)
}

// Removes a folder with everything in it that can be removed, where
// remove_dir_all stops at the first thing that can't. Fine if it isn't there.
fn remove_folder(folder: &std::path::Path, errors: &mut Vec<anyhow::Error>) {
    let gone = |result: std::io::Result<()>| match result {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    };
    let Err(error) = gone(std::fs::remove_dir_all(folder)) else {
        return;
    };
    let before = errors.len();
    // not into the folder that a link leads to
    if std::fs::symlink_metadata(folder).is_ok_and(|it| it.is_dir()) {
        for entry in std::fs::read_dir(folder).into_iter().flatten().flatten()
        {
            let path = entry.path();
            if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                remove_folder(&path, errors);
            } else if let Err(e) = gone(std::fs::remove_file(&path)) {
                errors.push(
                    anyhow::Error::new(e).context(format!(
                        "failed to remove {}",
                        path.display()
                    )),
                );
            }
        }
        if gone(std::fs::remove_dir(folder)).is_ok() {
            return;
        }
    }
    // what is in it says why it stays
    if errors.len() == before {
        errors.push(
            anyhow::Error::new(error)
                .context(format!("failed to remove {}", folder.display())),
        );
    }
}

// Several errors as one, with the code of the first.
fn all_errors(mut errors: Vec<anyhow::Error>) -> anyhow::Result<()> {
    if errors.len() < 2 {
        return errors.pop().map_or(Ok(()), Err);
    }
    let messages: Vec<_> =
        errors.iter().map(|error| format!("{error:#}")).collect();
    Err(rbw::error::coded(
        rbw::error::code(&errors[0]),
        messages.join("; "),
    ))
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct Profile {
    // null for the default profile
    profile: Option<String>,
    user_email: Option<String>,
    // null for bitwarden.com
    server_url: Option<String>,
    // with --status: status, lastSync, touchId and syncError, as rbw
    // status --json says them
    #[serde(flatten)]
    status: Option<crate::scripting::VaultStatus>,
}

impl Profile {
    // A line of rbw profiles.
    fn line(&self, to_terminal: bool) -> String {
        let values = [
            self.profile.as_deref().unwrap_or("(default)"),
            self.user_email.as_deref().unwrap_or(""),
        ];
        list_line(&values, to_terminal)
    }
}

pub fn profiles(json: bool, status: bool) -> anyhow::Result<()> {
    let profiles: Vec<_> = rbw::dirs::profiles()
        .into_iter()
        .map(|(profile, file)| {
            let config: rbw::config::Config = std::fs::read_to_string(&file)
                .ok()
                .and_then(|json| serde_json::from_str(&json).ok())
                .unwrap_or_default();
            let status = status.then(|| {
                crate::scripting::profile_status(profile.as_deref(), &config)
            });
            Profile {
                profile,
                user_email: config.email,
                server_url: config.base_url,
                status,
            }
        })
        .collect();
    if json {
        serde_json::to_writer(std::io::stdout(), &profiles)
            .context("failed to write the profiles")?;
        println!();
    } else {
        let to_terminal = stdout_is_terminal();
        for profile in profiles {
            println!("{}", profile.line(to_terminal));
        }
    }
    Ok(())
}

pub fn stop_agent() -> anyhow::Result<()> {
    crate::actions::quit()?;
    crate::service::activate();
    Ok(())
}

pub fn ssh_agent_install() -> anyhow::Result<()> {
    check_config()?;
    crate::service::install()
}

pub fn ensure_agent() -> anyhow::Result<()> {
    check_config()?;
    if matches!(check_agent_version(), Ok(())) {
        return Ok(());
    }
    if crate::service::start_agent()? {
        return Ok(());
    }
    run_agent()?;
    check_agent_version()?;
    Ok(())
}

// RBW_AGENT, else the rbw-agent that came with this rbw, else the one in
// PATH.
fn run_agent() -> anyhow::Result<()> {
    let agent_path = std::env::var_os("RBW_AGENT")
        .map(std::path::PathBuf::from)
        .or_else(own_agent)
        .unwrap_or_else(|| "rbw-agent".into());
    let mut command = std::process::Command::new(agent_path);
    let highest = highest_inheritable_fd();
    // SAFETY: the closure runs between fork and exec, and makes only
    // system calls that are safe there: no allocation, no lock
    unsafe {
        std::os::unix::process::CommandExt::pre_exec(
            &mut command,
            move || {
                keep_inherited_files_out(highest);
                Ok(())
            },
        );
    }
    let status = command.status().context("failed to run rbw-agent")?;
    if !status.success() {
        if let Some(code) = status.code() {
            if code != 23 {
                return Err(anyhow::anyhow!(
                    "failed to run rbw-agent: {status}"
                ));
            }
        }
    }

    Ok(())
}

// The highest descriptor that the agent could inherit, found before the
// fork: below the limit on open files, as far as it is worth looking.
fn highest_inheritable_fd() -> libc::c_int {
    const AS_FAR_AS: u64 = 1 << 16;
    let limit = rustix::process::getrlimit(rustix::process::Resource::Nofile)
        .current
        .map_or(AS_FAR_AS, |limit| limit.min(AS_FAR_AS));
    libc::c_int::try_from(limit).unwrap_or(libc::c_int::MAX) - 1
}

// Marks close-on-exec what the agent would otherwise inherit besides stdin,
// stdout and stderr. The agent outlives this rbw, and a program that reads
// a pipe until it closes waits as long as the agent keeps it: direnv reads
// what an .envrc exports from a pipe at fd 3, so an .envrc that started
// the agent never let direnv finish. Descriptors that are close-on-exec
// already are left as they are: among them the pipe on which Rust reports
// a failed exec, and on macOS those that the system guards, which no one
// else may change. Runs between fork and exec.
fn keep_inherited_files_out(highest: libc::c_int) {
    #[cfg(target_os = "linux")]
    {
        // Linux 5.11 and later, in one call
        // SAFETY: a system call without pointers
        let marked = unsafe {
            libc::syscall(
                libc::SYS_close_range,
                3_u32,
                u32::MAX,
                libc::CLOSE_RANGE_CLOEXEC,
            )
        };
        if marked == 0 {
            return;
        }
    }
    for fd in 3..=highest {
        // SAFETY: fcntl on a descriptor number, which fails on one that
        // isn't open
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        if flags >= 0 && flags & libc::FD_CLOEXEC == 0 {
            // SAFETY: as above
            unsafe {
                libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC)
            };
        }
    }
}

// The rbw-agent beside this rbw's executable, with links resolved: an rbw
// reached through a link in another folder still starts the agent of its
// own install, which speaks the same protocol version, rather than whichever
// rbw-agent PATH finds first.
pub fn own_agent() -> Option<std::path::PathBuf> {
    agent_beside(&std::env::current_exe().ok()?)
}

fn agent_beside(exe: &std::path::Path) -> Option<std::path::PathBuf> {
    let exe = std::fs::canonicalize(exe).ok()?;
    Some(exe.parent()?.join("rbw-agent")).filter(|agent| agent.is_file())
}

fn check_config() -> anyhow::Result<()> {
    rbw::config::Config::validate().map_err(|e| {
        log::error!("{MISSING_CONFIG_HELP}");
        anyhow::Error::new(e)
    })
}

pub fn check_agent_version() -> anyhow::Result<()> {
    let client_version = rbw::protocol::VERSION;
    let agent_version = version_or_quit()?;
    if agent_version != client_version {
        crate::actions::quit()?;
        return Err(anyhow::anyhow!(
            "client protocol version is {client_version} but agent protocol version is {agent_version}"
        ));
    }
    Ok(())
}

fn version_or_quit() -> anyhow::Result<u32> {
    crate::actions::version().inspect_err(|_| {
        let _ = crate::actions::quit();
    })
}

// The field names that `rbw edit --field` accepts for this entry. Field
// values are deliberately not decrypted. Custom names are asked for in a
// noninteractive request, so a closed reprompt entry leaves them out instead
// of prompting; one opened with `rbw item unlock` lists them.
fn editable_field_names(
    entry: &rbw::db::Entry,
) -> anyhow::Result<Vec<String>> {
    if matches!(entry.data, rbw::db::EntryData::SshKey { .. }) {
        anyhow::bail!("SSH key entries have no editable fields");
    }

    let mut names: Vec<String> = editable_builtin_field_names(&entry.data)
        .iter()
        .map(|name| (*name).to_string())
        .collect();

    let fields: Vec<&rbw::db::Field> = entry
        .fields
        .iter()
        .filter(|field| is_editable_custom_field(field))
        .collect();
    let items = fields
        .iter()
        .map(|field| rbw::protocol::DecryptItem {
            cipherstring: field.name.clone().unwrap(),
            entry_key: entry.key.clone(),
            org_id: entry.org_id.clone(),
        })
        .collect();
    let decrypted = crate::actions::decrypt_many_noninteractive(items)?;
    if decrypted.len() != fields.len() {
        anyhow::bail!(
            "agent returned {} decryption results for {} field names",
            decrypted.len(),
            fields.len()
        );
    }
    let mut custom_names = Vec::new();
    for name in decrypted {
        match name {
            Ok(name) => custom_names.push(name),
            // a name the agent won't decrypt without asking for the master
            // password (the entry is closed) only removes that suggestion;
            // the built-in names above are still useful to completion
            Err(err)
                if err.code
                    == Some(rbw::protocol::ErrorCode::RepromptRequired) => {}
            // any other failure only removes that suggestion too
            Err(err) => {
                crate::text::warn(format_args!(
                    "failed to decrypt a field name: {}",
                    err.into_error()
                ));
            }
        }
    }
    names.extend(unique_editable_custom_names(custom_names, &entry.data));

    Ok(names)
}

fn editable_builtin_field_names(
    data: &rbw::db::EntryData,
) -> &'static [&'static str] {
    match data {
        rbw::db::EntryData::Login { .. } => {
            &["name", "notes", "username", "password", "totp", "uris"]
        }
        rbw::db::EntryData::Card { .. }
        | rbw::db::EntryData::Identity { .. }
        | rbw::db::EntryData::SecureNote => &["name", "notes"],
        rbw::db::EntryData::SshKey { .. } => &[],
    }
}

fn is_editable_custom_field(field: &rbw::db::Field) -> bool {
    field.ty != Some(rbw::api::FieldType::Linked) && field.name.is_some()
}

// A name that parses as a built-in field is unreachable as a custom field,
// and two custom fields with the same name are ambiguous, so neither is a
// usable completion candidate.
fn unique_editable_custom_names(
    names: Vec<String>,
    data: &rbw::db::EntryData,
) -> Vec<String> {
    let mut counts = std::collections::HashMap::new();
    for name in &names {
        *counts.entry(name.clone()).or_insert(0_usize) += 1;
    }
    names
        .into_iter()
        .filter(|name| {
            counts.get(name).copied() == Some(1)
                && !is_builtin_field_name(name, data)
        })
        .collect()
}

// Whether `edit --field` would treat this name as a built-in field of the
// entry, which makes a custom field with the same name unreachable.
fn is_builtin_field_name(name: &str, data: &rbw::db::EntryData) -> bool {
    builtin_field(name, matches!(data, rbw::db::EntryData::Login { .. }))
        .is_some()
}

// The entries that --org and --collection leave. Collection names are
// decrypted only for --collection.
fn scope(
    db: &rbw::db::Db,
    org: Option<&str>,
    collection: Option<&str>,
    ignore_case: bool,
) -> anyhow::Result<crate::orgs::Scope> {
    let names = crate::orgs::Names::load(db, collection.is_some())?;
    crate::orgs::Scope::new(db, &names, org, collection, ignore_case)
}

// Fills in the organization and collections of a listed entry, if fields
// asks for them.
fn add_org_names(
    names: &crate::orgs::Names,
    entry: &rbw::db::Entry,
    listed: &mut DecryptedListCipher,
    fields: &[ListField],
) {
    if fields.contains(&ListField::Org) {
        listed.org = names.org_of(entry);
    }
    if fields.contains(&ListField::Collections) {
        listed.collections = Some(names.collections_of(entry));
    }
}

// The entry that the arguments of rbw get and the like stand for, without
// decrypting its values.
pub fn find(
    db: &rbw::db::Db,
    needle: Needle,
    user: Option<&str>,
    folder: Option<&str>,
    org: Option<&str>,
    collection: Option<&str>,
    ignore_case: bool,
) -> anyhow::Result<rbw::db::Entry> {
    let desc = format!(
        "{}{needle}",
        user.map_or_else(String::new, |s| format!("{s}@"))
    );
    let scope = scope(db, org, collection, ignore_case)?;
    find_db_entry(db, needle, user, folder, &scope, ignore_case).with_context(
        || format!("couldn't find entry for '{}'", in_error(&desc)),
    )
}

// Finds an entry without decrypting its values. Used where only the
// encrypted entry is needed, such as listing field names: decrypting hidden
// values would trigger the master password reprompt.
fn find_db_entry(
    db: &rbw::db::Db,
    needle: Needle,
    username: Option<&str>,
    folder: Option<&str>,
    scope: &crate::orgs::Scope,
    ignore_case: bool,
) -> anyhow::Result<rbw::db::Entry> {
    find_db_entry_with(
        db,
        needle,
        username,
        folder,
        scope,
        ignore_case,
        &crate::actions::decrypt_many,
    )
}

type DecryptMany = dyn Fn(
    Vec<rbw::protocol::DecryptItem>,
) -> anyhow::Result<
    Vec<Result<String, rbw::protocol::DecryptError>>,
>;

fn find_db_entry_with(
    db: &rbw::db::Db,
    mut needle: Needle,
    username: Option<&str>,
    folder: Option<&str>,
    scope: &crate::orgs::Scope,
    ignore_case: bool,
    decrypt_many: &DecryptMany,
) -> anyhow::Result<rbw::db::Entry> {
    if let Needle::Uuid(uuid, s) = needle {
        for cipher in &db.entries {
            if uuid::Uuid::parse_str(&cipher.id) == Ok(uuid) {
                if !scope.contains(cipher) {
                    return Err(anyhow::anyhow!("no entry found"));
                }
                return Ok(cipher.clone());
            }
        }
        needle = Needle::Name(s);
    }

    // a name or an address finds only the entries that are discoverable;
    // the others are decrypted only to say why none was found. The entries
    // left out of both are warned about together.
    let left_out = std::cell::RefCell::new(vec![]);
    let decrypt = |discoverable: bool| {
        let entries: Vec<rbw::db::Entry> = db
            .entries
            .iter()
            .filter(|entry| {
                scope.contains(entry) && entry.discoverable() == discoverable
            })
            .cloned()
            .collect();
        let readable = batch_decrypt_readable_with(
            &entries,
            |entry, decryptor| decrypt_search_cipher(entry, decryptor),
            decrypt_many,
        )?;
        anyhow::Ok(Found {
            entries: readable
                .entries
                .into_iter()
                .map(|(entry, decrypted)| (entry.clone(), decrypted))
                .collect(),
            unreadable: readable
                .skipped
                .into_iter()
                .map(|(entry, error)| {
                    left_out.borrow_mut().push((entry.id.clone(), error));
                    entry.id.clone()
                })
                .collect(),
        })
    };
    let found = decrypt(true).and_then(|found| {
        find_discoverable_entry(
            &found,
            || decrypt(false),
            &needle,
            username,
            folder,
            ignore_case,
            &db.organizations,
        )
    });
    warn_left_out(
        left_out
            .borrow()
            .iter()
            .map(|(id, error)| (id.as_str(), error)),
    );
    Ok(found?.0)
}

// The entries of a lookup: those rbw could read, and the ids of those it
// left out as it couldn't read their name (see batch_decrypt_readable).
#[derive(Default)]
struct Found {
    entries: Vec<(rbw::db::Entry, DecryptedSearchCipher)>,
    unreadable: Vec<String>,
}

// Finds an entry among the discoverable ones by name or address. A lookup
// never acts on an entry at a looser tier when a stricter one had entries
// it couldn't settle: it fails instead.
// * Names are looked up in two tiers: exact names, then names that hold the
//   needle. An address is matched the same way in both.
// * The first tier that a discoverable entry rbw can read matches decides
//   (see settle), unless an entry that rbw can't read in full might match
//   at that tier or a stricter one; then the lookup fails, with the code of
//   what it can't read, and names those entries. Such an entry is one
//   whose name rbw can't read (left out of `found`), which might match at
//   any tier, one that matches but for the folder or username asked for,
//   which rbw can't read, or, for an address, one with an address rbw can't
//   read. An entry whose name rbw can't read doesn't stop a lookup by name
//   at the exact tier, where its readable matches decide.
// * When no discoverable entry matches at a tier, but one that isn't (an
//   archived entry) does, the lookup stops there: only its id finds it. The
//   error code stays that of no entry found.
// * When nothing matches, the error is that no entry was found, and says
//   which entries rbw couldn't read.
// The hidden entries are decrypted only when no discoverable entry matches
// exactly. `orgs` names the organizations in errors.
fn find_discoverable_entry(
    found: &Found,
    hidden: impl FnOnce() -> anyhow::Result<Found>,
    needle: &Needle,
    username: Option<&str>,
    folder: Option<&str>,
    ignore_case: bool,
    orgs: &[rbw::db::Organization],
) -> anyhow::Result<(rbw::db::Entry, DecryptedSearchCipher)> {
    let by_address = matches!(needle, Needle::Uri(_));
    let matching = |found: &Found, exact| {
        found
            .entries
            .iter()
            .filter(|(_, decrypted)| {
                decrypted.matches(
                    needle,
                    username,
                    folder,
                    ignore_case,
                    false,
                    false,
                    exact,
                )
            })
            .cloned()
            .collect::<Vec<_>>()
    };
    // the readable entries that might match at the tier, as (id, code)
    let unsure = |found: &Found, exact| {
        found
            .entries
            .iter()
            .filter_map(|(entry, decrypted)| {
                decrypted
                    .might_match(needle, username, folder, ignore_case, exact)
                    .map(|code| (entry.id.clone(), code))
            })
            .collect::<Vec<_>>()
    };
    let unreadable = |found: &Found| {
        found
            .unreadable
            .iter()
            .map(|id| (id.clone(), rbw::protocol::ErrorCode::Unsupported))
            .collect::<Vec<_>>()
    };
    let mut hidden = Some(hidden);
    let mut hidden_found = Found::default();
    // what might have matched at a stricter tier, or among the hidden
    // entries
    let mut stricter = vec![];
    for exact in [true, false] {
        let candidates = matching(found, exact);
        let mut here = unsure(found, exact);
        if by_address {
            here.extend(unreadable(found));
        }
        if !candidates.is_empty() {
            if !here.is_empty() || !stricter.is_empty() {
                // when only a stricter tier was unsure, its exact name
                // (or the id) settles it
                let exact_name = here.is_empty();
                here.extend(stricter);
                return Err(cant_tell(&here, exact_name));
            }
            let settled = settle(
                &candidates,
                needle,
                username,
                folder,
                ignore_case,
                exact,
                orgs,
            )?;
            // an organization's entry that alone has the exact name (or
            // username, which is matched exactly at this tier for an
            // address too) isn't taken over one of this account's own
            // whose name or username only holds what was typed: another
            // member can name an entry after what one types (see settle)
            if exact && settled.0.org_id.is_some() {
                let personal = matching(found, false)
                    .into_iter()
                    .filter(|(entry, _)| entry.org_id.is_none())
                    .collect::<Vec<_>>();
                if !personal.is_empty() {
                    let mut all = vec![settled];
                    all.extend(personal);
                    return Err(multiple_entries(
                        &all,
                        orgs,
                        crate::text::errors_to_terminal(),
                    ));
                }
            }
            return Ok(settled);
        }
        if let Some(hidden) = hidden.take() {
            hidden_found = hidden()?;
            stricter.extend(unreadable(&hidden_found));
        }
        if !matching(&hidden_found, exact).is_empty() {
            return Err(anyhow::anyhow!(
                "no entry found, but an archived entry matches; archived \
                 entries are found by their id only (`rbw list --archived \
                 --fields id,name` lists them)"
            ));
        }
        stricter.extend(here);
        stricter.extend(unsure(&hidden_found, exact));
        if exact && !by_address {
            stricter.extend(unreadable(found));
        }
    }
    Err(nothing_found(&stricter))
}

// The ids of some entries: five at most, then how many more.
fn some_ids<S: AsRef<str>>(ids: &[S]) -> String {
    use std::fmt::Write as _;

    let mut listed = ids
        .iter()
        .take(5)
        .map(AsRef::as_ref)
        .collect::<Vec<_>>()
        .join(", ");
    if ids.len() > 5 {
        let _ = write!(listed, ", and {} more", ids.len() - 5);
    }
    listed
}

// Entries named once each, in the order given.
fn distinct(
    entries: &[(String, rbw::protocol::ErrorCode)],
) -> Vec<(String, rbw::protocol::ErrorCode)> {
    let mut seen = std::collections::HashSet::new();
    entries
        .iter()
        .filter(|(id, _)| seen.insert(id.clone()))
        .cloned()
        .collect()
}

fn which_entries(ids: &[String]) -> String {
    if let [id] = ids {
        format!("the entry {id}")
    } else {
        format!("{} entries ({})", ids.len(), some_ids(ids))
    }
}

// The error of a lookup that can't tell whether entries it can't read in
// full are the one meant, with the code of the first failure.
fn cant_tell(
    unsure: &[(String, rbw::protocol::ErrorCode)],
    exact_name: bool,
) -> anyhow::Error {
    let unsure = distinct(unsure);
    let ids: Vec<_> = unsure.iter().map(|(id, _)| id.clone()).collect();
    let what = if exact_name {
        "type the entry's exact name, or give its id"
    } else {
        "give the id of the entry you mean"
    };
    let mut message = format!(
        "rbw can't tell which entry is meant: it can't read all of {}, \
         which might be the one; {what}",
        which_entries(&ids)
    );
    if unsure
        .iter()
        .any(|(_, code)| *code == rbw::protocol::ErrorCode::Unsupported)
    {
        message.push_str(
            ". Values in the old encryption format of accounts that never \
             rotated their encryption key (cipher string type 0) can't be \
             read; rotating the key in the web vault rewrites them",
        );
    }
    rbw::error::coded(unsure[0].1.clone(), message)
}

// The error of a lookup that nothing matches, which names the entries rbw
// couldn't read in full.
fn nothing_found(
    unsure: &[(String, rbw::protocol::ErrorCode)],
) -> anyhow::Error {
    let ids: Vec<_> =
        distinct(unsure).into_iter().map(|(id, _)| id).collect();
    if ids.is_empty() {
        anyhow::anyhow!("no entry found")
    } else {
        anyhow::anyhow!(
            "no entry found among those rbw can read; it can't read all of \
             {}",
            which_entries(&ids)
        )
    }
}

// The entry that the matches of a tier settle on: the only one, or, when
// all of them are personal entries, the only one without a username (or
// folder) when none was asked for. Otherwise the lookup fails with all of
// them.
//
// Among an organization's entries, the tie-break is off: another member who
// can write to one of its collections chooses the name, the username and
// the address of an entry there, and it is in no folder for this account
// until it is filed. Such an entry would otherwise win over this account's
// own, and `rbw edit` save a new password in it, so the lookup fails
// instead, whether --org or --collection were given or not: another member
// can add an entry to any collection they can write to, which may be the
// one given.
fn settle(
    candidates: &[(rbw::db::Entry, DecryptedSearchCipher)],
    needle: &Needle,
    username: Option<&str>,
    folder: Option<&str>,
    ignore_case: bool,
    exact: bool,
    orgs: &[rbw::db::Organization],
) -> anyhow::Result<(rbw::db::Entry, DecryptedSearchCipher)> {
    if let [only] = candidates {
        return Ok(only.clone());
    }
    if candidates.iter().any(|(entry, _)| entry.org_id.is_some()) {
        return Err(multiple_entries(
            candidates,
            orgs,
            crate::text::errors_to_terminal(),
        ));
    }
    let strict = |strict_username, strict_folder| {
        candidates
            .iter()
            .filter(|(_, decrypted)| {
                decrypted.matches(
                    needle,
                    username,
                    folder,
                    ignore_case,
                    strict_username,
                    strict_folder,
                    exact,
                )
            })
            .collect::<Vec<_>>()
    };
    if let [only] = strict(true, true)[..] {
        return Ok(only.clone());
    }
    match (&strict(false, true)[..], &strict(true, false)[..]) {
        ([only], others) | (others, [only]) if others.len() != 1 => {
            return Ok((*only).clone());
        }
        _ => {}
    }
    Err(multiple_entries(
        candidates,
        orgs,
        crate::text::errors_to_terminal(),
    ))
}

// Finds an entry and decrypts all of it (see decrypt_cipher_batched).
fn find_entry(
    db: &rbw::db::Db,
    needle: Needle,
    username: Option<&str>,
    folder: Option<&str>,
    scope: &crate::orgs::Scope,
    ignore_case: bool,
    desc: &str,
) -> anyhow::Result<(rbw::db::Entry, DecryptedCipher)> {
    let entry =
        find_db_entry(db, needle, username, folder, scope, ignore_case)
            .with_context(|| {
                format!("couldn't find entry for '{}'", in_error(desc))
            })?;
    let decrypted_entry = decrypt_cipher_batched(&entry)?;
    Ok((entry, decrypted_entry))
}

// A lookup among readable entries only, for the tests.
#[cfg(test)]
fn find_entry_raw(
    entries: &[(rbw::db::Entry, DecryptedSearchCipher)],
    needle: &Needle,
    username: Option<&str>,
    folder: Option<&str>,
    ignore_case: bool,
) -> anyhow::Result<(rbw::db::Entry, DecryptedSearchCipher)> {
    find_discoverable_entry(
        &Found {
            entries: entries.to_vec(),
            unreadable: vec![],
        },
        || Ok(Found::default()),
        needle,
        username,
        folder,
        ignore_case,
        &[],
    )
}

// The error for a search that finds several entries. It names them, and the
// names come from the vault, so when the error is printed as text to a
// terminal each is kept to one line (see text.rs); the JSON error format and
// a pipe get them as they are. When one of them is an organization's (see
// settle), each is on a line of its own, which starts with its id and where
// it is, then its name and username quoted and escaped, as the entries may
// have one name and one username, and another member chooses theirs: what
// they choose can't start a line, so it can't pass for another entry.
fn multiple_entries(
    matches: &[(rbw::db::Entry, DecryptedSearchCipher)],
    orgs: &[rbw::db::Organization],
    to_terminal: bool,
) -> anyhow::Error {
    let shared = matches.iter().any(|(entry, _)| entry.org_id.is_some());
    let entries = matches
        .iter()
        .map(|(entry, decrypted)| {
            if !shared {
                return printable(&decrypted.display_name(), to_terminal)
                    .into_owned();
            }
            let place = entry.org_id.as_deref().map_or_else(
                || "personal".to_string(),
                |id| {
                    let org = orgs
                        .iter()
                        .find(|org| org.id == id)
                        .map_or(id, |org| org.name.as_str());
                    format!(
                        "organization {}",
                        printable(&format!("{org:?}"), to_terminal)
                    )
                },
            );
            let name = format!("{:?}", decrypted.display_name());
            format!(
                "\n  {} ({place}): {}",
                entry.id,
                printable(&name, to_terminal)
            )
        })
        .collect::<Vec<_>>();
    if shared {
        anyhow::anyhow!(
            "multiple entries found, and rbw doesn't choose among them as \
             one is in an organization, where others can add entries: give \
             the entry's whole name, the username, --folder, --org or \
             --collection, or the id of the one you mean:{}",
            entries.concat()
        )
    } else {
        let entries = entries.join(", ");
        anyhow::anyhow!("multiple entries found: {entries}")
    }
}

// decrypting an entry takes one agent round trip per field, which adds up
// fast when looking at the whole vault (e.g. finding an entry by name). to
// batch these into a single round trip, the per-entry decryption functions
// go through an EntryDecryptor: a recording pass first collects every
// cipherstring they would want if every decryption succeeded, then the whole
// batch is decrypted with one agent request, and a replay pass runs the same
// functions again and hands each of them the result for its request. their
// control flow depends on the entry structure and on which decryptions
// failed, never on decrypted values, so the replay only asks for values the
// recording pass saw.
trait EntryDecryptor {
    fn decrypt(
        &self,
        cipherstring: &str,
        entry_key: Option<&str>,
        org_id: Option<&str>,
    ) -> anyhow::Result<String>;
}

#[derive(Default)]
struct RecordingDecryptor(
    std::cell::RefCell<Vec<rbw::protocol::DecryptItem>>,
);

impl EntryDecryptor for RecordingDecryptor {
    fn decrypt(
        &self,
        cipherstring: &str,
        entry_key: Option<&str>,
        org_id: Option<&str>,
    ) -> anyhow::Result<String> {
        self.0.borrow_mut().push(rbw::protocol::DecryptItem {
            cipherstring: cipherstring.to_string(),
            entry_key: entry_key.map(std::string::ToString::to_string),
            org_id: org_id.map(std::string::ToString::to_string),
        });
        Ok(String::new())
    }
}

// hands out the agent's results during the replay pass. results are looked
// up by the request that produced them rather than by position: a failed
// decryption can make the replay skip later requests (for example, one
// unreadable uri ends the uri list in decrypt_cipher), and a positional
// replay would then hand every following result to the wrong field.
// requesting anything that wasn't recorded is an error.
struct ReplayingDecryptor(
    std::collections::HashMap<
        rbw::protocol::DecryptItem,
        Result<String, rbw::protocol::DecryptError>,
    >,
);

impl EntryDecryptor for ReplayingDecryptor {
    fn decrypt(
        &self,
        cipherstring: &str,
        entry_key: Option<&str>,
        org_id: Option<&str>,
    ) -> anyhow::Result<String> {
        let item = rbw::protocol::DecryptItem {
            cipherstring: cipherstring.to_string(),
            entry_key: entry_key.map(std::string::ToString::to_string),
            org_id: org_id.map(std::string::ToString::to_string),
        };
        self.0
            .get(&item)
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "batch decryption asked for a value it didn't record"
                )
            })?
            .clone()
            .map_err(|e| e.into_error().context("failed to decrypt"))
    }
}

fn record_batch<T>(
    entries: &[rbw::db::Entry],
    each: &impl Fn(&rbw::db::Entry, &dyn EntryDecryptor) -> anyhow::Result<T>,
) -> Vec<rbw::protocol::DecryptItem> {
    let recorder = RecordingDecryptor::default();
    for entry in entries {
        // the recording decryptor never fails, and these functions have no
        // other failure modes; anything real will surface during replay
        let _ = each(entry, &recorder);
    }
    recorder.0.into_inner()
}

fn replay_batch<T>(
    entries: &[rbw::db::Entry],
    each: &impl Fn(&rbw::db::Entry, &dyn EntryDecryptor) -> anyhow::Result<T>,
    items: Vec<rbw::protocol::DecryptItem>,
    results: Vec<Result<String, rbw::protocol::DecryptError>>,
) -> anyhow::Result<Vec<T>> {
    let replayer = replayer(items, results)?;
    entries.iter().map(|entry| each(entry, &replayer)).collect()
}

fn replayer(
    items: Vec<rbw::protocol::DecryptItem>,
    results: Vec<Result<String, rbw::protocol::DecryptError>>,
) -> anyhow::Result<ReplayingDecryptor> {
    if items.len() != results.len() {
        return Err(anyhow::anyhow!(
            "agent returned {} decryption results for {} values",
            results.len(),
            items.len()
        ));
    }
    Ok(ReplayingDecryptor(items.into_iter().zip(results).collect()))
}

fn batch_decrypt<T>(
    entries: &[rbw::db::Entry],
    each: impl Fn(&rbw::db::Entry, &dyn EntryDecryptor) -> anyhow::Result<T>,
) -> anyhow::Result<Vec<T>> {
    batch_decrypt_with(entries, each, crate::actions::decrypt_many)
}

fn batch_decrypt_with<T>(
    entries: &[rbw::db::Entry],
    each: impl Fn(&rbw::db::Entry, &dyn EntryDecryptor) -> anyhow::Result<T>,
    decrypt_many: impl FnOnce(
        Vec<rbw::protocol::DecryptItem>,
    ) -> anyhow::Result<
        Vec<Result<String, rbw::protocol::DecryptError>>,
    >,
) -> anyhow::Result<Vec<T>> {
    let items = record_batch(entries, &each);
    // the request takes the items, and the replay needs them to match up
    // the results, so send a copy
    let results = decrypt_many(items.clone())?;
    replay_batch(entries, &each, items, results)
}

// What batch_decrypt_readable decrypted, and the entries it left out.
struct Readable<'a, T> {
    entries: Vec<(&'a rbw::db::Entry, T)>,
    skipped: Vec<(&'a rbw::db::Entry, anyhow::Error)>,
}

impl<'a, T> Readable<'a, T> {
    // says which entries were left out, and gives the others
    fn warned(self) -> Vec<(&'a rbw::db::Entry, T)> {
        warn_left_out(
            self.skipped
                .iter()
                .map(|(entry, error)| (entry.id.as_str(), error)),
        );
        self.entries
    }
}

// For the commands that go through the whole vault: an entry that `each`
// can't decrypt because a value it needs is in a format rbw doesn't decrypt
// (`unsupported`), such as the AES-CBC format without a MAC of very old
// accounts, is left out with a warning, as sealed entries that can't be
// opened are (see open_sealed_entries), rather than failing the command.
// Reading that entry itself still fails. A lookup by name has to mind the
// entries left out, as one of them may be the entry meant.
fn batch_decrypt_readable<T>(
    entries: &[rbw::db::Entry],
    each: impl Fn(&rbw::db::Entry, &dyn EntryDecryptor) -> anyhow::Result<T>,
) -> anyhow::Result<Readable<'_, T>> {
    batch_decrypt_readable_with(entries, each, crate::actions::decrypt_many)
}

fn batch_decrypt_readable_with<T>(
    entries: &[rbw::db::Entry],
    each: impl Fn(&rbw::db::Entry, &dyn EntryDecryptor) -> anyhow::Result<T>,
    decrypt_many: impl FnOnce(
        Vec<rbw::protocol::DecryptItem>,
    ) -> anyhow::Result<
        Vec<Result<String, rbw::protocol::DecryptError>>,
    >,
) -> anyhow::Result<Readable<'_, T>> {
    let items = record_batch(entries, &each);
    let results = decrypt_many(items.clone())?;
    let replayer = replayer(items, results)?;
    let mut readable = Readable {
        entries: Vec::with_capacity(entries.len()),
        skipped: vec![],
    };
    for entry in entries {
        match each(entry, &replayer) {
            Ok(decrypted) => readable.entries.push((entry, decrypted)),
            Err(e)
                if rbw::error::code(&e)
                    == rbw::protocol::ErrorCode::Unsupported =>
            {
                readable.skipped.push((entry, e));
            }
            Err(e) => return Err(e),
        }
    }
    Ok(readable)
}

// The warning for the entries a command leaves out as it can't read them:
// one line for each reason, the last part of the first paragraph of the
// error, with five ids at most, and what follows that paragraph (such as
// how to fix it) once.
pub fn warn_left_out<'a>(
    skipped: impl IntoIterator<Item = (&'a str, &'a anyhow::Error)>,
) {
    let mut reasons: Vec<(String, Vec<&str>, String)> = vec![];
    for (id, error) in skipped {
        let message = format!("{error:#}");
        let (first, rest) =
            message.split_once("\n\n").unwrap_or((message.as_str(), ""));
        let reason = first.rsplit(": ").next().unwrap_or(first);
        let reason = reason.replace('\n', " ");
        if let Some((_, ids, _)) =
            reasons.iter_mut().find(|(known, ..)| *known == reason)
        {
            ids.push(id);
        } else {
            reasons.push((reason, vec![id], rest.trim().to_string()));
        }
    }
    for (reason, ids, rest) in reasons {
        let which = if let [id] = ids[..] {
            format!("the entry {id}")
        } else {
            format!("{} entries ({})", ids.len(), some_ids(&ids))
        };
        log::warn!("left out {which}, which rbw can't read: {reason}");
        if !rest.is_empty() {
            warn_once(&rest);
        }
    }
}

// A warning about a value rbw can't read: one line that says what it
// means, with the first paragraph of the error, and what follows that
// paragraph (such as how to fix it) once for the command, however many
// values it concerns.
fn warn_unreadable(what: &str, error: &anyhow::Error) {
    let message = format!("{error:#}");
    let (first, rest) =
        message.split_once("\n\n").unwrap_or((message.as_str(), ""));
    warn_once(&format!("{what}: {}", first.replace('\n', " ")));
    if !rest.trim().is_empty() {
        warn_once(rest.trim());
    }
}

// A warning that a command prints once, however often it comes up.
fn warn_once(message: &str) {
    static WARNED: std::sync::LazyLock<
        std::sync::Mutex<std::collections::HashSet<String>>,
    > = std::sync::LazyLock::new(std::sync::Mutex::default);
    let first = WARNED
        .lock()
        .is_ok_and(|mut warned| warned.insert(message.to_string()));
    if first {
        log::warn!("{message}");
    }
}

// decrypts the names of the folders the agent synced with one agent
// request, as (id, name). any failure is fatal, as it was when each name
// took its own request.
fn decrypt_folder_names(
    folders: &[rbw::db::Folder],
) -> anyhow::Result<Vec<(String, String)>> {
    let items = folders
        .iter()
        .map(|folder| rbw::protocol::DecryptItem {
            cipherstring: folder.name.clone(),
            entry_key: None,
            org_id: None,
        })
        .collect();
    let names = crate::actions::decrypt_many(items)?;
    if names.len() != folders.len() {
        return Err(anyhow::anyhow!(
            "agent returned {} decryption results for {} folders",
            names.len(),
            folders.len()
        ));
    }
    folders
        .iter()
        .zip(names)
        .map(|(folder, name)| {
            name.map(|name| (folder.id.clone(), name))
                .map_err(|e| e.into_error().context("failed to decrypt"))
        })
        .collect()
}

// Decrypts all of an entry. An entry with master password reprompt that
// isn't open needs the master password, which the agent asks for in a
// terminal: if the agent doesn't decrypt one of its closed values, such as
// with RBW_NONINTERACTIVE (reprompt_required) or when the person cancels
// pinentry, this fails with the agent's error rather than leaving the value
// out, which would read as an entry without it.
fn decrypt_cipher_batched(
    entry: &rbw::db::Entry,
) -> anyhow::Result<DecryptedCipher> {
    batch_decrypt(std::slice::from_ref(entry), decrypt_whole_cipher)?
        .pop()
        .ok_or_else(|| anyhow::anyhow!("no decryption result"))
}

fn decrypt_whole_cipher(
    entry: &rbw::db::Entry,
    decryptor: &dyn EntryDecryptor,
) -> anyhow::Result<DecryptedCipher> {
    if !entry.master_password_reprompt() {
        return decrypt_cipher(entry, decryptor);
    }
    let closed = ClosedValues::new(entry, decryptor);
    let decrypted = decrypt_cipher(entry, &closed)?;
    closed.failure.into_inner().map_or(Ok(decrypted), Err)
}

// Decrypts what of an entry stays open while the entry is closed, without
// asking for the master password; the closed values are left out.
fn decrypt_open_values(
    entry: &rbw::db::Entry,
) -> anyhow::Result<DecryptedCipher> {
    batch_decrypt_with(
        std::slice::from_ref(entry),
        decrypt_cipher,
        crate::actions::decrypt_many_noninteractive,
    )?
    .pop()
    .ok_or_else(|| anyhow::anyhow!("no decryption result"))
}

// Whether `rbw get --field` reads a value that stays open while an entry
// with master password reprompt is closed: what `rbw item list` shows (see
// rbw::db::Entry::protected_values).
fn reads_open_value(data: &rbw::db::EntryData, field: &str) -> bool {
    let Ok(field) = field.parse::<Field>() else {
        // a custom field
        return false;
    };
    match data {
        rbw::db::EntryData::Login { .. } => {
            matches!(field, Field::Username | Field::Uris)
        }
        rbw::db::EntryData::Card { .. } => matches!(field, Field::Brand),
        // the title and names
        rbw::db::EntryData::Identity { .. } => matches!(field, Field::Name),
        rbw::db::EntryData::SshKey { .. } => {
            matches!(field, Field::PublicKey | Field::Fingerprint)
        }
        rbw::db::EntryData::SecureNote => false,
    }
}

// Decrypts through another decryptor, and keeps the first failure to
// decrypt one of the entry's closed values.
struct ClosedValues<'a> {
    decryptor: &'a dyn EntryDecryptor,
    closed: std::collections::HashSet<&'a str>,
    failure: std::cell::RefCell<Option<anyhow::Error>>,
}

impl<'a> ClosedValues<'a> {
    fn new(
        entry: &'a rbw::db::Entry,
        decryptor: &'a dyn EntryDecryptor,
    ) -> Self {
        Self {
            decryptor,
            closed: entry.protected_values().into_iter().collect(),
            failure: std::cell::RefCell::default(),
        }
    }
}

impl EntryDecryptor for ClosedValues<'_> {
    fn decrypt(
        &self,
        cipherstring: &str,
        entry_key: Option<&str>,
        org_id: Option<&str>,
    ) -> anyhow::Result<String> {
        self.decryptor
            .decrypt(cipherstring, entry_key, org_id)
            .inspect_err(|e| {
                let mut failure = self.failure.borrow_mut();
                if failure.is_none() && self.closed.contains(cipherstring) {
                    *failure = Some(rbw::error::coded(
                        rbw::error::code(e),
                        format!("{e:#}"),
                    ));
                }
            })
    }
}

// A value that the agent decrypts only with the master password: leaving
// it out is no failure to report.
fn is_closed(error: &anyhow::Error) -> bool {
    rbw::error::code(error) == rbw::protocol::ErrorCode::RepromptRequired
}

fn decrypt_field(
    name: Field,
    field: Option<&str>,
    entry_key: Option<&str>,
    org_id: Option<&str>,
    decryptor: &dyn EntryDecryptor,
) -> Option<String> {
    try_decrypt_field(name, field, entry_key, org_id, decryptor)
        .unwrap_or(None)
}

// As decrypt_field, with the code of the failure of a value that doesn't
// decrypt.
fn try_decrypt_field(
    name: Field,
    field: Option<&str>,
    entry_key: Option<&str>,
    org_id: Option<&str>,
    decryptor: &dyn EntryDecryptor,
) -> Result<Option<String>, rbw::protocol::ErrorCode> {
    field
        .map(|field| decryptor.decrypt(field, entry_key, org_id))
        .transpose()
        .map_err(|e| {
            if !is_closed(&e) {
                log::warn!("failed to decrypt {name}: {e}");
            }
            rbw::error::code(&e)
        })
}

fn decrypt_list_cipher(
    entry: &rbw::db::Entry,
    fields: &[ListField],
    decryptor: &dyn EntryDecryptor,
) -> anyhow::Result<DecryptedListCipher> {
    let id = entry.id.clone();
    let name = if fields.contains(&ListField::Name) {
        Some(decryptor.decrypt(
            &entry.name,
            entry.key.as_deref(),
            entry.org_id.as_deref(),
        )?)
    } else {
        None
    };
    let user = if fields.contains(&ListField::User) {
        match &entry.data {
            rbw::db::EntryData::Login { username, .. } => decrypt_field(
                Field::Username,
                username.as_deref(),
                entry.key.as_deref(),
                entry.org_id.as_deref(),
                decryptor,
            ),
            _ => None,
        }
    } else {
        None
    };
    let folder = if fields.contains(&ListField::Folder) {
        decrypt_folder(entry, decryptor)?.0
    } else {
        None
    };
    let uris = if fields.contains(&ListField::Uri) {
        match &entry.data {
            rbw::db::EntryData::Login { uris, .. } => Some(
                uris.iter()
                    .filter_map(|s| {
                        decrypt_field(
                            Field::Uris,
                            Some(&s.uri),
                            entry.key.as_deref(),
                            entry.org_id.as_deref(),
                            decryptor,
                        )
                    })
                    .collect(),
            ),
            _ => None,
        }
    } else {
        None
    };
    let entry_type = fields
        .contains(&ListField::EntryType)
        .then_some(match &entry.data {
            rbw::db::EntryData::Login { .. } => "Login",
            rbw::db::EntryData::Identity { .. } => "Identity",
            rbw::db::EntryData::SshKey { .. } => "SSH Key",
            rbw::db::EntryData::SecureNote => "Note",
            rbw::db::EntryData::Card { .. } => "Card",
        })
        .map(str::to_string);

    Ok(DecryptedListCipher {
        id,
        name,
        user,
        folder,
        org: None,
        collections: None,
        uris,
        entry_type,
    })
}

fn decrypt_search_cipher(
    entry: &rbw::db::Entry,
    decryptor: &dyn EntryDecryptor,
) -> anyhow::Result<DecryptedSearchCipher> {
    let id = entry.id.clone();
    let name = decryptor.decrypt(
        &entry.name,
        entry.key.as_deref(),
        entry.org_id.as_deref(),
    )?;
    let (user, user_unknown) = match &entry.data {
        rbw::db::EntryData::Login { username, .. } => {
            match try_decrypt_field(
                Field::Username,
                username.as_deref(),
                entry.key.as_deref(),
                entry.org_id.as_deref(),
                decryptor,
            ) {
                Ok(user) => (user, None),
                Err(code) => (None, Some(code)),
            }
        }
        _ => (None, None),
    };
    let (folder, folder_unknown) = decrypt_folder(entry, decryptor)?;
    // an entry with master password reprompt keeps its notes and fields
    // closed, so a search doesn't look in them
    let open = !entry.master_password_reprompt();
    let notes = entry
        .notes
        .as_ref()
        .filter(|_| open)
        .map(|notes| {
            decryptor.decrypt(
                notes,
                entry.key.as_deref(),
                entry.org_id.as_deref(),
            )
        })
        .transpose();
    let mut uris_unknown = None;
    let uris = if let rbw::db::EntryData::Login { uris, .. } = &entry.data {
        uris.iter()
            .filter_map(|s| {
                try_decrypt_field(
                    Field::Uris,
                    Some(&s.uri),
                    entry.key.as_deref(),
                    entry.org_id.as_deref(),
                    decryptor,
                )
                .inspect_err(|code| {
                    uris_unknown.get_or_insert_with(|| code.clone());
                })
                .ok()
                .flatten()
                .map(|uri| (uri, s.match_type))
            })
            .collect()
    } else {
        vec![]
    };
    // a custom field that doesn't decrypt can't match, and doesn't stop
    // the search; the person hears of it once for the entry
    let mut unreadable = None;
    let fields = entry
        .fields
        .iter()
        .filter(|_| open)
        .filter_map(|field| {
            if field.ty == Some(rbw::api::FieldType::Hidden) {
                None
            } else {
                field.value.as_ref()
            }
        })
        .filter_map(|value| {
            decryptor
                .decrypt(value, entry.key.as_deref(), entry.org_id.as_deref())
                .inspect_err(|e| {
                    unreadable.get_or_insert_with(|| format!("{e:#}"));
                })
                .ok()
        })
        .collect();
    if let Some(e) = unreadable {
        log::warn!(
            "failed to decrypt a custom field of '{}', which searches \
             leave out: {e}",
            in_error(&name)
        );
    }
    let notes = match notes {
        Ok(notes) => notes,
        Err(e) => {
            log::warn!("failed to decrypt notes: {e}");
            None
        }
    };
    let entry_type = (match &entry.data {
        rbw::db::EntryData::Login { .. } => "Login",
        rbw::db::EntryData::Identity { .. } => "Identity",
        rbw::db::EntryData::SshKey { .. } => "SSH Key",
        rbw::db::EntryData::SecureNote => "Note",
        rbw::db::EntryData::Card { .. } => "Card",
    })
    .to_string();

    Ok(DecryptedSearchCipher {
        id,
        entry_type,
        folder,
        name,
        user,
        uris,
        fields,
        notes,
        folder_unknown,
        user_unknown,
        uris_unknown,
    })
}

// The name of the entry's folder, and the code of the failure when it has
// one that rbw can't read. A name in a format rbw doesn't decrypt
// (`unsupported`) leaves the folder unknown, with a warning, rather than
// leaving out the entry or failing the command; any other failure fails it.
fn decrypt_folder(
    entry: &rbw::db::Entry,
    decryptor: &dyn EntryDecryptor,
) -> anyhow::Result<(Option<String>, Option<rbw::protocol::ErrorCode>)> {
    let Some(folder) = &entry.folder else {
        return Ok((None, None));
    };
    // folder name should always be decrypted with the local key because
    // folders are local to a specific user's vault, not the organization
    match decryptor.decrypt(folder, None, None) {
        Ok(name) => Ok((Some(name), None)),
        Err(e)
            if rbw::error::code(&e)
                == rbw::protocol::ErrorCode::Unsupported =>
        {
            warn_unreadable(
                &format!(
                    "the name of the folder {} can't be read",
                    entry.folder_id.as_deref().unwrap_or("of an entry")
                ),
                &e,
            );
            Ok((None, Some(rbw::protocol::ErrorCode::Unsupported)))
        }
        Err(e) => Err(e),
    }
}

fn decrypt_cipher(
    entry: &rbw::db::Entry,
    decryptor: &dyn EntryDecryptor,
) -> anyhow::Result<DecryptedCipher> {
    // a value that fails to decrypt is left out, and kept in failed for
    // the command to decide whether it needed it
    let failed = Failures::default();
    let decrypt = |cipherstring: &str| {
        decryptor.decrypt(
            cipherstring,
            entry.key.as_deref(),
            entry.org_id.as_deref(),
        )
    };
    // folder name should always be decrypted with the local key because
    // folders are local to a specific user's vault, not the organization
    let folder = entry.folder.as_ref().and_then(|folder| {
        failed
            .record(EntryValue::Folder, decryptor.decrypt(folder, None, None))
    });
    // the custom fields and password history of an entry with master
    // password reprompt stay closed without the password, and are left out.
    // a custom field that fails otherwise keeps its place, with what of it
    // decrypted, so that the fields still line up with entry.fields
    let mut fields = vec![];
    for field in &entry.fields {
        let name = field.name.as_deref().map(decrypt).transpose();
        let value = field.value.as_deref().map(decrypt).transpose();
        if name.as_ref().is_err_and(is_closed)
            || value.as_ref().is_err_and(is_closed)
        {
            continue;
        }
        let i = fields.len();
        let name = failed.record(EntryValue::CustomName(i), name).flatten();
        let value = failed
            .record(EntryValue::Custom(i, name.clone()), value)
            .flatten();
        fields.push(DecryptedField {
            name,
            value,
            ty: field.ty,
            linked_id: field.linked_id,
        });
    }
    let notes = failed.field(
        Field::Notes,
        entry.notes.as_deref(),
        entry.key.as_deref(),
        entry.org_id.as_deref(),
        decryptor,
    );
    let history = entry
        .history
        .iter()
        .filter_map(|history_entry| {
            let password = decrypt(&history_entry.password);
            if password.as_ref().is_err_and(is_closed) {
                return None;
            }
            failed
                .record(EntryValue::History, password)
                .map(|password| DecryptedHistoryEntry {
                    last_used_date: history_entry.last_used_date.clone(),
                    password,
                })
        })
        .collect();

    let data = match &entry.data {
        rbw::db::EntryData::Login {
            username,
            password,
            totp,
            uris,
        } => DecryptedData::Login {
            username: failed.field(
                Field::Username,
                username.as_deref(),
                entry.key.as_deref(),
                entry.org_id.as_deref(),
                decryptor,
            ),
            password: failed.field(
                Field::Password,
                password.as_deref(),
                entry.key.as_deref(),
                entry.org_id.as_deref(),
                decryptor,
            ),
            totp: failed.field(
                Field::Totp,
                totp.as_deref(),
                entry.key.as_deref(),
                entry.org_id.as_deref(),
                decryptor,
            ),
            uris: uris
                .iter()
                .map(|s| {
                    failed
                        .field(
                            Field::Uris,
                            Some(&s.uri),
                            entry.key.as_deref(),
                            entry.org_id.as_deref(),
                            decryptor,
                        )
                        .map(|uri| DecryptedUri {
                            uri,
                            match_type: s.match_type,
                        })
                })
                .collect(),
        },
        rbw::db::EntryData::Card {
            cardholder_name,
            number,
            brand,
            exp_month,
            exp_year,
            code,
        } => DecryptedData::Card {
            cardholder_name: failed.field(
                Field::Cardholder,
                cardholder_name.as_deref(),
                entry.key.as_deref(),
                entry.org_id.as_deref(),
                decryptor,
            ),
            number: failed.field(
                Field::CardNumber,
                number.as_deref(),
                entry.key.as_deref(),
                entry.org_id.as_deref(),
                decryptor,
            ),
            brand: failed.field(
                Field::Brand,
                brand.as_deref(),
                entry.key.as_deref(),
                entry.org_id.as_deref(),
                decryptor,
            ),
            exp_month: failed.field(
                Field::ExpMonth,
                exp_month.as_deref(),
                entry.key.as_deref(),
                entry.org_id.as_deref(),
                decryptor,
            ),
            exp_year: failed.field(
                Field::ExpYear,
                exp_year.as_deref(),
                entry.key.as_deref(),
                entry.org_id.as_deref(),
                decryptor,
            ),
            code: failed.field(
                Field::Cvv,
                code.as_deref(),
                entry.key.as_deref(),
                entry.org_id.as_deref(),
                decryptor,
            ),
        },
        rbw::db::EntryData::Identity {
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
        } => DecryptedData::Identity {
            title: failed.field(
                Field::Title,
                title.as_deref(),
                entry.key.as_deref(),
                entry.org_id.as_deref(),
                decryptor,
            ),
            first_name: failed.field(
                Field::FirstName,
                first_name.as_deref(),
                entry.key.as_deref(),
                entry.org_id.as_deref(),
                decryptor,
            ),
            middle_name: failed.field(
                Field::MiddleName,
                middle_name.as_deref(),
                entry.key.as_deref(),
                entry.org_id.as_deref(),
                decryptor,
            ),
            last_name: failed.field(
                Field::LastName,
                last_name.as_deref(),
                entry.key.as_deref(),
                entry.org_id.as_deref(),
                decryptor,
            ),
            address1: failed.field(
                Field::Address1,
                address1.as_deref(),
                entry.key.as_deref(),
                entry.org_id.as_deref(),
                decryptor,
            ),
            address2: failed.field(
                Field::Address2,
                address2.as_deref(),
                entry.key.as_deref(),
                entry.org_id.as_deref(),
                decryptor,
            ),
            address3: failed.field(
                Field::Address3,
                address3.as_deref(),
                entry.key.as_deref(),
                entry.org_id.as_deref(),
                decryptor,
            ),
            city: failed.field(
                Field::City,
                city.as_deref(),
                entry.key.as_deref(),
                entry.org_id.as_deref(),
                decryptor,
            ),
            state: failed.field(
                Field::State,
                state.as_deref(),
                entry.key.as_deref(),
                entry.org_id.as_deref(),
                decryptor,
            ),
            postal_code: failed.field(
                Field::PostalCode,
                postal_code.as_deref(),
                entry.key.as_deref(),
                entry.org_id.as_deref(),
                decryptor,
            ),
            country: failed.field(
                Field::Country,
                country.as_deref(),
                entry.key.as_deref(),
                entry.org_id.as_deref(),
                decryptor,
            ),
            phone: failed.field(
                Field::Phone,
                phone.as_deref(),
                entry.key.as_deref(),
                entry.org_id.as_deref(),
                decryptor,
            ),
            email: failed.field(
                Field::Email,
                email.as_deref(),
                entry.key.as_deref(),
                entry.org_id.as_deref(),
                decryptor,
            ),
            ssn: failed.field(
                Field::Ssn,
                ssn.as_deref(),
                entry.key.as_deref(),
                entry.org_id.as_deref(),
                decryptor,
            ),
            license_number: failed.field(
                Field::License,
                license_number.as_deref(),
                entry.key.as_deref(),
                entry.org_id.as_deref(),
                decryptor,
            ),
            passport_number: failed.field(
                Field::Passport,
                passport_number.as_deref(),
                entry.key.as_deref(),
                entry.org_id.as_deref(),
                decryptor,
            ),
            username: failed.field(
                Field::Username,
                username.as_deref(),
                entry.key.as_deref(),
                entry.org_id.as_deref(),
                decryptor,
            ),
        },
        rbw::db::EntryData::SecureNote => DecryptedData::SecureNote {},
        rbw::db::EntryData::SshKey {
            public_key,
            fingerprint,
            private_key,
        } => DecryptedData::SshKey {
            public_key: failed.field(
                Field::PublicKey,
                public_key.as_deref(),
                entry.key.as_deref(),
                entry.org_id.as_deref(),
                decryptor,
            ),
            fingerprint: failed.field(
                Field::Fingerprint,
                fingerprint.as_deref(),
                entry.key.as_deref(),
                entry.org_id.as_deref(),
                decryptor,
            ),
            private_key: failed.field(
                Field::PrivateKey,
                private_key.as_deref(),
                entry.key.as_deref(),
                entry.org_id.as_deref(),
                decryptor,
            ),
        },
    };

    Ok(DecryptedCipher {
        id: entry.id.clone(),
        folder,
        name: decryptor.decrypt(
            &entry.name,
            entry.key.as_deref(),
            entry.org_id.as_deref(),
        )?,
        data,
        fields,
        notes,
        history,
        failed: failed.0.into_inner(),
    })
}

// The password and the notes of a login, from the text of `rbw edit` or
// `rbw add` without its help text (see without_help): the first line is the
// password, and the rest, after the blank lines that follow the password, the
// notes. Every other line is kept as it is, '#' or not; only blank lines at
// the end of the notes go.
fn parse_editor(contents: &str) -> (Option<String>, Option<String>) {
    let mut lines = contents.lines();
    let password = lines.next().map(std::string::ToString::to_string);
    (password, notes_from_lines(lines))
}

// The notes of a secure note, from the text of `rbw edit` or `rbw add`
// without its help text: blank lines at its start and end go, as in a
// login.
fn parse_notes_editor(contents: &str) -> Option<String> {
    notes_from_lines(contents.lines())
}

fn notes_from_lines<'a>(
    lines: impl Iterator<Item = &'a str>,
) -> Option<String> {
    let lines: Vec<&str> = lines.skip_while(|line| line.is_empty()).collect();
    let end = lines.iter().rposition(|line| !line.is_empty())? + 1;
    Some(lines[..end].join("\n"))
}

pub fn user_id(db: &rbw::db::Db) -> anyhow::Result<&str> {
    db.user_id.as_deref().with_context(|| {
        "user id is missing from the db, please run `rbw sync` first"
            .to_string()
    })
}

// Switches to tokens that a request had to refresh, for the requests after
// it. The library has already saved them.
pub fn update_tokens(
    tokens: Option<rbw::actions::RefreshedTokens>,
    access_token: &mut String,
    refresh_token: &mut String,
) {
    if let Some(tokens) = tokens {
        *access_token = tokens.access_token;
        *refresh_token = tokens.refresh_token;
    }
}

// For a V2 account, the sealed item to write for a new entry, which has no
// id, or for an edit of one (see Action::SealEntry). None for an entry to
// write as before, which every entry of a V1 account is.
pub fn seal_entry(
    db: &rbw::db::Db,
    entry: rbw::db::Entry,
) -> anyhow::Result<Option<rbw::api::SealedCipher>> {
    let was_sealed = entry.blob.is_some();
    if db.account_keys.is_none() && !was_sealed {
        return Ok(None);
    }
    let editing = !entry.id.is_empty();
    let sealed = crate::actions::seal_entry(entry).map_err(|e| {
        // the agent's copy of the entry, or the values rbw read of it, are
        // older than the vault the agent synced since: the entry changed
        // on the server, as the server would have said on writing it
        if editing
            && rbw::error::code(&e) == rbw::protocol::ErrorCode::StaleValue
        {
            log::debug!("{e:#}");
            anyhow::Error::new(rbw::error::Error::CipherOutOfDate)
                .context("the agent synced a newer version of the entry")
        } else {
            e
        }
    })?;
    // its values are those of a view, which only the agent can read
    if was_sealed && sealed.is_none() {
        return Err(anyhow::anyhow!("the agent didn't encrypt the entry"));
    }
    Ok(sealed)
}

// A new entry, as seal_entry takes it.
#[allow(clippy::too_many_arguments)]
pub fn new_entry(
    name: &str,
    data: &rbw::db::EntryData,
    fields: &[rbw::db::Field],
    notes: Option<&str>,
    folder_id: Option<&str>,
    favorite: bool,
    org: Option<&rbw::api::InOrganization>,
) -> rbw::db::Entry {
    rbw::db::Entry {
        id: String::new(),
        org_id: org.map(|org| org.org_id.clone()),
        collection_ids: vec![],
        folder: None,
        folder_id: folder_id.map(ToString::to_string),
        name: name.to_string(),
        data: data.clone(),
        fields: fields.to_vec(),
        notes: notes.map(ToString::to_string),
        history: vec![],
        key: None,
        master_password_reprompt: rbw::api::CipherRepromptType::None,
        revision_date: None,
        favorite,
        archived: false,
        read_only: false,
        blob: None,
        attachments: None,
    }
}

// The local copy of the vault, with views of its sealed items (see
// Action::OpenEntries) in place of the items, which the agent then decrypts
// like the others. Every caller has unlocked the agent first, and none
// saves this copy.
pub fn load_db() -> anyhow::Result<rbw::db::Db> {
    load_db_or_else(|entry, error| {
        log::warn!("skipping the entry {}: {}", entry.id, error.error);
    })
}

// The same, with each sealed entry that doesn't open, and so isn't in the
// db, going to `unopened` rather than to a warning.
pub fn load_db_or_else(
    unopened: impl FnMut(rbw::db::Entry, rbw::protocol::DecryptError),
) -> anyhow::Result<rbw::db::Db> {
    let config = rbw::config::Config::load()?;
    let mut db = config.email.as_ref().map_or_else(
        || Err(anyhow::anyhow!("failed to find email address in config")),
        |email| {
            rbw::db::Db::load(&config.server_name(), email)
                .map_err(anyhow::Error::new)
        },
    )?;
    open_sealed_entries(&mut db, crate::actions::open_entries, unopened)?;
    Ok(db)
}

fn open_sealed_entries(
    db: &mut rbw::db::Db,
    open: impl FnOnce(
        Vec<rbw::db::Entry>,
    ) -> anyhow::Result<
        Vec<Result<rbw::db::Entry, rbw::protocol::DecryptError>>,
    >,
    mut unopened: impl FnMut(rbw::db::Entry, rbw::protocol::DecryptError),
) -> anyhow::Result<()> {
    let sealed: Vec<_> = db
        .entries
        .iter()
        .filter(|entry| entry.blob.is_some())
        .cloned()
        .collect();
    if sealed.is_empty() {
        return Ok(());
    }
    let count = sealed.len();
    let mut opened = open(sealed)?.into_iter();
    if opened.len() != count {
        return Err(anyhow::anyhow!(
            "the agent opened {} entries of {count}",
            opened.len()
        ));
    }
    let mut failed = std::collections::HashSet::new();
    // in place, keeping the order of the local copy
    for entry in db.entries.iter_mut().filter(|entry| entry.blob.is_some()) {
        match opened.next().expect("as many as were sent") {
            Ok(view) if view.id == entry.id && view.blob == entry.blob => {
                // a view has no key, and needs none: the agent reads its
                // values whatever key a request names. The names and keys
                // of the item's attachments aren't among them, and are
                // under the item's key.
                let key = entry.key.take();
                *entry = rbw::db::Entry { key, ..view };
            }
            Ok(_) => {
                return Err(anyhow::anyhow!(
                    "the agent opened another entry than {}",
                    entry.id
                ));
            }
            // like an item of a type rbw-ng doesn't show, rather than
            // failing every command
            Err(error) => {
                failed.insert(entry.id.clone());
                unopened(entry.clone(), error);
            }
        }
    }
    db.entries.retain(|entry| !failed.contains(&entry.id));
    Ok(())
}

// What the db says of the login, without reading its entries.
pub fn load_db_meta() -> anyhow::Result<rbw::db::DbMeta> {
    let config = rbw::config::Config::load()?;
    config.email.as_ref().map_or_else(
        || Err(anyhow::anyhow!("failed to find email address in config")),
        |email| {
            rbw::db::Db::load_meta(&config.server_name(), email)
                .map_err(anyhow::Error::new)
        },
    )
}

fn remove_db() -> anyhow::Result<()> {
    let config = rbw::config::Config::load()?;
    config.email.as_ref().map_or_else(
        || Err(anyhow::anyhow!("failed to find email address in config")),
        |email| {
            // Held, or a process that saves tokens it refreshed could put
            // back what it read before
            rbw::db_file::Held::wait(rbw::dirs::db_file(
                &config.server_name(),
                email,
            ))
            .remove()
            .map_err(anyhow::Error::new)
        },
    )
}

#[cfg(test)]
mod test {
    use super::*;

    // A name written by someone else, as the agent would return it.
    const PAYLOAD: &str =
        "AUDIT\u{1b}]52;c;RVZJTA==\u{7}\rspoofed\u{1b}[2KEND";

    #[test]
    fn what_cant_be_removed_doesnt_keep_the_rest() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().unwrap();
        let folder = dir.path().join("profile");
        let elsewhere = dir.path().join("elsewhere");
        let kept = folder.join("locked");
        for folder in [&kept, &folder.join("open/deeper"), &elsewhere] {
            std::fs::create_dir_all(folder).unwrap();
        }
        for file in [
            &kept.join("stays"),
            &folder.join("a"),
            &folder.join("z"),
            &folder.join("open/deeper/file"),
            &elsewhere.join("file"),
        ] {
            std::fs::write(file, "").unwrap();
        }
        std::os::unix::fs::symlink(&elsewhere, folder.join("link")).unwrap();
        let mode = |mode| {
            std::fs::set_permissions(
                &kept,
                std::fs::Permissions::from_mode(mode),
            )
            .unwrap();
        };
        mode(0o500);
        // root removes it anyway
        if std::fs::write(kept.join("new"), "").is_err() {
            let mut errors = vec![];
            remove_folder(&folder, &mut errors);
            assert_eq!(errors.len(), 1, "{errors:?}");
            let error = format!("{:#}", errors[0]);
            assert!(error.contains("locked/stays: "), "{error}");
            let left: Vec<_> = std::fs::read_dir(&folder)
                .unwrap()
                .map(|entry| entry.unwrap().file_name())
                .collect();
            assert_eq!(left, ["locked"]);
        }
        mode(0o700);
        let mut errors = vec![];
        remove_folder(&folder, &mut errors);
        // nor is it an error that it is gone
        remove_folder(&folder, &mut errors);
        assert!(errors.is_empty(), "{errors:?}");
        assert!(!folder.exists() && elsewhere.join("file").exists());
    }

    #[test]
    fn several_errors_are_one_with_the_first_code() {
        let error = |text: &'static str| anyhow::anyhow!(text);
        assert!(all_errors(vec![]).is_ok());
        assert_eq!(
            all_errors(vec![error("a")]).unwrap_err().to_string(),
            "a"
        );
        let agent = rbw::error::coded(rbw::protocol::ErrorCode::Agent, "a");
        let both = all_errors(vec![agent, error("c").context("b")]);
        let both = both.unwrap_err();
        assert_eq!(both.to_string(), "a; b: c");
        assert_eq!(rbw::error::code(&both), rbw::protocol::ErrorCode::Agent);
    }

    #[test]
    fn a_sealed_entry_that_doesnt_open_is_told_apart() {
        let entry = |id: &str, blob: Option<&str>| rbw::db::Entry {
            id: id.to_string(),
            blob: blob.map(str::to_string),
            ..make_entry(id, None, None, &[]).0
        };
        let mut db = rbw::db::Db::new();
        db.entries = vec![
            entry("newer", Some("a")),
            entry("not sealed", None),
            entry("opens", Some("b")),
            entry("wrong key", Some("c")),
        ];
        let error = |error: &str, code| rbw::protocol::DecryptError {
            error: error.to_string(),
            code: Some(code),
        };
        let mut unopened = vec![];
        open_sealed_entries(
            &mut db,
            |sealed| {
                Ok(sealed
                    .into_iter()
                    .map(|entry| match entry.id.as_str() {
                        "newer" => Err(error(
                            "format version 2",
                            rbw::protocol::ErrorCode::Unsupported,
                        )),
                        "wrong key" => Err(error(
                            "invalid mac",
                            rbw::protocol::ErrorCode::Other,
                        )),
                        _ => Ok(entry),
                    })
                    .collect())
            },
            |entry, error| unopened.push((entry.id, error.code)),
        )
        .unwrap();
        let ids: Vec<_> =
            db.entries.iter().map(|entry| entry.id.as_str()).collect();
        assert_eq!(ids, ["not sealed", "opens"]);
        assert_eq!(
            unopened,
            [
                (
                    "newer".to_string(),
                    Some(rbw::protocol::ErrorCode::Unsupported)
                ),
                (
                    "wrong key".to_string(),
                    Some(rbw::protocol::ErrorCode::Other)
                ),
            ]
        );
    }

    #[test]
    fn a_list_line_cannot_carry_terminal_commands() {
        let line = super::list_line(&[PAYLOAD.to_string()], true);
        assert!(!line.contains('\u{1b}'), "{line:?}");
        assert!(!line.contains('\u{7}'), "{line:?}");
        assert!(!line.contains('\r'), "{line:?}");
        assert!(line.starts_with("AUDIT"), "{line:?}");
    }

    #[test]
    fn a_tab_in_a_field_cannot_make_a_column() {
        let line =
            super::list_line(&["a\tb".to_string(), "c".to_string()], true);
        assert_eq!(line, "a?b\tc");
    }

    #[test]
    fn a_piped_field_cannot_make_a_line_or_a_column() {
        let line = super::list_line(
            &["Bank\nMail\tmallory\r\n", "me\u{1b}[2K", "a\tb"],
            false,
        );
        // the other bytes are exact in a pipe
        assert_eq!(line, "Bank?Mail?mallory??\tme\u{1b}[2K\ta?b");
        let line = super::list_line(&[PAYLOAD], false);
        assert_eq!(line, PAYLOAD.replace('\r', "?"));
    }

    #[test]
    fn an_email_cannot_make_a_line_of_profiles() {
        let profile = Profile {
            profile: None,
            user_email: Some("me@a.example\nwork\tyou@a.example".to_string()),
            server_url: None,
            status: None,
        };
        for to_terminal in [false, true] {
            assert_eq!(
                profile.line(to_terminal),
                "(default)\tme@a.example?work?you@a.example"
            );
        }
    }

    // What `print` writes, to a pipe or a terminal, and whether a value lost
    // characters.
    fn printed(
        to_terminal: bool,
        print: impl FnOnce(&mut Output),
    ) -> (String, bool) {
        let mut buffer = vec![];
        let mut out = Output::new(&mut buffer, to_terminal, false);
        print(&mut out);
        let replaced = out.replaced;
        (String::from_utf8(buffer).unwrap(), replaced)
    }

    #[test]
    fn an_old_password_cannot_make_a_line_of_history() {
        let entry = |password: &str| DecryptedHistoryEntry {
            last_used_date: "2026-01-01T00:00:00Z".to_string(),
            password: password.to_string(),
        };
        for to_terminal in [false, true] {
            assert_eq!(
                printed(to_terminal, |out| out
                    .history(&entry("old\n2026-02-02T00:00:00Z: fake"))),
                (
                    "2026-01-01T00:00:00Z: old?2026-02-02T00:00:00Z: fake\n"
                        .to_string(),
                    true
                )
            );
        }
        assert_eq!(
            printed(false, |out| out.history(&entry("a\u{1b}b"))),
            ("2026-01-01T00:00:00Z: a\u{1b}b\n".to_string(), false)
        );
    }

    #[test]
    fn a_uri_cannot_make_a_line_among_the_others() {
        let uris = ["https://a.example\nhttps://b.example", "https://c"];
        for to_terminal in [false, true] {
            assert_eq!(
                printed(to_terminal, |out| {
                    for uri in uris {
                        out.list_line(uri);
                    }
                }),
                (
                    "https://a.example?https://b.example\nhttps://c\n"
                        .to_string(),
                    true
                )
            );
        }
        // a single value is exact in a pipe
        assert_eq!(
            printed(false, |out| {
                out.line("a\nb\tc");
            }),
            ("a\nb\tc\n".to_string(), false)
        );
    }

    // A login shared by someone else, whose one-line fields try to pass for
    // other lines of `rbw get --full`.
    fn shared_login(password: &str) -> DecryptedCipher {
        DecryptedCipher {
            id: "id".to_string(),
            folder: None,
            name: "name".to_string(),
            data: DecryptedData::Login {
                username: Some("me\nPassword: hunter2".to_string()),
                password: Some(password.to_string()),
                totp: None,
                uris: Some(vec![DecryptedUri {
                    uri: "https://example.com/\u{202e}lmth.xedni".to_string(),
                    match_type: None,
                }]),
            },
            fields: vec![DecryptedField {
                name: Some("pin\rPassword".to_string()),
                value: Some("1234\tNotes: none".to_string()),
                ty: Some(rbw::api::FieldType::Text),
                linked_id: None,
            }],
            notes: Some("first line\n\tsecond line".to_string()),
            history: vec![],
            failed: vec![],
        }
    }

    // What `rbw get --full` prints, and whether it would add the note that
    // characters were replaced.
    fn display_long(
        cipher: &DecryptedCipher,
        to_terminal: bool,
    ) -> (String, bool) {
        let mut printed = vec![];
        let mut out = Output::new(&mut printed, to_terminal, false);
        cipher.display_long("name", &mut out);
        let replaced = out.replaced;
        (String::from_utf8(printed).unwrap(), replaced)
    }

    fn custom_field(
        name: &str,
        value: Option<&str>,
        ty: rbw::api::FieldType,
        linked_id: Option<rbw::api::LinkedIdType>,
    ) -> DecryptedField {
        DecryptedField {
            name: Some(name.to_string()),
            value: value.map(str::to_string),
            ty: Some(ty),
            linked_id,
        }
    }

    // One custom field of each type.
    fn every_kind_of_field() -> Vec<DecryptedField> {
        use rbw::api::FieldType as T;
        vec![
            custom_field("pin", Some("1234"), T::Text, None),
            custom_field("secret", Some("s3cret"), T::Hidden, None),
            custom_field("empty", None, T::Text, None),
            custom_field("enabled", Some("true"), T::Boolean, None),
            custom_field("unset", None, T::Boolean, None),
            custom_field(
                "login",
                None,
                T::Linked,
                Some(rbw::api::LinkedIdType::LoginPassword),
            ),
        ]
    }

    const EVERY_KIND_OF_FIELD: [&str; 6] = [
        "pin: 1234",
        "secret: s3cret",
        "empty: ",
        "enabled: true",
        "unset: false",
        "login: (linked to password)",
    ];

    #[test]
    fn a_full_display_shows_the_custom_fields_of_every_kind_of_entry() {
        let login = shared_login("password");
        let with_data = |data| DecryptedCipher {
            data,
            fields: every_kind_of_field(),
            ..login.clone()
        };
        let lines = |cipher: &DecryptedCipher| {
            display_long(cipher, false)
                .0
                .lines()
                .map(str::to_string)
                .collect::<Vec<_>>()
        };
        let note = with_data(DecryptedData::SecureNote);
        let mut expected = EVERY_KIND_OF_FIELD.to_vec();
        expected.extend(["", "first line", "\tsecond line"]);
        assert_eq!(lines(&note), expected);
        // a note without custom fields shows only its text, as before
        let plain = DecryptedCipher {
            fields: vec![],
            ..note.clone()
        };
        assert_eq!(lines(&plain), ["first line", "\tsecond line"]);
        // and one without text only its fields
        let no_text = DecryptedCipher {
            notes: None,
            ..note
        };
        assert_eq!(lines(&no_text), EVERY_KIND_OF_FIELD);

        let card = with_data(DecryptedData::Card {
            cardholder_name: None,
            number: Some("4111".to_string()),
            brand: Some("Visa".to_string()),
            exp_month: None,
            exp_year: None,
            code: None,
        });
        let mut expected = vec!["4111", "Brand: Visa"];
        expected.extend(EVERY_KIND_OF_FIELD);
        expected.extend(["", "first line", "\tsecond line"]);
        assert_eq!(lines(&card), expected);

        let identity = with_data(DecryptedData::Identity {
            title: None,
            first_name: Some("Alex".to_string()),
            middle_name: None,
            last_name: None,
            address1: None,
            address2: None,
            address3: None,
            city: Some("Paris".to_string()),
            state: None,
            postal_code: None,
            country: None,
            phone: None,
            email: None,
            ssn: None,
            license_number: None,
            passport_number: None,
            username: None,
        });
        let mut expected = vec!["Alex", "City: Paris"];
        expected.extend(EVERY_KIND_OF_FIELD);
        expected.extend(["", "first line", "\tsecond line"]);
        assert_eq!(lines(&identity), expected);

        let login = with_data(login.data.clone());
        let printed = lines(&login);
        assert!(
            printed.windows(6).any(|lines| lines == EVERY_KIND_OF_FIELD),
            "{printed:?}"
        );
    }

    #[test]
    fn full_needs_the_custom_fields_of_every_kind_of_entry() {
        let mut note = make_full_entry("a");
        note.data = rbw::db::EntryData::SecureNote;
        let failed = decrypted_with(&note, |c| c == "a field value", None);
        let err = failed.require_full("a").unwrap_err();
        assert!(err.to_string().contains("custom field"), "{err}");
    }

    #[test]
    fn raw_output_has_the_type_of_custom_fields_of_every_kind_of_entry() {
        let note = DecryptedCipher {
            data: DecryptedData::SecureNote,
            fields: every_kind_of_field(),
            ..shared_login("password")
        };
        let json = serde_json::to_value(&note).unwrap();
        let types: Vec<_> = json["fields"]
            .as_array()
            .unwrap()
            .iter()
            .map(|field| field["type"].as_str().unwrap())
            .collect();
        assert_eq!(
            types,
            ["text", "hidden", "text", "boolean", "boolean", "linked"]
        );
        // the field's keys are as before
        assert_eq!(
            json["fields"][0],
            serde_json::json!({
                "name": "pin", "value": "1234", "type": "text",
                "linked_id": null,
            })
        );
        // and a linked one has what it links to
        assert_eq!(json["fields"][5]["linked_id"], 101);
    }

    #[test]
    fn get_field_prints_a_custom_field_as_before() {
        let note = DecryptedCipher {
            data: DecryptedData::SecureNote,
            fields: every_kind_of_field(),
            ..shared_login("password")
        };
        for (field, printed) in [
            ("pin", "1234\n"),
            ("secret", "s3cret\n"),
            ("empty", "\n"),
            ("enabled", "true\n"),
        ] {
            let mut out = vec![];
            note.display_field(
                "note",
                field,
                &mut Output::new(&mut out, false, false),
            )
            .unwrap();
            assert_eq!(String::from_utf8(out).unwrap(), printed, "{field}");
        }
    }

    // What --clipboard would copy of what `show` shows. Nothing is printed,
    // whether there is something to copy or not.
    fn copied(show: impl FnOnce(&mut Output)) -> anyhow::Result<String> {
        let mut printed = vec![];
        // a terminal changes nothing in what is copied
        let mut out = Output::new(&mut printed, true, true);
        show(&mut out);
        assert!(!out.replaced);
        let copied = out.copied().map(str::to_string);
        assert_eq!(printed, b"");
        copied
    }

    fn assert_nothing_to_copy(copied: anyhow::Result<String>, why: &str) {
        let err = copied.unwrap_err();
        assert_eq!(
            rbw::error::code(&err),
            rbw::protocol::ErrorCode::NotFound
        );
        assert_eq!(err.to_string(), why);
    }

    #[test]
    fn the_clipboard_gets_all_of_the_output_in_one_copy() {
        let login = shared_login("one\ntwo\r\n");
        // the values as they are, also those that a terminal wouldn't get
        assert_eq!(
            copied(|out| {
                login.display_long("name", out);
            })
            .unwrap(),
            "one\ntwo\r\n\n\
             Username: me\nPassword: hunter2\n\
             URI: https://example.com/\u{202e}lmth.xedni\n\
             pin\rPassword: 1234\tNotes: none\n\
             \n\
             first line\n\tsecond line"
        );
        assert_eq!(
            copied(|out| login.display_fields_list(out)).unwrap(),
            "username\nuris\npassword\nnotes\npin\rPassword"
        );
        let json = copied(|out| {
            login.display_json("name", None, vec![], out).unwrap();
        })
        .unwrap();
        assert!(json.ends_with('}'), "{json}");
        let json: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(json["data"]["password"], "one\ntwo\r\n");
        // only the line break that rbw adds is left out
        assert_eq!(
            copied(|out| {
                login.display_short("name", out);
            })
            .unwrap(),
            "one\ntwo\r\n"
        );
    }

    #[test]
    fn copying_a_value_the_entry_does_not_have_fails() {
        let mut login = shared_login("");
        let field = |login: &DecryptedCipher, field: &str| {
            copied(|out| login.display_field("name", field, out).unwrap())
        };
        // an empty value is one that it has
        assert_eq!(field(&login, "password").unwrap(), "");
        assert_nothing_to_copy(
            field(&login, "Totp"),
            "there is nothing to copy: entry for 'name' had no Totp",
        );
        assert_nothing_to_copy(
            field(&login, "nonsense"),
            "there is nothing to copy: entry for 'name' had no nonsense",
        );

        let DecryptedData::Login { password, .. } = &mut login.data else {
            panic!("not a login");
        };
        *password = None;
        assert_nothing_to_copy(
            copied(|out| {
                login.display_short("name", out);
            }),
            "there is nothing to copy: entry for 'name' had no password",
        );
        // --full has the rest
        assert!(copied(|out| {
            login.display_long("name", out);
        })
        .unwrap()
        .starts_with("Username: me\n"));

        let bare = DecryptedCipher {
            data: DecryptedData::SecureNote,
            fields: vec![],
            notes: None,
            ..login
        };
        assert_nothing_to_copy(
            copied(|out| bare.display_fields_list(out)),
            "there is nothing to copy",
        );
    }

    #[test]
    fn a_totp_secret_that_makes_no_code_fails_get_too() {
        let mut login = shared_login("password");
        let DecryptedData::Login { totp, .. } = &mut login.data else {
            panic!("not a login");
        };
        *totp = Some("not base32!".to_string());
        for clipboard in [false, true] {
            let mut printed = vec![];
            let mut out = Output::new(&mut printed, false, clipboard);
            login.display_field("name", "totp", &mut out).unwrap_err();
            assert_eq!(printed, b"");
        }
    }

    fn field_of(cipher: &DecryptedCipher, field: &str) -> String {
        let mut out = vec![];
        cipher
            .display_field(
                "entry",
                field,
                &mut Output::new(&mut out, false, false),
            )
            .unwrap();
        String::from_utf8(out).unwrap()
    }

    #[test]
    fn get_field_of_a_linked_field_prints_what_it_links_to() {
        use rbw::api::LinkedIdType as L;

        let linked =
            |id| custom_field("alias", None, rbw::api::FieldType::Linked, id);
        let login = DecryptedCipher {
            fields: every_kind_of_field(),
            ..shared_login("pass\nword")
        };
        assert_eq!(field_of(&login, "login"), "pass\nword\n");
        // only a linked field shows another value
        let text = DecryptedCipher {
            fields: vec![custom_field(
                "alias",
                Some("own"),
                rbw::api::FieldType::Text,
                Some(L::LoginPassword),
            )],
            ..login.clone()
        };
        assert_eq!(field_of(&text, "alias"), "own\n");

        let identity = DecryptedData::Identity {
            title: Some("Mx".to_string()),
            first_name: Some("Alex".to_string()),
            middle_name: None,
            last_name: Some("Martin".to_string()),
            address1: None,
            address2: None,
            address3: None,
            city: None,
            state: None,
            postal_code: None,
            country: None,
            phone: None,
            email: None,
            ssn: Some("1 23 45".to_string()),
            license_number: None,
            passport_number: None,
            username: None,
        };
        for (id, printed) in [
            (Some(L::IdentityFullName), "Mx Alex Martin\n"),
            (Some(L::IdentitySsn), "1 23 45\n"),
            // nothing there, or not read, or of another type of entry
            (Some(L::IdentityCity), "\n"),
            (Some(L::IdentityCompany), "\n"),
            (Some(L::LoginPassword), "\n"),
            (None, "\n"),
        ] {
            let identity = DecryptedCipher {
                data: identity.clone(),
                fields: vec![linked(id)],
                ..login.clone()
            };
            assert_eq!(field_of(&identity, "alias"), printed, "{id:?}");
        }
    }

    #[test]
    fn a_linked_field_needs_the_value_it_links_to() {
        let mut entry = make_full_entry("a");
        entry.fields[0].ty = Some(rbw::api::FieldType::Linked);
        entry.fields[0].value = None;
        entry.fields[0].linked_id =
            Some(rbw::api::LinkedIdType::LoginPassword);
        let code = rbw::protocol::ErrorCode::Unsupported;
        let failed =
            decrypted_with(&entry, |c| c == "a password", Some(&code));
        for (field, readable) in [
            ("a field name", false),
            ("password", false),
            ("a hidden name", true),
            ("username", true),
        ] {
            let result = failed.require_field("a", field);
            assert_eq!(result.is_ok(), readable, "{field}");
            if let Err(e) = result {
                assert_eq!(rbw::error::code(&e), code);
            }
        }
    }

    #[test]
    fn a_full_display_keeps_each_field_on_its_own_line() {
        let cipher = shared_login("pass\u{1b}]52;c;RVZJTA==\u{7}word");
        let (printed, replaced) = display_long(&cipher, true);
        assert_eq!(
            printed.lines().collect::<Vec<_>>(),
            [
                "pass?]52;c;RVZJTA==?word",
                "Username: me?Password: hunter2",
                "URI: https://example.com/?lmth.xedni",
                "pin?Password: 1234?Notes: none",
                "",
                // notes keep their line breaks and tabs
                "first line",
                "\tsecond line",
            ]
        );
        // the password on the screen isn't the password, so rbw says how to
        // get it
        assert!(replaced);
    }

    #[test]
    fn a_full_display_in_a_pipe_keeps_the_exact_bytes() {
        let password = "pass\u{1b}]52;c;RVZJTA==\u{7}word";
        let (printed, replaced) =
            display_long(&shared_login(password), false);
        assert_eq!(
            printed,
            format!(
                "{password}\n\
                 Username: me\nPassword: hunter2\n\
                 URI: https://example.com/\u{202e}lmth.xedni\n\
                 pin\rPassword: 1234\tNotes: none\n\
                 \n\
                 first line\n\tsecond line\n"
            )
        );
        assert!(!replaced);
    }

    #[test]
    fn a_field_name_alone_does_not_ask_for_the_note() {
        let mut cipher = shared_login("password");
        cipher.data = DecryptedData::Login {
            username: Some("me".to_string()),
            // a password may hold a tab, which a terminal only lays out
            password: Some("pass\tword".to_string()),
            totp: None,
            uris: None,
        };
        cipher.fields[0].value = Some("1234".to_string());
        let (printed, replaced) = display_long(&cipher, true);
        assert_eq!(
            printed,
            "pass\tword\nUsername: me\npin?Password: 1234\n\n\
             first line\n\tsecond line\n"
        );
        // what can be copied from the screen is the exact value
        assert!(!replaced);
    }

    #[test]
    fn names_in_an_ambiguity_error_stay_on_one_line() {
        let entries = [
            make_entry("one\nFAKE: line", Some("me"), None, &[]),
            make_entry("two\u{1b}[2K", None, None, &[]),
        ];
        // printed as text to a terminal, as main does
        let error = multiple_entries(&entries, &[], true).context("rbw get");
        assert_eq!(
            crate::text::error_message(&error, true),
            "rbw get: multiple entries found: me@one?FAKE: line, two?[2K"
        );
        // as JSON or in a pipe, the names are as the vault has them
        let error = multiple_entries(&entries, &[], false).context("rbw get");
        assert_eq!(
            crate::text::error_message(&error, false),
            "rbw get: multiple entries found: me@one\nFAKE: line, two\u{1b}[2K"
        );
    }

    #[test]
    fn an_ambiguity_with_a_shared_entry_says_where_each_is() {
        let mine = make_entry("GitHub", Some("alice"), None, &[]);
        let mut theirs = make_entry("GitHub", Some("alice"), None, &[]);
        theirs.0.org_id = Some("o1".to_string());
        let mut unknown = make_entry("GitHub", None, None, &[]);
        unknown.0.org_id = Some("o9".to_string());
        let orgs = [rbw::db::Organization {
            id: "o1".to_string(),
            name: "Fam\u{1b}[2Kily".to_string(),
        }];
        let entries = [mine.clone(), theirs.clone(), unknown.clone()];
        let expected = format!(
            "multiple entries found, and rbw doesn't choose among them as \
             one is in an organization, where others can add entries: give \
             the entry's whole name, the username, --folder, --org or \
             --collection, or the id of the one you mean:\n  {} \
             (personal): \"alice@GitHub\"\n  {} (organization \
             \"Fam\\u{{1b}}[2Kily\"): \"alice@GitHub\"\n  {} (organization \
             \"o9\"): \"GitHub\"",
            mine.0.id, theirs.0.id, unknown.0.id
        );
        for to_terminal in [true, false] {
            let error = multiple_entries(&entries, &orgs, to_terminal);
            assert_eq!(
                crate::text::error_message(&error, to_terminal),
                expected
            );
        }
        // a name or username another member chose can't make their entry
        // pass for another one, with quotes or lookalikes of them, or line
        // breaks: each entry is on a line that starts with its id and
        // where it is
        for forgery in [
            "bob\", {id} (personal): \"alice",
            "bob\u{ff02}, {id} (personal): \u{ff02}alice",
            "bob\n  {id} (personal): \"alice",
            "bob\r\n  {id} (personal): \"alice",
            "bob\u{2028}  {id} (personal): \"alice",
        ] {
            let mut forged = make_entry(
                "GitHub",
                Some(&forgery.replace("{id}", &theirs.0.id)),
                None,
                &[],
            );
            forged.0.org_id = Some("o1".to_string());
            for to_terminal in [true, false] {
                let message = crate::text::error_message(
                    &multiple_entries(
                        &[mine.clone(), forged.clone()],
                        &orgs,
                        to_terminal,
                    ),
                    to_terminal,
                );
                let lines: Vec<_> = message.lines().skip(1).collect();
                assert_eq!(lines.len(), 2, "{message}");
                assert!(
                    lines[0].starts_with(&format!(
                        "  {} (personal): ",
                        mine.0.id
                    )),
                    "{message}"
                );
                assert!(
                    lines[1].starts_with(&format!(
                        "  {} (organization ",
                        forged.0.id
                    )),
                    "{message}"
                );
            }
        }
    }

    #[test]
    fn the_agent_beside_rbw_is_found_through_links() {
        let dir = tempfile::tempdir().unwrap();
        let install = dir.path().join("install");
        let bin = dir.path().join("bin");
        std::fs::create_dir_all(&install).unwrap();
        std::fs::create_dir_all(&bin).unwrap();
        std::fs::write(install.join("rbw"), "").unwrap();
        std::os::unix::fs::symlink(install.join("rbw"), bin.join("rbw"))
            .unwrap();
        // an agent beside the link belongs to another install
        std::fs::write(bin.join("rbw-agent"), "").unwrap();
        assert_eq!(agent_beside(&bin.join("rbw")), None);

        std::fs::write(install.join("rbw-agent"), "").unwrap();
        let own = std::fs::canonicalize(&install).unwrap().join("rbw-agent");
        assert_eq!(agent_beside(&bin.join("rbw")), Some(own.clone()));
        assert_eq!(agent_beside(&install.join("rbw")), Some(own));
    }

    #[test]
    fn test_uri_checksum() {
        // the base64 sha256, as the official clients compute it. test
        // vectors from the Bitwarden SDK (bitwarden-vault, cipher/login.rs)
        assert_eq!(
            uri_checksum("https://example.com"),
            "EAaArVRs5qV39C9S3zO0z9ynVoWeZkuNfeMpsVDQnOk="
        );
        assert_eq!(
            uri_checksum("https://test.com"),
            "OWk2vQvwYD1nhLZdA+ltrpBWbDa2JmHyjUEWxRZSS8w="
        );
    }

    #[test]
    fn test_password_change() {
        use PasswordChange::{Changed, Unchanged};
        // no password before or after
        assert_eq!(password_change(None, None, None), Unchanged);
        assert_eq!(password_change(None, None, Some("")), Unchanged);
        // the same password
        assert_eq!(
            password_change(Some("2.a"), Some("a"), Some("a")),
            Unchanged
        );
        // a new, changed or removed password
        assert_eq!(
            password_change(None, None, Some("a")),
            Changed(Some("a"))
        );
        assert_eq!(
            password_change(Some("2.a"), Some("a"), Some("b")),
            Changed(Some("b"))
        );
        assert_eq!(
            password_change(Some("2.a"), Some("a"), None),
            Changed(None)
        );
        assert_eq!(
            password_change(Some("2.a"), Some("a"), Some("")),
            Changed(None)
        );
        // a password that couldn't be decrypted can't be compared
        assert_eq!(
            password_change(Some("2.a"), None, Some("a")),
            Changed(Some("a"))
        );
        assert_eq!(password_change(Some("2.a"), None, None), Changed(None));
    }

    #[test]
    fn test_parse_uri_lines() {
        assert_eq!(parse_uri_lines(None), Vec::<&str>::new());
        assert_eq!(
            parse_uri_lines(Some(" https://a \n\n\thttps://b\r\n")),
            ["https://a", "https://b"]
        );
    }

    #[test]
    fn test_check_custom_field_value() {
        use rbw::api::FieldType;
        for ty in [None, Some(FieldType::Text), Some(FieldType::Hidden)] {
            assert!(check_custom_field_value("f", ty, Some("yes")).is_ok());
            assert!(check_custom_field_value("f", ty, None).is_ok());
        }
        let boolean = Some(FieldType::Boolean);
        assert!(check_custom_field_value("f", boolean, Some("true")).is_ok());
        assert!(check_custom_field_value("f", boolean, Some("false")).is_ok());
        assert!(check_custom_field_value("f", boolean, Some("yes")).is_err());
        assert!(check_custom_field_value("f", boolean, None).is_err());
    }

    #[test]
    fn test_check_new_field_names() {
        assert!(check_new_field_names([]).is_ok());
        assert!(check_new_field_names(["a", "b", "A"]).is_ok());
        let err = check_new_field_names(["a", "b", "a"]).unwrap_err();
        assert_eq!(
            err.to_string(),
            "custom field 'a' is given more than once"
        );
    }

    #[test]
    fn test_parse_piped_field_value() {
        assert_eq!(
            parse_piped_field_value("s3cr3t\n"),
            Some("s3cr3t".into())
        );
        assert_eq!(
            parse_piped_field_value("s3cr3t\r\n"),
            Some("s3cr3t".into())
        );
        assert_eq!(parse_piped_field_value("s3cr3t"), Some("s3cr3t".into()));
        assert_eq!(parse_piped_field_value("#abc\n"), Some("#abc".into()));
        assert_eq!(
            parse_piped_field_value("line1\n# line2\n"),
            Some("line1\n# line2".into())
        );
        assert_eq!(parse_piped_field_value("a\n\n"), Some("a\n".into()));
        assert_eq!(parse_piped_field_value("\n"), None);
        assert_eq!(parse_piped_field_value(""), None);
    }

    #[test]
    fn test_find_custom_field() {
        let names = [
            Some("DB_PASSWORD_RO"),
            Some("DB_PASSWORD"),
            None,
            Some("api_key"),
            Some("Token"),
            Some("token"),
        ];
        assert_eq!(
            find_custom_field(&names, "DB_PASSWORD").unwrap(),
            Some(1)
        );
        assert_eq!(
            find_custom_field(&names, "DB_PASSWORD_RO").unwrap(),
            Some(0)
        );
        assert_eq!(find_custom_field(&names, "API_KEY").unwrap(), Some(3));
        assert_eq!(find_custom_field(&names, "token").unwrap(), Some(5));
        assert!(find_custom_field(&names, "TOKEN").is_err());
        assert_eq!(find_custom_field(&names, "api").unwrap(), None);
        assert_eq!(find_custom_field(&names, "db_pass").unwrap(), None);
        assert_eq!(find_custom_field(&names, "missing").unwrap(), None);
    }

    #[test]
    fn test_field_target() {
        let login = DecryptedData::Login {
            username: None,
            password: None,
            totp: None,
            uris: None,
        };
        let note = DecryptedData::SecureNote;
        assert_eq!(
            field_target("password", &login),
            FieldTarget::Builtin(Field::Password)
        );
        assert_eq!(
            field_target("notes", &note),
            FieldTarget::Builtin(Field::Notes)
        );
        assert_eq!(
            field_target("name", &note),
            FieldTarget::Builtin(Field::Name)
        );
        assert_eq!(field_target("PASSWORD", &note), FieldTarget::Custom);
        assert_eq!(field_target("email", &login), FieldTarget::Custom);
        assert_eq!(field_target("DB_PASSWORD", &login), FieldTarget::Custom);
    }

    #[test]
    fn test_parse_field_value() {
        fn parse(contents: &str) -> Option<String> {
            parse_field_value(contents, HELP_FIELD)
        }
        assert_eq!(parse("hello\n"), Some("hello".into()));
        assert_eq!(parse("line1\nline2\n"), Some("line1\nline2".into()));
        // what the editor holds before any change
        assert_eq!(
            parse(&format!("#Xk9-secret\n{HELP_FIELD}")),
            Some("#Xk9-secret".into())
        );
        assert_eq!(
            parse(&format!("# Heading\ntext\n{HELP_FIELD}")),
            Some("# Heading\ntext".into())
        );
        assert_eq!(parse(&format!("\n{HELP_FIELD}")), None);
        assert_eq!(parse(""), None);
    }

    #[test]
    fn test_find_entry() {
        let entries = &[
            make_entry("github", Some("foo"), None, &[]),
            make_entry("gitlab", Some("foo"), None, &[]),
            make_entry("gitlab", Some("bar"), None, &[]),
            make_entry("gitter", Some("baz"), None, &[]),
            make_entry("git", Some("foo"), None, &[]),
            make_entry("bitwarden", None, None, &[]),
            make_entry("github", Some("foo"), Some("websites"), &[]),
            make_entry("github", Some("foo"), Some("ssh"), &[]),
            make_entry("github", Some("root"), Some("ssh"), &[]),
            make_entry("codeberg", Some("foo"), None, &[]),
            make_entry("codeberg", None, None, &[]),
            make_entry("1password", Some("foo"), None, &[]),
            make_entry("1password", None, Some("foo"), &[]),
        ];

        assert!(
            one_match(entries, "github", Some("foo"), None, 0, false),
            "foo@github"
        );
        assert!(
            one_match(entries, "GITHUB", Some("foo"), None, 0, true),
            "foo@GITHUB"
        );
        assert!(one_match(entries, "github", None, None, 0, false), "github");
        assert!(one_match(entries, "GITHUB", None, None, 0, true), "GITHUB");
        assert!(
            one_match(entries, "gitlab", Some("foo"), None, 1, false),
            "foo@gitlab"
        );
        assert!(
            one_match(entries, "GITLAB", Some("foo"), None, 1, true),
            "foo@GITLAB"
        );
        assert!(
            one_match(entries, "git", Some("bar"), None, 2, false),
            "bar@git"
        );
        assert!(
            one_match(entries, "GIT", Some("bar"), None, 2, true),
            "bar@GIT"
        );
        assert!(
            one_match(entries, "gitter", Some("ba"), None, 3, false),
            "ba@gitter"
        );
        assert!(
            one_match(entries, "GITTER", Some("ba"), None, 3, true),
            "ba@GITTER"
        );
        assert!(
            one_match(entries, "git", Some("foo"), None, 4, false),
            "foo@git"
        );
        assert!(
            one_match(entries, "GIT", Some("foo"), None, 4, true),
            "foo@GIT"
        );
        assert!(one_match(entries, "git", None, None, 4, false), "git");
        assert!(one_match(entries, "GIT", None, None, 4, true), "GIT");
        assert!(
            one_match(entries, "bitwarden", None, None, 5, false),
            "bitwarden"
        );
        assert!(
            one_match(entries, "BITWARDEN", None, None, 5, true),
            "BITWARDEN"
        );
        assert!(
            one_match(
                entries,
                "github",
                Some("foo"),
                Some("websites"),
                6,
                false
            ),
            "websites/foo@github"
        );
        assert!(
            one_match(
                entries,
                "GITHUB",
                Some("foo"),
                Some("websites"),
                6,
                true
            ),
            "websites/foo@GITHUB"
        );
        assert!(
            one_match(entries, "github", Some("foo"), Some("ssh"), 7, false),
            "ssh/foo@github"
        );
        assert!(
            one_match(entries, "GITHUB", Some("foo"), Some("ssh"), 7, true),
            "ssh/foo@GITHUB"
        );
        assert!(
            one_match(entries, "github", Some("root"), None, 8, false),
            "ssh/root@github"
        );
        assert!(
            one_match(entries, "GITHUB", Some("root"), None, 8, true),
            "ssh/root@GITHUB"
        );

        assert!(
            no_matches(entries, "gitlab", Some("baz"), None, false),
            "baz@gitlab"
        );
        assert!(
            no_matches(entries, "GITLAB", Some("baz"), None, true),
            "baz@"
        );
        assert!(
            no_matches(entries, "bitbucket", Some("foo"), None, false),
            "foo@bitbucket"
        );
        assert!(
            no_matches(entries, "BITBUCKET", Some("foo"), None, true),
            "foo@BITBUCKET"
        );
        assert!(
            no_matches(entries, "github", Some("foo"), Some("bar"), false),
            "bar/foo@github"
        );
        assert!(
            no_matches(entries, "GITHUB", Some("foo"), Some("bar"), true),
            "bar/foo@"
        );
        assert!(
            no_matches(entries, "gitlab", Some("foo"), Some("bar"), false),
            "bar/foo@gitlab"
        );
        assert!(
            no_matches(entries, "GITLAB", Some("foo"), Some("bar"), true),
            "bar/foo@GITLAB"
        );

        assert!(many_matches(entries, "gitlab", None, None, false), "gitlab");
        assert!(many_matches(entries, "gitlab", None, None, true), "GITLAB");
        assert!(
            many_matches(entries, "gi", Some("foo"), None, false),
            "foo@gi"
        );
        assert!(
            many_matches(entries, "GI", Some("foo"), None, true),
            "foo@GI"
        );
        assert!(
            many_matches(entries, "git", Some("ba"), None, false),
            "ba@git"
        );
        assert!(
            many_matches(entries, "GIT", Some("ba"), None, true),
            "ba@GIT"
        );
        assert!(
            many_matches(entries, "github", Some("foo"), Some("s"), false),
            "s/foo@github"
        );
        assert!(
            many_matches(entries, "GITHUB", Some("foo"), Some("s"), true),
            "s/foo@GITHUB"
        );

        assert!(
            one_match(entries, "codeberg", Some("foo"), None, 9, false),
            "foo@codeberg"
        );
        assert!(
            one_match(entries, "codeberg", None, None, 10, false),
            "codeberg"
        );
        assert!(
            no_matches(entries, "codeberg", Some("bar"), None, false),
            "bar@codeberg"
        );

        assert!(
            many_matches(entries, "1password", None, None, false),
            "1password"
        );
    }

    #[test]
    fn test_find_by_uuid() {
        let entries = &[
            make_entry("github", Some("foo"), None, &[]),
            make_entry("gitlab", Some("foo"), None, &[]),
            make_entry("gitlab", Some("bar"), None, &[]),
            make_entry(
                "12345678-1234-1234-1234-1234567890ab",
                None,
                None,
                &[],
            ),
            make_entry(
                "12345678-1234-1234-1234-1234567890AC",
                None,
                None,
                &[],
            ),
            make_entry("123456781234123412341234567890AD", None, None, &[]),
        ];

        assert!(
            one_match(entries, &entries[0].0.id, None, None, 0, false),
            "foo@github"
        );
        assert!(
            one_match(entries, &entries[1].0.id, None, None, 1, false),
            "foo@gitlab"
        );
        assert!(
            one_match(entries, &entries[2].0.id, None, None, 2, false),
            "bar@gitlab"
        );

        assert!(
            one_match(
                entries,
                &entries[0].0.id.to_uppercase(),
                None,
                None,
                0,
                false
            ),
            "foo@github"
        );
        assert!(
            one_match(
                entries,
                &entries[0].0.id.to_lowercase(),
                None,
                None,
                0,
                false
            ),
            "foo@github"
        );

        assert!(one_match(entries, &entries[3].0.id, None, None, 3, false));
        assert!(one_match(
            entries,
            "12345678-1234-1234-1234-1234567890ab",
            None,
            None,
            3,
            false
        ));
        assert!(no_matches(
            entries,
            "12345678-1234-1234-1234-1234567890AB",
            None,
            None,
            false
        ));
        assert!(one_match(
            entries,
            "12345678-1234-1234-1234-1234567890AB",
            None,
            None,
            3,
            true
        ));
        assert!(one_match(entries, &entries[4].0.id, None, None, 4, false));
        assert!(one_match(
            entries,
            "12345678-1234-1234-1234-1234567890AC",
            None,
            None,
            4,
            false
        ));
        assert!(one_match(entries, &entries[5].0.id, None, None, 5, false));
        assert!(one_match(
            entries,
            "123456781234123412341234567890AD",
            None,
            None,
            5,
            false
        ));
    }

    // An archived login with the name and the address of a live one, as
    // after replacing an account.
    fn readable(
        entries: &[(rbw::db::Entry, DecryptedSearchCipher)],
    ) -> Found {
        Found {
            entries: entries.to_vec(),
            unreadable: vec![],
        }
    }

    fn live_and_archived() -> (
        Vec<(rbw::db::Entry, DecryptedSearchCipher)>,
        Vec<(rbw::db::Entry, DecryptedSearchCipher)>,
    ) {
        let site = [("https://example.com", None)];
        let live = make_entry("example", Some("me"), None, &site);
        let mut archived = make_entry("example", Some("me"), None, &site);
        archived.0.archived = true;
        let mut retired = make_entry("retired", Some("me"), None, &[]);
        retired.0.archived = true;
        (vec![live], vec![archived, retired])
    }

    #[test]
    fn a_lookup_by_name_or_address_leaves_archived_entries_out() {
        let (live, archived) = live_and_archived();
        for needle in ["example", "https://example.com/login"] {
            let found = find_discoverable_entry(
                &readable(&live),
                || Ok(readable(&archived)),
                &parse_needle(needle).unwrap(),
                None,
                None,
                false,
                &[],
            )
            .unwrap();
            assert!(entries_eq(&found, &live[0]), "{needle}");
            // both together are what made the lookup ambiguous
            let all: Vec<_> = live.iter().chain(&archived).cloned().collect();
            assert!(
                many_matches(&all, needle, None, None, false),
                "{needle}"
            );
        }
    }

    // Looks `needle` up among live entries named `live` and archived ones
    // named `archived`.
    fn lookup(
        live: &[&str],
        archived: &[&str],
        needle: &str,
    ) -> anyhow::Result<String> {
        let entries = |names: &[&str], archived| {
            names
                .iter()
                .map(|name| {
                    let mut entry = make_entry(name, None, None, &[]);
                    entry.0.archived = archived;
                    entry
                })
                .collect::<Vec<_>>()
        };
        let hidden = entries(archived, true);
        find_discoverable_entry(
            &readable(&entries(live, false)),
            || Ok(readable(&hidden)),
            &parse_needle(needle).unwrap(),
            None,
            None,
            false,
            &[],
        )
        .map(|(_, found)| found.name)
    }

    #[track_caller]
    fn archived_error(result: anyhow::Result<String>) {
        let message = format!("{:#}", result.unwrap_err());
        assert!(message.contains("an archived entry matches"), "{message}");
    }

    #[test]
    fn an_archived_exact_match_stops_the_lookup_before_live_partial_ones() {
        // rbw get, edit or remove foo must not act on foobar instead
        archived_error(lookup(&["foobar"], &["foo"], "foo"));
        // nor make it an ambiguity between live entries
        archived_error(lookup(&["foobar", "foobaz"], &["foo"], "foo"));
        // a live exact match wins over an archived one, without an error
        assert_eq!(lookup(&["foo"], &["foo"], "foo").unwrap(), "foo");
        assert_eq!(
            lookup(&["foo", "foobar"], &["foo"], "foo").unwrap(),
            "foo"
        );
        // when neither matches exactly, the live partial match decides
        assert_eq!(
            lookup(&["foobar"], &["foobaz"], "foo").unwrap(),
            "foobar"
        );
        archived_error(lookup(&["bar"], &["foobaz"], "foo"));
        let error = lookup(&["bar"], &["baz"], "foo").unwrap_err();
        assert_eq!(format!("{error:#}"), "no entry found");
    }

    #[test]
    fn a_lookup_that_only_an_archived_entry_matches_says_so() {
        let (live, archived) = live_and_archived();
        let error = find_discoverable_entry(
            &readable(&live),
            || Ok(readable(&archived)),
            &parse_needle("retired").unwrap(),
            Some("me"),
            None,
            false,
            &[],
        )
        .unwrap_err();
        let message = format!("{error:#}");
        assert!(message.starts_with("no entry found"), "{message}");
        assert!(message.contains("archived"), "{message}");
        assert!(message.contains("rbw list --archived"), "{message}");
        // the code of no entry found
        assert_eq!(
            rbw::error::code(&error),
            rbw::error::code(&anyhow::anyhow!("no entry found"))
        );

        // nothing matches at all: the archived entries change nothing
        let error = find_discoverable_entry(
            &readable(&live),
            || Ok(readable(&archived)),
            &parse_needle("nothing").unwrap(),
            None,
            None,
            false,
            &[],
        )
        .unwrap_err();
        assert_eq!(format!("{error:#}"), "no entry found");

        // and they aren't decrypted when a discoverable entry matches
        find_discoverable_entry(
            &readable(&live),
            || panic!("decrypted the archived entries"),
            &parse_needle("example").unwrap(),
            None,
            None,
            false,
            &[],
        )
        .unwrap();
    }

    // An entry named `name`, in the folder `folder`, as the vault has
    // them: old_format_agent decrypts them to themselves.
    fn stored_entry(name: &str, folder: Option<&str>) -> rbw::db::Entry {
        let mut entry = make_entry("", None, None, &[]).0;
        entry.name = name.to_string();
        entry.folder = folder.map(str::to_string);
        entry.folder_id = folder.map(|_| "f1".to_string());
        entry
    }

    // A login named `name`, with `username` and `uris`, as the vault has
    // them (see stored_entry).
    fn stored_login(
        name: &str,
        username: Option<&str>,
        folder: Option<&str>,
        uris: &[&str],
    ) -> rbw::db::Entry {
        let mut entry = stored_entry(name, folder);
        entry.data = rbw::db::EntryData::Login {
            username: username.map(str::to_string),
            password: None,
            totp: None,
            uris: uris
                .iter()
                .map(|uri| rbw::db::Uri {
                    uri: (*uri).to_string(),
                    match_type: None,
                    uri_checksum: None,
                })
                .collect(),
        };
        entry
    }

    fn stored_note(name: &str) -> rbw::db::Entry {
        let mut entry = stored_entry(name, None);
        entry.data = rbw::db::EntryData::SecureNote;
        entry
    }

    // stands in for the agent: a cipherstring decrypts to itself, except
    // one that starts with "old", which is in a format rbw doesn't decrypt,
    // and one that starts with "bad", which doesn't decrypt
    #[allow(clippy::unnecessary_wraps)]
    fn old_format_agent(
        items: Vec<rbw::protocol::DecryptItem>,
    ) -> anyhow::Result<Vec<Result<String, rbw::protocol::DecryptError>>>
    {
        Ok(items
            .into_iter()
            .map(|item| {
                if item.cipherstring.starts_with("bad") {
                    Err(rbw::protocol::DecryptError {
                        error: "invalid mac".to_string(),
                        code: None,
                    })
                } else if item.cipherstring.starts_with("old") {
                    Err(rbw::protocol::DecryptError {
                        error: "cipherstring type 0 too old\n\nPlease \
                                rotate your account encryption key"
                            .to_string(),
                        code: Some(rbw::protocol::ErrorCode::Unsupported),
                    })
                } else {
                    Ok(item.cipherstring)
                }
            })
            .collect())
    }

    // Looks `needle` up among `entries` as rbw get, edit and remove do:
    // they all find their entry with find_entry, through find_db_entry.
    fn find_stored(
        entries: &[rbw::db::Entry],
        needle: &str,
        folder: Option<&str>,
    ) -> anyhow::Result<rbw::db::Entry> {
        find_stored_as(entries, needle, None, folder)
    }

    fn find_stored_as(
        entries: &[rbw::db::Entry],
        needle: &str,
        username: Option<&str>,
        folder: Option<&str>,
    ) -> anyhow::Result<rbw::db::Entry> {
        find_stored_in(entries, needle, username, folder, None, None)
    }

    // with --org and --collection
    fn find_stored_in(
        entries: &[rbw::db::Entry],
        needle: &str,
        username: Option<&str>,
        folder: Option<&str>,
        org: Option<&str>,
        collection: Option<&str>,
    ) -> anyhow::Result<rbw::db::Entry> {
        let mut db = crate::orgs::test::db();
        db.entries = entries.to_vec();
        let names = crate::orgs::test::names(&db);
        let scope =
            crate::orgs::Scope::new(&db, &names, org, collection, false)
                .unwrap();
        find_db_entry_with(
            &db,
            parse_needle(needle).unwrap(),
            username,
            folder,
            &scope,
            false,
            &old_format_agent,
        )
    }

    #[track_caller]
    fn might_be(result: anyhow::Result<rbw::db::Entry>, ids: &[&str]) {
        let error = result.unwrap_err();
        assert_eq!(
            rbw::error::code(&error),
            rbw::protocol::ErrorCode::Unsupported
        );
        let message = format!("{error:#}");
        assert!(message.contains("can't tell which entry"), "{message}");
        assert!(message.contains(" id"), "{message}");
        assert!(message.contains("rotating the key"), "{message}");
        for id in ids {
            assert!(message.contains(id), "{message}");
        }
    }

    // a lookup that nothing matches, which says what rbw couldn't read
    #[track_caller]
    fn none_but(result: anyhow::Result<rbw::db::Entry>, ids: &[&str]) {
        let error = result.unwrap_err();
        assert_eq!(
            rbw::error::code(&error),
            rbw::error::code(&anyhow::anyhow!("no entry found"))
        );
        let message = format!("{error:#}");
        assert!(message.starts_with("no entry found"), "{message}");
        for id in ids {
            assert!(message.contains(id), "{message}");
        }
    }

    #[test]
    fn an_entry_rbw_cant_read_stops_a_lookup_before_partial_matches() {
        // rbw remove GitHub must not remove GitHub Enterprise when the
        // entry named GitHub is one whose name rbw can't read
        let unreadable = stored_entry("old GitHub", None);
        let enterprise = stored_entry("GitHub Enterprise", None);
        let entries = [unreadable.clone(), enterprise.clone()];
        might_be(find_stored(&entries, "GitHub", None), &[&unreadable.id]);
        let message = format!(
            "{:#}",
            find_stored(&entries, "GitHub", None).unwrap_err()
        );
        assert!(message.contains("exact name, or give its id"), "{message}");
        // when nothing matches at all, nothing could be found wrongly: no
        // entry is found, and the error says what rbw couldn't read
        none_but(find_stored(&entries, "nothing", None), &[&unreadable.id]);
        // or when it is archived
        let mut archived = unreadable.clone();
        archived.archived = true;
        might_be(
            find_stored(&[archived, enterprise.clone()], "GitHub", None),
            &[&unreadable.id],
        );
        // its id still finds it, to fail on what can't be read
        assert_eq!(
            find_stored(&entries, &unreadable.id, None).unwrap(),
            unreadable
        );
        // and without it, the partial match is found as before
        assert_eq!(
            find_stored(std::slice::from_ref(&enterprise), "GitHub", None)
                .unwrap(),
            enterprise
        );
    }

    #[test]
    fn several_exact_matches_never_fall_through_to_a_partial_one() {
        // rbw remove GitHub must not remove the note
        let alice = stored_login("GitHub", Some("alice"), None, &[]);
        let bob = stored_login("GitHub", Some("bob"), None, &[]);
        let note = stored_note("GitHub recovery codes");
        let entries = [alice.clone(), bob.clone(), note.clone()];
        let error = find_stored(&entries, "GitHub", None).unwrap_err();
        let message = format!("{error:#}");
        assert!(message.starts_with("multiple entries found"), "{message}");
        assert!(!message.contains("recovery"), "{message}");
        assert_eq!(
            rbw::error::code(&error),
            rbw::error::code(&anyhow::anyhow!("no entry found"))
        );
        // a username still settles it, and the partial match is found
        // when nothing matches exactly
        assert_eq!(
            find_stored_as(&entries, "GitHub", Some("bob"), None).unwrap(),
            bob
        );
        assert_eq!(find_stored(&entries, "recovery", None).unwrap(), note);
        // and so are partial matches that a filter settles
        assert_eq!(
            find_stored_as(&entries, "Git", Some("alice"), None).unwrap(),
            alice
        );
    }

    // An entry of the organization o1 (Family), in its collection c1, as
    // another member could share it: it is in no folder for this account.
    fn org_login(name: &str, username: Option<&str>) -> rbw::db::Entry {
        let mut entry = stored_login(name, username, None, &[]);
        entry.org_id = Some("o1".to_string());
        entry.collection_ids = vec!["c1".to_string()];
        entry
    }

    #[track_caller]
    fn ambiguous(result: anyhow::Result<rbw::db::Entry>, ids: &[&str]) {
        let error = result.unwrap_err();
        let message = format!("{error:#}");
        assert!(message.starts_with("multiple entries found"), "{message}");
        assert_eq!(
            rbw::error::code(&error),
            rbw::error::code(&anyhow::anyhow!("no entry found"))
        );
        for id in ids {
            assert!(message.contains(id), "{message}");
        }
    }

    #[test]
    fn a_shared_entry_never_wins_a_tie_break() {
        // another member of an organization shares an entry with the name
        // of one of this account's and no username: rbw edit GitHub must
        // not save a new password in it
        let mine = stored_login("GitHub", Some("alice"), None, &[]);
        let theirs = org_login("GitHub", None);
        ambiguous(
            find_stored(&[mine.clone(), theirs.clone()], "GitHub", None),
            &[&mine.id, &theirs.id],
        );
        // or with this account's username: a shared entry is in no folder
        // for this account, and its own is in one
        let mut filed = stored_login("GitHub", Some("alice"), None, &[]);
        filed.folder = Some("Work".to_string());
        filed.folder_id = Some("f1".to_string());
        let theirs = org_login("GitHub", Some("alice"));
        let entries = [filed.clone(), theirs.clone()];
        ambiguous(find_stored(&entries, "GitHub", None), &[]);
        ambiguous(
            find_stored_as(&entries, "GitHub", Some("alice"), None),
            &[&filed.id, &theirs.id],
        );
        // what tells them apart still finds each
        assert_eq!(
            find_stored_as(&entries, "GitHub", Some("alice"), Some("Work"))
                .unwrap(),
            filed
        );
        assert_eq!(
            find_stored_in(&entries, "GitHub", None, None, Some("o1"), None)
                .unwrap(),
            theirs
        );
        assert_eq!(find_stored(&entries, &theirs.id, None).unwrap(), theirs);
        // and so does a username, when it is the shared entry's only
        let mine = stored_login("GitHub", Some("alice"), None, &[]);
        let theirs = org_login("GitHub", None);
        let bob = org_login("GitHub", Some("bob"));
        let entries = [mine.clone(), theirs, bob.clone()];
        assert_eq!(
            find_stored_as(&entries, "GitHub", Some("alice"), None).unwrap(),
            mine
        );
        assert_eq!(
            find_stored_as(&entries, "GitHub", Some("bob"), None).unwrap(),
            bob
        );
        // by address too
        let mine = stored_login(
            "GitHub",
            Some("alice"),
            Some("Work"),
            &["https://github.com"],
        );
        let mut theirs = stored_login(
            "Code",
            Some("alice"),
            None,
            &["https://github.com"],
        );
        theirs.org_id = Some("o1".to_string());
        theirs.collection_ids = vec!["c1".to_string()];
        ambiguous(
            find_stored_as(
                &[mine.clone(), theirs.clone()],
                "https://github.com/login",
                Some("alice"),
                None,
            ),
            &[&mine.id, &theirs.id],
        );
    }

    #[test]
    fn a_tie_break_among_shared_entries_is_off_in_an_organization_too() {
        // another member of the organization can add an entry with the
        // name in another of its collections, which --org and
        // --collection don't tell apart from the one meant
        let root = org_login("AWS", None);
        let admin = org_login("AWS", Some("admin"));
        let entries = [root.clone(), admin.clone()];
        ambiguous(find_stored(&entries, "AWS", None), &[]);
        ambiguous(
            find_stored_in(&entries, "AWS", None, None, Some("o1"), None),
            &[&root.id, &admin.id],
        );
        ambiguous(
            find_stored_in(&entries, "AWS", None, None, None, Some("c1")),
            &[],
        );
        // a collection that only one of them is in settles it
        let mut theirs = org_login("AWS", None);
        theirs.collection_ids = vec!["c5".to_string()];
        assert_eq!(
            find_stored_in(
                &[root.clone(), theirs],
                "AWS",
                None,
                None,
                None,
                Some("c1"),
            )
            .unwrap(),
            root
        );
        // personal entries alone still settle on the one without a
        // username, or in no folder, as before
        let bare = stored_login("AWS", None, None, &[]);
        let alice = stored_login("AWS", Some("alice"), None, &[]);
        assert_eq!(
            find_stored(&[bare.clone(), alice.clone()], "AWS", None).unwrap(),
            bare
        );
        let filed = stored_login("AWS", Some("alice"), Some("Work"), &[]);
        assert_eq!(
            find_stored_as(
                &[alice.clone(), filed],
                "AWS",
                Some("alice"),
                None
            )
            .unwrap(),
            alice
        );
    }

    #[test]
    fn a_shared_exact_name_isnt_taken_over_ones_own_partial_match() {
        // another member names an entry after what one types for one's own
        let mine = stored_login("GitHub Work", Some("alice"), None, &[]);
        let theirs = org_login("GitHub", None);
        let entries = [mine.clone(), theirs.clone()];
        ambiguous(
            find_stored(&entries, "GitHub", None),
            &[&mine.id, &theirs.id],
        );
        // the whole name, --org or the id tell them apart
        assert_eq!(find_stored(&entries, "GitHub Work", None).unwrap(), mine);
        assert_eq!(
            find_stored_in(&entries, "GitHub", None, None, Some("o1"), None)
                .unwrap(),
            theirs
        );
        assert_eq!(find_stored(&entries, &theirs.id, None).unwrap(), theirs);
        // or after a username that only holds what was typed
        let mine = stored_login("GitHub", Some("alice@corp"), None, &[]);
        let theirs = org_login("GitHub", Some("alice"));
        ambiguous(
            find_stored_as(
                &[mine.clone(), theirs.clone()],
                "GitHub",
                Some("alice"),
                None,
            ),
            &[&mine.id, &theirs.id],
        );
        // and by address, after a username that only holds what was typed
        let mine = stored_login(
            "GitHub",
            Some("alice@corp"),
            None,
            &["https://github.com"],
        );
        let mut code = stored_login(
            "Code",
            Some("alice"),
            None,
            &["https://github.com"],
        );
        code.org_id = Some("o1".to_string());
        code.collection_ids = vec!["c1".to_string()];
        ambiguous(
            find_stored_as(
                &[mine.clone(), code.clone()],
                "https://github.com",
                Some("alice"),
                None,
            ),
            &[&mine.id, &code.id],
        );
        // one's own exact name still wins over a shared partial match, and
        // a shared exact name over other shared ones
        let mine = stored_login("GitHub", Some("alice"), None, &[]);
        let team = org_login("GitHub Team", None);
        assert_eq!(
            find_stored(&[mine.clone(), team.clone()], "GitHub", None)
                .unwrap(),
            mine
        );
        assert_eq!(
            find_stored(&[theirs.clone(), team], "GitHub", None).unwrap(),
            theirs
        );
        // which makes a personal note named after a shared entry
        // ambiguous with it
        let note = stored_note("GitHub recovery codes");
        ambiguous(
            find_stored(&[theirs.clone(), note.clone()], "GitHub", None),
            &[&theirs.id, &note.id],
        );
    }

    #[test]
    fn an_ambiguous_shared_entry_stops_a_partial_lookup() {
        // the exact tier can't settle, so the partial match is never
        // reached
        let mine = stored_login("GitHub", Some("alice"), None, &[]);
        let theirs = org_login("GitHub", None);
        let note = stored_note("GitHub recovery codes");
        let error =
            find_stored(&[mine, theirs, note], "GitHub", None).unwrap_err();
        let message = format!("{error:#}");
        assert!(message.starts_with("multiple entries found"), "{message}");
        assert!(!message.contains("recovery"), "{message}");
    }

    #[test]
    fn an_unknown_folder_or_username_stops_a_partial_lookup_too() {
        let unknown = stored_login("GitHub", None, Some("old Work"), &[]);
        let gitlab = stored_login("GitLab", None, Some("Work"), &[]);
        might_be(
            find_stored(&[unknown.clone(), gitlab], "Git", Some("Work")),
            &[&unknown.id],
        );
        let unknown = stored_login("GitHub", Some("old me"), None, &[]);
        let alice = stored_login("GitLab", Some("alice"), None, &[]);
        might_be(
            find_stored_as(
                &[unknown.clone(), alice],
                "Git",
                Some("alice"),
                None,
            ),
            &[&unknown.id],
        );
    }

    #[test]
    fn an_unknown_username_carries_the_code_of_its_failure() {
        let unknown = stored_login("GitHub", Some("bad name"), None, &[]);
        let bob = stored_login("GitHub", Some("bob"), None, &[]);
        let note = stored_note("GitHub Enterprise");
        let entries = [unknown.clone(), bob, note];
        // which GitHub is meant isn't settled: neither the note
        let error = find_stored(&entries, "GitHub", None).unwrap_err();
        assert!(
            format!("{error:#}").starts_with("multiple entries found"),
            "{error:#}"
        );
        // nor bob, which the unknown username might be
        let error = find_stored_as(&entries, "GitHub", Some("bob"), None)
            .unwrap_err();
        assert_eq!(rbw::error::code(&error), rbw::protocol::ErrorCode::Other);
        assert!(format!("{error:#}").contains(&unknown.id), "{error:#}");
    }

    #[test]
    fn an_address_rbw_cant_read_stops_a_lookup_by_address() {
        let unknown =
            stored_login("GitHub", None, None, &["old https://github.com"]);
        let gist = stored_login(
            "Gist",
            None,
            None,
            &["https://github.com/enterprise"],
        );
        let entries = [unknown.clone(), gist.clone()];
        might_be(
            find_stored(&entries, "https://github.com/login", None),
            &[&unknown.id],
        );
        // without it, the address finds the entry
        assert_eq!(
            find_stored(
                std::slice::from_ref(&gist),
                "https://github.com/login",
                None,
            )
            .unwrap(),
            gist
        );
    }

    #[test]
    fn errors_name_five_unreadable_entries_at_most() {
        let unreadable: Vec<_> = (0..7)
            .map(|i| stored_entry(&format!("old {i}"), None))
            .collect();
        let mut entries = unreadable.clone();
        entries.push(stored_entry("GitHub Enterprise", None));
        let message = format!(
            "{:#}",
            find_stored(&entries, "GitHub", None).unwrap_err()
        );
        assert!(message.contains("7 entries ("), "{message}");
        for (i, entry) in unreadable.iter().enumerate() {
            assert_eq!(message.contains(&entry.id), i < 5, "{message}");
        }
        assert!(message.contains(", and 2 more)"), "{message}");
        // each entry is named once, though it might match at both tiers
        let unknown = stored_login("GitHub", None, Some("old Work"), &[]);
        let gitlab = stored_login("GitLab", None, Some("Work"), &[]);
        let message = format!(
            "{:#}",
            find_stored(&[unknown.clone(), gitlab], "Git", Some("Work"))
                .unwrap_err()
        );
        assert_eq!(message.matches(&unknown.id).count(), 1, "{message}");
    }

    #[test]
    fn an_exact_match_rbw_can_read_is_found_beside_one_it_cant() {
        let github = stored_entry("GitHub", None);
        let entries = [
            stored_entry("old GitHub", None),
            github.clone(),
            stored_entry("GitHub Enterprise", None),
        ];
        assert_eq!(find_stored(&entries, "GitHub", None).unwrap(), github);
    }

    #[test]
    fn an_entry_whose_folder_rbw_cant_read_stays_in_lookups() {
        let unknown = stored_entry("GitHub", Some("old Work"));
        let personal = stored_entry("GitHub", Some("Personal"));
        let enterprise = stored_entry("GitHub Enterprise", Some("Work"));
        let entries = [unknown.clone(), personal.clone(), enterprise];

        // the entry stays, in no folder rbw knows of
        let decrypted = batch_decrypt_readable_with(
            &entries[..1],
            |entry, decryptor| decrypt_search_cipher(entry, decryptor),
            old_format_agent,
        )
        .unwrap();
        assert_eq!(decrypted.skipped.len(), 0);
        let (_, search) = &decrypted.entries[0];
        assert_eq!(
            (search.folder.as_deref(), search.folder_unknown.clone()),
            (None, Some(rbw::protocol::ErrorCode::Unsupported))
        );
        let listed = batch_decrypt_readable_with(
            &entries[..1],
            |entry, decryptor| {
                decrypt_list_cipher(
                    entry,
                    &[ListField::Name, ListField::Folder],
                    decryptor,
                )
            },
            old_format_agent,
        )
        .unwrap();
        assert_eq!(listed.entries[0].1.folder, None);

        // its name still finds it
        assert_eq!(
            find_stored(&entries[..1], "GitHub", None).unwrap(),
            unknown
        );
        // a folder asked for: it might be in that one, so the lookup
        // neither leaves it out for a partial match nor guesses
        might_be(
            find_stored(&entries, "GitHub", Some("Work")),
            &[&unknown.id],
        );
        // nor between it and the exact match in the folder asked for,
        // which it might be in too
        might_be(
            find_stored(&entries, "GitHub", Some("Personal")),
            &[&unknown.id],
        );
        // which is found when the name settles it
        let mut named = personal;
        named.name = "GitHub personal".to_string();
        assert_eq!(
            find_stored(
                &[unknown.clone(), named.clone()],
                "GitHub personal",
                Some("Personal")
            )
            .unwrap(),
            named
        );
        // when nothing else matches, nothing could be found wrongly
        none_but(
            find_stored(&entries[..1], "GitHub", Some("Work")),
            &[&unknown.id],
        );
        // without a folder, it isn't taken for an entry in none
        let error = find_stored(&entries, "GitHub", None).unwrap_err();
        assert!(
            format!("{error:#}").starts_with("multiple entries found"),
            "{error:#}"
        );
    }

    #[test]
    fn an_archived_entry_is_found_by_its_id() {
        let mut db = crate::orgs::test::db();
        let names = crate::orgs::test::names(&db);
        let (_, archived) = live_and_archived();
        db.entries
            .extend(archived.iter().map(|(entry, _)| entry.clone()));
        let scope =
            crate::orgs::Scope::new(&db, &names, None, None, false).unwrap();
        for (entry, _) in &archived {
            let id = uuid::Uuid::parse_str(&entry.id).unwrap();
            let found = find_db_entry(
                &db,
                Needle::Uuid(id, entry.id.clone()),
                None,
                None,
                &scope,
                false,
            )
            .unwrap();
            assert_eq!(&found, entry);
        }
    }

    #[test]
    fn list_and_search_show_archived_entries_only_when_asked() {
        let (live, archived) = live_and_archived();
        let entries: Vec<_> =
            live.iter().chain(&archived).map(|(e, _)| e).collect();
        let kept = |filter: ListFilter| {
            entries
                .iter()
                .filter(|entry| filter.keeps(entry))
                .map(|entry| entry.id.clone())
                .collect::<Vec<_>>()
        };
        assert_eq!(kept(ListFilter::default()), vec![live[0].0.id.clone()]);
        assert_eq!(
            kept(ListFilter {
                archived: true,
                ..ListFilter::default()
            }),
            archived
                .iter()
                .map(|(e, _)| e.id.clone())
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn has_totp_keeps_logins_with_a_key_and_combines_with_archived() {
        let with_key = |name: &str, archived: bool| {
            let mut entry = make_entry(name, None, None, &[]).0;
            entry.data = rbw::db::EntryData::Login {
                username: None,
                password: None,
                totp: Some("encrypted key".to_string()),
                uris: vec![],
            };
            entry.archived = archived;
            entry
        };
        let mut note = make_entry("note", None, None, &[]).0;
        note.data = rbw::db::EntryData::SecureNote;
        let entries = [
            with_key("live", false),
            make_entry("no key", None, None, &[]).0,
            note,
            with_key("archived", true),
        ];
        let kept = |archived, has_totp| {
            entries
                .iter()
                .filter(|entry| {
                    ListFilter { archived, has_totp }.keeps(entry)
                })
                .map(|entry| entries.iter().position(|e| e == entry).unwrap())
                .collect::<Vec<_>>()
        };
        assert_eq!(kept(false, false), [0, 1, 2]);
        assert_eq!(kept(false, true), [0]);
        assert_eq!(kept(true, false), [3]);
        assert_eq!(kept(true, true), [3]);
    }

    #[test]
    fn an_id_outside_org_and_collection_is_not_found() {
        let mut db = crate::orgs::test::db();
        let names = crate::orgs::test::names(&db);
        let (mut entry, _) = make_entry("router", None, None, &[]);
        entry.org_id = Some("o1".to_string());
        entry.collection_ids = vec!["c1".to_string()];
        let id = uuid::Uuid::parse_str(&entry.id).unwrap();
        db.entries.push(entry.clone());
        let find = |org, collection| {
            let scope =
                crate::orgs::Scope::new(&db, &names, org, collection, false)?;
            find_db_entry(
                &db,
                Needle::Uuid(id, id.to_string()),
                None,
                None,
                &scope,
                false,
            )
        };
        assert_eq!(find(None, None).unwrap(), entry);
        assert_eq!(find(Some("Family"), Some("Shared")).unwrap(), entry);
        assert_eq!(find(Some("o1"), Some("c1")).unwrap(), entry);
        for (org, collection) in [
            (Some("Work"), None),
            (None, Some("Read only")),
            (Some("Family"), Some("Read only")),
        ] {
            let error = find(org, collection).unwrap_err();
            assert_eq!(error.to_string(), "no entry found");
        }
        let error = find(Some("Nope"), None).unwrap_err();
        assert_eq!(
            rbw::error::code(&error),
            rbw::protocol::ErrorCode::NotFound
        );
    }

    #[test]
    fn test_find_by_url_default() {
        let entries = &[
            make_entry("one", None, None, &[("https://one.com/", None)]),
            make_entry("two", None, None, &[("https://two.com/login", None)]),
            make_entry(
                "three",
                None,
                None,
                &[("https://login.three.com/", None)],
            ),
            make_entry("four", None, None, &[("four.com", None)]),
            make_entry(
                "five",
                None,
                None,
                &[("https://five.com:8080/", None)],
            ),
            make_entry("six", None, None, &[("six.com:8080", None)]),
            make_entry("seven", None, None, &[("192.168.0.128:8080", None)]),
        ];

        assert!(
            one_match(entries, "https://one.com/", None, None, 0, false),
            "one"
        );
        assert!(
            one_match(
                entries,
                "https://login.one.com/",
                None,
                None,
                0,
                false
            ),
            "one"
        );
        assert!(
            one_match(entries, "https://one.com:443/", None, None, 0, false),
            "one"
        );
        assert!(no_matches(entries, "one.com", None, None, false), "one");
        assert!(no_matches(entries, "https", None, None, false), "one");
        assert!(no_matches(entries, "com", None, None, false), "one");
        assert!(
            no_matches(entries, "https://com/", None, None, false),
            "one"
        );

        assert!(
            one_match(entries, "https://two.com/", None, None, 1, false),
            "two"
        );
        assert!(
            one_match(
                entries,
                "https://two.com/other-page",
                None,
                None,
                1,
                false
            ),
            "two"
        );

        assert!(
            one_match(
                entries,
                "https://login.three.com/",
                None,
                None,
                2,
                false
            ),
            "three"
        );
        assert!(
            no_matches(entries, "https://three.com/", None, None, false),
            "three"
        );

        assert!(
            one_match(entries, "https://four.com/", None, None, 3, false),
            "four"
        );

        assert!(
            one_match(
                entries,
                "https://five.com:8080/",
                None,
                None,
                4,
                false
            ),
            "five"
        );
        assert!(
            no_matches(entries, "https://five.com/", None, None, false),
            "five"
        );

        assert!(
            one_match(entries, "https://six.com:8080/", None, None, 5, false),
            "six"
        );
        assert!(
            no_matches(entries, "https://six.com/", None, None, false),
            "six"
        );
        assert!(
            one_match(
                entries,
                "https://192.168.0.128:8080/",
                None,
                None,
                6,
                false
            ),
            "seven"
        );
        assert!(
            no_matches(entries, "https://192.168.0.128/", None, None, false),
            "seven"
        );
    }

    #[test]
    fn test_find_by_url_domain() {
        let entries = &[
            make_entry(
                "one",
                None,
                None,
                &[("https://one.com/", Some(rbw::api::UriMatchType::Domain))],
            ),
            make_entry(
                "two",
                None,
                None,
                &[(
                    "https://two.com/login",
                    Some(rbw::api::UriMatchType::Domain),
                )],
            ),
            make_entry(
                "three",
                None,
                None,
                &[(
                    "https://login.three.com/",
                    Some(rbw::api::UriMatchType::Domain),
                )],
            ),
            make_entry(
                "four",
                None,
                None,
                &[("four.com", Some(rbw::api::UriMatchType::Domain))],
            ),
            make_entry(
                "five",
                None,
                None,
                &[(
                    "https://five.com:8080/",
                    Some(rbw::api::UriMatchType::Domain),
                )],
            ),
            make_entry(
                "six",
                None,
                None,
                &[("six.com:8080", Some(rbw::api::UriMatchType::Domain))],
            ),
            make_entry(
                "seven",
                None,
                None,
                &[(
                    "192.168.0.128:8080",
                    Some(rbw::api::UriMatchType::Domain),
                )],
            ),
        ];

        assert!(
            one_match(entries, "https://one.com/", None, None, 0, false),
            "one"
        );
        assert!(
            one_match(
                entries,
                "https://login.one.com/",
                None,
                None,
                0,
                false
            ),
            "one"
        );
        assert!(
            one_match(entries, "https://one.com:443/", None, None, 0, false),
            "one"
        );
        assert!(no_matches(entries, "one.com", None, None, false), "one");
        assert!(no_matches(entries, "https", None, None, false), "one");
        assert!(no_matches(entries, "com", None, None, false), "one");
        assert!(
            no_matches(entries, "https://com/", None, None, false),
            "one"
        );

        assert!(
            one_match(entries, "https://two.com/", None, None, 1, false),
            "two"
        );
        assert!(
            one_match(
                entries,
                "https://two.com/other-page",
                None,
                None,
                1,
                false
            ),
            "two"
        );

        assert!(
            one_match(
                entries,
                "https://login.three.com/",
                None,
                None,
                2,
                false
            ),
            "three"
        );
        assert!(
            no_matches(entries, "https://three.com/", None, None, false),
            "three"
        );

        assert!(
            one_match(entries, "https://four.com/", None, None, 3, false),
            "four"
        );

        assert!(
            one_match(
                entries,
                "https://five.com:8080/",
                None,
                None,
                4,
                false
            ),
            "five"
        );
        assert!(
            no_matches(entries, "https://five.com/", None, None, false),
            "five"
        );

        assert!(
            one_match(entries, "https://six.com:8080/", None, None, 5, false),
            "six"
        );
        assert!(
            no_matches(entries, "https://six.com/", None, None, false),
            "six"
        );
        assert!(
            one_match(
                entries,
                "https://192.168.0.128:8080/",
                None,
                None,
                6,
                false
            ),
            "seven"
        );
        assert!(
            no_matches(entries, "https://192.168.0.128/", None, None, false),
            "seven"
        );
    }

    #[test]
    fn test_find_by_url_host() {
        let entries = &[
            make_entry(
                "one",
                None,
                None,
                &[("https://one.com/", Some(rbw::api::UriMatchType::Host))],
            ),
            make_entry(
                "two",
                None,
                None,
                &[(
                    "https://two.com/login",
                    Some(rbw::api::UriMatchType::Host),
                )],
            ),
            make_entry(
                "three",
                None,
                None,
                &[(
                    "https://login.three.com/",
                    Some(rbw::api::UriMatchType::Host),
                )],
            ),
            make_entry(
                "four",
                None,
                None,
                &[("four.com", Some(rbw::api::UriMatchType::Host))],
            ),
            make_entry(
                "five",
                None,
                None,
                &[(
                    "https://five.com:8080/",
                    Some(rbw::api::UriMatchType::Host),
                )],
            ),
            make_entry(
                "six",
                None,
                None,
                &[("six.com:8080", Some(rbw::api::UriMatchType::Host))],
            ),
            make_entry(
                "seven",
                None,
                None,
                &[("192.168.0.128:8080", Some(rbw::api::UriMatchType::Host))],
            ),
        ];

        assert!(
            one_match(entries, "https://one.com/", None, None, 0, false),
            "one"
        );
        assert!(
            no_matches(entries, "https://login.one.com/", None, None, false),
            "one"
        );
        assert!(
            one_match(entries, "https://one.com:443/", None, None, 0, false),
            "one"
        );
        assert!(no_matches(entries, "one.com", None, None, false), "one");
        assert!(no_matches(entries, "https", None, None, false), "one");
        assert!(no_matches(entries, "com", None, None, false), "one");
        assert!(
            no_matches(entries, "https://com/", None, None, false),
            "one"
        );

        assert!(
            one_match(entries, "https://two.com/", None, None, 1, false),
            "two"
        );
        assert!(
            one_match(
                entries,
                "https://two.com/other-page",
                None,
                None,
                1,
                false
            ),
            "two"
        );

        assert!(
            one_match(
                entries,
                "https://login.three.com/",
                None,
                None,
                2,
                false
            ),
            "three"
        );
        assert!(
            no_matches(entries, "https://three.com/", None, None, false),
            "three"
        );

        assert!(
            one_match(entries, "https://four.com/", None, None, 3, false),
            "four"
        );

        assert!(
            one_match(
                entries,
                "https://five.com:8080/",
                None,
                None,
                4,
                false
            ),
            "five"
        );
        assert!(
            no_matches(entries, "https://five.com/", None, None, false),
            "five"
        );

        assert!(
            one_match(entries, "https://six.com:8080/", None, None, 5, false),
            "six"
        );
        assert!(
            no_matches(entries, "https://six.com/", None, None, false),
            "six"
        );
        assert!(
            one_match(
                entries,
                "https://192.168.0.128:8080/",
                None,
                None,
                6,
                false
            ),
            "seven"
        );
        assert!(
            no_matches(entries, "https://192.168.0.128/", None, None, false),
            "seven"
        );
    }

    #[test]
    fn test_find_by_url_starts_with() {
        let entries = &[
            make_entry(
                "one",
                None,
                None,
                &[(
                    "https://one.com/",
                    Some(rbw::api::UriMatchType::StartsWith),
                )],
            ),
            make_entry(
                "two",
                None,
                None,
                &[(
                    "https://two.com/login",
                    Some(rbw::api::UriMatchType::StartsWith),
                )],
            ),
            make_entry(
                "three",
                None,
                None,
                &[(
                    "https://login.three.com/",
                    Some(rbw::api::UriMatchType::StartsWith),
                )],
            ),
        ];

        assert!(
            one_match(entries, "https://one.com/", None, None, 0, false),
            "one"
        );
        assert!(
            no_matches(entries, "https://login.one.com/", None, None, false),
            "one"
        );
        assert!(
            one_match(entries, "https://one.com:443/", None, None, 0, false),
            "one"
        );
        assert!(no_matches(entries, "one.com", None, None, false), "one");
        assert!(no_matches(entries, "https", None, None, false), "one");
        assert!(no_matches(entries, "com", None, None, false), "one");
        assert!(
            no_matches(entries, "https://com/", None, None, false),
            "one"
        );

        assert!(
            one_match(entries, "https://two.com/login", None, None, 1, false),
            "two"
        );
        assert!(
            one_match(
                entries,
                "https://two.com/login/sso",
                None,
                None,
                1,
                false
            ),
            "two"
        );
        assert!(
            no_matches(entries, "https://two.com/", None, None, false),
            "two"
        );
        assert!(
            no_matches(
                entries,
                "https://two.com/other-page",
                None,
                None,
                false
            ),
            "two"
        );

        assert!(
            one_match(
                entries,
                "https://login.three.com/",
                None,
                None,
                2,
                false
            ),
            "three"
        );
        assert!(
            no_matches(entries, "https://three.com/", None, None, false),
            "three"
        );
    }

    #[test]
    fn test_find_by_url_exact() {
        let entries = &[
            make_entry(
                "one",
                None,
                None,
                &[("https://one.com/", Some(rbw::api::UriMatchType::Exact))],
            ),
            make_entry(
                "two",
                None,
                None,
                &[(
                    "https://two.com/login",
                    Some(rbw::api::UriMatchType::Exact),
                )],
            ),
            make_entry(
                "three",
                None,
                None,
                &[(
                    "https://login.three.com/",
                    Some(rbw::api::UriMatchType::Exact),
                )],
            ),
            make_entry(
                "four",
                None,
                None,
                &[("https://four.com", Some(rbw::api::UriMatchType::Exact))],
            ),
        ];

        assert!(
            one_match(entries, "https://one.com/", None, None, 0, false),
            "one"
        );
        assert!(
            one_match(entries, "https://one.com", None, None, 0, false),
            "one"
        );
        assert!(
            no_matches(entries, "https://one.com/foo", None, None, false),
            "one"
        );
        assert!(
            no_matches(entries, "https://login.one.com/", None, None, false),
            "one"
        );
        assert!(
            one_match(entries, "https://one.com:443/", None, None, 0, false),
            "one"
        );
        assert!(no_matches(entries, "one.com", None, None, false), "one");
        assert!(no_matches(entries, "https", None, None, false), "one");
        assert!(no_matches(entries, "com", None, None, false), "one");
        assert!(
            no_matches(entries, "https://com/", None, None, false),
            "one"
        );

        assert!(
            one_match(entries, "https://two.com/login", None, None, 1, false),
            "two"
        );
        assert!(
            no_matches(
                entries,
                "https://two.com/login/sso",
                None,
                None,
                false
            ),
            "two"
        );
        assert!(
            no_matches(entries, "https://two.com/", None, None, false),
            "two"
        );
        assert!(
            no_matches(
                entries,
                "https://two.com/other-page",
                None,
                None,
                false
            ),
            "two"
        );

        assert!(
            one_match(
                entries,
                "https://login.three.com/",
                None,
                None,
                2,
                false
            ),
            "three"
        );
        assert!(
            no_matches(entries, "https://three.com/", None, None, false),
            "three"
        );
        assert!(
            one_match(entries, "https://four.com/", None, None, 3, false),
            "four"
        );
        assert!(
            one_match(entries, "https://four.com", None, None, 3, false),
            "four"
        );
        assert!(
            no_matches(entries, "https://four.com/foo", None, None, false),
            "four"
        );
    }

    #[test]
    fn test_find_by_url_regex() {
        let entries = &[
            make_entry(
                "one",
                None,
                None,
                &[(
                    r"^https://one\.com/$",
                    Some(rbw::api::UriMatchType::RegularExpression),
                )],
            ),
            make_entry(
                "two",
                None,
                None,
                &[(
                    r"^https://two\.com/(login|start)",
                    Some(rbw::api::UriMatchType::RegularExpression),
                )],
            ),
            make_entry(
                "three",
                None,
                None,
                &[(
                    r"^https://(login\.)?three\.com/$",
                    Some(rbw::api::UriMatchType::RegularExpression),
                )],
            ),
        ];

        assert!(
            one_match(entries, "https://one.com/", None, None, 0, false),
            "one"
        );
        assert!(
            no_matches(entries, "https://login.one.com/", None, None, false),
            "one"
        );
        assert!(
            one_match(entries, "https://one.com:443/", None, None, 0, false),
            "one"
        );
        assert!(no_matches(entries, "one.com", None, None, false), "one");
        assert!(no_matches(entries, "https", None, None, false), "one");
        assert!(no_matches(entries, "com", None, None, false), "one");
        assert!(
            no_matches(entries, "https://com/", None, None, false),
            "one"
        );

        assert!(
            one_match(entries, "https://two.com/login", None, None, 1, false),
            "two"
        );
        assert!(
            one_match(entries, "https://two.com/start", None, None, 1, false),
            "two"
        );
        assert!(
            one_match(
                entries,
                "https://two.com/login/sso",
                None,
                None,
                1,
                false
            ),
            "two"
        );
        assert!(
            no_matches(entries, "https://two.com/", None, None, false),
            "two"
        );
        assert!(
            no_matches(
                entries,
                "https://two.com/other-page",
                None,
                None,
                false
            ),
            "two"
        );

        assert!(
            one_match(
                entries,
                "https://login.three.com/",
                None,
                None,
                2,
                false
            ),
            "three"
        );
        assert!(
            one_match(entries, "https://three.com/", None, None, 2, false),
            "three"
        );
        assert!(
            no_matches(entries, "https://www.three.com/", None, None, false),
            "three"
        );
    }

    #[test]
    fn test_find_by_url_never() {
        let entries = &[
            make_entry(
                "one",
                None,
                None,
                &[("https://one.com/", Some(rbw::api::UriMatchType::Never))],
            ),
            make_entry(
                "two",
                None,
                None,
                &[(
                    "https://two.com/login",
                    Some(rbw::api::UriMatchType::Never),
                )],
            ),
            make_entry(
                "three",
                None,
                None,
                &[(
                    "https://login.three.com/",
                    Some(rbw::api::UriMatchType::Never),
                )],
            ),
            make_entry(
                "four",
                None,
                None,
                &[("four.com", Some(rbw::api::UriMatchType::Never))],
            ),
            make_entry(
                "five",
                None,
                None,
                &[(
                    "https://five.com:8080/",
                    Some(rbw::api::UriMatchType::Never),
                )],
            ),
            make_entry(
                "six",
                None,
                None,
                &[("six.com:8080", Some(rbw::api::UriMatchType::Never))],
            ),
        ];

        assert!(
            no_matches(entries, "https://one.com/", None, None, false),
            "one"
        );
        assert!(
            no_matches(entries, "https://login.one.com/", None, None, false),
            "one"
        );
        assert!(
            no_matches(entries, "https://one.com:443/", None, None, false),
            "one"
        );
        assert!(no_matches(entries, "one.com", None, None, false), "one");
        assert!(no_matches(entries, "https", None, None, false), "one");
        assert!(no_matches(entries, "com", None, None, false), "one");
        assert!(
            no_matches(entries, "https://com/", None, None, false),
            "one"
        );

        assert!(
            no_matches(entries, "https://two.com/", None, None, false),
            "two"
        );
        assert!(
            no_matches(
                entries,
                "https://two.com/other-page",
                None,
                None,
                false
            ),
            "two"
        );

        assert!(
            no_matches(
                entries,
                "https://login.three.com/",
                None,
                None,
                false
            ),
            "three"
        );
        assert!(
            no_matches(entries, "https://three.com/", None, None, false),
            "three"
        );

        assert!(
            no_matches(entries, "https://four.com/", None, None, false),
            "four"
        );

        assert!(
            no_matches(entries, "https://five.com:8080/", None, None, false),
            "five"
        );
        assert!(
            no_matches(entries, "https://five.com/", None, None, false),
            "five"
        );

        assert!(
            no_matches(entries, "https://six.com:8080/", None, None, false),
            "six"
        );
        assert!(
            no_matches(entries, "https://six.com/", None, None, false),
            "six"
        );
    }

    #[test]
    fn test_find_with_multiple_urls() {
        let entries = &[
            make_entry(
                "one",
                None,
                None,
                &[
                    (
                        "https://one.com/",
                        Some(rbw::api::UriMatchType::Domain),
                    ),
                    (
                        "https://two.com/",
                        Some(rbw::api::UriMatchType::Domain),
                    ),
                ],
            ),
            make_entry(
                "two",
                None,
                None,
                &[(
                    "https://two.com/login",
                    Some(rbw::api::UriMatchType::Domain),
                )],
            ),
        ];

        assert!(
            no_matches(entries, "https://zero.com/", None, None, false),
            "zero"
        );
        assert!(
            one_match(entries, "https://one.com/", None, None, 0, false),
            "one"
        );
        assert!(
            many_matches(entries, "https://two.com/", None, None, false),
            "two"
        );
    }

    #[track_caller]
    fn one_match(
        entries: &[(rbw::db::Entry, DecryptedSearchCipher)],
        needle: &str,
        username: Option<&str>,
        folder: Option<&str>,
        idx: usize,
        ignore_case: bool,
    ) -> bool {
        entries_eq(
            &find_entry_raw(
                entries,
                &parse_needle(needle).unwrap(),
                username,
                folder,
                ignore_case,
            )
            .unwrap(),
            &entries[idx],
        )
    }

    #[track_caller]
    fn no_matches(
        entries: &[(rbw::db::Entry, DecryptedSearchCipher)],
        needle: &str,
        username: Option<&str>,
        folder: Option<&str>,
        ignore_case: bool,
    ) -> bool {
        let res = find_entry_raw(
            entries,
            &parse_needle(needle).unwrap(),
            username,
            folder,
            ignore_case,
        );
        if let Err(e) = res {
            format!("{e}").contains("no entry found")
        } else {
            false
        }
    }

    #[track_caller]
    fn many_matches(
        entries: &[(rbw::db::Entry, DecryptedSearchCipher)],
        needle: &str,
        username: Option<&str>,
        folder: Option<&str>,
        ignore_case: bool,
    ) -> bool {
        let res = find_entry_raw(
            entries,
            &parse_needle(needle).unwrap(),
            username,
            folder,
            ignore_case,
        );
        if let Err(e) = res {
            format!("{e}").contains("multiple entries found")
        } else {
            false
        }
    }

    #[track_caller]
    fn entries_eq(
        a: &(rbw::db::Entry, DecryptedSearchCipher),
        b: &(rbw::db::Entry, DecryptedSearchCipher),
    ) -> bool {
        a.0 == b.0 && a.1 == b.1
    }

    // an entry exercising every decryption site: login with username,
    // password, totp, uris, custom fields (text and hidden), notes,
    // history, folder, and an individual entry key. every "cipherstring"
    // starts with the given prefix, so results can be traced back to the
    // entry they came from.
    fn make_full_entry(prefix: &str) -> rbw::db::Entry {
        let s = |field: &str| format!("{prefix} {field}");
        rbw::db::Entry {
            id: uuid::Uuid::new_v4().to_string(),
            org_id: Some("org".to_string()),
            collection_ids: vec![],
            folder: Some(s("folder")),
            folder_id: None,
            name: s("name"),
            data: rbw::db::EntryData::Login {
                username: Some(s("username")),
                password: Some(s("password")),
                totp: Some(s("totp")),
                uris: vec![
                    rbw::db::Uri {
                        uri: s("uri 1"),
                        match_type: None,
                        uri_checksum: None,
                    },
                    rbw::db::Uri {
                        uri: s("uri 2"),
                        match_type: None,
                        uri_checksum: None,
                    },
                ],
            },
            fields: vec![
                rbw::db::Field {
                    ty: Some(rbw::api::FieldType::Text),
                    name: Some(s("field name")),
                    value: Some(s("field value")),
                    linked_id: None,
                },
                rbw::db::Field {
                    ty: Some(rbw::api::FieldType::Hidden),
                    name: Some(s("hidden name")),
                    value: Some(s("hidden value")),
                    linked_id: None,
                },
            ],
            notes: Some(s("notes")),
            history: vec![rbw::db::HistoryEntry {
                last_used_date: "2020-01-01".to_string(),
                password: s("old password"),
            }],
            key: Some("entry key".to_string()),
            master_password_reprompt: rbw::api::CipherRepromptType::None,
            revision_date: None,
            favorite: false,
            archived: false,
            read_only: false,
            blob: None,
            attachments: None,
        }
    }

    // stands in for the agent: "decrypts" by adding a marker, and fails the
    // cipherstrings for which fail returns true
    fn fake_agent(
        items: &[rbw::protocol::DecryptItem],
        fail: impl Fn(&str) -> bool,
    ) -> Vec<Result<String, rbw::protocol::DecryptError>> {
        items
            .iter()
            .map(|item| {
                if fail(&item.cipherstring) {
                    Err(rbw::protocol::DecryptError {
                        error: format!(
                            "cannot decrypt {}",
                            item.cipherstring
                        ),
                        code: None,
                    })
                } else {
                    Ok(format!("plain {}", item.cipherstring))
                }
            })
            .collect()
    }

    fn replay_with<T>(
        entries: &[rbw::db::Entry],
        each: impl Fn(&rbw::db::Entry, &dyn EntryDecryptor) -> anyhow::Result<T>,
        fail: impl Fn(&str) -> bool,
    ) -> anyhow::Result<Vec<T>> {
        let items = record_batch(entries, &each);
        let results = fake_agent(&items, fail);
        replay_batch(entries, &each, items, results)
    }

    #[test]
    fn test_batch_decrypt_record_replay() {
        // the replay pass must only ask for decryptions the recording pass
        // saw, and a result count that doesn't match what was recorded is
        // an error
        fn check<T>(
            entries: &[rbw::db::Entry],
            each: impl Fn(
                &rbw::db::Entry,
                &dyn EntryDecryptor,
            ) -> anyhow::Result<T>,
        ) -> Vec<rbw::protocol::DecryptItem> {
            let items = record_batch(entries, &each);
            assert_ne!(items.len(), 0);
            let results = fake_agent(&items, |_| false);
            replay_batch(entries, &each, items.clone(), results).unwrap();
            let mut results = fake_agent(&items, |_| false);
            results.push(Ok(String::new()));
            assert!(
                replay_batch(entries, &each, items.clone(), results).is_err()
            );
            let mut results = fake_agent(&items, |_| false);
            results.pop();
            assert!(
                replay_batch(entries, &each, items.clone(), results).is_err()
            );
            items
        }

        let entries = vec![make_full_entry("a"), make_full_entry("b")];

        let search_items = check(&entries, |entry, decryptor| {
            decrypt_search_cipher(entry, decryptor)
        });
        // search must never ask for hidden field values (they could
        // trigger master password reprompt)
        assert!(!search_items
            .iter()
            .any(|item| item.cipherstring.ends_with("hidden value")));

        check(&entries, |entry, decryptor| {
            decrypt_cipher(entry, decryptor)
        });
        let list_items = check(&entries, |entry, decryptor| {
            decrypt_list_cipher(entry, &ListField::all(), decryptor)
        });
        assert!(!list_items
            .iter()
            .any(|item| item.cipherstring.ends_with("password")));

        // folders are always decrypted with the user's own key
        for item in &list_items {
            if item.cipherstring.ends_with("folder") {
                assert_eq!(item.entry_key, None);
                assert_eq!(item.org_id, None);
            } else {
                assert_eq!(item.entry_key.as_deref(), Some("entry key"));
                assert_eq!(item.org_id.as_deref(), Some("org"));
            }
        }
    }

    #[test]
    fn test_batch_decrypt_results_land_in_their_fields() {
        let entries = vec![make_full_entry("a"), make_full_entry("b")];
        let decrypted = replay_with(
            &entries,
            |entry, decryptor| decrypt_cipher(entry, decryptor),
            |_| false,
        )
        .unwrap();
        for (prefix, cipher) in ["a", "b"].iter().zip(&decrypted) {
            let p = |field: &str| format!("plain {prefix} {field}");
            assert_eq!(cipher.name, p("name"));
            assert_eq!(cipher.folder, Some(p("folder")));
            assert_eq!(cipher.notes, Some(p("notes")));
            assert_eq!(cipher.history[0].password, p("old password"));
            assert_eq!(cipher.fields[1].name, Some(p("hidden name")));
            assert_eq!(cipher.fields[1].value, Some(p("hidden value")));
            let DecryptedData::Login {
                username,
                password,
                totp,
                uris,
            } = &cipher.data
            else {
                panic!("not a login");
            };
            assert_eq!(username, &Some(p("username")));
            assert_eq!(password, &Some(p("password")));
            assert_eq!(totp, &Some(p("totp")));
            let uris: Vec<_> =
                uris.iter().flatten().map(|u| u.uri.clone()).collect();
            assert_eq!(uris, vec![p("uri 1"), p("uri 2")]);
        }
    }

    #[test]
    fn test_batch_decrypt_keeps_per_field_failure_handling() {
        let entries = vec![make_full_entry("a"), make_full_entry("b")];

        // failures in fields only drop those fields, in this entry, and
        // say which failed
        let decrypted = replay_with(
            &entries,
            |entry, decryptor| decrypt_cipher(entry, decryptor),
            |c| {
                c.starts_with("a ")
                    && ["folder", "notes", "password", "totp", "uri 1"]
                        .iter()
                        .any(|field| c.ends_with(field))
                    && !c.ends_with("old password")
            },
        )
        .unwrap();
        assert_eq!(decrypted[0].folder, None);
        assert_eq!(decrypted[0].notes, None);
        let DecryptedData::Login {
            username,
            password,
            totp,
            uris,
        } = &decrypted[0].data
        else {
            panic!("not a login");
        };
        assert_eq!(username, &Some("plain a username".to_string()));
        assert_eq!(password, &None);
        assert_eq!(totp, &None);
        // as before batching, one unreadable uri drops the whole list here
        assert!(uris.is_none());
        let failed: Vec<_> = decrypted[0]
            .failed
            .iter()
            .map(|f| f.value.clone())
            .collect();
        assert_eq!(
            failed,
            vec![
                EntryValue::Folder,
                EntryValue::Field(Field::Notes),
                EntryValue::Field(Field::Password),
                EntryValue::Field(Field::Totp),
                EntryValue::Field(Field::Uris),
            ]
        );
        assert_eq!(decrypted[1].folder, Some("plain b folder".to_string()));
        assert_eq!(decrypted[1].notes, Some("plain b notes".to_string()));
        assert_eq!(decrypted[1].failed, vec![]);

        // custom fields and history too, and a custom field keeps its place
        let decrypted = replay_with(
            &entries,
            |entry, decryptor| decrypt_cipher(entry, decryptor),
            |c| {
                ["b field name", "b hidden value", "b old password"]
                    .contains(&c)
            },
        )
        .unwrap();
        let b = &decrypted[1];
        assert_eq!(b.fields[0].name, None);
        assert_eq!(
            b.fields[0].value,
            Some("plain b field value".to_string())
        );
        assert_eq!(b.fields[1].name, Some("plain b hidden name".to_string()));
        assert_eq!(b.fields[1].value, None);
        assert_eq!(b.history, vec![]);
        let failed: Vec<_> =
            b.failed.iter().map(|f| f.value.clone()).collect();
        assert_eq!(
            failed,
            vec![
                EntryValue::CustomName(0),
                EntryValue::Custom(
                    1,
                    Some("plain b hidden name".to_string())
                ),
                EntryValue::History,
            ]
        );

        // the entry name is required
        let err = replay_with(
            &entries,
            |entry, decryptor| decrypt_cipher(entry, decryptor),
            |c| c == "b name",
        )
        .err()
        .unwrap();
        assert!(format!("{err:#}").contains("b name"), "{err:#}");

        // list and search tolerate the same fields as before: user and uris
        // in both, and notes in search
        let listed = replay_with(
            &entries,
            |entry, decryptor| {
                decrypt_list_cipher(entry, &ListField::all(), decryptor)
            },
            |c| c.ends_with("username") || c.ends_with("uri 1"),
        )
        .unwrap();
        assert_eq!(listed[0].user, None);
        assert_eq!(listed[0].uris, Some(vec!["plain a uri 2".to_string()]));
        assert!(replay_with(
            &entries,
            |entry, decryptor| {
                decrypt_list_cipher(entry, &ListField::all(), decryptor)
            },
            |c| c.ends_with("folder"),
        )
        .is_err());
        let found = replay_with(
            &entries,
            |entry, decryptor| decrypt_search_cipher(entry, decryptor),
            |c| c.ends_with("username") || c.ends_with("notes"),
        )
        .unwrap();
        assert_eq!(found[1].user, None);
        assert_eq!(found[1].notes, None);
        assert!(replay_with(
            &entries,
            |entry, decryptor| decrypt_search_cipher(entry, decryptor),
            |c| c.ends_with("name"),
        )
        .is_err());
    }

    #[test]
    fn searches_leave_the_closed_values_of_reprompt_entries_alone() {
        let mut entry = make_full_entry("a");
        entry.master_password_reprompt =
            rbw::api::CipherRepromptType::Password;
        let protected = entry.protected_values();
        let asked = record_batch(
            std::slice::from_ref(&entry),
            &|entry, decryptor| decrypt_search_cipher(entry, decryptor),
        );
        assert!(asked
            .iter()
            .all(|item| !protected.contains(&item.cipherstring.as_str())));
        let found = replay_with(
            std::slice::from_ref(&entry),
            |entry, decryptor| decrypt_search_cipher(entry, decryptor),
            |c| protected.contains(&c),
        )
        .unwrap();
        assert_eq!(found[0].name, "plain a name");
        assert_eq!(found[0].notes, None);
        assert_eq!(found[0].fields, Vec::<String>::new());
    }

    // the agent's answers for an entry with master password reprompt that
    // isn't open: each closed value fails with the error `closed` gives
    fn closed_agent(
        entry: &rbw::db::Entry,
        each: impl Fn(
            &rbw::db::Entry,
            &dyn EntryDecryptor,
        ) -> anyhow::Result<DecryptedCipher>,
        closed: impl Fn(usize) -> rbw::protocol::DecryptError,
        also_fail: impl Fn(&str) -> bool,
    ) -> anyhow::Result<DecryptedCipher> {
        let entries = std::slice::from_ref(entry);
        let protected = entry.protected_values();
        let items = record_batch(entries, &each);
        let mut nth = 0;
        let results = items
            .iter()
            .map(|item| {
                if protected.contains(&item.cipherstring.as_str()) {
                    nth += 1;
                    Err(closed(nth))
                } else if also_fail(&item.cipherstring) {
                    Err(rbw::protocol::DecryptError {
                        error: "cannot decrypt".to_string(),
                        code: None,
                    })
                } else {
                    Ok(format!("plain {}", item.cipherstring))
                }
            })
            .collect();
        Ok(replay_batch(entries, &each, items, results)?.remove(0))
    }

    fn reprompt_required(_: usize) -> rbw::protocol::DecryptError {
        rbw::protocol::DecryptError {
            error: "the entry asks for the master password again".to_string(),
            code: Some(rbw::protocol::ErrorCode::RepromptRequired),
        }
    }

    #[test]
    fn a_closed_entry_fails_to_show_rather_than_showing_without_its_values() {
        let mut entry = make_full_entry("a");
        entry.master_password_reprompt =
            rbw::api::CipherRepromptType::Password;

        // with RBW_NONINTERACTIVE
        let err = closed_agent(
            &entry,
            decrypt_whole_cipher,
            reprompt_required,
            |_| false,
        )
        .unwrap_err();
        assert_eq!(
            rbw::error::code(&err),
            rbw::protocol::ErrorCode::RepromptRequired
        );

        // in a terminal, when the person cancels pinentry: the agent's first
        // error says why
        let declined = |nth| rbw::protocol::DecryptError {
            error: if nth == 1 {
                "failed to read password from pinentry".to_string()
            } else {
                "master password reprompt was declined earlier in this request"
                    .to_string()
            },
            code: None,
        };
        let err =
            closed_agent(&entry, decrypt_whole_cipher, declined, |_| false)
                .unwrap_err();
        assert!(
            format!("{err:#}")
                .contains("failed to read password from pinentry"),
            "{err:#}"
        );

        // once the entry is open, a value that doesn't decrypt for another
        // reason is left out, as for any entry
        let decrypted = replay_with(
            std::slice::from_ref(&entry),
            decrypt_whole_cipher,
            |c| c.ends_with("folder"),
        )
        .unwrap()
        .remove(0);
        assert_eq!(decrypted.folder, None);
        assert_eq!(decrypted.failed.len(), 1);
        let DecryptedData::Login { password, .. } = decrypted.data else {
            panic!("not a login");
        };
        assert_eq!(password.as_deref(), Some("plain a password"));
    }

    #[test]
    fn the_open_values_of_a_closed_entry_read_without_the_closed_ones() {
        let mut entry = make_full_entry("a");
        entry.master_password_reprompt =
            rbw::api::CipherRepromptType::Password;
        let decrypted =
            closed_agent(&entry, decrypt_cipher, reprompt_required, |_| {
                false
            })
            .unwrap();
        let DecryptedData::Login {
            username,
            password,
            totp,
            uris,
        } = &decrypted.data
        else {
            panic!("not a login");
        };
        assert_eq!(username.as_deref(), Some("plain a username"));
        assert_eq!(uris.as_ref().map(Vec::len), Some(2));
        assert_eq!((password, totp), (&None, &None));
        assert_eq!(decrypted.notes, None);
        assert_eq!(decrypted.fields, vec![]);
        assert_eq!(decrypted.history, vec![]);
        // closed values are left out, and aren't failures
        assert_eq!(decrypted.failed, vec![]);
        decrypted.require_all("a").unwrap();
    }

    // The entry as `rbw get` has it, when the agent fails the values for
    // which fail is true, with that error code.
    fn decrypted_with(
        entry: &rbw::db::Entry,
        fail: impl Fn(&str) -> bool,
        code: Option<&rbw::protocol::ErrorCode>,
    ) -> DecryptedCipher {
        let entries = std::slice::from_ref(entry);
        let items = record_batch(entries, &decrypt_whole_cipher);
        let results = items
            .iter()
            .map(|item| {
                if fail(&item.cipherstring) {
                    Err(rbw::protocol::DecryptError {
                        error: "invalid mac".to_string(),
                        code: code.cloned(),
                    })
                } else {
                    Ok(format!("plain {}", item.cipherstring))
                }
            })
            .collect();
        replay_batch(entries, &decrypt_whole_cipher, items, results)
            .unwrap()
            .remove(0)
    }

    #[test]
    fn a_value_that_fails_to_decrypt_fails_the_command_that_prints_it() {
        let entry = make_full_entry("a");
        let failed = decrypted_with(
            &entry,
            |c| c == "a password",
            Some(&rbw::protocol::ErrorCode::Unsupported),
        );
        // rbw get NAME, get --field password, --full and --raw
        for result in [
            failed.require_short("a"),
            failed.require_field("a", "password"),
            failed.require_field("a", "PASSWORD"),
            failed.require_all("a"),
        ] {
            let err = result.unwrap_err();
            // the code of the failure, and the field, in the message
            assert_eq!(
                rbw::error::code(&err),
                rbw::protocol::ErrorCode::Unsupported
            );
            assert_eq!(
                err.to_string(),
                "the password of 'a' couldn't be decrypted: invalid mac"
            );
        }
        // what else the entry has still reads
        for field in ["username", "totp", "uris", "notes", "field name", "x"]
        {
            failed.require_field("a", field).unwrap();
        }

        // without a code from the agent, the failure is `other`
        let failed = decrypted_with(&entry, |c| c == "a totp", None);
        let err = failed
            .require(&entry.id, |v| *v == EntryValue::Field(Field::Totp))
            .unwrap_err();
        assert_eq!(rbw::error::code(&err), rbw::protocol::ErrorCode::Other);
        failed.require_short("a").unwrap();
    }

    #[test]
    fn a_missing_or_empty_value_is_no_failure() {
        // the entry doesn't have a password
        let mut entry = make_full_entry("a");
        let rbw::db::EntryData::Login { password, .. } = &mut entry.data
        else {
            panic!("not a login");
        };
        *password = None;
        let missing = decrypted_with(&entry, |_| false, None);
        missing.require_short("a").unwrap();
        missing.require_all("a").unwrap();
        let mut printed = vec![];
        let mut out = Output::new(&mut printed, false, false);
        assert!(!missing.display_short("a", &mut out));
        assert_eq!(printed, b"");

        // a password that is deliberately empty
        let mut empty =
            decrypted_with(&make_full_entry("a"), |_| false, None);
        let DecryptedData::Login { password, .. } = &mut empty.data else {
            panic!("not a login");
        };
        *password = Some(String::new());
        empty.require_short("a").unwrap();
        let mut printed = vec![];
        let mut out = Output::new(&mut printed, false, false);
        assert!(empty.display_short("a", &mut out));
        assert_eq!(printed, b"\n");
    }

    #[test]
    fn only_a_field_that_was_asked_for_has_to_decrypt() {
        let entry = make_full_entry("a");
        // the notes and the history: only get --field notes, --full and
        // --raw, and rbw history, need them
        let failed = decrypted_with(
            &entry,
            |c| c == "a notes" || c == "a old password",
            None,
        );
        failed.require_short("a").unwrap();
        failed.require_field("a", "username").unwrap();
        let err = failed.require_field("a", "notes").unwrap_err();
        assert!(err.to_string().contains("the notes of 'a'"), "{err}");
        assert!(failed.require_all("a").is_err());
        let err = failed
            .require("a", |v| *v == EntryValue::History)
            .unwrap_err();
        assert!(err.to_string().contains("password history"), "{err}");

        // the value of a custom field fails rbw get --field for that field
        let failed = decrypted_with(&entry, |c| c == "a hidden value", None);
        failed.require_short("a").unwrap();
        failed.require_field("a", "field name").unwrap();
        let err = failed.require_field("a", "hidden").unwrap_err();
        assert!(
            err.to_string()
                .contains("custom field 'plain a hidden name' of 'a'"),
            "{err}"
        );

        // a custom name that didn't decrypt fails a custom field that comes
        // after it, which could have been that one, and not one before it
        let failed = decrypted_with(&entry, |c| c == "a hidden name", None);
        failed.require_field("a", "field name").unwrap();
        let err = failed.require_field("a", "nothing").unwrap_err();
        assert!(
            err.to_string().contains("name of custom field 2 of 'a'"),
            "{err}"
        );
        failed.require_short("a").unwrap();
    }

    #[test]
    fn full_needs_what_it_prints_and_raw_needs_everything() {
        let entry = make_full_entry("a");
        // the folder name and the history aren't printed by --full
        let failed = decrypted_with(
            &entry,
            |c| c == "a folder" || c == "a old password",
            None,
        );
        failed.require_full("a").unwrap();
        let err = failed.require_all("a").unwrap_err();
        assert!(err.to_string().contains("folder name"), "{err}");
        // a login's custom fields are
        let failed = decrypted_with(&entry, |c| c == "a field value", None);
        assert!(failed.require_full("a").is_err());
        // an SSH key's private key isn't
        let mut key = entry;
        key.data = rbw::db::EntryData::SshKey {
            private_key: Some("a private key".to_string()),
            public_key: Some("a public key".to_string()),
            fingerprint: None,
        };
        let failed = decrypted_with(&key, |c| c == "a private key", None);
        failed.require_full("a").unwrap();
        failed.require_field("a", "public_key").unwrap();
        assert!(failed.require_field("a", "private_key").is_err());
        assert!(failed.require_all("a").is_err());
    }

    #[test]
    fn list_fields_needs_the_names_of_custom_fields() {
        let entry = make_full_entry("a");
        let failed = decrypted_with(&entry, |c| c == "a hidden name", None);
        let err = failed.require_names("a").unwrap_err();
        assert!(err.to_string().contains("name of custom field 2"), "{err}");
        // but not their values or anything else
        let failed = decrypted_with(
            &entry,
            |c| c == "a hidden value" || c == "a password",
            None,
        );
        failed.require_names("a").unwrap();
    }

    #[test]
    fn edit_reads_what_it_edits() {
        let entry = make_full_entry("a");
        let decrypted = decrypted_with(&entry, |_| false, None);
        let reads = |field, value| edit_reads(&decrypted, field, &value);
        let password = EntryValue::Field(Field::Password);
        let notes = EntryValue::Field(Field::Notes);
        let custom =
            |name: &str| EntryValue::Custom(0, Some(name.to_string()));
        assert!(reads(None, password.clone()));
        assert!(reads(None, notes.clone()));
        assert!(!reads(None, EntryValue::Field(Field::Username)));
        assert!(!reads(None, custom("pin")));
        assert!(reads(Some("password"), password.clone()));
        assert!(!reads(Some("password"), notes));
        assert!(reads(Some("pin"), EntryValue::CustomName(3)));
        assert!(reads(Some("pin"), custom("PIN")));
        assert!(!reads(Some("pin"), custom("pine")));
        assert!(!reads(Some("pin"), password));
        assert!(!reads(Some("pin"), EntryValue::Folder));

        // edit_field's own check doesn't name the entry by its id
        let failed = decrypted_with(&entry, |c| c == "a field name", None);
        let err = failed
            .check(None, |v| matches!(v, EntryValue::CustomName(_)))
            .unwrap_err();
        assert_eq!(
            err.to_string(),
            "the name of custom field 1 couldn't be decrypted: invalid mac"
        );
    }

    #[test]
    fn a_custom_field_that_doesnt_decrypt_doesnt_stop_a_search() {
        let entries = vec![make_full_entry("a"), make_full_entry("b")];
        let found = replay_with(
            &entries,
            |entry, decryptor| decrypt_search_cipher(entry, decryptor),
            |c| c == "a field value",
        )
        .unwrap();
        assert_eq!(found[0].fields, Vec::<String>::new());
        assert_eq!(found[1].fields, vec!["plain b field value".to_string()]);
    }

    #[test]
    fn builtin_fields_are_what_display_field_prints() {
        let entry = make_full_entry("a");
        let login = decrypted_with(&entry, |_| false, None);
        for (field, fields) in [
            ("password", vec![Field::Password]),
            ("user", vec![Field::Username]),
            ("code", vec![Field::Totp]),
            ("urls", vec![Field::Uris]),
            ("note", vec![Field::Notes]),
        ] {
            assert_eq!(login.builtin_fields(field), Some(fields), "{field}");
        }
        // a login has no card number, so --field number is a custom field
        for field in ["number", "name", "pin"] {
            assert_eq!(login.builtin_fields(field), None, "{field}");
        }
        let identity = DecryptedCipher {
            data: DecryptedData::Identity {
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
            ..login.clone()
        };
        assert_eq!(
            identity.builtin_fields("name"),
            Some(IDENTITY_NAME.to_vec())
        );
        assert_eq!(
            identity.builtin_fields("address"),
            Some(vec![Field::Address1, Field::Address2, Field::Address3])
        );
        assert_eq!(identity.short_fields(), IDENTITY_NAME.to_vec());
        let card = DecryptedCipher {
            data: DecryptedData::Card {
                cardholder_name: None,
                number: None,
                brand: None,
                exp_month: None,
                exp_year: None,
                code: None,
            },
            ..login
        };
        assert_eq!(
            card.builtin_fields("exp"),
            Some(vec![Field::ExpMonth, Field::ExpYear])
        );
        assert_eq!(
            card.builtin_fields("name"),
            Some(vec![Field::Cardholder])
        );
        assert_eq!(card.builtin_fields("type"), Some(vec![Field::Brand]));
        assert_eq!(card.builtin_fields("password"), None);
    }

    #[test]
    fn open_values_are_what_item_list_shows() {
        let entry = make_full_entry("a");
        for field in ["username", "user", "uris", "urls"] {
            assert!(reads_open_value(&entry.data, field), "{field}");
        }
        for field in ["password", "totp", "notes", "name", "pin", "PIN"] {
            assert!(!reads_open_value(&entry.data, field), "{field}");
        }
        let card = rbw::db::EntryData::Card {
            cardholder_name: None,
            number: None,
            brand: None,
            exp_month: None,
            exp_year: None,
            code: None,
        };
        assert!(reads_open_value(&card, "brand"));
        assert!(!reads_open_value(&card, "number"));
        assert!(!reads_open_value(&card, "cardholder"));
        let ssh_key = rbw::db::EntryData::SshKey {
            private_key: None,
            public_key: None,
            fingerprint: None,
        };
        assert!(reads_open_value(&ssh_key, "public_key"));
        assert!(reads_open_value(&ssh_key, "fingerprint"));
        assert!(!reads_open_value(&ssh_key, "private_key"));
        assert!(!reads_open_value(&rbw::db::EntryData::SecureNote, "notes"));
    }

    // as fake_agent, failing with `unsupported`, as the agent does for a
    // value in a format rbw can't decrypt
    fn unsupported_agent(
        items: &[rbw::protocol::DecryptItem],
        fail: impl Fn(&str) -> bool,
    ) -> Vec<Result<String, rbw::protocol::DecryptError>> {
        fake_agent(items, |_| false)
            .into_iter()
            .zip(items)
            .map(|(result, item)| {
                if fail(&item.cipherstring) {
                    Err(rbw::protocol::DecryptError {
                        error: "cipherstring type 0 too old".to_string(),
                        code: Some(rbw::protocol::ErrorCode::Unsupported),
                    })
                } else {
                    result
                }
            })
            .collect()
    }

    #[test]
    fn test_batch_decrypt_leaves_out_entries_it_cant_read() {
        let entries = vec![make_full_entry("a"), make_full_entry("b")];
        let search = |entry: &rbw::db::Entry,
                      decryptor: &dyn EntryDecryptor| {
            decrypt_search_cipher(entry, decryptor)
        };
        let read = batch_decrypt_readable_with(&entries, search, |items| {
            Ok(unsupported_agent(&items, |c| c == "a name"))
        })
        .unwrap();
        assert_eq!(read.entries.len(), 1);
        assert_eq!(read.entries[0].0.id, entries[1].id);
        assert_eq!(read.entries[0].1.name, "plain b name");
        assert_eq!(read.skipped.len(), 1);
        assert_eq!(read.skipped[0].0, &entries[0]);
        assert_eq!(
            rbw::error::code(&read.skipped[0].1),
            rbw::protocol::ErrorCode::Unsupported
        );

        // any other failure still fails the command
        assert!(batch_decrypt_readable_with(&entries, search, |items| {
            Ok(fake_agent(&items, |c| c == "a name"))
        })
        .is_err());
    }

    #[test]
    fn test_a_whole_entry_fails_on_a_value_it_cant_read() {
        let entry = make_full_entry("a");
        let unsupported = Some(&rbw::protocol::ErrorCode::Unsupported);
        // a password in a format rbw can't decrypt fails what prints it,
        // with `unsupported`, and nothing else
        let decrypted =
            decrypted_with(&entry, |c| c == "a password", unsupported);
        for result in
            [decrypted.require_short("a"), decrypted.require_all("a")]
        {
            assert_eq!(
                rbw::error::code(&result.unwrap_err()),
                rbw::protocol::ErrorCode::Unsupported
            );
        }
        decrypted.require_field("a", "username").unwrap();
        // the notes and an old password in the history, which an edit
        // moves there verbatim, don't stop the username from being read
        let decrypted = decrypted_with(
            &entry,
            |c| c == "a notes" || c == "a old password",
            unsupported,
        );
        decrypted.require_field("a", "username").unwrap();
        decrypted.require_short("a").unwrap();
    }

    #[test]
    fn test_a_closed_entry_says_so_whatever_else_fails() {
        let mut entry = make_full_entry("a");
        entry.master_password_reprompt =
            rbw::api::CipherRepromptType::Password;
        // values that aren't closed and fail with `unsupported`, before
        // the closed ones (the folder) and among them (the username)
        let entries = std::slice::from_ref(&entry);
        let protected = entry.protected_values();
        let items = record_batch(entries, &decrypt_whole_cipher);
        let results = items
            .iter()
            .map(|item| {
                if protected.contains(&item.cipherstring.as_str()) {
                    Err(reprompt_required(0))
                } else if item.cipherstring == "a folder"
                    || item.cipherstring == "a username"
                {
                    Err(rbw::protocol::DecryptError {
                        error: "cipherstring type 0 too old".to_string(),
                        code: Some(rbw::protocol::ErrorCode::Unsupported),
                    })
                } else {
                    Ok(format!("plain {}", item.cipherstring))
                }
            })
            .collect();
        let error =
            replay_batch(entries, &decrypt_whole_cipher, items, results)
                .err()
                .unwrap();
        assert_eq!(
            rbw::error::code(&error),
            rbw::protocol::ErrorCode::RepromptRequired
        );
    }

    #[test]
    fn test_batch_decrypt_rejects_unrecorded_requests() {
        let entries = vec![make_full_entry("a")];
        let each = |entry: &rbw::db::Entry,
                    decryptor: &dyn EntryDecryptor| {
            decrypt_cipher(entry, decryptor)
        };
        let mut items = record_batch(&entries, &each);
        let results = fake_agent(&items, |_| false);
        // the entry name is required, so this has to fail the replay
        let name = items
            .iter_mut()
            .find(|item| item.cipherstring == "a name")
            .unwrap();
        name.cipherstring.push_str(" changed");
        assert!(replay_batch(&entries, &each, items, results).is_err());
    }

    #[test]
    fn test_old_agent_rejects_decrypt_many_recognizably() {
        // decrypt_many falls back to single requests when the agent's error
        // contains this text, which is what serde says when an agent built
        // before DecryptMany existed parses the request
        #[derive(serde::Deserialize, Debug)]
        #[serde(tag = "type")]
        #[allow(dead_code)]
        enum OldAction {
            Decrypt {
                cipherstring: String,
                entry_key: Option<String>,
                org_id: Option<String>,
            },
            Version,
        }
        let request =
            serde_json::to_string(&rbw::protocol::Action::DecryptMany {
                items: vec![rbw::protocol::DecryptItem {
                    cipherstring: "2.x|y|z".to_string(),
                    entry_key: None,
                    org_id: None,
                }],
            })
            .unwrap();
        let err = serde_json::from_str::<OldAction>(&request).unwrap_err();
        assert!(
            err.to_string().contains("unknown variant `DecryptMany`"),
            "{err}"
        );
    }

    fn make_entry(
        name: &str,
        username: Option<&str>,
        folder: Option<&str>,
        uris: &[(&str, Option<rbw::api::UriMatchType>)],
    ) -> (rbw::db::Entry, DecryptedSearchCipher) {
        let id = uuid::Uuid::new_v4();
        (
            rbw::db::Entry {
                id: id.to_string(),
                org_id: None,
                collection_ids: vec![],
                folder: folder.map(|_| "encrypted folder name".to_string()),
                folder_id: None,
                name: "this is the encrypted name".to_string(),
                data: rbw::db::EntryData::Login {
                    username: username.map(|_| {
                        "this is the encrypted username".to_string()
                    }),
                    password: None,
                    uris: uris
                        .iter()
                        .map(|(_, match_type)| rbw::db::Uri {
                            uri: "this is the encrypted uri".to_string(),
                            match_type: *match_type,
                            uri_checksum: None,
                        })
                        .collect(),
                    totp: None,
                },
                fields: vec![],
                notes: None,
                history: vec![],
                key: None,
                master_password_reprompt: rbw::api::CipherRepromptType::None,
                revision_date: None,
                favorite: false,
                archived: false,
                read_only: false,
                blob: None,
                attachments: None,
            },
            DecryptedSearchCipher {
                id: id.to_string(),
                entry_type: "Login".to_string(),
                folder: folder.map(std::string::ToString::to_string),
                name: name.to_string(),
                user: username.map(std::string::ToString::to_string),
                uris: uris
                    .iter()
                    .map(|(uri, match_type)| {
                        ((*uri).to_string(), *match_type)
                    })
                    .collect(),
                fields: vec![],
                notes: None,
                folder_unknown: None,
                user_unknown: None,
                uris_unknown: None,
            },
        )
    }

    #[test]
    fn test_check_piped_edit() {
        use rbw::edit::Source::{Editor, Pipe};
        // a closed or redirected stdin must not clear the entry
        let err = check_piped_edit("", Pipe).unwrap_err();
        assert_eq!(
            rbw::error::code(&err),
            rbw::protocol::ErrorCode::InvalidInput
        );
        // a single newline is an explicit empty password
        assert!(check_piped_edit("\n", Pipe).is_ok());
        assert!(check_piped_edit("password\n", Pipe).is_ok());
        // an editor buffer can legitimately be empty
        assert!(check_piped_edit("", Editor).is_ok());
    }

    #[test]
    fn test_exit_status() {
        use rbw::protocol::ErrorCode;
        // as after_server_write reports it, under the command's context
        let err = rbw::error::coded(ErrorCode::LocalState, "saved")
            .context("rbw add");
        assert_eq!(exit_status(&err), 3);
        // the server's answer to a write couldn't be read
        let err = anyhow::Error::new(rbw::error::Error::ResponseAfterWrite {
            source: Box::new(rbw::error::Error::request_failed(500, "")),
        })
        .context("failed to edit")
        .context("rbw edit");
        assert_eq!(exit_status(&err), 3);
        let err =
            rbw::error::coded(ErrorCode::Conflict, "changed").context("rbw");
        assert_eq!(exit_status(&err), 1);
        assert_eq!(exit_status(&anyhow::anyhow!("other")), 1);
    }

    #[test]
    fn test_is_conflict() {
        let err = anyhow::Error::new(rbw::error::Error::CipherOutOfDate);
        assert!(is_conflict(&err));
        let err = err.context("rbw edit");
        assert!(is_conflict(&err));
        assert!(!is_conflict(&anyhow::anyhow!("other")));
    }

    #[test]
    fn test_require_revision_date() {
        for missing in [None, Some(""), Some("  ")] {
            let err = require_revision_date(missing).unwrap_err();
            assert_eq!(
                rbw::error::code(&err),
                rbw::protocol::ErrorCode::MissingRevision
            );
        }
        assert_eq!(
            require_revision_date(Some("2026-11-29T00:00:00Z")).unwrap(),
            "2026-11-29T00:00:00Z"
        );
    }

    #[test]
    fn test_without_help() {
        let saved = format!("password\n\nnotes\n{HELP_PW}");
        assert_eq!(without_help(&saved, HELP_PW), "password\n\nnotes\n");
        // an emptied password stays the first line
        let saved = format!("\n\nnotes\n{HELP_PW}");
        assert_eq!(without_help(&saved, HELP_PW), "\n\nnotes\n");
        assert_eq!(without_help(&format!("\n{HELP_PW}"), HELP_PW), "\n");
        // lines starting with '#' are the person's
        let saved = format!("# heading\n{HELP_NOTES}");
        assert_eq!(without_help(&saved, HELP_NOTES), "# heading\n");
        let saved = format!("#pw\n\n# Recovery\n\n## Codes\n{HELP_PW}");
        assert_eq!(
            without_help(&saved, HELP_PW),
            "#pw\n\n# Recovery\n\n## Codes\n"
        );
        // blank lines at the end of the notes are kept: only the one rbw
        // put before the help goes
        let saved = format!("notes\n\n\n{HELP_NOTES}");
        assert_eq!(without_help(&saved, HELP_NOTES), "notes\n\n\n");
        // as are line breaks and trailing spaces
        let saved = format!("a\r\nb  \n{HELP_NOTES}");
        assert_eq!(without_help(&saved, HELP_NOTES), "a\r\nb  \n");
        // the editor dropped the last line break
        let saved = format!("notes\n{HELP_NOTES}");
        let saved = saved.strip_suffix('\n').unwrap();
        assert_eq!(without_help(saved, HELP_NOTES), "notes\n");
        // text typed after the help block
        let saved = format!("notes\n{HELP_NOTES}more\n");
        assert_eq!(without_help(&saved, HELP_NOTES), "notes\nmore\n");
        // piped input has no help to remove
        assert_eq!(without_help("pw\n\n# a\n", HELP_PW), "pw\n\n# a\n");
        assert_eq!(without_help("pw", HELP_PW), "pw");
        assert_eq!(without_help("", HELP_PW), "");
    }

    #[test]
    fn test_without_help_keeps_copies_of_help_lines() {
        // a line of the person's that is the same as a help line stays,
        // when rbw's help block is still whole
        let line = HELP_NOTES.lines().nth(1).unwrap();
        let saved = format!("{line}\nnotes\n{HELP_NOTES}");
        assert_eq!(
            without_help(&saved, HELP_NOTES),
            format!("{line}\nnotes\n")
        );
        // even a whole copy of the block: rbw's is the last one
        let saved = format!("{}\n{HELP_NOTES}", HELP_NOTES.trim());
        assert_eq!(
            without_help(&saved, HELP_NOTES),
            format!("{}\n", HELP_NOTES.trim())
        );
    }

    #[test]
    fn test_without_help_of_a_changed_block() {
        // the person removed a line of the help: the rest of it goes, with
        // the blank line before it
        let saved = format!("# Recovery\n{HELP_PW}");
        let first = HELP_PW.lines().nth(1).unwrap();
        let saved = saved.replace(&format!("{first}\n"), "");
        assert_eq!(without_help(&saved, HELP_PW), "# Recovery\n");
        // or the whole help, leaving the blank line
        let saved = "pw\n\n# Recovery\n\n";
        assert_eq!(without_help(saved, HELP_PW), saved);
    }

    #[test]
    fn test_parse_editor() {
        let parsed = |text: &str| {
            let (password, notes) = parse_editor(text);
            (password.unwrap(), notes)
        };
        // notes that are only a '#' line
        assert_eq!(
            parsed("pw\n\n# Recovery\n"),
            ("pw".to_string(), Some("# Recovery".to_string()))
        );
        // '#' lines among others, and blank lines inside the notes
        assert_eq!(
            parsed("pw\n\n# Recovery\nfirst\n\n\n## Codes\n  indented  \n"),
            (
                "pw".to_string(),
                Some(
                    "# Recovery\nfirst\n\n\n## Codes\n  indented  "
                        .to_string()
                )
            )
        );
        // a password that starts with '#'
        assert_eq!(parsed("#pw\n"), ("#pw".to_string(), None));
        assert_eq!(
            parsed("# pw\n\n#notes"),
            ("# pw".to_string(), Some("#notes".to_string()))
        );
        // blank lines after the password and at the end go
        assert_eq!(
            parsed("pw\n\n\n\nnotes\n\n\n"),
            ("pw".to_string(), Some("notes".to_string()))
        );
        assert_eq!(
            parsed("pw\nnotes"),
            ("pw".to_string(), Some("notes".to_string()))
        );
        assert_eq!(parsed("pw\n\n\n"), ("pw".to_string(), None));
        assert_eq!(parse_editor(""), (None, None));
        assert_eq!(parse_editor("\n"), (Some(String::new()), None));

        assert_eq!(
            parse_notes_editor("# Recovery\n"),
            Some("# Recovery".into())
        );
        assert_eq!(
            parse_notes_editor("# Recovery\nSecond line\n"),
            Some("# Recovery\nSecond line".into())
        );
        assert_eq!(
            parse_notes_editor("\n\na\n\nb\n\n"),
            Some("a\n\nb".into())
        );
        assert_eq!(parse_notes_editor("\n"), None);
        assert_eq!(parse_notes_editor(""), None);
    }

    fn login(password: Option<&str>, notes: Option<&str>) -> DecryptedCipher {
        DecryptedCipher {
            id: "id".to_string(),
            folder: None,
            name: "name".to_string(),
            data: DecryptedData::Login {
                username: None,
                password: password.map(str::to_string),
                totp: None,
                uris: None,
            },
            fields: vec![],
            notes: notes.map(str::to_string),
            history: vec![],
            failed: vec![],
        }
    }

    fn secure_note(notes: Option<&str>) -> DecryptedCipher {
        DecryptedCipher {
            data: DecryptedData::SecureNote,
            ..login(None, notes)
        }
    }

    // the text an editor that changes nothing saves, help removed
    fn opened(decrypted: &DecryptedCipher) -> String {
        let (template, help) = edit_template(decrypted).unwrap();
        without_help(&format!("{template}{help}"), help)
    }

    #[test]
    fn test_editor_change_unchanged() {
        let entries = [
            login(Some("pw"), Some("# Recovery")),
            login(Some("pw"), Some("# Recovery\nSecond line")),
            login(Some("#pw"), Some("\n\n  # a\n\n\nb  \n\n")),
            login(Some("pw"), Some("a\r\nb\r\n")),
            login(Some("pw"), Some("")),
            login(Some("pw"), None),
            login(None, Some("notes")),
            login(Some(""), None),
            login(None, None),
            // the line break at the end isn't seen, and kept
            login(Some("pw\n"), Some("notes")),
            login(Some("pw\r\n\r\n"), None),
            secure_note(Some("# Recovery")),
            secure_note(Some("# Recovery\nSecond line")),
            secure_note(Some("\n# a\n\n")),
            secure_note(None),
        ];
        for decrypted in &entries {
            let text = opened(decrypted);
            assert_eq!(editor_change(decrypted, &text).unwrap(), UNCHANGED);
            // with the last line break taken away by the editor, or one
            // more added
            let text = text.strip_suffix('\n').unwrap();
            assert_eq!(editor_change(decrypted, text).unwrap(), UNCHANGED);
            let text = format!("{text}\n\n");
            assert_eq!(editor_change(decrypted, &text).unwrap(), UNCHANGED);
        }
    }

    #[test]
    fn test_edit_refuses_a_password_of_several_lines() {
        for password in ["two\nlines", "two\r\nlines", "\nsecond"] {
            for notes in [None, Some("notes")] {
                let decrypted = login(Some(password), notes);
                let err = edit_template(&decrypted).unwrap_err().to_string();
                assert!(err.contains("--field password"), "{err}");
                // also when the server has such a password by the time the
                // edit is saved
                assert!(editor_change(&decrypted, "pw\n\nnew\n").is_err());
            }
        }
    }

    #[test]
    fn test_field_from_editor() {
        let help = HELP_FIELD;
        for value in ["two\nlines", "two\r\nlines", "end\n", "\n a\n\n", "a"]
        {
            let shown = format!("{value}\n{help}");
            assert_eq!(
                field_from_editor(Some(value), &shown, help).as_deref(),
                Some(value)
            );
            let edited = format!("{value}\nmore\n{help}");
            assert_ne!(
                field_from_editor(Some(value), &edited, help).as_deref(),
                Some(value)
            );
            assert_eq!(field_from_editor(Some(value), help, help), None);
        }
        assert_eq!(field_from_editor(None, help, help), None);
        assert_eq!(
            field_from_editor(None, &format!("new\n{help}"), help).as_deref(),
            Some("new")
        );
    }

    #[test]
    fn test_editor_change_password_only() {
        let decrypted = login(Some("old"), Some("# Recovery\n\ncodes"));
        let text = opened(&decrypted).replacen("old", "new", 1);
        assert_eq!(
            editor_change(&decrypted, &text).unwrap(),
            EditorChange {
                password: ValueChange::To(Some("new".to_string())),
                // the notes keep their ciphertext
                notes: ValueChange::Unchanged,
            }
        );
        // a password starting with '#'
        let text = opened(&decrypted).replacen("old", "#new", 1);
        assert_eq!(
            editor_change(&decrypted, &text).unwrap().password,
            ValueChange::To(Some("#new".to_string()))
        );
        // emptied
        let text = opened(&decrypted).replacen("old", "", 1);
        assert_eq!(
            editor_change(&decrypted, &text).unwrap(),
            EditorChange {
                password: ValueChange::To(None),
                notes: ValueChange::Unchanged,
            }
        );
    }

    #[test]
    fn test_editor_change_notes_only() {
        let decrypted = login(Some("pw"), Some("# Recovery\n\ncodes"));
        let text = format!("{}more\n", opened(&decrypted));
        assert_eq!(
            editor_change(&decrypted, &text).unwrap(),
            EditorChange {
                password: ValueChange::Unchanged,
                notes: ValueChange::To(Some(
                    "# Recovery\n\ncodes\nmore".to_string()
                )),
            }
        );
        let text = "pw\n";
        assert_eq!(
            editor_change(&decrypted, text).unwrap(),
            EditorChange {
                password: ValueChange::Unchanged,
                notes: ValueChange::To(None),
            }
        );
        let decrypted = secure_note(Some("# Recovery"));
        assert_eq!(
            editor_change(&decrypted, "# Recovery\nSecond line\n").unwrap(),
            EditorChange {
                password: ValueChange::Unchanged,
                notes: ValueChange::To(Some(
                    "# Recovery\nSecond line".to_string()
                )),
            }
        );
    }

    #[test]
    fn test_editor_change_piped() {
        // piped input goes through without_help like an editor buffer
        let decrypted = login(Some("pw"), Some("# Recovery"));
        for piped in
            ["pw\n\n# Recovery\n", "pw\n\n# Recovery", "pw\n# Recovery"]
        {
            let text = without_help(piped, HELP_PW);
            assert_eq!(editor_change(&decrypted, &text).unwrap(), UNCHANGED);
        }
        let text = without_help("new\n\n# Recovery\n", HELP_PW);
        assert_eq!(
            editor_change(&decrypted, &text).unwrap(),
            EditorChange {
                password: ValueChange::To(Some("new".to_string())),
                notes: ValueChange::Unchanged,
            }
        );
        // the whole entry is replaced: piping only a password removes the
        // notes, as before
        let text = without_help("pw\n", HELP_PW);
        assert_eq!(
            editor_change(&decrypted, &text).unwrap().notes,
            ValueChange::To(None)
        );
    }

    // the editor file after a conflict, with the KEEP_SERVER_VERSION line
    // removed by the person
    fn confirmed(text: &str, help: &str) -> String {
        let replayed = format!("{text}{help}")
            .replace(&format!("{KEEP_SERVER_VERSION}\n"), "");
        assert!(overwrite_confirmed(&replayed));
        replayed
    }

    #[test]
    fn test_overwrite_confirmed() {
        let typed = Typed::Entry("password\n".to_string());
        let help = conflict_help(&typed);
        assert!(!overwrite_confirmed(&format!("password\n{help}")));
        assert!(!overwrite_confirmed("  # KEEP-SERVER-VERSION  \n"));
        assert!(overwrite_confirmed(&confirmed("password\n", &help)));
    }

    #[test]
    fn test_conflict_replay_entry() {
        let typed = Typed::Entry("password\n\nnotes\n".to_string());
        let help = conflict_help(&typed);
        let replayed = confirmed("password\n\nnotes\n", &help);
        let contents = without_help(&replayed, &help);
        assert_eq!(contents, "password\n\nnotes\n");
        assert_eq!(
            parse_editor(&contents),
            (Some("password".to_string()), Some("notes".to_string()))
        );

        // '#' lines and blank lines of the notes survive the replay, and
        // replayed unchanged, it changes nothing
        let decrypted = login(Some("pw"), Some("# Recovery\n\n\ncodes\n"));
        let text = opened(&decrypted);
        let typed = Typed::Entry(text.clone());
        let help = conflict_help(&typed);
        let contents = without_help(&confirmed(&text, &help), &help);
        assert_eq!(contents, text);
        assert_eq!(editor_change(&decrypted, &contents).unwrap(), UNCHANGED);

        // an emptied entry, where the person also removed the blank first
        // line: a help line must not become the password
        let replayed = confirmed("\n", &help);
        let replayed = replayed.strip_prefix('\n').unwrap();
        let (password, notes) = parse_editor(&without_help(replayed, &help));
        assert_eq!(password.as_deref().unwrap_or(""), "");
        assert_eq!(notes, None);
    }

    #[test]
    fn test_conflict_replay_field() {
        let typed = Typed::Field(Some("new value".to_string()));
        let help = conflict_help(&typed);
        let replayed = confirmed("new value\n", &help);
        assert_eq!(
            parse_field_value(&replayed, &help).as_deref(),
            Some("new value")
        );
    }
}

#[cfg(test)]
mod test_editable_fields {
    use super::*;

    fn entry(
        data: rbw::db::EntryData,
        fields: Vec<rbw::db::Field>,
    ) -> rbw::db::Entry {
        rbw::db::Entry {
            id: "id".to_string(),
            org_id: None,
            collection_ids: vec![],
            folder: None,
            folder_id: None,
            name: "name".to_string(),
            data,
            fields,
            notes: None,
            history: vec![],
            key: None,
            master_password_reprompt: rbw::api::CipherRepromptType::None,
            revision_date: None,
            favorite: false,
            archived: false,
            read_only: false,
            blob: None,
            attachments: None,
        }
    }

    fn login() -> rbw::db::EntryData {
        rbw::db::EntryData::Login {
            username: None,
            password: None,
            totp: None,
            uris: vec![],
        }
    }

    fn field(ty: rbw::api::FieldType, name: Option<&str>) -> rbw::db::Field {
        rbw::db::Field {
            ty: Some(ty),
            name: name.map(std::string::ToString::to_string),
            value: None,
            linked_id: None,
        }
    }

    #[test]
    fn test_editable_builtin_field_names() {
        use rbw::db::EntryData;
        assert_eq!(
            editable_builtin_field_names(&login()),
            &["name", "notes", "username", "password", "totp", "uris"][..]
        );
        assert_eq!(
            editable_builtin_field_names(&EntryData::SecureNote),
            &["name", "notes"][..]
        );
        let card = EntryData::Card {
            cardholder_name: None,
            number: None,
            brand: None,
            exp_month: None,
            exp_year: None,
            code: None,
        };
        assert_eq!(
            editable_builtin_field_names(&card),
            &["name", "notes"][..]
        );
        let ssh = EntryData::SshKey {
            private_key: None,
            public_key: None,
            fingerprint: None,
        };
        assert_eq!(editable_builtin_field_names(&ssh), [""; 0]);
    }

    #[test]
    fn test_is_editable_custom_field() {
        use rbw::api::FieldType;
        for ty in [FieldType::Text, FieldType::Hidden, FieldType::Boolean] {
            assert!(is_editable_custom_field(&field(ty, Some("a"))));
        }
        // linked fields show another field and have no value to edit
        assert!(!is_editable_custom_field(&field(
            FieldType::Linked,
            Some("a")
        )));
        assert!(!is_editable_custom_field(&field(FieldType::Text, None)));
    }

    #[test]
    fn test_is_builtin_field_name() {
        use rbw::db::EntryData;
        for name in ["name", "notes", "password", "user", "code", "urls"] {
            assert!(is_builtin_field_name(name, &login()), "{name}");
        }
        for name in ["number", "whatever"] {
            assert!(!is_builtin_field_name(name, &login()), "{name}");
        }
        for name in ["name", "note", "notes"] {
            assert!(
                is_builtin_field_name(name, &EntryData::SecureNote),
                "{name}"
            );
        }
        for name in ["password", "user", "number"] {
            assert!(
                !is_builtin_field_name(name, &EntryData::SecureNote),
                "{name}"
            );
        }
        let card = EntryData::Card {
            cardholder_name: None,
            number: None,
            brand: None,
            exp_month: None,
            exp_year: None,
            code: None,
        };
        assert!(is_builtin_field_name("name", &card));
        assert!(is_builtin_field_name("notes", &card));
        assert!(!is_builtin_field_name("number", &card));
        assert!(!is_builtin_field_name("card", &card));
    }

    #[test]
    fn test_unique_editable_custom_names() {
        let names = ["a", "a", "password", "b", "b", "c"]
            .iter()
            .map(|name| (*name).to_string())
            .collect();
        assert_eq!(
            unique_editable_custom_names(names, &login()),
            vec!["c".to_string()]
        );
    }

    #[test]
    fn test_editable_field_names() {
        // a login with no custom fields still lists its builtin fields
        assert_eq!(
            editable_field_names(&entry(login(), vec![])).unwrap(),
            vec!["name", "notes", "username", "password", "totp", "uris"]
        );
        // SSH key entries can't be edited at all
        let ssh = rbw::db::EntryData::SshKey {
            private_key: None,
            public_key: None,
            fingerprint: None,
        };
        assert!(editable_field_names(&entry(ssh, vec![])).is_err());
    }
}
