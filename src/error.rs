#[derive(thiserror::Error, Debug)]
pub enum Error {
    #[error("email address not set")]
    ConfigMissingEmail,

    #[error("failed to create block mode decryptor")]
    CreateBlockMode { source: aes::cipher::InvalidLength },

    #[error("failed to create block mode decryptor")]
    CreateHmac { source: aes::cipher::InvalidLength },

    #[error("failed to create directory at {}", .file.display())]
    CreateDirectory {
        source: std::io::Error,
        file: std::path::PathBuf,
    },

    #[error("failed to create reqwest client")]
    CreateReqwestClient { source: reqwest::Error },

    #[error("failed to create sso callback server: {err}")]
    CreateSSOCallbackServer { err: std::io::Error },

    #[error("failed to decrypt")]
    Decrypt { source: block_padding::UnpadError },

    #[error("failed to find free port in {range}")]
    FailedToFindFreePort { range: String },

    #[error("failed to parse pinentry output ({out:?})")]
    FailedToParsePinentry { out: String },

    #[error("failed to process sso callback ({msg})")]
    FailedToProcessSSOCallback { msg: String },

    // the browser didn't come back to rbw-agent's address in time
    #[error(
        "the SSO login didn't finish within {minutes} minutes: the browser \
         never came back to {callback}. Check that the SSO page opened, \
         and that the browser runs on this computer or reaches that address \
         (over SSH, forward the port with ssh -L)"
    )]
    SsoTimedOut { minutes: u64, callback: String },

    #[error("failed to read from stdin: {err}")]
    FailedToReadFromStdin { err: std::io::Error },

    #[error(
        "failed to run editor {}: {err}",
        .editor.to_string_lossy(),
    )]
    FailedToFindEditor {
        editor: std::path::PathBuf,
        err: std::io::Error,
    },

    #[error(
        "failed to run editor {} {}: {res:?}",
        .editor.to_string_lossy(),
        .args.iter().map(|s| s.to_string_lossy()).collect::<Vec<_>>().join(" ")
    )]
    FailedToRunEditor {
        editor: std::path::PathBuf,
        args: Vec<std::ffi::OsString>,
        res: std::process::ExitStatus,
    },

    #[error("failed to expand with hkdf")]
    HkdfExpand,

    #[error("incorrect api key")]
    IncorrectApiKey,

    #[error("{message}")]
    IncorrectPassword { message: String },

    #[error("invalid base64")]
    InvalidBase64 { source: base64::DecodeError },

    #[error("invalid cipherstring: {reason}")]
    InvalidCipherString { reason: String },

    #[error(
        "invalid value for ${var}: {}",
        .editor.to_string_lossy()
    )]
    InvalidEditor {
        var: String,
        editor: std::ffi::OsString,
    },

    #[error("extra_headers sets {header_name:?} more than once")]
    DuplicateHttpHeader { header_name: String },

    #[error("invalid HTTP header name {header_name:?} in extra_headers")]
    InvalidHttpHeaderName { header_name: String },

    #[error(
        "invalid value for HTTP header {header_name:?} in extra_headers: \
         only visible ASCII characters, spaces and tabs are allowed"
    )]
    InvalidHttpHeaderValue {
        /// `header_name` is the header **name** rather than the value (even
        /// though the name might be valid), as the value might contain secrets.
        header_name: String,
    },

    #[error("invalid mac")]
    InvalidMac,

    #[error("invalid sealed item: {reason}")]
    InvalidBlob { reason: String },

    #[error("invalid COSE structure: {reason}")]
    InvalidCose { reason: String },

    #[error("invalid key: {reason}")]
    InvalidKey { reason: String },

    // a signature over an account's keys or security state that doesn't
    // hold: whoever served them changed them
    #[error(
        "the account's keys failed their signature check ({reason}): they \
         may have been tampered with on the server"
    )]
    InvalidSignature { reason: String },

    // keys that verify, but older than those the account unlocked with here
    // before: whoever served them went back to them. Only the person can
    // say that the account is another one, as the server says who it is.
    #[error(
        "the server sent the account's keys in an older form than it did \
         before: they may have been tampered with on the server. If the \
         account was deleted and made again, run `rbw purge` and log in \
         again"
    )]
    AccountKeysRolledBack,

    #[error("the value is encrypted for another kind of key")]
    WrongKeyType,

    #[error("the value is encrypted with another key")]
    WrongKey,

    #[error(
        "extra_headers can't set the HTTP header {header_name:?}, which rbw \
         or the HTTP connection sets itself"
    )]
    ReservedHttpHeader { header_name: String },

    #[error("invalid two factor provider type: {ty}")]
    InvalidTwoFactorProvider { ty: String },

    #[error("failed to parse JSON")]
    Json {
        source: serde_path_to_error::Error<serde_json::Error>,
    },

    #[error("failed to load config from {}", .file.display())]
    LoadConfig {
        source: std::io::Error,
        file: std::path::PathBuf,
    },

    #[error("failed to load config from {}", .file.display())]
    LoadConfigAsync {
        source: tokio::io::Error,
        file: std::path::PathBuf,
    },

    #[error("failed to load config from {}", .file.display())]
    LoadConfigJson {
        source: serde_json::Error,
        file: std::path::PathBuf,
    },

    #[error("failed to load db from {}", .file.display())]
    LoadDb {
        source: std::io::Error,
        file: std::path::PathBuf,
    },

    #[error("failed to load db from {}", .file.display())]
    LoadDbAsync {
        source: tokio::io::Error,
        file: std::path::PathBuf,
    },

    #[error("failed to load db from {}", .file.display())]
    LoadDbJson {
        source: serde_json::Error,
        file: std::path::PathBuf,
    },

    #[error("failed to load device id from {}", .file.display())]
    LoadDeviceId {
        source: tokio::io::Error,
        file: std::path::PathBuf,
    },

    #[error("failed to load ca_cert_path from {}", .file.display())]
    LoadCaCert {
        source: std::io::Error,
        file: std::path::PathBuf,
    },

    #[error("failed to load client cert from {}", .file.display())]
    LoadClientCert {
        source: std::io::Error,
        file: std::path::PathBuf,
    },

    #[error("invalid padding")]
    Padding,

    #[error("failed to parse match type {s}")]
    ParseMatchType { s: String },

    #[error("pbkdf2 requires at least 1 iteration (got 0)")]
    Pbkdf2ZeroIterations,

    #[error("failed to run pbkdf2")]
    Pbkdf2,

    #[error("failed to run argon2")]
    Argon2,

    #[error("failed to read the icon")]
    IconRead { source: std::io::Error },

    #[error(
        "the server's answer is larger than {} MiB, the most that rbw reads",
        limit / (1024 * 1024)
    )]
    AnswerTooLarge { limit: usize },

    #[error("the server's answer came too slowly to wait for the rest")]
    AnswerTooSlow,

    #[error("the icon is larger than 1 MiB")]
    IconTooLarge,

    #[error("failed to download the attachment's file")]
    AttachmentDownload { source: std::io::Error },

    #[error("failed to read or write the attachment's file")]
    AttachmentFile { source: std::io::Error },

    // without the address, which can hold a secret
    #[error("the server says to get the attachment's file {reason}")]
    AttachmentAddress { reason: String },

    #[error(
        "the server sent more than the {announced} bytes it announced for \
         the attachment's file"
    )]
    AttachmentTooLarge { announced: u64 },

    #[error("failed to read the file to attach")]
    FileToAttach { source: std::io::Error },

    #[error(
        "the file is larger than {} MiB, the most that a server's storage \
         takes at once",
        limit / (1024 * 1024)
    )]
    FileTooLarge { limit: u64 },

    #[error(
        "the server's storage takes at most {} MiB at once, and rbw doesn't \
         upload a file in parts; attach it with an official client",
        limit / (1024 * 1024)
    )]
    UploadTooLarge { limit: u64 },

    // without the address, which holds a secret
    #[error(
        "the server names storage that rbw doesn't send the attachment's \
         file to: {reason}"
    )]
    UploadAddress { reason: String },

    #[error("the server's storage refused the attachment's file: {status}")]
    UploadRefused { status: u16 },

    #[error("failed to send the attachment's file")]
    AttachmentUpload { source: reqwest::Error },

    #[error("the server stopped taking the attachment's file")]
    UploadStalled,

    #[error("interrupted")]
    Interrupted,

    #[error("the attachment's file is damaged: {reason}")]
    InvalidAttachment { reason: String },

    #[error("pinentry cancelled")]
    PinentryCancelled,

    #[error("input required, but RBW_NONINTERACTIVE is set")]
    InteractionRequired,

    #[error("pinentry prompt timed out")]
    PinentryTimedOut,

    // the client that a prompt or a browser login was for hung up, such as
    // rbw after Ctrl-C, so the agent stopped asking
    #[error("the client stopped waiting")]
    ClientHungUp,

    #[error("pinentry error: {error}")]
    PinentryErrorMessage { error: String },

    #[error("error reading pinentry output")]
    PinentryReadOutput { source: tokio::io::Error },

    #[error("error waiting for pinentry to exit")]
    PinentryWait { source: tokio::io::Error },

    #[error("This device has not yet been registered with the Bitwarden server. Run `rbw register` first, and then try again.")]
    RegistrationRequired,

    #[error("the server no longer accepts this login, run `rbw login` to log in again")]
    RefreshTokenInvalid,

    #[error("failed to remove db at {}", .file.display())]
    RemoveDb {
        source: std::io::Error,
        file: std::path::PathBuf,
    },

    // made by Error::request_failed, or by refused() on a response
    #[error(
        "api request returned error: {status}{}",
        .message.as_ref().map(|m| format!(": {m}")).unwrap_or_default()
    )]
    RequestFailed {
        status: u16,
        // what the server says of it, safe to show (see refusal.rs)
        message: Option<String>,
    },

    #[error("api request unauthorized")]
    RequestUnauthorized,

    #[error("error making api request")]
    Reqwest { source: reqwest::Error },

    #[error("failed to decrypt")]
    Rsa { source: rsa::errors::Error },

    #[error("failed to decrypt")]
    RsaPkcs8 { source: rsa::pkcs8::Error },

    #[error("failed to save config to {}", .file.display())]
    SaveConfig {
        source: std::io::Error,
        file: std::path::PathBuf,
    },

    #[error("failed to save config to {}", .file.display())]
    SaveConfigJson {
        source: serde_json::Error,
        file: std::path::PathBuf,
    },

    #[error("failed to save db to {}", .file.display())]
    SaveDb {
        source: std::io::Error,
        file: std::path::PathBuf,
    },

    #[error("failed to save db to {}", .file.display())]
    SaveDbJson {
        source: serde_json::Error,
        file: std::path::PathBuf,
    },

    #[error("error spawning pinentry")]
    Spawn { source: tokio::io::Error },

    #[error("cipherstring type {ty} too old\n\nPlease rotate your account encryption key (https://bitwarden.com/help/article/account-encryption-key/) and try again.")]
    TooOldCipherStringType { ty: String },

    #[error("two factor required")]
    TwoFactorRequired {
        providers: Vec<crate::api::TwoFactorProviderType>,
        webauthn: Option<serde_json::Value>,
        sso_email_2fa_session_token: Option<String>,
    },

    #[error("new device verification required")]
    NewDeviceVerificationRequired,

    #[error("the server rejected this device: {message}")]
    DeviceRejected { message: String },

    #[error("unimplemented cipherstring type: {ty}")]
    UnimplementedCipherStringType { ty: String },

    // something of Bitwarden's newer encryption that rbw-ng doesn't
    // support, such as a key of another algorithm or a newer blob format
    #[error("rbw-ng can't read {what} yet")]
    UnsupportedEncryption { what: String },

    #[error("error writing to pinentry stdin")]
    WriteStdin { source: tokio::io::Error },

    #[error("invalid kdf type: {ty}")]
    InvalidKdfType { ty: String },

    // the server answered that it made the change, and only reading the
    // rest of its answer failed, so the change must not be sent again
    #[error(
        "the server accepted the change, but reading its response failed; \
         run `rbw sync` and do not retry the change"
    )]
    ResponseAfterWrite { source: Box<Self> },

    #[error("the entry changed on the server since it was last synced")]
    CipherOutOfDate,

    // an edit gave the entry a key of its own just after another client
    // added these attachments, and putting it back as it was failed
    #[error(
        "the entry was saved, but attachments that were added elsewhere at \
         the same moment can't be opened anymore ({attachments}): attach \
         their files again, and remove these"
    )]
    AttachmentsStranded {
        attachments: String,
        source: Box<Self>,
    },

    // the same, but how it ended isn't known
    #[error(
        "attachments were added elsewhere while the entry was edited \
         ({attachments}), and rbw can't tell whether the edit was kept, nor \
         whether they can still be opened: run `rbw sync`, look at the entry \
         and try to download them before you remove anything"
    )]
    AttachmentsUnclear {
        attachments: String,
        source: Box<Self>,
    },

    #[error("the server gave the new attachment the id of another: {id}")]
    AttachmentIdTaken { id: String },

    #[error("invalid profile: {reason}")]
    InvalidProfile { reason: String },

    #[error("{message}")]
    InvalidGeneratorOptions { message: String },

    // without the value, which can hold a password
    #[error(
        "{variable} doesn't name a proxy that rbw can use, such as \
         http://HOST:PORT or socks5h://USER:PASSWORD@HOST:PORT, with special \
         characters in the user and password percent-encoded"
    )]
    UnusableProxy { variable: &'static str },

    #[error("invalid url")]
    InvalidUrl { source: url::ParseError },

    // quoted, as it can hold anything
    #[error("the id {id:?} isn't one that a Bitwarden server gives")]
    InvalidId { id: String },

    #[error("the server's address doesn't lead to a Bitwarden server")]
    WrongServer,

    #[error(
        "the server doesn't say which collections the entry is in, so a \
         change made elsewhere since the last sync can't be ruled out"
    )]
    CollectionsUnknown,
}

pub type Result<T> = std::result::Result<T, Error>;

impl Error {
    // A request that the server refused, with its message if the body of its
    // response has one.
    pub fn request_failed(status: u16, body: &str) -> Self {
        Self::RequestFailed {
            status,
            message: crate::refusal::message(body),
        }
    }

    fn code(&self) -> Option<crate::protocol::ErrorCode> {
        use crate::protocol::ErrorCode;
        Some(match self {
            Self::IncorrectPassword { .. } | Self::IncorrectApiKey => {
                ErrorCode::IncorrectPassword
            }
            Self::InteractionRequired => ErrorCode::InputRequired,
            Self::RequestUnauthorized | Self::RefreshTokenInvalid => {
                ErrorCode::NotLoggedIn
            }
            Self::NewDeviceVerificationRequired => {
                ErrorCode::NewDeviceCodeRequired
            }
            Self::RegistrationRequired => ErrorCode::RegistrationRequired,
            Self::CipherOutOfDate => ErrorCode::Conflict,
            Self::ResponseAfterWrite { .. }
            | Self::AttachmentsStranded { .. }
            | Self::AttachmentsUnclear { .. } => ErrorCode::LocalState,
            Self::InvalidProfile { .. }
            | Self::InvalidGeneratorOptions { .. }
            | Self::LoadCaCert { .. }
            | Self::LoadClientCert { .. }
            | Self::FileTooLarge { .. } => ErrorCode::InvalidInput,
            Self::WrongServer => ErrorCode::WrongServer,
            Self::AnswerTooLarge { .. }
            | Self::IconTooLarge
            | Self::InvalidId { .. }
            | Self::AttachmentIdTaken { .. }
            | Self::CollectionsUnknown
            | Self::AttachmentAddress { .. }
            | Self::AttachmentTooLarge { .. }
            | Self::UploadAddress { .. } => {
                ErrorCode::Server { status: None }
            }
            Self::IconRead { .. }
            | Self::AttachmentDownload { .. }
            | Self::AttachmentUpload { .. }
            | Self::UploadStalled
            | Self::AnswerTooSlow
            | Self::UnusableProxy { .. } => ErrorCode::Network,
            // a value encrypted in a way rbw doesn't decrypt
            Self::UnsupportedEncryption { .. }
            | Self::UnimplementedCipherStringType { .. }
            | Self::TooOldCipherStringType { .. }
            | Self::UploadTooLarge { .. } => ErrorCode::Unsupported,
            Self::RequestFailed { status: 403, .. } => ErrorCode::Forbidden,
            Self::RequestFailed { status: 404, .. } => ErrorCode::NotFound,
            Self::RequestFailed { status, .. }
            | Self::UploadRefused { status } => ErrorCode::Server {
                status: Some(*status),
            },
            // reqwest calls it a decode error when the connection fails in
            // the middle of an answer; json.rs parses the JSON by itself
            Self::Reqwest { source }
                if source.is_connect()
                    || source.is_timeout()
                    || source.is_body()
                    || source.is_decode() =>
            {
                ErrorCode::Network
            }
            Self::Reqwest { source } => ErrorCode::Server {
                status: source.status().map(|status| status.as_u16()),
            },
            _ => return None,
        })
    }
}

// An error with the code a program sees (see protocol::ErrorCode).
#[derive(Debug)]
pub struct Coded {
    pub code: crate::protocol::ErrorCode,
    message: String,
}

impl std::fmt::Display for Coded {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for Coded {}

pub fn coded(
    code: crate::protocol::ErrorCode,
    message: impl Into<String>,
) -> anyhow::Error {
    anyhow::Error::new(Coded {
        code,
        message: message.into(),
    })
}

// The code of an error: the first one its chain of causes has.
pub fn code(error: &anyhow::Error) -> crate::protocol::ErrorCode {
    error
        .chain()
        .find_map(|cause| {
            cause
                .downcast_ref::<Coded>()
                .map(|coded| coded.code.clone())
                .or_else(|| cause.downcast_ref::<Error>()?.code())
        })
        .unwrap_or(crate::protocol::ErrorCode::Other)
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::protocol::ErrorCode;

    // docs/scripting.md: `unsupported` is, for one, a value encrypted with
    // an algorithm rbw doesn't support
    #[test]
    fn a_cipherstring_of_a_type_rbw_cannot_decrypt_is_unsupported() {
        for cipherstring in ["9.AAAA", "0.AAAA|AAAA"] {
            let Err(error) =
                crate::cipherstring::CipherString::new(cipherstring)
            else {
                panic!("{cipherstring} was read")
            };
            assert_eq!(
                code(&anyhow::Error::new(error).context("failed to decrypt")),
                ErrorCode::Unsupported,
                "{cipherstring}"
            );
        }
    }

    #[test]
    fn codes_come_from_the_first_cause_that_has_one() {
        let error = anyhow::Error::new(Error::CipherOutOfDate)
            .context("failed to edit");
        assert_eq!(code(&error), ErrorCode::Conflict);
        let error = anyhow::Error::new(Error::ResponseAfterWrite {
            source: Box::new(Error::request_failed(500, "")),
        })
        .context("failed to add");
        assert_eq!(code(&error), ErrorCode::LocalState);
        let error = coded(ErrorCode::Locked, "the vault is locked")
            .context("rbw item list");
        assert_eq!(code(&error), ErrorCode::Locked);
        assert_eq!(
            format!("{error:#}"),
            "rbw item list: the vault is locked"
        );
        assert_eq!(code(&anyhow::anyhow!("oops")), ErrorCode::Other);
        let error = anyhow::Error::new(Error::request_failed(403, ""));
        assert_eq!(code(&error), ErrorCode::Forbidden);
    }

    // docs/scripting.md: the code depends on the status alone
    #[test]
    fn a_servers_message_leaves_the_code_as_it_is() {
        for status in 300..600 {
            let expected = match status {
                403 => ErrorCode::Forbidden,
                404 => ErrorCode::NotFound,
                status => ErrorCode::Server {
                    status: Some(status),
                },
            };
            for (body, message) in [
                ("", ""),
                ("<html></html>", ""),
                (r#"{"message":"Out of storage."}"#, ": Out of storage."),
            ] {
                let error = Error::request_failed(status, body);
                assert_eq!(
                    error.to_string(),
                    format!("api request returned error: {status}{message}")
                );
                assert_eq!(code(&anyhow::Error::new(error)), expected);
            }
        }
    }
}
