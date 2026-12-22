// rbw attachment and rbw item attachment: the files attached to entries. The
// first finds the entry by name, for people, the second by id, for programs.
//
// The contents never go through the agent, which only gives out the
// attachment's own key: rbw downloads the encrypted file, checks all of it
// and then decrypts it, piece by piece (see rbw::attachment). A file to
// attach is encrypted to a temporary file the same way, and then uploaded.

use anyhow::Context as _;
use rbw::error::coded;
use rbw::protocol::ErrorCode;
use serde_json::{json, Value};

use crate::new_file::Destination;

// Where a download goes: to a file, or only when asked, to stdout.
#[derive(Debug, Clone, clap::Args)]
#[command(group(
    clap::ArgGroup::new("destination")
        .required(true)
        .args(["output", "stdout"])
))]
pub struct Output {
    #[arg(
        short,
        long,
        value_name = "PATH",
        help = "File to write the attachment to, readable by you only"
    )]
    output: Option<std::path::PathBuf>,
    #[arg(
        long,
        conflicts_with = "force",
        help = "Write the attachment to stdout, once all of it is \
            downloaded and checked"
    )]
    stdout: bool,
    #[arg(
        long,
        help = "Replace the file if there is one; a symlink is replaced \
            itself, not what it leads to"
    )]
    force: bool,
}

enum Target {
    File(Destination),
    Stdout,
}

impl Output {
    // Checked before anything is asked or downloaded.
    fn target(&self) -> anyhow::Result<Target> {
        if let Some(path) = &self.output {
            return Destination::new(path, self.force).map(Target::File);
        }
        // whoever attached the file could have it tell the terminal what
        // to do (see text.rs)
        if crate::text::stdout_is_terminal() {
            return Err(coded(
                ErrorCode::InvalidInput,
                "an attachment isn't written to a terminal: send stdout to \
                 a program or a file, or use --output",
            ));
        }
        Ok(Target::Stdout)
    }
}

// What to attach: a file, or only when asked, stdin.
#[derive(Debug, Clone, clap::Args)]
#[command(group(
    clap::ArgGroup::new("source").required(true).args(["file", "stdin"])
))]
pub struct Input {
    #[arg(
        long,
        value_name = "PATH",
        help = "File to attach; not a directory, a device or a pipe"
    )]
    file: Option<std::path::PathBuf>,
    #[arg(
        long,
        requires = "name",
        help = "Attach what stdin gives, once it ends; needs --name"
    )]
    stdin: bool,
    #[arg(
        short,
        long,
        help = "Name of the attachment, the file's own if not given"
    )]
    name: Option<String>,
}

// What the attachment is read from. A file has what its metadata said when
// it was opened, to tell whether it changed since.
enum Source {
    File(std::fs::File, std::fs::Metadata),
    // read until it ends
    Stream(Box<dyn std::io::Read>),
}

impl Input {
    // Checked before anything is asked or sent.
    fn source(&self) -> anyhow::Result<(String, Source)> {
        let name = match (&self.name, &self.file) {
            (Some(name), _) => name.clone(),
            (None, Some(path)) => path
                .file_name()
                .and_then(std::ffi::OsStr::to_str)
                .ok_or_else(|| {
                    coded(
                        ErrorCode::InvalidInput,
                        format!(
                            "{}: the file's own name can't be the \
                             attachment's; give one with --name",
                            path.display()
                        ),
                    )
                })?
                .to_string(),
            (None, None) => String::new(),
        };
        check_name(&name)?;
        let source = match &self.file {
            Some(path) => open_file(path)?,
            None => Source::Stream(Box::new(std::io::stdin())),
        };
        Ok((name, source))
    }
}

// Whoever downloads the attachment gets a file with this name, unless they
// give another.
fn check_name(name: &str) -> anyhow::Result<()> {
    if matches!(name, "" | "." | "..")
        || name.contains('/')
        || name.contains(char::is_control)
    {
        return Err(coded(
            ErrorCode::InvalidInput,
            format!(
                "'{}' can't be an attachment's name: it has to be one that a \
                 file can have, without / or control characters",
                crate::text::in_error(name)
            ),
        ));
    }
    Ok(())
}

fn open_file(path: &std::path::Path) -> anyhow::Result<Source> {
    use std::os::unix::fs::OpenOptionsExt as _;

    let invalid = |message: String| {
        coded(
            ErrorCode::InvalidInput,
            format!("{}: {message}", path.display()),
        )
    };
    // opening a pipe without a writer would wait for one
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY)
        .open(path)
        .map_err(|e| invalid(e.to_string()))?;
    let metadata = file.metadata().map_err(|e| invalid(e.to_string()))?;
    if metadata.is_dir() {
        return Err(invalid(
            "it is a directory; attach its files, or an archive of them"
                .to_string(),
        ));
    }
    if !metadata.is_file() {
        return Err(invalid(
            "it isn't a file; use --stdin for what a pipe or a device gives"
                .to_string(),
        ));
    }
    // Files of /proc say that they are empty, and give what they have like
    // a pipe does. Nothing is lost by reading an empty file that way.
    if metadata.len() == 0 {
        return Ok(Source::Stream(Box::new(file)));
    }
    if rbw::attachment::encrypted_size(metadata.len())
        .is_none_or(|size| size > rbw::api::UPLOAD_LIMIT)
    {
        return Err(rbw::error::Error::FileTooLarge {
            limit: rbw::api::UPLOAD_LIMIT,
        }
        .into());
    }
    Ok(Source::File(file, metadata))
}

impl Source {
    // The encrypted contents, in a file that has no name and is gone with
    // rbw, and their size.
    fn encrypt(
        self,
        key: &rbw::locked::Keys,
    ) -> anyhow::Result<(std::fs::File, u64)> {
        let (mut encrypted, folder) = scratch()?;
        // whatever fits when it is encrypted
        let limit = rbw::api::UPLOAD_LIMIT - 65;
        match self {
            Self::File(mut file, before) => {
                let size = rbw::attachment::encrypt(
                    &mut file,
                    &mut encrypted,
                    key,
                    limit,
                )
                .map_err(|e| no_space(e, &folder))?;
                let after = file
                    .metadata()
                    .context("failed to read the file to attach")?;
                if changed(&before, &after) {
                    return Err(anyhow::anyhow!(
                        "the file changed while it was read; nothing was \
                         attached"
                    ));
                }
                // such as those of /sys
                if size != before.len() {
                    return Err(anyhow::anyhow!(
                        "the file has {size} bytes, not the {} that the \
                         system says, so it may not be whole; nothing was \
                         attached. For a file that the system makes up, \
                         use --stdin",
                        before.len()
                    ));
                }
            }
            Self::Stream(mut stream) => {
                rbw::attachment::encrypt(
                    &mut stream,
                    &mut encrypted,
                    key,
                    limit,
                )
                .map_err(|e| no_space(e, &folder))?;
            }
        }
        let size = encrypted
            .metadata()
            .context("failed to read the temporary file")?
            .len();
        Ok((encrypted, size))
    }
}

fn changed(before: &std::fs::Metadata, after: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt as _;

    let state = |metadata: &std::fs::Metadata| {
        (
            metadata.len(),
            (metadata.mtime(), metadata.mtime_nsec()),
            (metadata.ctime(), metadata.ctime_nsec()),
        )
    };
    state(before) != state(after)
}

// A file for the encrypted contents, only the user's to read, which has no
// name, and the folder it is in. /var/tmp is for files that can be large,
// where /tmp is often kept in memory.
fn scratch() -> anyhow::Result<(std::fs::File, std::path::PathBuf)> {
    use std::os::unix::fs::PermissionsExt as _;

    let mut folder = std::path::PathBuf::from("/var/tmp");
    let var_tmp = if std::env::var_os("TMPDIR").is_none() {
        tempfile::tempfile_in(&folder).ok()
    } else {
        None
    };
    let file = var_tmp
        .map_or_else(
            || {
                folder = std::env::temp_dir();
                tempfile::tempfile_in(&folder)
            },
            Ok,
        )
        .and_then(|file| {
            file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
            Ok(file)
        })
        .map_err(|source| {
            no_space(rbw::error::Error::AttachmentFile { source }, &folder)
        })
        .with_context(|| {
            format!(
                "failed to create a temporary file in {}",
                folder.display()
            )
        })?;
    Ok((file, folder))
}

// A full disk says where the space is missing, which isn't where the file to
// attach is.
fn no_space(
    error: rbw::error::Error,
    folder: &std::path::Path,
) -> anyhow::Error {
    let full = matches!(
        &error,
        rbw::error::Error::AttachmentFile { source } if matches!(
            source.kind(),
            std::io::ErrorKind::StorageFull
                | std::io::ErrorKind::QuotaExceeded
        )
    );
    let error = anyhow::Error::new(error);
    if full {
        error.context(format!(
            "there is no space left in {} for the encrypted file; set TMPDIR \
             to a folder with more",
            folder.display()
        ))
    } else {
        error
    }
}

const KB: u64 = 1024;
const MB: u64 = 1024 * KB;
const GB: u64 = 1024 * MB;

// The size of an attachment for people, as the official clients show it.
pub fn size_name(size: u64) -> String {
    let (unit, name) = match size {
        0..KB => (1, "Bytes"),
        KB..MB => (KB, "KB"),
        MB..GB => (MB, "MB"),
        GB.. => (GB, "GB"),
    };
    format!("{} {name}", in_units(size, unit))
}

// With two decimals at most, rounded.
fn in_units(size: u64, unit: u64) -> String {
    let hundredths =
        (u128::from(size) * 100 + u128::from(unit) / 2) / u128::from(unit);
    let text = format!("{}.{:02}", hundredths / 100, hundredths % 100);
    text.trim_end_matches('0').trim_end_matches('.').to_string()
}

// An attachment in Bitwarden's item format, without its url, which opens the
// file to whoever knows it, nor its key.
pub fn json(attachment: &rbw::db::Attachment, name: Option<&str>) -> Value {
    json!({
        "id": attachment.id,
        "fileName": name,
        "size": attachment.size.to_string(),
        "sizeName": size_name(attachment.size),
    })
}

// What the agent needs to decrypt an attachment's name.
pub fn encrypted_name(
    entry: &rbw::db::Entry,
    attachment: &rbw::db::Attachment,
) -> rbw::protocol::DecryptItem {
    rbw::protocol::DecryptItem {
        cipherstring: attachment.file_name.clone(),
        entry_key: entry.key.clone(),
        org_id: entry.org_id.clone(),
    }
}

// The name of an attachment as the agent decrypted it, or None with a
// warning for one that doesn't decrypt, so that it doesn't hide the entry's
// other values or attachments. An entry that is closed is an error, and so
// is what keeps every name from being decrypted.
fn readable_name(
    entry: &rbw::db::Entry,
    attachment: &rbw::db::Attachment,
    name: Result<String, rbw::protocol::DecryptError>,
) -> anyhow::Result<Option<String>> {
    readable_name_or_warn(entry, attachment, name, crate::text::warn)
}

// The same, with the warning going to `warn`.
pub fn readable_name_or_warn(
    entry: &rbw::db::Entry,
    attachment: &rbw::db::Attachment,
    name: Result<String, rbw::protocol::DecryptError>,
    warn: impl FnOnce(String),
) -> anyhow::Result<Option<String>> {
    match name {
        Ok(name) => Ok(Some(name)),
        Err(error)
            if matches!(
                error.code,
                None | Some(ErrorCode::Other | ErrorCode::Unsupported)
            ) =>
        {
            warn(format!(
                "failed to decrypt the name of the attachment {} of the \
                 entry {}: {}",
                attachment.id, entry.id, error.error
            ));
            Ok(None)
        }
        Err(error) => Err(error
            .into_error()
            .context(format!("failed to decrypt {}", entry.id))),
    }
}

// The entry's attachments with their names.
fn named(
    entry: &rbw::db::Entry,
) -> anyhow::Result<Vec<(&rbw::db::Attachment, Option<String>)>> {
    let attachments = entry.attachments();
    let names = crate::actions::decrypt_many(
        attachments
            .iter()
            .map(|attachment| encrypted_name(entry, attachment))
            .collect(),
    )?;
    attachments
        .iter()
        .zip(names)
        .map(|(attachment, name)| {
            Ok((attachment, readable_name(entry, attachment, name)?))
        })
        .collect()
}

// Unlocks and finds the entry, after a sync if the local copy of the vault
// is from before rbw-ng kept attachments in it.
fn open(
    find: impl Fn(&rbw::db::Db) -> anyhow::Result<rbw::db::Entry>,
) -> anyhow::Result<(rbw::db::Db, rbw::db::Entry)> {
    crate::commands::unlock()?;
    let db = crate::commands::load_db()?;
    let entry = find(&db)?;
    if entry.attachments.is_some() {
        return Ok((db, entry));
    }
    crate::actions::sync()
        .context("failed to sync, which tells the entry's attachments")?;
    let db = crate::commands::load_db()?;
    let entry = find(&db)?;
    if entry.attachments.is_none() {
        return Err(anyhow::anyhow!(
            "the agent synced, but not which attachments the entry has, as \
             one of an earlier version does: run rbw stop-agent and try again"
        ));
    }
    Ok((db, entry))
}

pub fn list(
    find: impl Fn(&rbw::db::Db) -> anyhow::Result<rbw::db::Entry>,
    raw: bool,
) -> anyhow::Result<()> {
    let (_, entry) = open(find)?;
    let attachments = named(&entry)?;
    if raw {
        return crate::items::print_json(
            &attachments
                .iter()
                .map(|(attachment, name)| json(attachment, name.as_deref()))
                .collect(),
        );
    }
    for (attachment, name) in attachments {
        println!(
            "{}",
            list_line(
                attachment,
                name.as_deref(),
                crate::text::stdout_is_terminal()
            )
        );
    }
    Ok(())
}

// The id, the size and the name, as a line of `rbw list`.
fn list_line(
    attachment: &rbw::db::Attachment,
    name: Option<&str>,
    to_terminal: bool,
) -> String {
    crate::commands::list_line(
        &[
            attachment.id.as_str(),
            &size_name(attachment.size),
            name.unwrap_or_default(),
        ],
        to_terminal,
    )
}

// The one attachment that a name or an id stands for. An id comes first: a
// name is chosen by whoever attached the file, an id isn't.
fn choose<'a>(
    attachments: &'a [rbw::db::Attachment],
    wanted: &str,
    ignore_case: bool,
    names: impl FnOnce() -> anyhow::Result<Vec<Option<String>>>,
) -> anyhow::Result<&'a rbw::db::Attachment> {
    if let Some(attachment) = by_id(attachments, wanted) {
        return Ok(attachment);
    }
    let names = names()?;
    let matches: Vec<_> = attachments
        .iter()
        .zip(&names)
        .filter(|(_, name)| {
            name.as_ref().is_some_and(|name| {
                name == wanted
                    || ignore_case
                        && name.to_lowercase() == wanted.to_lowercase()
            })
        })
        .map(|(attachment, _)| attachment)
        .collect();
    match matches[..] {
        [attachment] => Ok(attachment),
        [] => {
            let unreadable =
                names.iter().filter(|name| name.is_none()).count();
            let unreadable = if unreadable == 0 {
                String::new()
            } else {
                format!(
                    " that rbw can read; it can't read the names of \
                     {unreadable}, which rbw attachment list gives the ids of"
                )
            };
            Err(coded(
                ErrorCode::NotFound,
                format!(
                    "no attachment is named '{}'{unreadable}",
                    crate::text::in_error(wanted)
                ),
            ))
        }
        _ => {
            let ids: Vec<_> = matches
                .iter()
                .map(|attachment| {
                    format!(
                        "\n  {} ({})",
                        crate::text::in_error(&attachment.id),
                        size_name(attachment.size)
                    )
                })
                .collect();
            Err(anyhow::anyhow!(
                "multiple attachments are named '{}', give the id of the \
                 one you mean:{}",
                crate::text::in_error(wanted),
                ids.concat()
            ))
        }
    }
}

fn by_id<'a>(
    attachments: &'a [rbw::db::Attachment],
    id: &str,
) -> Option<&'a rbw::db::Attachment> {
    attachments
        .iter()
        .find(|attachment| attachment.id.eq_ignore_ascii_case(id))
}

pub fn download_by_name(
    find: impl Fn(&rbw::db::Db) -> anyhow::Result<rbw::db::Entry>,
    name: &str,
    ignore_case: bool,
    output: &Output,
) -> anyhow::Result<()> {
    let target = output.target()?;
    let (db, entry) = open(find)?;
    let attachment = choose(entry.attachments(), name, ignore_case, || {
        Ok(named(&entry)?.into_iter().map(|(_, name)| name).collect())
    })?;
    download(&db, &entry, attachment, &target)
}

pub fn download_by_id(
    find: impl Fn(&rbw::db::Db) -> anyhow::Result<rbw::db::Entry>,
    id: &str,
    output: &Output,
) -> anyhow::Result<()> {
    let target = output.target()?;
    let (db, entry) = open(find)?;
    let attachment = by_id(entry.attachments(), id).ok_or_else(no_such_id)?;
    download(&db, &entry, attachment, &target)
}

fn download(
    db: &rbw::db::Db,
    entry: &rbw::db::Entry,
    attachment: &rbw::db::Attachment,
    target: &Target,
) -> anyhow::Result<()> {
    let Some(key) = &attachment.key else {
        // the account's or the organization's key encrypts it, and the
        // agent gives out neither
        return Err(coded(
            ErrorCode::Unsupported,
            "this attachment is from before Bitwarden gave attachments keys \
             of their own, and rbw can't decrypt it: open the entry's \
             attachments in the web vault, choose Fix encryption there to \
             upgrade it, run rbw sync and try again",
        ));
    };
    let key = crate::actions::attachment_key(
        key,
        entry.key.as_deref(),
        entry.org_id.as_deref(),
    )?;
    let mut server = Server::new(db, entry)?;

    // before the first request, which starts threads
    crate::signals::handle()?;
    // the encrypted file, which has no name and is gone with rbw
    let mut encrypted = match target {
        Target::File(destination) => destination.scratch()?,
        Target::Stdout => tempfile::tempfile()
            .context("failed to create a temporary file")?,
    };
    rbw::actions::download_attachment(
        &server.access_token,
        &server.refresh_token,
        &entry.id,
        &attachment.id,
        attachment.size,
        &mut encrypted,
    )
    .map_err(|error| server.gone_or(error, &attachment.id))
    .context("failed to download the attachment")?;

    let verified = rbw::attachment::Verified::new(encrypted, &key)
        .context("the attachment's file doesn't check out")?;
    match target {
        Target::File(destination) => {
            destination.write(|file| Ok(verified.decrypt(file)?))
        }
        Target::Stdout => {
            Ok(verified.decrypt(&mut std::io::stdout().lock())?)
        }
    }
}

// Attaches a file to an entry, and prints the attachment if asked.
pub fn add(
    find: impl Fn(&rbw::db::Db) -> anyhow::Result<rbw::db::Entry>,
    input: &Input,
    print: bool,
) -> anyhow::Result<()> {
    let (name, source) = input.source()?;
    let (db, entry) = open(find)?;
    crate::items::check_writable(&entry)?;
    let revision_date = crate::commands::require_revision_date(
        entry.revision_date.as_deref(),
    )?;
    let mut server = Server::new(&db, &entry)?;
    // asks for the master password if the entry does, before the file is
    // read
    let new = crate::actions::new_attachment(&entry, &name)?;
    let (file, size) = source.encrypt(&new.key)?;
    let (id, mut opens) = server.attach(
        revision_date,
        &rbw::api::NewAttachment {
            key: &new.encrypted_key,
            file_name: &new.encrypted_name,
            size,
        },
        &file,
    )?;
    let finished = crate::commands::after_server_write((None, ()), |()| {
        if !print && opens.is_some() {
            return Ok(());
        }
        let db = crate::commands::load_db()?;
        let now = crate::items::find(&db, &entry.id)?;
        let attachment =
            by_id(now.attachments(), &id).with_context(|| {
                format!("the server doesn't list the attachment {id}")
            })?;
        if opens.is_none() {
            // the sync brought what the check needs, such as the key of
            // another organization that the entry is in now
            opens = attachment_opens(&entry, now, attachment, &new);
        }
        if !print || opens != Some(true) {
            return Ok(());
        }
        // the name as it was given: asking the agent for it could ask for
        // the master password again
        crate::items::print_json(&json(attachment, Some(&name)))
    });
    if opens == Some(true) {
        return finished;
    }
    if let Err(e) = &finished {
        log::debug!("failed after attaching the file: {e:#}");
    }
    let entry_id = &entry.id;
    Err(coded(
        ErrorCode::LocalState,
        format!(
            "the file is attached, but {}: run `rbw sync` and try to \
             download the attachment {id}; if that fails, remove it with \
             `rbw attachment remove {entry_id} --name {id}` and add the file \
             again",
            if opens.is_none() {
                "rbw can't tell whether it can be opened, as the entry may \
                 have another key on the server now"
            } else {
                "the entry got another key on the server meanwhile, which \
                 doesn't open it"
            },
        ),
    ))
}

// Whether a new attachment can be opened, by the entry and the attachment as
// they are after a sync, or None if nothing tells.
fn attachment_opens(
    entry: &rbw::db::Entry,
    now: &rbw::db::Entry,
    attachment: &rbw::db::Attachment,
    new: &crate::actions::NewAttachment,
) -> Option<bool> {
    if attachment.key.as_ref() != Some(&new.encrypted_key) {
        // by another client, with the entry's key as it is now
        return Some(true);
    }
    let key = rbw::api::CipherKey {
        key: now.key.clone(),
        org_id: now.org_id.clone(),
    };
    has_same_key(entry, &key)
}

fn has_same_key(
    entry: &rbw::db::Entry,
    now: &rbw::api::CipherKey,
) -> Option<bool> {
    crate::actions::has_same_key(entry, now)
        .inspect_err(|e| log::debug!("{e:#}"))
        .ok()
}

pub fn remove_by_name(
    find: impl Fn(&rbw::db::Db) -> anyhow::Result<rbw::db::Entry>,
    name: &str,
    ignore_case: bool,
) -> anyhow::Result<()> {
    let (db, entry) = open(find)?;
    crate::items::check_writable(&entry)?;
    let attachment = choose(entry.attachments(), name, ignore_case, || {
        Ok(named(&entry)?.into_iter().map(|(_, name)| name).collect())
    })?;
    remove(&db, &entry, attachment)
}

pub fn remove_by_id(
    find: impl Fn(&rbw::db::Db) -> anyhow::Result<rbw::db::Entry>,
    id: &str,
) -> anyhow::Result<()> {
    let (db, entry) = open(find)?;
    crate::items::check_writable(&entry)?;
    let attachment = by_id(entry.attachments(), id).ok_or_else(no_such_id)?;
    remove(&db, &entry, attachment)
}

fn no_such_id() -> anyhow::Error {
    coded(
        ErrorCode::NotFound,
        "the entry has no attachment with this id",
    )
}

fn remove(
    db: &rbw::db::Db,
    entry: &rbw::db::Entry,
    attachment: &rbw::db::Attachment,
) -> anyhow::Result<()> {
    // An entry that asks for the master password again must be open for
    // this, as for an edit. Decrypting the attachment's name tells, by what
    // the agent knows of the entry. One that doesn't decrypt can go too.
    let name = crate::actions::decrypt_many(vec![encrypted_name(
        entry, attachment,
    )])?
    .remove(0);
    readable_name(entry, attachment, name)?;
    let mut server = Server::new(db, entry)?;
    server
        .ask(|access, refresh| {
            rbw::actions::delete_attachment(
                access,
                refresh,
                &entry.id,
                &attachment.id,
            )
        })
        .map_err(|error| server.gone_or(error, &attachment.id))
        .context("failed to remove the attachment")?;
    crate::commands::after_server_write((None, ()), |()| Ok(()))
}

// Requests about one entry, with the tokens as they are refreshed.
struct Server<'a> {
    entry: &'a rbw::db::Entry,
    access_token: String,
    refresh_token: String,
}

impl<'a> Server<'a> {
    fn new(
        db: &rbw::db::Db,
        entry: &'a rbw::db::Entry,
    ) -> anyhow::Result<Self> {
        let (access_token, refresh_token) = crate::items::tokens(db)?;
        Ok(Self {
            entry,
            access_token,
            refresh_token,
        })
    }

    fn ask<T>(
        &mut self,
        ask: impl FnOnce(
            &str,
            &str,
        ) -> rbw::error::Result<(
            Option<rbw::actions::RefreshedTokens>,
            T,
        )>,
    ) -> rbw::error::Result<T> {
        let (tokens, answer) = ask(&self.access_token, &self.refresh_token)?;
        crate::commands::update_tokens(
            tokens,
            &mut self.access_token,
            &mut self.refresh_token,
        );
        Ok(answer)
    }

    // Creates the attachment, uploads its contents and returns its id, and
    // whether it can be opened (see upload). The server knows of an
    // attachment before it has its contents, so when the upload fails or is
    // interrupted, the attachment is deleted again.
    //
    // From the first change on, signals are held until main has printed how
    // it ended: a program that is told nothing would attach the file again.
    fn attach(
        &mut self,
        revision_date: &str,
        new: &rbw::api::NewAttachment,
        file: &std::fs::File,
    ) -> anyhow::Result<(String, Option<bool>)> {
        use rbw::api::CreatedAttachment::{Created, Unsure};

        let to = rbw::api::AttachTo {
            id: &self.entry.id,
            revision_date,
        };
        // before the first request, which starts threads
        crate::signals::handle()?;
        let (key, mut others) = self
            .ask(|access, refresh| {
                rbw::actions::check_attachable(access, refresh, &to)
            })
            .map_err(not_added)?;
        if has_same_key(self.entry, &key) != Some(true) {
            return Err(not_added(rbw::error::Error::CipherOutOfDate));
        }
        others.extend(self.entry.attachments().iter().map(|a| a.id.clone()));
        crate::signals::hold(
            "interrupted: removing the unfinished attachment from the \
             server; interrupt again to leave it there",
        );
        let created = self
            .ask(|access, refresh| {
                rbw::actions::create_attachment(access, refresh, &to, new)
            })
            .map_err(not_added)?;
        let (id, error) = match created {
            Unsure(error) => (None, error),
            // neither overwritten nor deleted, as it isn't the new one
            Created(upload) if others.contains(&upload.attachment_id) => (
                None,
                rbw::error::Error::AttachmentIdTaken {
                    id: upload.attachment_id,
                },
            ),
            Created(upload) => {
                let uploaded = self.upload(&to, new, file, &upload);
                let id = upload.attachment_id;
                match uploaded {
                    Ok(opens) => {
                        let interrupted = crate::signals::hold(
                            "interrupted, but the file is attached already: \
                             rbw ends once it has said so; interrupt again \
                             to end it at once",
                        );
                        if !interrupted {
                            return Ok((id, opens));
                        }
                        (Some(id), rbw::error::Error::Interrupted)
                    }
                    Err(error) => (Some(id), error),
                }
            }
        };
        let left = self.take_back(id, new.file_name, &others);
        crate::signals::hold(
            "interrupted: rbw ends once the vault is synced; interrupt \
             again to end it at once",
        );
        // the entry's revision date can be another one now
        if let Err(e) = crate::actions::sync() {
            log::debug!("failed to sync: {e:#}");
        }
        Err(match left {
            None => not_added(error),
            Some(left) => anyhow::Error::new(error).context(left),
        })
    }

    // Uploads the contents of an attachment that the server just created,
    // if it can be opened once it has them. Another client can give the entry
    // another key at any time, so this looks at it before and after. Before,
    // it gives up unless the entry has the same key: nothing is lost with an
    // attachment without contents. After, only if it surely has another one;
    // None means that nothing tells.
    fn upload(
        &mut self,
        to: &rbw::api::AttachTo,
        new: &rbw::api::NewAttachment,
        file: &std::fs::File,
        upload: &rbw::api::AttachmentUpload,
    ) -> rbw::error::Result<Option<bool>> {
        let key = match upload.cipher_key() {
            Some(key) => key,
            None => {
                self.ask(|access, refresh| {
                    rbw::actions::check_attachable(access, refresh, to)
                })?
                .0
            }
        };
        if has_same_key(self.entry, &key) != Some(true) {
            return Err(rbw::error::Error::CipherOutOfDate);
        }
        if crate::signals::caught() {
            return Err(rbw::error::Error::Interrupted);
        }
        self.ask(|access, refresh| {
            rbw::actions::upload_attachment(
                access,
                refresh,
                to.id,
                upload,
                new,
                file,
                &crate::signals::caught,
            )
        })?;
        let checked = self.ask(|access, refresh| {
            rbw::actions::check_attached(
                access,
                refresh,
                to,
                &upload.attachment_id,
                new,
            )
        });
        match checked {
            Ok(Some(key)) => match has_same_key(self.entry, &key) {
                Some(false) => Err(rbw::error::Error::CipherOutOfDate),
                opens => Ok(opens),
            },
            Ok(None) => Ok(Some(true)),
            Err(e) => {
                log::debug!("failed to check the entry once more: {e}");
                Ok(None)
            }
        }
    }

    // Deletes an attachment that isn't finished, and returns what to tell
    // the person if it can still be there. Without its id, it is the one with
    // this encrypted name, which no other has, and never one of `others`.
    fn take_back(
        &mut self,
        id: Option<String>,
        encrypted_name: &str,
        others: &[String],
    ) -> Option<String> {
        let entry_id = self.entry.id.clone();
        let id = match id {
            Some(id) => id,
            None => match self.listed(|id, name| {
                name == encrypted_name && !others.iter().any(|o| o == id)
            }) {
                Ok(Some(id)) => id,
                Ok(None) => return None,
                Err(e) => {
                    log::debug!("failed to look for the attachment: {e}");
                    return Some(format!(
                        "failed to add the attachment, and the server may \
                         have kept it: run `rbw sync`, look for it with \
                         `rbw attachment list {entry_id}` and remove it with \
                         `rbw attachment remove {entry_id} --name ID`"
                    ));
                }
            },
        };
        let deleted = self.ask(|access, refresh| {
            rbw::actions::delete_attachment(access, refresh, &entry_id, &id)
        });
        let Err(e) = deleted else {
            return None;
        };
        log::debug!("failed to delete the attachment: {e}");
        // servers delete it by themselves if they don't take the file
        let there = match self.listed(|listed, _| listed == id) {
            Ok(None) => return None,
            Ok(Some(_)) => "is still",
            Err(_) => "may still be",
        };
        Some(format!(
            "failed to add the attachment, and to remove it from the server \
             again: {id} {there} there; run `rbw sync`, then `rbw \
             attachment remove {entry_id} --name {id}`"
        ))
    }

    // What a request about an attachment failed with, or not_found if the
    // server refused it and doesn't list the attachment anymore: Vaultwarden
    // answers 400 then, as for much else. The local copy is synced then.
    fn gone_or(
        &mut self,
        error: rbw::error::Error,
        id: &str,
    ) -> anyhow::Error {
        let refused = matches!(
            error,
            rbw::error::Error::RequestFailed {
                status: 400 | 404,
                ..
            }
        );
        if refused
            && matches!(self.listed(|listed, _| listed == id), Ok(None))
        {
            if let Err(e) = crate::actions::sync() {
                log::debug!("failed to sync: {e:#}");
            }
            return coded(
                ErrorCode::NotFound,
                "the server doesn't have the attachment anymore",
            );
        }
        error.into()
    }

    // The id of the attachment that the server lists and `is` tells by its
    // id and encrypted name.
    fn listed(
        &mut self,
        is: impl Fn(&str, &str) -> bool,
    ) -> rbw::error::Result<Option<String>> {
        let attachments = self.ask(|access, refresh| {
            rbw::actions::attachments(access, refresh, &self.entry.id)
        })?;
        Ok(attachments
            .into_iter()
            .find(|(id, name)| is(id, name))
            .map(|(id, _)| id))
    }
}

// The server has nothing of the attachment.
fn not_added(error: rbw::error::Error) -> anyhow::Error {
    let conflict = matches!(error, rbw::error::Error::CipherOutOfDate);
    let error = anyhow::Error::new(error);
    if conflict {
        error.context(
            "failed to add the attachment; run `rbw sync` and try again",
        )
    } else {
        error.context("failed to add the attachment")
    }
}

#[cfg(test)]
mod test {
    use super::*;

    fn attachment(id: &str, size: u64) -> rbw::db::Attachment {
        rbw::db::Attachment {
            id: id.to_string(),
            file_name: "2.name".to_string(),
            key: Some("2.key".to_string()),
            size,
        }
    }

    fn input(file: &std::path::Path, name: Option<&str>) -> Input {
        Input {
            file: Some(file.to_path_buf()),
            stdin: false,
            name: name.map(str::to_string),
        }
    }

    fn key() -> rbw::locked::Keys {
        rbw::locked::Keys::generate(rbw::locked::KeyKind::AesCbcHmac)
    }

    #[test]
    fn an_attachment_is_named_as_its_file() {
        use std::os::unix::ffi::OsStrExt as _;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("Rapport é.pdf");
        std::fs::write(&path, "contents").unwrap();
        let name = |path: &std::path::Path, name| {
            input(path, name)
                .source()
                .map(|(name, _)| name)
                .map_err(|e| rbw::error::code(&e))
        };
        assert_eq!(name(&path, None).unwrap(), "Rapport é.pdf");
        assert_eq!(name(&path, Some("b")).unwrap(), "b");
        for wrong in ["", ".", "..", "/", "a/b", "a\n", "\u{9b}2J"] {
            assert_eq!(
                name(&path, Some(wrong)),
                Err(ErrorCode::InvalidInput),
                "{wrong:?}"
            );
        }
        // names that a file can have and an attachment can't; a file system
        // can refuse them
        for wrong in [&b"a\xff"[..], b"a\nb"] {
            let path = dir.path().join(std::ffi::OsStr::from_bytes(wrong));
            if std::fs::write(&path, "contents").is_ok() {
                assert_eq!(name(&path, None), Err(ErrorCode::InvalidInput));
                assert_eq!(name(&path, Some("b")).unwrap(), "b");
            }
        }
    }

    #[test]
    fn a_full_disk_says_where() {
        let fails = |kind| {
            let source = std::io::Error::from(kind);
            let error = no_space(
                rbw::error::Error::AttachmentFile { source },
                std::path::Path::new("/small"),
            );
            format!("{error:#}")
        };
        for full in [
            std::io::ErrorKind::StorageFull,
            std::io::ErrorKind::QuotaExceeded,
        ] {
            let error = fails(full);
            assert!(error.contains("no space left in /small"), "{error}");
            assert!(error.contains("TMPDIR"), "{error}");
        }
        assert!(!fails(std::io::ErrorKind::Other).contains("TMPDIR"));
    }

    #[test]
    fn a_file_that_changes_isnt_attached() {
        use std::io::{Seek as _, Write as _};

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a");
        // each changes the file once it is open
        let same = |_: &mut std::fs::File| {};
        let grows = |file: &mut std::fs::File| {
            file.seek(std::io::SeekFrom::End(0)).unwrap();
            file.write_all(b"more").unwrap();
        };
        let shrinks = |file: &mut std::fs::File| file.set_len(3).unwrap();
        let another = |file: &mut std::fs::File| {
            file.write_all(b"C").unwrap();
        };
        let changes: [(&dyn Fn(&mut std::fs::File), bool); 4] = [
            (&same, false),
            (&grows, true),
            (&shrinks, true),
            (&another, true),
        ];
        for (change, changed) in changes {
            std::fs::write(&path, "contents").unwrap();
            let (_, source) = input(&path, None).source().unwrap();
            // the times of a file can be a few milliseconds coarse
            std::thread::sleep(std::time::Duration::from_millis(50));
            change(
                &mut std::fs::OpenOptions::new()
                    .write(true)
                    .open(&path)
                    .unwrap(),
            );
            let key = key();
            let result = source.encrypt(&key);
            assert_eq!(result.is_err(), changed);
            if let Ok((file, size)) = result {
                assert_eq!(size, 65);
                let mut contents = vec![];
                rbw::attachment::Verified::new(file, &key)
                    .unwrap()
                    .decrypt(&mut contents)
                    .unwrap();
                assert_eq!(contents, b"contents");
            }
        }
    }

    #[test]
    fn the_encrypted_file_is_the_users_alone_and_has_no_name() {
        use std::os::unix::fs::MetadataExt as _;

        let metadata = scratch().unwrap().0.metadata().unwrap();
        assert_eq!(metadata.mode() & 0o777, 0o600);
        assert_eq!(metadata.nlink(), 0);
    }

    #[test]
    fn sizes_for_people() {
        for (size, name) in [
            (0, "0 Bytes"),
            (1023, "1023 Bytes"),
            (1024, "1 KB"),
            (1536, "1.5 KB"),
            (1234, "1.21 KB"),
            (1024 * 1024, "1 MB"),
            (500 * 1024 * 1024 + 49, "500 MB"),
            (3 << 30, "3 GB"),
            (u64::MAX, "17179869184 GB"),
        ] {
            assert_eq!(size_name(size), name);
        }
    }

    #[test]
    fn an_attachment_is_found_by_id_then_by_name() {
        let attachments = [
            attachment("a1", 10),
            attachment("b2", 20),
            attachment("c3", 30),
        ];
        // the first is named with the id of the second
        let names = || {
            Ok(["b2", "Report.pdf", "report.pdf"]
                .map(|name| Some(name.to_string()))
                .to_vec())
        };
        let found = |wanted: &str, ignore_case| {
            choose(&attachments, wanted, ignore_case, names)
                .map(|attachment| attachment.id.clone())
        };
        assert_eq!(found("B2", false).unwrap(), "b2");
        assert_eq!(found("report.pdf", false).unwrap(), "c3");
        assert_eq!(
            rbw::error::code(&found("report", false).unwrap_err()),
            ErrorCode::NotFound
        );
        let error = found("REPORT.pdf", true).unwrap_err();
        assert_eq!(rbw::error::code(&error), ErrorCode::Other);
        let error = error.to_string();
        assert!(
            error.contains("\n  b2 (20 Bytes)")
                && error.contains("\n  c3 (30 Bytes)")
                && !error.contains("a1"),
            "{error}"
        );
        // an id needs no names, which reprompt can keep closed
        choose(&attachments, "a1", false, || unreachable!()).unwrap();
        let error =
            choose(&attachments, "x", false, || Ok(vec![None, None, None]))
                .unwrap_err()
                .to_string();
        assert!(error.contains("can't read the names of 3"), "{error}");
    }

    #[test]
    fn a_name_cannot_tell_a_terminal_what_to_do() {
        let line = |to_terminal| {
            list_line(
                &attachment("a1", 10),
                Some("a\u{1b}]52;c;eA==\u{7}\n\tb"),
                to_terminal,
            )
        };
        assert_eq!(line(true), "a1\t10 Bytes\ta?]52;c;eA==???b");
        // nor make a line or a column in a pipe, which has the rest as it is
        assert_eq!(line(false), "a1\t10 Bytes\ta\u{1b}]52;c;eA==\u{7}??b");
    }
}
