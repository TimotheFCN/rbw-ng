// rbw attachment and rbw item attachment: the files attached to entries. The
// first finds the entry by name, for people, the second by id, for programs.
//
// The contents never go through the agent, which only gives out the
// attachment's own key: rbw downloads the encrypted file, checks all of it
// and then decrypts it, piece by piece (see rbw::attachment).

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
pub fn readable_name(
    entry: &rbw::db::Entry,
    attachment: &rbw::db::Attachment,
    name: Result<String, rbw::protocol::DecryptError>,
) -> anyhow::Result<Option<String>> {
    match name {
        Ok(name) => Ok(Some(name)),
        Err(error)
            if matches!(
                error.code,
                None | Some(ErrorCode::Other | ErrorCode::Unsupported)
            ) =>
        {
            crate::text::warn(format_args!(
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
        println!("{}", list_line(attachment, name.as_deref()));
    }
    Ok(())
}

// The id, the size and the name. Someone else can have chosen the name, so it
// never makes a line or a column of its own, not even for a program; the JSON
// has it as it is.
fn list_line(attachment: &rbw::db::Attachment, name: Option<&str>) -> String {
    format!(
        "{}\t{}\t{}",
        crate::text::printable(&attachment.id, true),
        size_name(attachment.size),
        crate::text::printable(name.unwrap_or_default(), true)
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
    let attachment = by_id(entry.attachments(), id).ok_or_else(|| {
        coded(
            ErrorCode::NotFound,
            "the entry has no attachment with this id",
        )
    })?;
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
    let (access_token, refresh_token) = crate::items::tokens(db)?;

    // before the first request, which starts threads
    crate::new_file::remove_on_signal()?;
    // the encrypted file, which has no name and is gone with rbw
    let mut encrypted = match target {
        Target::File(destination) => destination.scratch()?,
        Target::Stdout => tempfile::tempfile()
            .context("failed to create a temporary file")?,
    };
    rbw::actions::download_attachment(
        &access_token,
        &refresh_token,
        &entry.id,
        &attachment.id,
        attachment.size,
        &mut encrypted,
    )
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
        let line = list_line(
            &attachment("a1", 10),
            Some("a\u{1b}]52;c;eA==\u{7}\n\tb"),
        );
        assert_eq!(line, "a1\t10 Bytes\ta?]52;c;eA==???b");
    }
}
