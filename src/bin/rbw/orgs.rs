// Organizations and collections: their names, and the entries and
// collections that a name or id given on the command line stands for.

use std::collections::{HashMap, HashSet};

use rbw::api::{CollectionChange, InOrganization};
use rbw::error::coded;
use rbw::protocol::ErrorCode;

// The names of the organizations and of their collections, by id. A
// collection's name is encrypted with its organization's key; one that
// can't be decrypted has no name here, and shows as its id. The default
// knows no names, so that what it finds, it finds by id only, as programs
// name organizations and collections.
#[derive(Debug, Default)]
pub struct Names {
    orgs: HashMap<String, String>,
    collections: HashMap<String, String>,
}

impl Names {
    // The collection names take a request to the agent, so only with
    // collections.
    pub fn load(db: &rbw::db::Db, collections: bool) -> anyhow::Result<Self> {
        let decrypted = if collections && !db.collections.is_empty() {
            crate::actions::decrypt_many(
                db.collections
                    .iter()
                    .map(|collection| rbw::protocol::DecryptItem {
                        cipherstring: collection.name.clone(),
                        entry_key: None,
                        org_id: Some(collection.org_id.clone()),
                    })
                    .collect(),
            )?
        } else {
            vec![]
        };
        Ok(Self::new(db, decrypted))
    }

    // decrypted: the name of each of db.collections, in order
    fn new(
        db: &rbw::db::Db,
        decrypted: Vec<Result<String, rbw::protocol::DecryptError>>,
    ) -> Self {
        let collections = db
            .collections
            .iter()
            .zip(decrypted)
            .filter_map(|(collection, name)| match name {
                Ok(name) => Some((collection.id.clone(), name)),
                Err(e) => {
                    log::warn!(
                        "failed to decrypt the name of collection {}: {}",
                        collection.id,
                        e.error
                    );
                    None
                }
            })
            .collect();
        Self {
            orgs: db
                .organizations
                .iter()
                .map(|org| (org.id.clone(), org.name.clone()))
                .collect(),
            collections,
        }
    }

    fn org(&self, id: &str) -> Option<&str> {
        self.orgs.get(id).map(String::as_str)
    }

    pub fn collection(&self, id: &str) -> Option<&str> {
        self.collections.get(id).map(String::as_str)
    }

    // The entry's organization, by name, or by id if it has none.
    pub fn org_of(&self, entry: &rbw::db::Entry) -> Option<String> {
        entry
            .org_id
            .as_deref()
            .map(|id| self.org(id).unwrap_or(id).to_string())
    }

    // The entry's collections, by name, or by id for those that have none.
    pub fn collections_of(&self, entry: &rbw::db::Entry) -> Vec<String> {
        entry
            .collection_ids
            .iter()
            .map(|id| self.collection(id).unwrap_or(id).to_string())
            .collect()
    }
}

fn same_name(name: &str, given: &str, ignore_case: bool) -> bool {
    if ignore_case {
        name.to_lowercase() == given.to_lowercase()
    } else {
        name == given
    }
}

// What a name or an id stands for among the candidates: the one with this
// id, or all of those with this name.
fn find<'a, 'n, T>(
    candidates: &[&'a T],
    kind: &str,
    given: &str,
    ignore_case: bool,
    id: fn(&T) -> &str,
    name: impl Fn(&T) -> Option<&'n str>,
) -> anyhow::Result<Vec<&'a T>> {
    let by_id: Vec<_> = candidates
        .iter()
        .copied()
        .filter(|item| id(item).eq_ignore_ascii_case(given))
        .collect();
    if !by_id.is_empty() {
        return Ok(by_id);
    }
    let by_name: Vec<_> = candidates
        .iter()
        .copied()
        .filter(|item| {
            name(item).is_some_and(|name| same_name(name, given, ignore_case))
        })
        .collect();
    if !by_name.is_empty() {
        return Ok(by_name);
    }
    let mut known: Vec<_> = candidates
        .iter()
        .map(|item| {
            // the names come from the vault (see text.rs)
            crate::text::in_error(name(item).unwrap_or_else(|| id(item)))
        })
        .collect();
    known.sort_unstable();
    let known = if known.is_empty() {
        format!("there are no {kind}s in the local copy of the vault")
    } else {
        format!("the {kind}s are: {}", known.join(", "))
    };
    Err(coded(
        ErrorCode::NotFound,
        format!(
            "no {kind} named '{}'; {known}",
            crate::text::in_error(given)
        ),
    ))
}

pub fn find_orgs<'a>(
    db: &'a rbw::db::Db,
    names: &Names,
    given: &str,
    ignore_case: bool,
) -> anyhow::Result<Vec<&'a rbw::db::Organization>> {
    let orgs: Vec<_> = db.organizations.iter().collect();
    find(
        &orgs,
        "organization",
        given,
        ignore_case,
        |org| &org.id,
        |org| names.org(&org.id),
    )
}

// Among the collections of the given organizations, or of all of them.
pub fn find_collections<'a>(
    db: &'a rbw::db::Db,
    names: &Names,
    org_ids: Option<&HashSet<&str>>,
    given: &str,
    ignore_case: bool,
) -> anyhow::Result<Vec<&'a rbw::db::Collection>> {
    let candidates: Vec<_> = db
        .collections
        .iter()
        .filter(|collection| {
            org_ids.is_none_or(|ids| ids.contains(collection.org_id.as_str()))
        })
        .collect();
    find(
        &candidates,
        "collection",
        given,
        ignore_case,
        |collection| &collection.id,
        |collection| names.collection(&collection.id),
    )
}

// What a name stands for when it must be one thing only.
fn only<'a, T>(
    found: &[&'a T],
    kind: &str,
    given: &str,
    id: fn(&T) -> &str,
) -> anyhow::Result<&'a T> {
    match found {
        [one] => Ok(one),
        _ => Err(coded(
            ErrorCode::InvalidInput,
            format!(
                "{} {kind}s are named '{}'; give the id of one: {}",
                found.len(),
                crate::text::in_error(given),
                found
                    .iter()
                    .map(|item| id(item))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        )),
    }
}

// Where a new entry goes: the organization and collections that names or
// ids stand for, each one only.
pub fn target(
    db: &rbw::db::Db,
    names: &Names,
    org: &str,
    collections: &[String],
    ignore_case: bool,
) -> anyhow::Result<InOrganization> {
    let org = only(
        &find_orgs(db, names, org, ignore_case)?,
        "organization",
        org,
        |org| &org.id,
    )?;
    let collection_ids =
        named_collections(db, names, &org.id, collections, ignore_case)?;
    Ok(InOrganization {
        org_id: org.id.clone(),
        collection_ids: checked_collections(db, names, &[], collection_ids)?,
    })
}

// The collections of an organization that names or ids stand for, each one
// only.
fn named_collections(
    db: &rbw::db::Db,
    names: &Names,
    org_id: &str,
    collections: &[String],
    ignore_case: bool,
) -> anyhow::Result<Vec<String>> {
    let org_ids = std::iter::once(org_id).collect();
    collections
        .iter()
        .map(|given| {
            only(
                &find_collections(
                    db,
                    names,
                    Some(&org_ids),
                    given,
                    ignore_case,
                )?,
                "collection",
                given,
                |collection| &collection.id,
            )
            .map(|collection| collection.id.clone())
        })
        .collect()
}

fn collection<'a>(
    db: &'a rbw::db::Db,
    id: &str,
) -> Option<&'a rbw::db::Collection> {
    db.collections.iter().find(|collection| collection.id == id)
}

// The collections that an entry in an organization is to be in instead of
// those it is in: each once, and one at least, as the official clients
// require. The account only puts it in or takes it out of collections it can
// write in.
fn checked_collections(
    db: &rbw::db::Db,
    names: &Names,
    from: &[String],
    mut to: Vec<String>,
) -> anyhow::Result<Vec<String>> {
    let mut seen = HashSet::new();
    to.retain(|id| seen.insert(id.clone()));
    if to.is_empty() {
        return Err(coded(
            ErrorCode::InvalidInput,
            "an entry in an organization must be in one of its collections \
             at least",
        ));
    }
    let joining = to.iter().filter(|id| !from.contains(id));
    let leaving = from.iter().filter(|id| !to.contains(id));
    for id in joining.chain(leaving) {
        let Some(changed) = collection(db, id) else {
            return Err(coded(
                ErrorCode::NotFound,
                format!(
                    "the entry is in collection {id}, which rbw doesn't \
                     know; run `rbw sync` and try again"
                ),
            ));
        };
        if changed.read_only {
            let label = names.collection(id).map_or_else(
                || id.clone(),
                |name| format!("'{}'", crate::text::in_error(name)),
            );
            let stay = if from.contains(id) {
                "; the entry must stay in it"
            } else {
                ""
            };
            return Err(coded(
                ErrorCode::Forbidden,
                format!(
                    "the collection {label} is read-only for this \
                     account{stay}"
                ),
            ));
        }
    }
    Ok(to)
}

// A change of an entry of an organization to the collections that names or
// ids stand for. As the server requires, the account changes the
// collections of an entry it can edit and see the password of, or of one in
// a collection it manages. The collections the entry stays in are given
// too, read-only ones included, so that it ends up in those given and no
// others; the server takes the writable ones, and leaves the entry in its
// read-only ones.
pub fn new_collections(
    db: &rbw::db::Db,
    names: &Names,
    entry: &rbw::db::Entry,
    collections: &[String],
    ignore_case: bool,
) -> anyhow::Result<CollectionChange> {
    let org_id = entry.org_id.as_deref().ok_or_else(|| {
        coded(
            ErrorCode::InvalidInput,
            "the entry isn't in an organization, so it has no collections",
        )
    })?;
    let collection_ids = checked_collections(
        db,
        names,
        &entry.collection_ids,
        named_collections(db, names, org_id, collections, ignore_case)?,
    )?;
    let of_entry =
        || entry.collection_ids.iter().map(|id| collection(db, id));
    // the password is hidden only if every collection of the entry hides
    // it; one that the local vault doesn't have may not
    let hidden = !entry.collection_ids.is_empty()
        && of_entry().all(|c| c.is_some_and(|c| c.hide_passwords));
    let manages = of_entry().any(|c| c.is_some_and(|c| c.manage));
    if (entry.read_only || hidden) && !manages {
        return Err(coded(
            ErrorCode::Forbidden,
            "the entry's collections can only be changed by those who can \
             edit it and see its password",
        ));
    }
    let writable: Vec<_> = db
        .collections
        .iter()
        .filter(|collection| {
            collection.org_id == org_id && !collection.read_only
        })
        .map(|collection| collection.id.clone())
        .collect();
    Ok(CollectionChange {
        collection_ids: collection_ids
            .into_iter()
            .filter(|id| writable.contains(id))
            .collect(),
        writable,
        known: entry.collection_ids.clone(),
    })
}

// The entries that --org and --collection leave: those in one of the
// organizations, and in one of the collections, that they stand for. A
// name that two organizations or collections share stands for both, so
// that an entry in either is found; an entry that is in both is told apart
// from the others as any entry is.
#[derive(Debug, Default)]
pub struct Scope {
    orgs: Option<HashSet<String>>,
    collections: Option<HashSet<String>>,
}

impl Scope {
    pub fn new(
        db: &rbw::db::Db,
        names: &Names,
        org: Option<&str>,
        collection: Option<&str>,
        ignore_case: bool,
    ) -> anyhow::Result<Self> {
        let orgs = org
            .map(|org| find_orgs(db, names, org, ignore_case))
            .transpose()?
            .map(|orgs| {
                orgs.into_iter().map(|org| org.id.as_str()).collect()
            });
        let collections = collection
            .map(|collection| {
                find_collections(
                    db,
                    names,
                    orgs.as_ref(),
                    collection,
                    ignore_case,
                )
            })
            .transpose()?;
        Ok(Self {
            orgs: orgs.map(|orgs: HashSet<&str>| {
                orgs.into_iter().map(str::to_string).collect()
            }),
            collections: collections.map(|collections| {
                collections
                    .into_iter()
                    .map(|collection| collection.id.clone())
                    .collect()
            }),
        })
    }

    pub fn contains(&self, entry: &rbw::db::Entry) -> bool {
        self.orgs.as_ref().is_none_or(|orgs| {
            entry.org_id.as_ref().is_some_and(|id| orgs.contains(id))
        }) && self.collections.as_ref().is_none_or(|collections| {
            entry
                .collection_ids
                .iter()
                .any(|id| collections.contains(id))
        })
    }
}

#[cfg(test)]
pub mod test {
    use super::*;

    pub fn db() -> rbw::db::Db {
        let mut db = rbw::db::Db::new();
        for (id, name) in [("o1", "Family"), ("o2", "Work"), ("o3", "Work")] {
            db.organizations.push(rbw::db::Organization {
                id: id.to_string(),
                name: name.to_string(),
            });
        }
        for (id, org_id, read_only) in [
            ("c1", "o1", false),
            ("c2", "o1", true),
            ("c3", "o2", false),
            ("c4", "o2", false),
            ("c5", "o1", false),
        ] {
            db.collections.push(rbw::db::Collection {
                id: id.to_string(),
                org_id: org_id.to_string(),
                name: format!("2.{id}"),
                read_only,
                hide_passwords: false,
                manage: false,
            });
        }
        db
    }

    // c1 and c3 share a name, c4 shares one with c3 in its organization,
    // and c5's can't be decrypted
    pub fn names(db: &rbw::db::Db) -> Names {
        Names::new(
            db,
            ["Shared", "Read only", "Shared", "Shared", ""]
                .into_iter()
                .enumerate()
                .map(|(i, name)| {
                    if i == 4 {
                        Err(rbw::protocol::DecryptError {
                            error: "bad mac".to_string(),
                            code: None,
                        })
                    } else {
                        Ok(name.to_string())
                    }
                })
                .collect(),
        )
    }

    fn org_ids(found: &[&rbw::db::Organization]) -> Vec<String> {
        let mut ids: Vec<_> =
            found.iter().map(|org| org.id.clone()).collect();
        ids.sort();
        ids
    }

    fn collection_ids(found: &[&rbw::db::Collection]) -> Vec<String> {
        let mut ids: Vec<_> = found
            .iter()
            .map(|collection| collection.id.clone())
            .collect();
        ids.sort();
        ids
    }

    fn entry(
        org_id: Option<&str>,
        collection_ids: &[&str],
    ) -> rbw::db::Entry {
        rbw::db::Entry {
            id: "e".to_string(),
            org_id: org_id.map(str::to_string),
            collection_ids: collection_ids
                .iter()
                .map(|id| (*id).to_string())
                .collect(),
            folder: None,
            folder_id: None,
            name: "2.n".to_string(),
            data: rbw::db::EntryData::SecureNote,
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
        }
    }

    #[test]
    fn names_show_ids_for_what_has_none() {
        let db = db();
        let names = names(&db);
        assert_eq!(names.collection("c1"), Some("Shared"));
        assert_eq!(names.collection("c5"), None);
        let entry = entry(Some("o1"), &["c2", "c5", "gone"]);
        assert_eq!(names.org_of(&entry).as_deref(), Some("Family"));
        assert_eq!(names.collections_of(&entry), ["Read only", "c5", "gone"]);
        assert_eq!(names.org_of(&self::entry(None, &[])), None);
        assert_eq!(
            names.org_of(&self::entry(Some("o9"), &[])).as_deref(),
            Some("o9")
        );
        // fewer names than collections, from an agent that answered short
        let names = Names::new(&db, vec![Ok("Shared".to_string())]);
        assert_eq!(names.collection("c1"), Some("Shared"));
        assert_eq!(names.collection("c2"), None);
    }

    #[test]
    fn organizations_are_found_by_id_or_name() {
        let db = db();
        let names = names(&db);
        let find = |given, ignore_case| {
            find_orgs(&db, &names, given, ignore_case)
                .map(|found| org_ids(&found))
        };
        assert_eq!(find("Family", false).unwrap(), ["o1"]);
        assert_eq!(find("Work", false).unwrap(), ["o2", "o3"]);
        assert_eq!(find("O3", false).unwrap(), ["o3"]);
        assert_eq!(find("work", true).unwrap(), ["o2", "o3"]);
        for given in ["work", "Fam", ""] {
            let error = find(given, false).unwrap_err();
            assert_eq!(rbw::error::code(&error), ErrorCode::NotFound);
            assert!(
                error.to_string().contains("Family, Work, Work"),
                "{error}"
            );
        }
        // what programs give is an id
        let error =
            find_orgs(&db, &Names::default(), "Family", false).unwrap_err();
        assert!(error.to_string().contains("o1, o2, o3"), "{error}");
        let error = find_orgs(&rbw::db::Db::new(), &names, "Family", false)
            .unwrap_err();
        assert!(error.to_string().contains("no organizations"), "{error}");
    }

    #[test]
    fn collections_are_found_by_id_or_name_within_organizations() {
        let db = db();
        let names = names(&db);
        let find = |orgs: Option<&[&str]>, given, ignore_case| {
            let orgs: Option<HashSet<&str>> =
                orgs.map(|orgs| orgs.iter().copied().collect());
            find_collections(&db, &names, orgs.as_ref(), given, ignore_case)
        };
        assert_eq!(
            collection_ids(&find(None, "Shared", false).unwrap()),
            ["c1", "c3", "c4"]
        );
        assert_eq!(
            collection_ids(&find(Some(&["o1"]), "Shared", false).unwrap()),
            ["c1"]
        );
        assert_eq!(
            collection_ids(&find(Some(&["o1"]), "read ONLY", true).unwrap()),
            ["c2"]
        );
        assert_eq!(
            collection_ids(&find(Some(&["o1"]), "c5", false).unwrap()),
            ["c5"]
        );
        // an id of another organization's collection
        let error = find(Some(&["o1"]), "c3", false).unwrap_err();
        assert_eq!(rbw::error::code(&error), ErrorCode::NotFound);
        assert!(
            error.to_string().contains("Read only, Shared, c5"),
            "{error}"
        );
        let error = find(Some(&["o3"]), "Shared", false).unwrap_err();
        assert!(error.to_string().contains("no collections"), "{error}");
        // a name that can't be decrypted matches nothing
        assert!(find(None, "", false).is_err());
    }

    #[test]
    fn a_new_entry_goes_in_one_organization_and_writable_collections() {
        let db = db();
        let names = names(&db);
        let target = |org: &str, collections: &[&str]| {
            let collections: Vec<String> =
                collections.iter().map(|c| (*c).to_string()).collect();
            super::target(&db, &names, org, &collections, false)
        };
        let ids = |ids: &[&str]| -> Vec<String> {
            ids.iter().map(|id| (*id).to_string()).collect()
        };
        assert_eq!(
            target("Family", &["Shared", "c5", "c1"]).unwrap(),
            InOrganization {
                org_id: "o1".to_string(),
                collection_ids: ids(&["c1", "c5"]),
            }
        );
        assert_eq!(
            target("o2", &["c3"]).unwrap().collection_ids,
            ids(&["c3"])
        );
        let code = |result: anyhow::Result<InOrganization>| {
            rbw::error::code(&result.unwrap_err())
        };
        // two organizations, or two of its collections, have this name
        assert_eq!(
            code(target("Work", &["Shared"])),
            ErrorCode::InvalidInput
        );
        let error = target("o2", &["Shared"]).unwrap_err();
        assert_eq!(rbw::error::code(&error), ErrorCode::InvalidInput);
        assert!(error.to_string().contains("c3, c4"), "{error}");
        // none at all
        assert_eq!(code(target("Family", &[])), ErrorCode::InvalidInput);
        assert_eq!(code(target("Nope", &["Shared"])), ErrorCode::NotFound);
        // another organization's collection
        assert_eq!(code(target("Family", &["c3"])), ErrorCode::NotFound);
        let error = target("Family", &["Shared", "Read only"]).unwrap_err();
        assert_eq!(rbw::error::code(&error), ErrorCode::Forbidden);
        assert!(error.to_string().contains("'Read only'"), "{error}");
    }

    #[test]
    fn programs_name_organizations_and_collections_by_id() {
        let db = db();
        let target = |org: &str, collections: &[&str]| {
            let collections: Vec<String> =
                collections.iter().map(|c| (*c).to_string()).collect();
            super::target(&db, &Names::default(), org, &collections, false)
        };
        assert_eq!(
            target("O1", &["C5"]).unwrap(),
            InOrganization {
                org_id: "o1".to_string(),
                collection_ids: vec!["c5".to_string()],
            }
        );
        let code = |org: &str, collections: &[&str]| {
            rbw::error::code(&target(org, collections).unwrap_err())
        };
        assert_eq!(code("Family", &["c1"]), ErrorCode::NotFound);
        assert_eq!(code("o1", &["Shared"]), ErrorCode::NotFound);
        assert_eq!(code("o1", &["c3"]), ErrorCode::NotFound);
        assert_eq!(code("o9", &["c1"]), ErrorCode::NotFound);
        assert_eq!(code("o1", &[]), ErrorCode::InvalidInput);
        assert_eq!(code("o1", &["c1", "c2"]), ErrorCode::Forbidden);
    }

    #[test]
    fn an_entry_changes_collections_the_account_can_write_in() {
        let mut db = db();
        let names = names(&db);
        let strings = |ids: &[&str]| -> Vec<String> {
            ids.iter().map(|id| (*id).to_string()).collect()
        };
        let change =
            |db: &rbw::db::Db, entry: &rbw::db::Entry, to: &[&str]| {
                new_collections(db, &names, entry, &strings(to), false)
            };
        let sent = |result: anyhow::Result<CollectionChange>| {
            result.unwrap().collection_ids
        };
        let code = |result: anyhow::Result<CollectionChange>| {
            rbw::error::code(&result.unwrap_err())
        };
        let family = entry(Some("o1"), &["c1"]);
        let by_ids = |entry: &rbw::db::Entry, to: &[&str]| {
            new_collections(
                &db,
                &Names::default(),
                entry,
                &strings(to),
                false,
            )
        };
        assert_eq!(
            change(&db, &family, &["c5", "Shared", "c5"]).unwrap(),
            CollectionChange {
                writable: strings(&["c1", "c5"]),
                known: strings(&["c1"]),
                collection_ids: strings(&["c5", "c1"]),
            }
        );
        assert_eq!(sent(by_ids(&family, &["C5"])), strings(&["c5"]));
        assert_eq!(
            code(change(&db, &entry(None, &[]), &["c1"])),
            ErrorCode::InvalidInput
        );
        assert_eq!(code(change(&db, &family, &[])), ErrorCode::InvalidInput);
        // another organization's collection, or none
        assert_eq!(code(change(&db, &family, &["c3"])), ErrorCode::NotFound);
        assert_eq!(code(by_ids(&family, &["Shared"])), ErrorCode::NotFound);
        // into a read-only collection, or out of one
        assert_eq!(
            code(change(&db, &family, &["c1", "c2"])),
            ErrorCode::Forbidden
        );
        let with_read_only = entry(Some("o1"), &["c1", "c2"]);
        assert_eq!(
            code(change(&db, &with_read_only, &["c1"])),
            ErrorCode::Forbidden
        );
        // which stays in it without being sent
        assert_eq!(
            sent(change(&db, &with_read_only, &["c2", "c5"])),
            strings(&["c5"])
        );
        assert_eq!(
            sent(change(&db, &with_read_only, &["c2"])),
            Vec::<String>::new()
        );
        // out of a collection that the local vault doesn't have
        assert_eq!(
            code(change(&db, &entry(Some("o1"), &["c1", "c9"]), &["c1"])),
            ErrorCode::NotFound
        );

        // an entry that the account can't edit, or can't see the password
        // of, unless it manages one of its collections
        let mut read_only = family.clone();
        read_only.read_only = true;
        assert_eq!(
            code(change(&db, &read_only, &["c5"])),
            ErrorCode::Forbidden
        );
        db.collections[0].hide_passwords = true;
        assert_eq!(code(change(&db, &family, &["c5"])), ErrorCode::Forbidden);
        // c9 may show it
        assert_eq!(
            code(change(&db, &entry(Some("o1"), &["c1", "c9"]), &["c1"])),
            ErrorCode::NotFound
        );
        assert!(
            change(&db, &entry(Some("o1"), &["c1", "c5"]), &["c5"]).is_ok()
        );
        db.collections[0].manage = true;
        assert!(change(&db, &read_only, &["c5"]).is_ok());
        assert!(change(&db, &family, &["c5"]).is_ok());
    }

    #[test]
    fn a_scope_keeps_the_entries_of_its_organizations_and_collections() {
        let db = db();
        let names = names(&db);
        let scope = |org, collection| {
            Scope::new(&db, &names, org, collection, false).unwrap()
        };
        let personal = entry(None, &[]);
        let family = entry(Some("o1"), &["c1"]);
        let unassigned = entry(Some("o1"), &[]);
        let work = entry(Some("o2"), &["c3", "c4"]);
        let other_work = entry(Some("o3"), &[]);

        let all = scope(None, None);
        assert!([&personal, &family, &unassigned, &work]
            .iter()
            .all(|entry| all.contains(entry)));

        let family_only = scope(Some("Family"), None);
        assert!(family_only.contains(&family));
        assert!(family_only.contains(&unassigned));
        assert!(!family_only.contains(&personal));
        assert!(!family_only.contains(&work));

        let both_works = scope(Some("Work"), None);
        assert!(
            both_works.contains(&work) && both_works.contains(&other_work)
        );

        let shared = scope(None, Some("Shared"));
        assert!(shared.contains(&family) && shared.contains(&work));
        assert!(!shared.contains(&unassigned) && !shared.contains(&personal));

        let family_shared = scope(Some("Family"), Some("Shared"));
        assert!(family_shared.contains(&family));
        assert!(!family_shared.contains(&work));

        assert!(Scope::new(&db, &names, Some("Nope"), None, false).is_err());
        assert!(Scope::new(
            &db,
            &names,
            Some("Work"),
            Some("Read only"),
            false
        )
        .is_err());
    }
}
