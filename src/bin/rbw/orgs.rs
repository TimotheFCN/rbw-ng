// Organizations and collections: their names, and the entries and
// collections that a name or id given on the command line stands for.

use std::collections::{HashMap, HashSet};

use rbw::error::coded;
use rbw::protocol::ErrorCode;

// The names of the organizations and of their collections, by id. A
// collection's name is encrypted with its organization's key; one that
// can't be decrypted has no name here, and shows as its id.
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

    pub fn collection(&self, id: &str) -> Option<&str> {
        self.collections.get(id).map(String::as_str)
    }

    // The entry's organization, by name, or by id if it has none.
    pub fn org_of(&self, entry: &rbw::db::Entry) -> Option<String> {
        entry.org_id.as_ref().map(|id| {
            self.orgs.get(id).map_or_else(|| id.clone(), String::clone)
        })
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

fn known(names: &[&str], kind: &str) -> String {
    if names.is_empty() {
        format!("there are no {kind} in the local copy of the vault")
    } else {
        format!("the {kind} are: {}", names.join(", "))
    }
}

// The organizations that a name or an id stands for: the one with this id,
// or all of those with this name.
pub fn find_orgs<'a>(
    db: &'a rbw::db::Db,
    given: &str,
    ignore_case: bool,
) -> anyhow::Result<Vec<&'a rbw::db::Organization>> {
    let found: Vec<_> = db
        .organizations
        .iter()
        .filter(|org| org.id.eq_ignore_ascii_case(given))
        .collect();
    if !found.is_empty() {
        return Ok(found);
    }
    let found: Vec<_> = db
        .organizations
        .iter()
        .filter(|org| same_name(&org.name, given, ignore_case))
        .collect();
    if found.is_empty() {
        return Err(coded(
            ErrorCode::NotFound,
            format!(
                "no organization named '{given}'; {}",
                known(
                    &db.organizations
                        .iter()
                        .map(|org| org.name.as_str())
                        .collect::<Vec<_>>(),
                    "organizations"
                )
            ),
        ));
    }
    Ok(found)
}

// The collections that a name or an id stands for, among those of the
// given organizations, or of all of them: the one with this id, or all of
// those with this name.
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
    let found: Vec<_> = candidates
        .iter()
        .copied()
        .filter(|collection| collection.id.eq_ignore_ascii_case(given))
        .collect();
    if !found.is_empty() {
        return Ok(found);
    }
    let found: Vec<_> = candidates
        .iter()
        .copied()
        .filter(|collection| {
            names
                .collection(&collection.id)
                .is_some_and(|name| same_name(name, given, ignore_case))
        })
        .collect();
    if found.is_empty() {
        let mut known_names: Vec<_> = candidates
            .iter()
            .map(|collection| {
                names.collection(&collection.id).unwrap_or(&collection.id)
            })
            .collect();
        known_names.sort_unstable();
        return Err(coded(
            ErrorCode::NotFound,
            format!(
                "no collection named '{given}'; {}",
                known(&known_names, "collections")
            ),
        ));
    }
    Ok(found)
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
                "{} {kind}s are named '{given}'; give the id of one: {}",
                found.len(),
                found
                    .iter()
                    .map(|item| id(item))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        )),
    }
}

// Where a new entry goes in an organization: the organization, and the
// collections of it that the entry is in.
#[derive(Debug, PartialEq, Eq)]
pub struct Target {
    pub org_id: String,
    pub collection_ids: Vec<String>,
}

impl Target {
    pub fn in_organization(&self) -> rbw::api::InOrganization<'_> {
        rbw::api::InOrganization {
            org_id: &self.org_id,
            collection_ids: &self.collection_ids,
        }
    }
}

// The organization and collections that names or ids given on the command
// line stand for. Each must stand for one only.
pub fn target(
    db: &rbw::db::Db,
    names: &Names,
    org: &str,
    collections: &[String],
    ignore_case: bool,
) -> anyhow::Result<Target> {
    let org = only(
        &find_orgs(db, org, ignore_case)?,
        "organization",
        org,
        |org| &org.id,
    )?;
    let org_ids = std::iter::once(org.id.as_str()).collect();
    let collection_ids = collections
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
        .collect::<anyhow::Result<_>>()?;
    writable_target(db, names, &org.id, collection_ids)
}

// The organization and collections that ids from a program stand for.
pub fn target_by_ids(
    db: &rbw::db::Db,
    org_id: &str,
    collection_ids: &[String],
) -> anyhow::Result<Target> {
    let org = db
        .organizations
        .iter()
        .find(|org| org.id.eq_ignore_ascii_case(org_id))
        .ok_or_else(|| {
            coded(ErrorCode::NotFound, format!("no organization {org_id}"))
        })?;
    let collection_ids = collection_ids
        .iter()
        .map(|id| {
            db.collections
                .iter()
                .find(|collection| {
                    collection.org_id == org.id
                        && collection.id.eq_ignore_ascii_case(id)
                })
                .map(|collection| collection.id.clone())
                .ok_or_else(|| {
                    coded(
                        ErrorCode::NotFound,
                        format!(
                            "no collection {id} in organization {}",
                            org.id
                        ),
                    )
                })
        })
        .collect::<anyhow::Result<_>>()?;
    writable_target(db, &Names::default(), &org.id, collection_ids)
}

fn collection_label(
    names: &Names,
    collection: &rbw::db::Collection,
) -> String {
    names
        .collection(&collection.id)
        .map_or_else(|| collection.id.clone(), |name| format!("'{name}'"))
}

// An entry in an organization must be in one of its collections at least,
// as the official clients require, and the account can only add entries to
// collections it can write in.
fn writable_target(
    db: &rbw::db::Db,
    names: &Names,
    org_id: &str,
    mut collection_ids: Vec<String>,
) -> anyhow::Result<Target> {
    let mut seen = HashSet::new();
    collection_ids.retain(|id| seen.insert(id.clone()));
    if collection_ids.is_empty() {
        return Err(coded(
            ErrorCode::InvalidInput,
            "an entry in an organization must be in one of its collections \
             at least",
        ));
    }
    for id in &collection_ids {
        if let Some(collection) = db
            .collections
            .iter()
            .find(|collection| &collection.id == id && collection.read_only)
        {
            return Err(coded(
                ErrorCode::Forbidden,
                format!(
                    "the collection {} is read-only for this account",
                    collection_label(names, collection)
                ),
            ));
        }
    }
    Ok(Target {
        org_id: org_id.to_string(),
        collection_ids,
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
            .map(|org| find_orgs(db, org, ignore_case))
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
        assert_eq!(
            org_ids(&find_orgs(&db, "Family", false).unwrap()),
            ["o1"]
        );
        assert_eq!(
            org_ids(&find_orgs(&db, "Work", false).unwrap()),
            ["o2", "o3"]
        );
        assert_eq!(org_ids(&find_orgs(&db, "O3", false).unwrap()), ["o3"]);
        assert_eq!(
            org_ids(&find_orgs(&db, "work", true).unwrap()),
            ["o2", "o3"]
        );
        for given in ["work", "Fam", ""] {
            let error = find_orgs(&db, given, false).unwrap_err();
            assert_eq!(rbw::error::code(&error), ErrorCode::NotFound);
            assert!(
                error.to_string().contains("Family, Work, Work"),
                "{error}"
            );
        }
        let error =
            find_orgs(&rbw::db::Db::new(), "Family", false).unwrap_err();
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
            Target {
                org_id: "o1".to_string(),
                collection_ids: ids(&["c1", "c5"]),
            }
        );
        assert_eq!(
            target("o2", &["c3"]).unwrap().collection_ids,
            ids(&["c3"])
        );
        let code = |result: anyhow::Result<Target>| {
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
        assert_eq!(
            target_by_ids(&db, "O1", &["C5".to_string()]).unwrap(),
            Target {
                org_id: "o1".to_string(),
                collection_ids: vec!["c5".to_string()],
            }
        );
        let code = |org: &str, collections: &[&str]| {
            let collections: Vec<String> =
                collections.iter().map(|c| (*c).to_string()).collect();
            rbw::error::code(
                &target_by_ids(&db, org, &collections).unwrap_err(),
            )
        };
        assert_eq!(code("Family", &["c1"]), ErrorCode::NotFound);
        assert_eq!(code("o1", &["Shared"]), ErrorCode::NotFound);
        assert_eq!(code("o1", &["c3"]), ErrorCode::NotFound);
        assert_eq!(code("o9", &["c1"]), ErrorCode::NotFound);
        assert_eq!(code("o1", &[]), ErrorCode::InvalidInput);
        assert_eq!(code("o1", &["c1", "c2"]), ErrorCode::Forbidden);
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
