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
