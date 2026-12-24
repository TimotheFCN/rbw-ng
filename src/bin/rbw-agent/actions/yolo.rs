use rbw::db::{Entry, EntryData};
use rbw::protocol::{Environment, YoloKey, YoloPolicy, YOLO_FIELD};
use ssh_agent_lib::ssh_key::{HashAlg, PrivateKey, PublicKey};

pub struct Candidate {
    pub info: YoloKey,
    pub identity: ssh_agent_lib::proto::Identity,
    pub private: Option<PrivateKey>,
}

// An unreadable field name might be a second checkbox. Read every name,
// but no other field's value, before accepting the one explicit opt-in.
async fn checkbox_value<'a>(
    state: &mut crate::state::State,
    environment: &Environment,
    entry: &'a Entry,
    request: &mut super::DecryptRequest<'a>,
) -> anyhow::Result<Option<bool>> {
    let mut decrypt = async |value: &str| {
        super::decrypt_in_request(
            state,
            environment,
            value,
            entry.key.as_deref(),
            entry.org_id.as_deref(),
            request,
        )
        .await
    };
    let mut checkbox = None;
    for field in &entry.fields {
        let name = field
            .name
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("unnamed field"))?;
        if decrypt(name).await?.as_str() != YOLO_FIELD {
            continue;
        }
        anyhow::ensure!(
            checkbox.is_none()
                && field.ty == Some(rbw::api::FieldType::Boolean)
                && field.linked_id.is_none(),
            "conflicting SSH YOLO field"
        );
        checkbox = Some(
            field
                .value
                .as_deref()
                .ok_or_else(|| anyhow::anyhow!("empty checkbox"))?,
        );
    }
    let Some(value) = checkbox else {
        return Ok(None);
    };
    Ok(Some(decrypt(value).await?.parse()?))
}

// The agent supplies the candidates, not the CLI. Even for an older
// cache, key use still requires individual value checks and fresh consent.
pub async fn keys(
    state: &std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    environment: &Environment,
    selected: &[String],
    entries: Vec<Entry>,
) -> anyhow::Result<Vec<Candidate>> {
    let entries = super::open_ssh_key_entries(state, entries).await?;
    let environment = environment.clone().noninteractive();
    let mut state = state.lock().await;
    anyhow::ensure!(!state.needs_unlock(), "the vault is locked");
    let mut request = super::DecryptRequest::default();

    // Count even keys whose entry doesn't opt in or whose name can't be
    // read. An SSH client names a key, not the entry that may use it.
    let mut counts = std::collections::BTreeMap::new();
    let mut public_keys = Vec::new();
    for entry in entries.iter().filter(|entry| entry.discoverable()) {
        let EntryData::SshKey {
            public_key: Some(encrypted),
            private_key,
            ..
        } = &entry.data
        else {
            continue;
        };
        let Ok(text) = super::decrypt_in_request(
            &mut state,
            &environment,
            encrypted,
            entry.key.as_deref(),
            entry.org_id.as_deref(),
            &mut request,
        )
        .await
        else {
            continue;
        };
        let Ok(public) = PublicKey::from_openssh(&text) else {
            continue;
        };
        if crate::ssh_agent::unusable_key(public.key_data()).is_some() {
            continue;
        }
        let fingerprint = public.fingerprint(HashAlg::Sha256);
        *counts.entry(fingerprint).or_insert(0usize) += 1;
        public_keys.push((entry, private_key, public, fingerprint));
    }

    let mut candidates = Vec::with_capacity(public_keys.len());
    for (entry, private_key, public, fingerprint) in public_keys {
        // Even an entry temporarily opened by `rbw item unlock` stays out.
        let blocked = if counts[&fingerprint] != 1 {
            Some(YoloPolicy::DuplicateKey)
        } else if entry.master_password_reprompt() {
            Some(YoloPolicy::Reprompt)
        } else if private_key.is_none()
            || !state.known.as_ref().is_some_and(|known| {
                known
                    .closing_entry(entry)
                    .is_ok_and(|closed| closed.is_empty())
            })
        {
            Some(YoloPolicy::Unavailable)
        } else {
            None
        };
        let Ok(name) = super::decrypt_in_request(
            &mut state,
            &environment,
            &entry.name,
            entry.key.as_deref(),
            entry.org_id.as_deref(),
            &mut request,
        )
        .await
        else {
            continue;
        };
        let policy = if let Some(blocked) = blocked {
            blocked
        } else {
            match checkbox_value(
                &mut state,
                &environment,
                entry,
                &mut request,
            )
            .await
            {
                Ok(Some(true)) => YoloPolicy::Enabled,
                Ok(Some(false)) => YoloPolicy::Disabled,
                Ok(None) if !entry.read_only => match &entry.revision_date {
                    Some(revision) if !revision.trim().is_empty() => {
                        YoloPolicy::Missing {
                            id: entry.id.clone(),
                            revision: revision.clone(),
                            shared: entry.org_id.is_some(),
                        }
                    }
                    _ => YoloPolicy::Unavailable,
                },
                Ok(None) => YoloPolicy::ReadOnly,
                Err(_) => YoloPolicy::InvalidField,
            }
        };
        let fingerprint = fingerprint.to_string();
        let private = if policy == YoloPolicy::Enabled
            && selected.contains(&fingerprint)
        {
            let text = super::decrypt_in_request(
                &mut state,
                &environment,
                private_key.as_deref().expect("checked above"),
                entry.key.as_deref(),
                entry.org_id.as_deref(),
                &mut request,
            )
            .await?;
            let key = rbw::ssh::private_key_from_openssh(&text)?;
            anyhow::ensure!(
                !key.is_encrypted() && key.public_key().key_data() == public.key_data(),
                "the selected SSH private key is encrypted or doesn't match its public key"
            );
            Some(key)
        } else {
            None
        };
        let comment = if public.comment().is_empty() {
            name.to_string()
        } else {
            public.comment().to_string()
        };
        candidates.push(Candidate {
            info: YoloKey {
                name: name.to_string(),
                fingerprint,
                algorithm: public.algorithm().to_string(),
                policy,
            },
            identity: ssh_agent_lib::proto::Identity {
                pubkey: public.key_data().clone(),
                comment,
            },
            private,
        });
    }
    Ok(candidates)
}

#[cfg(test)]
mod test {
    use super::*;
    use rbw::api::{CipherRepromptType, FieldType};
    use rbw::db::Field;
    use ssh_agent_lib::ssh_key;

    fn checkbox() -> Field {
        Field {
            ty: Some(FieldType::Boolean),
            name: Some("rbw.ssh.yolo".into()),
            value: Some("true".into()),
            linked_id: None,
        }
    }

    #[tokio::test]
    async fn only_one_checked_boolean_opts_in() {
        let ssh = key(1);
        let mut item = entry(ssh.public_key(), &ssh);
        let policy = async |item: &Entry| {
            candidates(std::slice::from_ref(item), &[])
                .await
                .unwrap()
                .remove(0)
                .info
                .policy
        };
        for ty in [
            None,
            Some(FieldType::Text),
            Some(FieldType::Hidden),
            Some(FieldType::Linked),
        ] {
            item.fields = vec![Field { ty, ..checkbox() }];
            assert_eq!(policy(&item).await, YoloPolicy::InvalidField);
            item.fields.push(checkbox());
            assert_eq!(policy(&item).await, YoloPolicy::InvalidField);
        }
        for value in [None, Some("1"), Some("TRUE"), Some("true ")] {
            item.fields = vec![Field {
                value: value.map(str::to_owned),
                ..checkbox()
            }];
            assert_eq!(policy(&item).await, YoloPolicy::InvalidField);
        }
        item.fields = vec![checkbox(), checkbox()];
        assert_eq!(policy(&item).await, YoloPolicy::InvalidField);
        item.fields[0].name = Some("rbw.ssh.other".into());
        assert_eq!(policy(&item).await, YoloPolicy::Enabled);
    }

    fn key(seed: u8) -> PrivateKey {
        PrivateKey::new(
            ssh_key::private::KeypairData::Ed25519(
                ssh_key::private::Ed25519Keypair::from_seed(&[seed; 32]),
            ),
            "",
        )
        .unwrap()
    }

    fn entry(public: &PublicKey, private: &PrivateKey) -> Entry {
        Entry {
            id: "a".into(),
            org_id: None,
            collection_ids: vec![],
            folder: None,
            folder_id: None,
            name: "test key".into(),
            data: EntryData::SshKey {
                public_key: Some(public.to_openssh().unwrap()),
                private_key: Some(
                    private
                        .to_openssh(ssh_key::LineEnding::LF)
                        .unwrap()
                        .to_string(),
                ),
                fingerprint: Some("not the fingerprint".into()),
            },
            fields: vec![checkbox()],
            notes: None,
            history: vec![],
            key: None,
            master_password_reprompt: CipherRepromptType::None,
            revision_date: None,
            favorite: false,
            archived: false,
            read_only: false,
            blob: None,
            attachments: Some(vec![]),
        }
    }

    async fn candidates(
        entries: &[Entry],
        selected: &[String],
    ) -> anyhow::Result<Vec<Candidate>> {
        let vault_key =
            rbw::locked::Keys::generate(rbw::locked::KeyKind::AesCbcHmac);
        let entries: Vec<_> = entries
            .iter()
            .map(|entry| {
                entry
                    .map_values(|_, value| {
                        rbw::cipherstring::CipherString::encrypt_symmetric(
                            &vault_key,
                            value.as_bytes(),
                        )
                        .map(|cipher| cipher.to_string())
                    })
                    .unwrap()
            })
            .collect();
        let mut state = crate::state::State::unlocked_for_test(vault_key);
        state.set_known(crate::reprompt::Known::new(&entries, &[], &[], &[]));
        state.unlock_entry("a");
        keys(
            &std::sync::Arc::new(tokio::sync::Mutex::new(state)),
            &Environment::default(),
            selected,
            entries,
        )
        .await
    }

    #[tokio::test]
    async fn open_reprompt_and_duplicate_entries_never_lend_their_key() {
        let ssh = key(1);
        let selected = [ssh.fingerprint(HashAlg::Sha256).to_string()];
        let first = entry(ssh.public_key(), &ssh);
        let mut other = first.clone();
        other.id = "b".into();
        other.fields.clear();
        let duplicate =
            candidates(&[first.clone(), other.clone()], &selected)
                .await
                .unwrap();
        assert_eq!(duplicate.len(), 2);
        assert!(duplicate
            .iter()
            .all(|key| key.info.policy == YoloPolicy::DuplicateKey
                && key.private.is_none()));

        other.archived = true;
        let unique = candidates(&[first.clone(), other], &selected)
            .await
            .unwrap();
        assert_eq!(unique.len(), 1);
        assert_eq!(unique[0].info.fingerprint, selected[0]);
        assert_eq!(unique[0].private.as_ref(), Some(&ssh));

        let mut protected = first;
        protected.master_password_reprompt = CipherRepromptType::Password;
        let listed = candidates(&[protected], &selected).await.unwrap();
        assert_eq!(listed[0].info.policy, YoloPolicy::Reprompt);
        assert!(listed[0].private.is_none());
    }

    #[tokio::test]
    async fn a_closed_reprompt_key_stays_listed_while_the_vault_is_open() {
        let dev = key(1);
        let prod = key(2);
        let mut protected = entry(prod.public_key(), &prod);
        // candidates() only opens the entry with id "a".
        protected.id = "b".into();
        protected.master_password_reprompt = CipherRepromptType::Password;
        let chosen = candidates(
            &[entry(dev.public_key(), &dev), protected],
            &[dev.fingerprint(HashAlg::Sha256).to_string()],
        )
        .await
        .unwrap();
        let state = std::sync::Arc::new(tokio::sync::Mutex::new(
            crate::state::State::unlocked_for_test(
                rbw::locked::Keys::generate(rbw::locked::KeyKind::AesCbcHmac),
            ),
        ));
        let mut locked = state.lock().await;
        locked.yolo.install(
            &state,
            chosen,
            std::time::Duration::from_secs(60),
            true,
        );
        let listed = locked.yolo.identities(false).unwrap();
        assert!(listed
            .iter()
            .any(|id| &id.pubkey == prod.public_key().key_data()));
        assert!(locked.yolo.signer(prod.public_key().key_data()).is_none());
        assert_eq!(locked.yolo.identities(true).unwrap().len(), 1);
    }

    #[tokio::test]
    async fn init_only_offers_new_writable_entries_not_unchecked_or_conflicting_ones(
    ) {
        let ssh = key(5);
        let mut item = entry(ssh.public_key(), &ssh);
        item.revision_date = Some("first".into());
        item.fields.clear();
        let policy = async |item: &Entry| {
            candidates(std::slice::from_ref(item), &[])
                .await
                .unwrap()
                .remove(0)
                .info
                .policy
        };
        assert!(matches!(policy(&item).await, YoloPolicy::Missing { .. }));
        item.read_only = true;
        assert_eq!(policy(&item).await, YoloPolicy::ReadOnly);
        item.read_only = false;
        item.fields.push(Field {
            value: Some("false".into()),
            ..checkbox()
        });
        assert_eq!(policy(&item).await, YoloPolicy::Disabled);
        item.fields.push(checkbox());
        assert_eq!(policy(&item).await, YoloPolicy::InvalidField);
    }

    #[tokio::test]
    async fn a_sealed_key_needs_the_checkbox_and_a_sync_can_revoke_it() {
        let ssh = key(3);
        let fingerprint = ssh.fingerprint(HashAlg::Sha256).to_string();
        let vault_key =
            rbw::locked::Keys::generate(rbw::locked::KeyKind::XAes256Gcm);
        let plain = entry(ssh.public_key(), &ssh);
        let blob = rbw::blob::Sealed::seal(
            &rbw::blob::Content::new(&plain),
            &vault_key,
        )
        .unwrap();
        let mut entries = vec![Entry {
            name: String::new(),
            folder_id: Some("folder".into()),
            folder: Some("before".into()),
            data: EntryData::SshKey {
                public_key: None,
                private_key: None,
                fingerprint: None,
            },
            fields: vec![],
            blob: Some(blob),
            ..plain
        }];
        let mut state = crate::state::State::unlocked_for_test(vault_key);
        state.set_known(crate::reprompt::Known::new(&entries, &[], &[], &[]));
        let state = std::sync::Arc::new(tokio::sync::Mutex::new(state));
        let chosen = keys(
            &state,
            &Environment::default(),
            &[fingerprint],
            entries.clone(),
        )
        .await
        .unwrap();
        assert_eq!(chosen[0].private.as_ref(), Some(&ssh));
        let mut locked = state.lock().await;
        locked.yolo.install(
            &state,
            chosen,
            std::time::Duration::from_secs(3600),
            true,
        );
        locked.timed_out();
        entries[0].folder = Some("after".into());
        locked.set_known(crate::reprompt::Known::new(
            &entries,
            &[],
            &[],
            &[],
        ));
        assert!(locked.yolo.signer(ssh.public_key().key_data()).is_some());
        locked.set_known(crate::reprompt::Known::new(&[], &[], &[], &[]));
        assert!(locked.yolo.signer(ssh.public_key().key_data()).is_none());
    }

    #[tokio::test]
    async fn local_selection_works_after_restart_and_off_does_not_forget_the_snapshot(
    ) {
        let ssh = key(4);
        let vault_key =
            rbw::locked::Keys::generate(rbw::locked::KeyKind::AesCbcHmac);
        let encrypted = entry(ssh.public_key(), &ssh)
            .map_values(|_, value| {
                rbw::cipherstring::CipherString::encrypt_symmetric(
                    &vault_key,
                    value.as_bytes(),
                )
                .map(|cipher| cipher.to_string())
            })
            .unwrap();
        let mut db = rbw::db::Db {
            entries: vec![encrypted],
            ..rbw::db::Db::default()
        };
        let known = crate::reprompt::Known::new(&db.entries, &[], &[], &[]);
        let macs = crate::reprompt::macs(&vault_key, &known);
        db.known_mac = Some(macs.known);
        db.item_keys_mac = macs.item_keys;
        let state = crate::state::State::unlocked_for_test(vault_key);
        let state = std::sync::Arc::new(tokio::sync::Mutex::new(state));
        let env = Environment::default();
        for ssh_mac in [None, macs.ssh_entries] {
            db.ssh_entries_mac = ssh_mac;
            state.lock().await.trust_known(&db);
            let listed =
                crate::state::yolo::list(&state, &env, false).await.unwrap();
            assert_eq!(
                listed[0].fingerprint,
                ssh.fingerprint(HashAlg::Sha256).to_string()
            );
            assert_eq!(listed[0].policy, YoloPolicy::Enabled);
            state.lock().await.yolo.off();
        }
        db.ssh_entries_mac = Some("invalid".into());
        state.lock().await.trust_known(&db);
        let error = crate::state::yolo::list(&state, &env, false)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("--sync"));
    }

    #[tokio::test]
    async fn only_selected_keys_are_opened_and_must_match() {
        let ssh = key(1);
        let mismatch = entry(ssh.public_key(), &key(2));
        let listed = candidates(std::slice::from_ref(&mismatch), &[])
            .await
            .unwrap();
        assert_eq!(listed[0].info.policy, YoloPolicy::Enabled);
        assert!(listed[0].private.is_none());
        let selected = [ssh.fingerprint(HashAlg::Sha256).to_string()];
        assert!(candidates(&[mismatch], &selected).await.is_err());
    }
}
