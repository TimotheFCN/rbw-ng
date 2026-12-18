// Views of the sealed items of V2 accounts.
//
// A V1 account encrypts each value of an item on its own, and rbw decrypts
// one value at a time through the agent, which asks for the master password
// again before it decrypts a value of an item with reprompt. A V2 account
// seals all the values of an item together (see rbw::blob), so the agent
// opens a sealed item at once and hands out a view of it: an entry like
// those of V1 accounts, each value encrypted on its own with a key that
// only this agent holds, until it locks. rbw then reads views like any other
// entry, through Decrypt and DecryptMany.
//
// The key never leaves the agent, not even encrypted: a view has no key of
// its own, and the agent tells its values by their fingerprints. A caller
// names the key that a view's key would be encrypted with (the account's,
// or an organization's by its id), and the organizations' keys come from
// the local copy of the vault, where any program of the user can add one
// it knows.
//
// The agent notes the sealed item of each value of a view, and whether the
// item's reprompt would keep the value closed, so that decrypting the value
// asks for the master password when the item has reprompt by what the
// agent last synced, never by the entry the caller sends, and fails
// whatever the value when the item isn't one of the vault the agent last
// synced, such as an older copy (see reprompt.rs). A view encrypts the
// same value of the same sealed item the same way each time, so that these
// notes stay as many as the values of the vault.

// Where a value of a view comes from.
pub struct Origin {
    // the fingerprint of the sealed item
    pub item: [u8; 32],
    // whether reprompt keeps the value closed (see Entry::protected_values)
    pub protected: bool,
}

pub struct Views {
    key: rbw::locked::Keys,
    // fingerprint of a view's value -> where it comes from
    origins: std::collections::HashMap<[u8; 32], Origin>,
}

impl Views {
    pub fn new() -> Self {
        Self {
            key: rbw::locked::Keys::generate(
                rbw::locked::KeyKind::AesCbcHmac,
            ),
            origins: std::collections::HashMap::new(),
        }
    }

    pub fn origin(&self, fingerprint: &[u8; 32]) -> Option<&Origin> {
        self.origins.get(fingerprint)
    }

    // Decrypts a value of a view, if `fingerprint` is that of one. The
    // caller has checked that nothing keeps it closed (see Known::closing).
    pub fn decrypt(
        &self,
        fingerprint: &[u8; 32],
        value: &rbw::cipherstring::CipherString,
    ) -> Option<rbw::error::Result<Vec<u8>>> {
        self.origins
            .contains_key(fingerprint)
            .then(|| value.decrypt_symmetric(&self.key, None))
    }

    // The view of a sealed item. `entry` is the item's entry with its
    // values in plaintext (see rbw::blob::Content::to_entry) and `sealed`
    // its sealed item.
    pub fn view(
        &mut self,
        entry: &rbw::db::Entry,
        sealed: &rbw::blob::Sealed,
    ) -> anyhow::Result<rbw::db::Entry> {
        let item = sealed.fingerprint();
        let mut view = entry.map_values(|path, value| {
            let mut context = item.to_vec();
            context.extend_from_slice(path.as_bytes());
            rbw::cipherstring::CipherString::encrypt_symmetric_deterministic(
                &self.key,
                &context,
                value.as_bytes(),
            )
            .map(|cipherstring| cipherstring.to_string())
        })?;
        // the item's key opens the sealed item, not the view
        view.key = None;
        let protected: std::collections::HashSet<_> =
            view.protected_values().into_iter().collect();
        let mut values = vec![];
        view.map_values(|_, value| {
            values.push((value.to_string(), protected.contains(value)));
            Ok::<_, std::convert::Infallible>(String::new())
        })?;
        for (value, protected) in values {
            let cipherstring = rbw::cipherstring::CipherString::new(&value)?;
            self.origins.insert(
                cipherstring.fingerprint(),
                Origin { item, protected },
            );
        }
        Ok(view)
    }
}
