//! TEST SUPPORT: a sealed credential form (slice 104/27) as a person's page builds one.

use bma_vault::hpke::{self, KeyPair};
use bma_vault::managed::plain::new_entry_nonce;
use bma_vault::managed::{
    EntryInfo, EntryLink, EntryPublic, FieldType, FormField, InjectRules, ManagedAddress,
    ManagedContent, ManagedPlain, SealedFields, SignedCertificate, seal_linked_entry,
};
use bma_vault::{Injection, ItemBinding, OsRandom, SecretValue};
use zeroize::Zeroizing;

use super::{USER, World};

impl World {
    /// The entry key a page gets from `GET /v1/key`, checked against the root and the dates.
    fn entry_key(&self) -> EntryPublic {
        let served = self.a.vault.entry_certificate().unwrap();
        SignedCertificate::from_json_text(&served)
            .unwrap()
            .verify(&self.root.public_key(), self.clock.now())
            .unwrap()
    }

    /// An entry for `address` sealed as a page seals it, from the setup link `link` of
    /// `request` when given: both enter the entry's `info`.
    #[must_use]
    pub fn entry_for(
        &self,
        address: ManagedAddress,
        plain: &ManagedPlain,
        request: Option<&str>,
        link: Option<&str>,
    ) -> Vec<u8> {
        let entry_key = self.entry_key();
        let info = EntryInfo {
            address,
            key_id: entry_key.key_id().to_owned(),
        };
        let from = link.map(|link| EntryLink {
            link: link.to_owned(),
            request: request.map(str::to_owned),
        });
        let ephemeral = KeyPair::generate(&mut OsRandom).unwrap();
        seal_linked_entry(&entry_key, (&info, from.as_ref()), plain, &ephemeral).unwrap()
    }

    /// Any bytes sealed as an entry for `address`, as a page that skips the vault's own checks
    /// could: what the sidecar must refuse on its own.
    #[must_use]
    pub fn raw_entry(&self, address: ManagedAddress, plaintext: &[u8]) -> Vec<u8> {
        let entry_key = self.entry_key();
        let info = EntryInfo {
            address,
            key_id: entry_key.key_id().to_owned(),
        };
        let sealed = hpke::seal(
            entry_key.public_key(),
            &info.to_bytes().unwrap(),
            &[],
            plaintext,
            &mut OsRandom,
        );
        let (enc, sealed) = sealed.unwrap();
        [&[0x02, 0x01][..], &enc, &sealed].concat()
    }
}

/// One field of a test form: its name, its label, its type, and its value when it is sealed
/// (`None`: a plain field, whose value stays on the connection row).
pub type TestField<'a> = (&'a str, &'a str, FieldType, Option<&'a [u8]>);

/// The sealed fields of `fields` with `rules` (JSON text, members in any order), or the vault's
/// refusal: a test of a form the page must not build reads the code.
///
/// # Errors
///
/// As `SealedFields::new` and `InjectRules::from_text`.
pub fn sealed_fields(
    fields: &[TestField<'_>],
    rules: &str,
    request: Option<&str>,
) -> Result<SealedFields, bma_types::Code> {
    let values = fields
        .iter()
        .filter_map(|(name, _, _, value)| Some(((*name).to_owned(), (*value)?)))
        .map(|(name, value)| Ok((name, SecretValue::new(Zeroizing::new(value.to_vec()))?)))
        .collect::<Result<Vec<_>, bma_types::Code>>()?;
    let form = fields
        .iter()
        .map(|(name, label, kind, _)| FormField {
            name: (*name).to_owned(),
            label: (*label).to_owned(),
            kind: *kind,
        })
        .collect();
    SealedFields::new(
        values,
        form,
        InjectRules::from_text(rules)?,
        request.map(str::to_owned),
    )
}

/// A form plaintext as a person enters it: bound to `api.example.com:443`, no gates, no
/// extension switch, a new entry nonce, entered at `now`.
#[must_use]
pub fn form_plain(sealed: SealedFields, now: u64) -> ManagedPlain {
    ManagedPlain {
        content: ManagedContent::Fields(sealed),
        binding: ItemBinding {
            hosts: vec!["api.example.com".into()],
            ports: vec![443],
            allow_private: false,
            database: None,
        },
        inject: Injection::Rules,
        tags: vec!["billing-api".into()],
        signed_gates: None,
        extension_keys_sha256: Vec::new(),
        entry_nonce: new_entry_nonce(&mut OsRandom).unwrap(),
        entered_by: USER.into(),
        entered_at: now,
    }
}

/// [`form_plain`] of [`sealed_fields`] with no setup request: the common case of a test.
#[must_use]
pub fn form(fields: &[TestField<'_>], rules: &str, now: u64) -> ManagedPlain {
    form_plain(sealed_fields(fields, rules, None).unwrap(), now)
}
