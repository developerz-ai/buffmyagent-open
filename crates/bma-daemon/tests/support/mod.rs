//! An enrolment seeded through the real install path into a scratch directory, keys in memory.
//! Every value is made up.

#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;

use bma_approval::encoding::b64u;
use bma_approval::{GateSet, Pin, PinKey, Pins, Tier};
use bma_daemon::install::{NewEnrolment, install};
use bma_daemon::keystore::{KeyMaterial, KeyStore, MemoryKeys};
use bma_daemon::trust::Writers;
use bma_daemon::{EnrolmentCtx, Layout, Options};
use bma_pairing::enrol::{Approved, Checked};
use bma_pairing::files::EnrolmentRecord;
use p256::ecdsa::SigningKey;
use p256::pkcs8::EncodePublicKey;

pub const ORG_A: &str = "0192f0c0-1111-7000-8000-00000000000a";
pub const ORG_B: &str = "0192f0c0-1111-7000-8000-00000000000b";
pub const ORIGIN: &str = "https://app.example.com";

pub struct World {
    pub dir: tempfile::TempDir,
    pub layout: Layout,
    pub store: Arc<MemoryKeys>,
}

/// An approver's key, from a fixed seed.
pub fn approver(seed: u8) -> SigningKey {
    SigningKey::from_slice(&[seed; 32]).unwrap()
}

/// An approver device of [`exec::PERSON`], pinned by pairing: the first such pin names the
/// helper's owner (`bma_egress::Owner`), so that person's calls are the owner's.
pub fn pin(key: &SigningKey, device: &str, tier: Tier) -> Pin {
    let spki = key.verifying_key().to_public_key_der().unwrap().into_vec();
    Pin {
        device: device.to_owned(),
        user: exec::PERSON.to_owned(),
        name: "a phone".to_owned(),
        keys: vec![PinKey {
            tier,
            spki: b64u(&spki),
        }],
        hpke: None,
        added_by: "pair".to_owned(),
        revoked_at: None,
        suspended: false,
        last_nonces: Vec::new(),
    }
}

impl World {
    pub fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let layout = Layout::new(dir.path().join("config"), dir.path().join("state"));
        Self {
            dir,
            layout,
            store: Arc::new(MemoryKeys::default()),
        }
    }

    /// Enrols `slug` of `org` with `pins` and the built-in gates; returns its key material.
    pub fn seed(
        &self,
        slug: &str,
        org: &str,
        pins: Vec<Pin>,
        writers: Option<&Writers>,
    ) -> KeyMaterial {
        self.seed_into(self.store.as_ref(), slug, org, pins, writers)
            .unwrap()
    }

    /// [`World::seed`] into `store`, the install's refusal returned.
    pub fn seed_into(
        &self,
        store: &dyn KeyStore,
        slug: &str,
        org: &str,
        pins: Vec<Pin>,
        writers: Option<&Writers>,
    ) -> Result<KeyMaterial, bma_types::Code> {
        let material = KeyMaterial::generate().unwrap();
        let gates = GateSet::builtin();
        let approved = Approved {
            helper_id: format!("hlp_{slug}"),
            org: org.to_owned(),
            org_slug: slug.to_owned(),
            approvers: Vec::new(),
            assertion: None,
            gates: gates.clone(),
            origins: vec![ORIGIN.to_owned()],
            rp_id: "app.example.com".to_owned(),
        };
        let checked = Checked {
            phrase: ["a", "b", "c", "d"],
            digest: "0".repeat(64),
            pins: Pins {
                pins,
                origins: vec![ORIGIN.to_owned()],
                rp_id: "app.example.com".to_owned(),
            },
            gates,
            approved,
            phrase_confirmed: true,
        };
        let record = EnrolmentRecord {
            helper_id: format!("hlp_{slug}"),
            org: org.to_owned(),
            org_slug: slug.to_owned(),
            enrolment_id: format!("enr_{slug}"),
            origin: ORIGIN.to_owned(),
            identity_key: material.keys().unwrap().identity.id(),
            pairing_digest: "0".repeat(64),
            phrase_confirmed: true,
            // As `enroll` writes it; with no pin, the person the calls come from.
            owner: Some(
                EnrolmentRecord::owner_of(&checked).unwrap_or_else(|| exec::PERSON.to_owned()),
            ),
        };
        let new = NewEnrolment {
            material: &material,
            checked: &checked,
            record: &record,
            writers,
        };
        install(&self.layout, store, &new)?;
        Ok(material)
    }

    pub fn open(&self, slug: &str) -> Arc<EnrolmentCtx> {
        EnrolmentCtx::open(&self.layout, slug, self.store.as_ref(), &Options::default()).unwrap()
    }
}

/// A node request frame of type `t`.
pub fn frame(t: &str, body: serde_json::Value) -> serde_json::Value {
    serde_json::json!({ "p": "bma.helper", "v": 1, "t": t, "body": body })
}

pub mod exec;
