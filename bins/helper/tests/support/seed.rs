//! An enrolment written the way `buffmyagent enroll` writes one: `bma_daemon::install` with the
//! keys in `keys.bin`, the pins of `approvers`, the built-in gates, and `writers.json` trusting
//! the test writer.

use bma_approval::encoding::b64u;
use bma_approval::{GateSet, Pin, PinKey, Pins, Tier};
use bma_daemon::Layout;
use bma_daemon::install::{NewEnrolment, install};
use bma_daemon::keystore::{FileKeys, KeyMaterial};
use bma_pairing::enrol::{Approved, Checked};
use bma_pairing::files::EnrolmentRecord;
use bma_vault::hpke::{Decapsulator, PublicKeyBytes};
use p256::ecdsa::SigningKey;
use p256::pkcs8::EncodePublicKey;

use super::World;
use super::exec::{PERSON, writers};

/// One seeded enrolment.
pub struct Seeded {
    pub slug: String,
    pub org: String,
    pub helper_id: String,
    pub vault: PublicKeyBytes,
    pub identity_spki: Vec<u8>,
}

/// An approver device of the person in [`PERSON`], pinned at `tier` by pairing: the first such
/// pin names the helper's owner (`bma_egress::Owner`).
pub fn pin(key: &SigningKey, device: &str, tier: Tier) -> Pin {
    let spki = key.verifying_key().to_public_key_der().unwrap().into_vec();
    Pin {
        device: device.to_owned(),
        user: PERSON.to_owned(),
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

/// Enrols `slug` of `org` in `world`; the cloud learns its identity key.
pub fn enrol(world: &World, slug: &str, org: &str, pins: Vec<Pin>) -> Seeded {
    bma_daemon::state::private_dir(&world.config()).unwrap();
    let store = FileKeys::create(&world.config()).unwrap();
    let material = KeyMaterial::generate().unwrap();
    let keys = material.keys().unwrap();
    let origin = world.cloud.origin();
    let gates = GateSet::builtin();
    let approved = Approved {
        helper_id: format!("hlp_{slug}"),
        org: org.to_owned(),
        org_slug: slug.to_owned(),
        approvers: Vec::new(),
        assertion: None,
        gates: gates.clone(),
        origins: vec![origin.clone()],
        rp_id: "127.0.0.1".to_owned(),
    };
    let checked = Checked {
        phrase: ["a", "b", "c", "d"],
        digest: "0".repeat(64),
        pins: Pins {
            pins,
            origins: vec![origin.clone()],
            rp_id: "127.0.0.1".to_owned(),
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
        origin,
        identity_key: keys.identity.id(),
        pairing_digest: "0".repeat(64),
        phrase_confirmed: true,
        // As `enroll` writes it; with no pin, the person the calls come from.
        owner: Some(EnrolmentRecord::owner_of(&checked).unwrap_or_else(|| PERSON.to_owned())),
    };
    let writers = writers();
    let new = NewEnrolment {
        material: &material,
        checked: &checked,
        record: &record,
        writers: Some(&writers),
    };
    let layout = Layout::new(world.config(), world.state());
    install(&layout, &store, &new).unwrap();
    let spki = keys.identity.spki();
    world.cloud.helpers.lock().unwrap().push(spki.clone());
    Seeded {
        slug: slug.to_owned(),
        org: org.to_owned(),
        helper_id: format!("hlp_{slug}"),
        vault: *keys.vault.public_key(),
        identity_spki: spki,
    }
}

/// Opens `seeded`'s trust files with its own key (from `keys.bin`) and registers them, so the
/// test writes `local.json` and `grants.json` sealed, as the commands at the machine do. Only
/// while the daemon is stopped: it holds the ledger. Keep the value alive while writing.
pub fn sealed(world: &World, seeded: &Seeded) -> std::sync::Arc<dyn bma_egress::seal::Seal> {
    let store = bma_daemon::keystore::FileKeys::open(&world.config()).unwrap();
    let layout = Layout::new(world.config(), world.state());
    let (dirs, keys) = bma_daemon::install::open_keys(&layout, &seeded.slug, &store).unwrap();
    bma_egress::seal::open_in(&dirs.enrolment, keys.filemac).unwrap()
}

/// Marks `connection` local at this machine for `seeded`, with the one host the tests' servers
/// listen on (`127.0.0.1`), sealed. Before the daemon starts.
pub fn mark_local(world: &World, seeded: &Seeded, connection: &str) {
    let _seal = sealed(world, seeded);
    let dir = world.config().join("enrolments").join(&seeded.slug);
    let id = connection.parse().unwrap();
    bma_egress::local::add(&dir, id, &["127.0.0.1".to_owned()]).unwrap();
}
