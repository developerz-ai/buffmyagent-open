//! TEST SUPPORT, behind the `testing` feature: two sidecar replicas over one fake key store, a
//! clock moved by hand, an entry sealed the way a browser seals one, and an approver that signs
//! gate changes. For this crate's tests and the red-team suite. Every value is made up.
// Test code compiled as a library module: it may panic on a broken fixture.
#![allow(clippy::unwrap_used, clippy::missing_panics_doc)]

mod approver;
mod interpose;

pub use approver::{Approver, gate_change, gate_change_until};
pub use interpose::Interposed;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use bma_keysvc::fake::FakeKeyService;
use bma_keysvc::{Clock, KeyService};
use bma_resolve::{SealedItem, VaultKind};
use bma_types::{ItemId, OrgId};
use bma_vault::managed::plain::new_entry_nonce;
use bma_vault::managed::{
    EntryInfo, ManagedAddress, ManagedContent, ManagedPlain, OfflineRoot, SignedCertificate,
    seal_entry,
};
use bma_vault::{Injection, ItemAddress, ItemBinding, OsRandom, SecretValue};
use zeroize::Zeroizing;

use crate::{
    ActivateRequest, EntryKeys, Limits, ManagedVault, SealRequest, Sealed, provision_entry_key,
};

/// When every test world starts, in Unix seconds.
pub const START: u64 = 1_900_000_000;
/// The entry key every world provisions.
pub const KEY_ID: &str = "entry-test-1";
/// The person who types every value.
pub const USER: &str = "0192f0c0-4444-7000-8000-000000000004";

/// A clock that moves only when told.
#[derive(Clone)]
pub struct TestClock(Arc<AtomicU64>);

impl TestClock {
    /// A clock at `now`.
    #[must_use]
    pub fn at(now: u64) -> Self {
        Self(Arc::new(AtomicU64::new(now)))
    }

    /// Now.
    #[must_use]
    pub fn now(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }

    /// Sets the clock: back, for a replica whose clock is behind the others'.
    pub fn set(&self, now: u64) {
        self.0.store(now, Ordering::SeqCst);
    }

    /// Moves the clock forward.
    pub fn advance(&self, secs: u64) {
        self.0.fetch_add(secs, Ordering::SeqCst);
    }

    /// The clock as the vault and the fake key service take it.
    #[must_use]
    pub fn clock(&self) -> Clock {
        let now = self.0.clone();
        Arc::new(move || now.load(Ordering::SeqCst))
    }
}

/// One sidecar replica: its vault, and its own handle on the fake (counters and failure hooks
/// belong to the handle).
pub struct Replica {
    /// The vault.
    pub vault: ManagedVault,
    /// This replica's key service handle.
    pub keys: Arc<FakeKeyService>,
}

/// Two replicas over one key store directory.
pub struct World {
    /// The first replica.
    pub a: Replica,
    /// The second replica.
    pub b: Replica,
    /// The clock both replicas and the key store read.
    pub clock: TestClock,
    /// The offline root that signed the entry key's certificate.
    pub root: OfflineRoot,
    dir: PathBuf,
    limits: Limits,
}

impl World {
    /// A world in `dir` (an empty directory) with the spec's limits.
    #[must_use]
    pub fn open(dir: &Path) -> Self {
        Self::with_limits(dir, Limits::default())
    }

    /// A world with other limits.
    #[must_use]
    pub fn with_limits(dir: &Path, limits: Limits) -> Self {
        let clock = TestClock::at(START);
        let root = OfflineRoot::generate(&mut OsRandom).unwrap();
        let keys: Arc<dyn KeyService> = Arc::new(FakeKeyService::open(dir, clock.clock()).unwrap());
        let year = 365 * 86_400;
        provision_entry_key(
            &keys,
            &root,
            KEY_ID,
            START - 86_400,
            START + year,
            &mut OsRandom,
        )
        .unwrap();
        Self {
            a: Self::replica_in(dir, &clock, &root, limits),
            b: Self::replica_in(dir, &clock, &root, limits),
            clock,
            root,
            dir: dir.to_owned(),
            limits,
        }
    }

    fn replica_in(dir: &Path, clock: &TestClock, root: &OfflineRoot, limits: Limits) -> Replica {
        let keys = Arc::new(FakeKeyService::open(dir, clock.clock()).unwrap());
        let vault = Self::vault(keys.clone(), clock, root, limits);
        Replica { vault, keys }
    }

    fn vault(
        keys: Arc<dyn KeyService>,
        clock: &TestClock,
        root: &OfflineRoot,
        limits: Limits,
    ) -> ManagedVault {
        let entry_keys = EntryKeys {
            key_ids: vec![KEY_ID.to_owned()],
            root_public: root.public_key(),
        };
        ManagedVault::new(keys, clock.clock(), Box::new(OsRandom), entry_keys, limits).unwrap()
    }

    /// A replica with nothing in memory over any key service: an [`Interposed`] one, to play a
    /// race out in a fixed order.
    #[must_use]
    pub fn vault_over(&self, keys: Arc<dyn KeyService>) -> ManagedVault {
        Self::vault(keys, &self.clock, &self.root, self.limits)
    }

    /// Another replica over the same store with nothing in memory: a restart, or a third pod.
    #[must_use]
    pub fn cold_replica(&self) -> Replica {
        Self::replica_in(&self.dir, &self.clock, &self.root, self.limits)
    }

    /// An entry for `address`, sealed as a browser seals it: the certificate from `GET /v1/key`,
    /// checked against the root and the dates, then HPKE to the key it names.
    #[must_use]
    pub fn entry(&self, address: ManagedAddress, plain: &ManagedPlain) -> Vec<u8> {
        let served = self.a.vault.entry_certificate().unwrap();
        let entry_key = SignedCertificate::from_json_text(&served)
            .unwrap()
            .verify(&self.root.public_key(), self.clock.now())
            .unwrap();
        let info = EntryInfo {
            address,
            key_id: entry_key.key_id().to_owned(),
        };
        seal_entry(&entry_key, &info, plain, &mut OsRandom).unwrap()
    }

    /// Seals a new entry of `plain` at `address` on `replica`. Not activated.
    #[must_use]
    pub fn seal(&self, replica: &Replica, address: ManagedAddress, plain: &ManagedPlain) -> Sealed {
        let entry = self.entry(address, plain);
        replica
            .vault
            .seal(&SealRequest {
                address,
                key_id: KEY_ID,
                entry: &entry,
            })
            .unwrap()
    }

    /// Seals and activates on `replica`: the whole of steps 1 and 4.
    pub fn seal_active(
        &self,
        replica: &Replica,
        address: ManagedAddress,
        plain: &ManagedPlain,
    ) -> Sealed {
        let sealed = self.seal(replica, address, plain);
        replica
            .vault
            .activate(&activation(address, &sealed))
            .unwrap();
        sealed
    }
}

/// The `activate` call for a sealed candidate.
#[must_use]
pub fn activation(address: ManagedAddress, sealed: &Sealed) -> ActivateRequest<'_> {
    ActivateRequest {
        address,
        dk_id: sealed.dk_id,
        envelope: &sealed.envelope,
        expected: address.version.checked_sub(1).filter(|before| *before > 0),
    }
}

/// Org `org`, secret `secret`, at `version`.
#[must_use]
pub fn address(org: u128, secret: u128, version: u64) -> ManagedAddress {
    ManagedAddress {
        org: OrgId::from_u128(org),
        secret: ItemId::from_u128(secret),
        version,
    }
}

/// A plaintext as a person enters it: bound to `api.example.com:443`, a bearer token, no gates,
/// no extension switch, a new entry nonce, entered at `now`.
#[must_use]
pub fn plain(value: &[u8], now: u64) -> ManagedPlain {
    ManagedPlain {
        content: ManagedContent::Value(SecretValue::new(Zeroizing::new(value.to_vec())).unwrap()),
        binding: ItemBinding {
            hosts: vec!["api.example.com".into()],
            ports: vec![443],
            allow_private: false,
            database: None,
        },
        inject: Injection::Bearer,
        tags: vec!["billing-api".into()],
        signed_gates: None,
        extension_keys_sha256: Vec::new(),
        entry_nonce: new_entry_nonce(&mut OsRandom).unwrap(),
        entered_by: USER.into(),
        entered_at: now,
    }
}

/// The envelope as the executor's request carries it. Wrap, signer and signature are empty: a
/// managed item's are ignored.
#[must_use]
pub fn item(address: ManagedAddress, envelope: &[u8]) -> SealedItem {
    SealedItem {
        address: ItemAddress {
            org: address.org,
            item: address.secret,
            version: address.version,
        },
        vault: VaultKind::Managed,
        ciphertext: envelope.to_vec(),
        wrap: Vec::new(),
        signer: [0; 65],
        signature: Vec::new(),
    }
}
