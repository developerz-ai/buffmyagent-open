//! [`smoke`] passes on the fake, leaves nothing behind, and reports a service that misbehaves.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use bma_keysvc::fake::{FakeKeyService, Op};
use bma_keysvc::{
    DeleteIf, Fetched, Generation, KeyError, KeyService, ListPage, Object, ObjectName, Outcome,
    Precondition, RootVersion, Wrapped, smoke, system_clock,
};
use zeroize::Zeroizing;

fn fake() -> (tempfile::TempDir, FakeKeyService) {
    let dir = tempfile::tempdir().unwrap();
    let keys = FakeKeyService::open(dir.path(), system_clock()).unwrap();
    (dir, keys)
}

#[test]
fn smoke_passes_on_the_fake_and_cleans_up() {
    let (_dir, keys) = fake();
    let report = smoke(&keys, "smoke/run-1/").unwrap();
    assert!(report.passed(), "{report:?}");
    assert_eq!(report.root.map(|r| r.0), Some(1));
    let names: Vec<&str> = report.steps.iter().map(|s| s.name).collect();
    assert_eq!(
        names,
        [
            "ready",
            "current root",
            "wrap",
            "unwrap",
            "wrong additional data refused",
            "create only",
            "compare and swap",
            "conditional read",
            "list",
            "delete",
            "cleanup"
        ]
    );
    assert_eq!(keys.list("").unwrap(), []);
}

#[test]
fn a_prefix_must_be_a_name_and_a_slash() {
    let (_dir, keys) = fake();
    for prefix in ["smoke", "", "/", "smoke//", "../x/", "smoke run/"] {
        assert_eq!(smoke(&keys, prefix), Err(KeyError::Invalid), "{prefix}");
    }
    assert_eq!(keys.count(Op::Put, ""), 0);
}

#[test]
fn a_failure_stops_the_run_and_still_cleans_up() {
    let (_dir, keys) = fake();
    keys.fail_next(Op::GetIfChanged, KeyError::Unavailable);
    let report = smoke(&keys, "smoke/run-2/").unwrap();
    assert!(!report.passed());
    let failed = report
        .steps
        .iter()
        .find(|s| s.outcome != Outcome::Passed)
        .unwrap();
    assert_eq!(
        (failed.name, &failed.outcome),
        ("conditional read", &Outcome::Failed(KeyError::Unavailable))
    );
    assert_eq!(report.steps.last().unwrap().name, "cleanup");
    assert_eq!(report.steps.last().unwrap().outcome, Outcome::Passed);
    assert_eq!(keys.list("").unwrap(), []);
}

/// A service that ignores preconditions: the smoke test must catch it.
struct Lax(FakeKeyService);

impl KeyService for Lax {
    fn wrap(&self, p: &[u8], a: &[u8]) -> Result<Wrapped, KeyError> {
        self.0.wrap(p, a)
    }
    fn unwrap(&self, w: &Wrapped, a: &[u8]) -> Result<Zeroizing<Vec<u8>>, KeyError> {
        self.0.unwrap(w, a)
    }
    fn current_root(&self) -> Result<RootVersion, KeyError> {
        self.0.current_root()
    }
    fn get(&self, n: &ObjectName) -> Result<Option<Object>, KeyError> {
        self.0.get(n)
    }
    fn get_if_changed(&self, n: &ObjectName, g: Generation) -> Result<Fetched, KeyError> {
        self.0.get_if_changed(n, g)
    }
    fn put(&self, n: &ObjectName, b: &[u8], _: Precondition) -> Result<Generation, KeyError> {
        self.0.put(n, b, Precondition::Any)
    }
    fn delete(&self, n: &ObjectName, _: DeleteIf) -> Result<(), KeyError> {
        self.0.delete(n, DeleteIf::Any)
    }
    fn list_page(&self, p: &str, t: Option<&str>, m: usize) -> Result<ListPage, KeyError> {
        self.0.list_page(p, t, m)
    }
    fn ready(&self) -> Result<(), KeyError> {
        self.0.ready()
    }
}

#[test]
fn a_create_only_that_overwrites_is_reported() {
    let (_dir, keys) = fake();
    let lax = Lax(keys);
    let report = smoke(&lax, "smoke/run-3/").unwrap();
    assert!(!report.passed());
    let failed = report
        .steps
        .iter()
        .find(|s| s.outcome != Outcome::Passed)
        .unwrap();
    assert_eq!(
        (failed.name, &failed.outcome),
        (
            "create only",
            &Outcome::Wrong("a second create-only write succeeded")
        )
    );
    assert_eq!(lax.list("").unwrap(), []);
}
