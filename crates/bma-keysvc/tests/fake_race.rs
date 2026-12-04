//! Instances racing over one directory, as two sidecar replicas do: one winner per create-only
//! write and per compare-and-swap generation, and every instance agrees on what is stored.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::HashSet;
use std::sync::{Arc, Barrier};
use std::thread;

use bma_keysvc::fake::FakeKeyService;
use bma_keysvc::{
    DeleteIf, Generation, KeyError, KeyService, ObjectName, Precondition, system_clock,
};

const THREADS: usize = 12;

fn instances(dir: &std::path::Path) -> Vec<Arc<FakeKeyService>> {
    (0..THREADS)
        .map(|_| Arc::new(FakeKeyService::open(dir, system_clock()).unwrap()))
        .collect()
}

/// Runs `body(i, service)` on every thread at once. Threads alternate between one shared
/// instance and their own, so both kinds of racing are covered.
fn race<T: Send + 'static>(
    dir: &std::path::Path,
    body: impl Fn(usize, &FakeKeyService) -> T + Send + Sync + 'static,
) -> Vec<T> {
    let own = instances(dir);
    let shared = Arc::new(FakeKeyService::open(dir, system_clock()).unwrap());
    let (barrier, body) = (Arc::new(Barrier::new(THREADS)), Arc::new(body));
    let handles: Vec<_> = own
        .into_iter()
        .enumerate()
        .map(|(i, mine)| {
            let service = if i % 2 == 0 { shared.clone() } else { mine };
            let (barrier, body) = (barrier.clone(), body.clone());
            thread::spawn(move || {
                barrier.wait();
                body(i, &service)
            })
        })
        .collect();
    handles.into_iter().map(|h| h.join().unwrap()).collect()
}

#[test]
fn create_only_has_one_winner() {
    let dir = tempfile::tempdir().unwrap();
    for round in 0..5 {
        let text = format!("consumed/org/nonce-{round}");
        let results = race(dir.path(), move |i, s| {
            let name = ObjectName::new(&text).unwrap();
            s.put(
                &name,
                format!("writer {i}").as_bytes(),
                Precondition::CreateOnly,
            )
        });
        let winners: Vec<_> = results.iter().filter(|r| r.is_ok()).collect();
        assert_eq!(winners.len(), 1, "{results:?}");
        assert!(
            results
                .iter()
                .all(|r| r.is_ok() || *r == Err(KeyError::Conflict))
        );
    }
}

#[test]
fn compare_and_swap_has_one_winner_per_generation() {
    let dir = tempfile::tempdir().unwrap();
    let first = FakeKeyService::open(dir.path(), system_clock()).unwrap();
    let name = ObjectName::new("active/org/secret").unwrap();
    let mut known = first.put(&name, b"v0", Precondition::CreateOnly).unwrap();
    for round in 1..=5 {
        let base = known;
        let target = name.clone();
        let results = race(dir.path(), move |i, s| {
            s.put(
                &target,
                format!("v{round} by {i}").as_bytes(),
                Precondition::Matches(base),
            )
        });
        let won: Vec<Generation> = results.iter().filter_map(|r| r.ok()).collect();
        assert_eq!(won.len(), 1, "round {round}: {results:?}");
        known = won[0];
        assert!(known > base);
        let stored = first.get(&name).unwrap().unwrap();
        assert_eq!(stored.generation, known);
    }
}

#[test]
fn generations_are_unique_across_instances() {
    let dir = tempfile::tempdir().unwrap();
    let results = race(dir.path(), |i, s| {
        (0..20)
            .map(|j| {
                let name = ObjectName::new(&format!("dk/o/s/{i}/{j}")).unwrap();
                s.put(&name, b"k", Precondition::CreateOnly).unwrap()
            })
            .collect::<Vec<_>>()
    });
    let all: Vec<Generation> = results.into_iter().flatten().collect();
    let unique: HashSet<Generation> = all.iter().copied().collect();
    assert_eq!(unique.len(), THREADS * 20);
}

#[test]
fn two_instances_agree() {
    let dir = tempfile::tempdir().unwrap();
    let a = FakeKeyService::open(dir.path(), system_clock()).unwrap();
    let b = FakeKeyService::open(dir.path(), system_clock()).unwrap();
    let name = ObjectName::new("orgkeys/org").unwrap();
    let wrapped = a.wrap(b"org key", b"{\"org\":\"org\"}").unwrap();
    let g = a
        .put(&name, &wrapped.bytes, Precondition::CreateOnly)
        .unwrap();
    assert_eq!(b.get(&name).unwrap().unwrap().bytes, wrapped.bytes);
    assert_eq!(
        &b.unwrap(&wrapped, b"{\"org\":\"org\"}").unwrap()[..],
        b"org key"
    );
    assert_eq!(
        b.put(&name, b"x", Precondition::CreateOnly),
        Err(KeyError::Conflict)
    );
    let rotated = b.rotate_root().unwrap();
    assert_eq!(a.current_root().unwrap(), rotated);
    b.delete(&name, DeleteIf::Any).unwrap();
    assert_eq!(
        a.get_if_changed(&name, g).unwrap(),
        bma_keysvc::Fetched::Missing
    );
    assert_eq!(a.list("").unwrap(), b.list("").unwrap());
}

#[test]
fn concurrent_opens_make_one_root() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().to_owned();
    let roots = race(dir.path(), move |_, s| {
        let fresh = FakeKeyService::open(&path, system_clock()).unwrap();
        (s.current_root().unwrap(), fresh.current_root().unwrap())
    });
    assert!(roots.iter().all(|(a, b)| a.0 == 1 && b.0 == 1));
}
