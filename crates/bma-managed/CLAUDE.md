# bma-managed

The managed vault's service logic: seal, activate, rotate, destroy, sweep. The rules are in the root [CLAUDE.md](../../CLAUDE.md).

- The managed vault's service logic (104/25), blocking, called from the blocking pool: `ManagedVault` seals an entry (refusing a signed gate class that could never match the secret, `gate_classes.rs`), activates and abandons candidates by a compare-and-swap on the pointer, opens only the active envelope (`impl bma_resolve::ManagedKeys`), destroys (an org a page at a time), rotates an org key (under the lease `locks/<org>/rotate`: one at a time, one per 5 minutes, with a deadline), regates (a statement applies once and expires), releases to a listed extension key, and holds the stores every replica shares (single-use nonces, leases, OAuth token sets).
- `sweep.rs` and `sweep_keys.rs`: the sweep, one replica per turn (`sweep_in_turn`, lease `locks/sweep`), `active/` listed once per run, a candidate fenced before it is deleted, markers deleted by the expiry they store.
- A data key object carries its seal time (`dk_object.rs`): a candidate's age is counted from it, never from the store's date, which a re-wrap renews.
- An id of OAuth custody (`names::is_custody_id`, a version 8 UUID, made only by `TokenSlot::from_digest`) is refused by every call the app makes.
- `Limits` is validated by `ManagedVault::new`.
- Its default reads the pointer on every call.
- Feature `testing`: `World`, two replicas over one fake store, and `Interposed`, a key service that plays a race in a fixed order.
