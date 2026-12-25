# bma-sidecar

The cloud executor's routes, the managed vault's among them, signed gates. The rules are in the root [CLAUDE.md](../../CLAUDE.md).

## The vault

- `src/vault.rs` (`GET /v1/key`, `POST /v1/vault/{seal,activate,abandon,destroy,rotate-org,regate,release,sweep,display,test}`, `GET /v1/vault/active`), `vault/display.rs` and `vault/test.rs` (104/27: the display text of a sealed form; one `GET` through a sealed credential, active or candidate, on the normal executor), `vault/destroy.rs` (a destroy answers what it did inside 20 s; an org's keys go only after a walk from the start found every pointer destroyed), `vault/rotate.rs` (a rotation inside 20 s), `vault/sweep.rs` (the minute tick; the route takes one org), `vault/wire.rs` (bodies as strict as `proto/sidecar.v1.openapi.json`), `key_config.rs` (`KEY_SERVICE`; without it the vault is off), `gate.rs` and `gate_rules.rs` (signed gates: the helper's matcher fed from the envelope, and the one rule of every sealed class: each call through the secret that is not provably a read needs a proof, a presigned link always, whatever kind the request names; wider than the helper's, as `docs/trust.md` says), `approvals.rs`, `custody.rs`, `lease.rs` (the executor's seams on the vault), `wiring.rs`.
- Features: `fake-keys` (`KEY_SERVICE=fake`; off in the release image, which refuses it), `testing` (`testing::TwoReplicas`, two in-process sidecars over one fake key store, for the red-team suite).
- `docs/trust.md`, "The managed vault".
