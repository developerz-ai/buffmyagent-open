# bma-keysvc

The managed vault's key service: the seam, the fake, Google Cloud. The rules are in the root [CLAUDE.md](../../CLAUDE.md).

- The managed vault's key service seam (104/25): `KeyService` (root wrap and unwrap, the key store bucket with generation preconditions), `fake::FakeKeyService` (a directory; development, tests, red-team; compiled only with the crate's `fake` feature, which the sidecar's `fake-keys` and the test crates turn on), `gcp::GcpKeyService` (Cloud KMS and Cloud Storage through `bma-broker`, workload identity federation), `smoke` behind `bin/keysvc-smoke`.
- `docs/key-service.md`.
