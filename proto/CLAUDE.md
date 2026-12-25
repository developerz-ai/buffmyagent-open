# proto

Schemas and contracts, generated from the crates and pinned by their `.sha256`. The rules are in the root [CLAUDE.md](../CLAUDE.md).

- `helper.v1.schema.json`, generated from `bma-proto` and pinned by its `.sha256`.
- `examples/` validate against it.
- Rewrite both with `BMA_PROTO_WRITE=1 cargo test -p bma-proto --test schema_roundtrip`.
- `exec.v1.schema.json` and `oauth.v1.schema.json` come from `bma-exec` the same way (`--test schema_roundtrip`, `--test oauth_schema`).
- `enrolment.v1.schema.json`, what the app answers a helper that enrols, comes from `bma-pairing` (`--test enrolment_schema`).
- `sidecar.v1.openapi.json` is the sidecar's contract.
- `capabilities.v1.json` is the capability table of `bma-broker` (`BMA_PROTO_WRITE=1 cargo test -p bma-broker --test capability_table`), copied by hash into the app's setup.
