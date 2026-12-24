---
description: Keeps hash-pinned canonical vectors, credential form fixtures and proto schemas in sync with the app checkout. Use for vectors, pin, canonical-request, pairing-v1, schema_roundtrip, sha256, drift.
applies: [rust]
---

> House skill — established by the developerz.ai maintainer agent for the maintainers of this repository from this repo's own evidence, then owned by its maintainers. Correct it in place; setup never overwrites a skill that exists.

1. Check the current pins first: `bin/vectors --check`. Any mismatch must be fixed before other work.
2. Copy canonical-request.json, pairing-v1.json and the form fixtures from the app checkout: `bin/vectors <checkout>` (expects `packages/domain/vectors/canonical-request.json`).
3. Never hand-edit `vectors/canonical-request.json` or `vectors/pairing-v1.json`; re-copy them with `bin/vectors <checkout>`.
4. After a deliberate vault format change, re-pin exactly one file: `bin/vectors --pin-vault vault-v1` or `managed-vault-v1`; all others must still match or the command stops.
5. Additions to `vectors/canonical-secrets.json` use `bin/vectors --pin-canonical-secrets`; changed local form fixtures use `bin/vectors --pin-forms`.
6. Proto schemas go the other way: regenerate JSON and its `.sha256` together, e.g. `BMA_PROTO_WRITE=1 cargo test -p bma-proto --test schema_roundtrip` (also --test exec/oauth/enrolment schema tests, and `--test capability_table` in bma-broker).
7. Finish with `bin/vectors --check` and `bin/check`. Fails -> stop, do not re-pin multiple files to hide drift.
