# API

> established by the developerz.ai maintainer agent for the maintainers of this repository from what onboarding read and ran in this repo, then owned by
> its maintainers. Correct it in place; setup never overwrites a page that exists.

Sidecar HTTP contract is in `bins/README.md` and pinned by `proto/sidecar.v1.openapi.json`: `/healthz`, `/readyz`, `POST /v1/exec`, `/v1/exec/batch`, `/v1/cancel`, `/v1/drain`, `/v1/evict`, `/v1/handles/read`, `/v1/classify/sql`, `/v1/probe/sql`, `/v1/oauth/{exchange,refresh,forget}` and the vault routes `/v1/vault/{seal,activate,abandon,destroy,rotate-org,regate,release,sweep,display,test,active}`.
Every `/v1` route needs `Authorization: Bearer` with `BROKER_APP_TOKEN` or `BROKER_APP_TOKEN_NEXT`, compared as SHA-256 digests; bodies reserve Content-Length before reading and are capped at 40 MiB. Vault routes answer `{status, code, cause, result}` and never a secret value.
Helper messages use the envelope in `crates/bma-proto` and the capability table from `crates/bma-broker`. All refusals are codes in `bma-types`.
