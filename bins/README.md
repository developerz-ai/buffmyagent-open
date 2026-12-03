# bins

Binaries of the workspace, one directory each. `helper` is the desktop helper, command `buffmyagent`. `bma-sidecar` is the cloud executor.

## bma-sidecar

The cloud executor (plan 104, slice 12): `bma-exec` behind the HTTP contract
[`proto/sidecar.v1.openapi.json`](../proto/sidecar.v1.openapi.json), pinned by its `.sha256`. It
opens managed-vault secrets, in memory, for one call. It has no database access and no internal
egress. Image: [`Dockerfile.sidecar`](../Dockerfile.sidecar) (distroless, uid 65532, no shell,
`op` 2.x pinned by checksum).

| Route | Answer |
|---|---|
| `GET /healthz` | 200 |
| `GET /readyz` | 200, 503 `X_BROKER_DRAINING` while draining |
| `POST /v1/exec` | `ExecResult`. A `v` other than 1 is an `ExecResult` with `X_HELPER_UNSUPPORTED`; a body that is not an `ExecRequest` is 400 |
| `POST /v1/handles/read` | The bytes, at most 128 KiB. 404 `X_BROKER_HANDLE_NOT_FOUND` for an unknown handle or another owner. Send it to the replica the result names |
| `POST /v1/classify/sql` | `{ class, statement, objects, unbounded }`. Pure |
| `POST /v1/probe/sql` | An `ExecRequest` without `request` (with one: 400). `{ status, code, cause, result }` |
| `POST /v1/oauth/{exchange,refresh,forget}` | `{ status, code, cause, result }`, references only. `X_HELPER_UNSUPPORTED` until slice 25: no token vault is attached, so no token sits in process memory between calls |
| `POST /v1/evict` | `{ org, item_ids }`: drops those cached values and every handle of the org on this replica. 204 |
| `GET /metrics` on `METRICS_PORT` | Prometheus text: counts and durations by route, kind and code |

Every `/v1` route needs `Authorization: Bearer` with `BROKER_APP_TOKEN` or
`BROKER_APP_TOKEN_NEXT`, compared as SHA-256 digests in constant time. Transport errors are
`{ code, cause }`: 400, 401, 404, 405, 413 (over 40 MiB), 503 (draining).

Configuration is the environment, read once in `main.rs`: see `src/config.rs`. It refuses to
start as root, with `DATABASE_URL` or any `PG*` variable, without a 32-byte token, or as
`ROLE=relay`. On SIGTERM it answers 503, stops accepting, gives calls in flight 25 s, then drops
the executor, which zeroizes its value cache.

`bma-sidecar probe-egress` exits 0 only when every `BROKER_PROBE_TARGETS` address fails to connect
(an unresolved name fails the probe) and, when `BROKER_PROBE_RELAY` is set, the relay connects.

| Command | Proves |
|---|---|
| `cargo test -p bma-sidecar` | The contract, the bearer, private-vault refusal, hardening, two replicas behind a balancer |
| `docker build -f Dockerfile.sidecar . && bin/sidecar-smoke` | The image: non-root, no shell, `op` 2.x, serves, refuses a database variable |
| `bin/probe-kind` | The probe fails closed behind `deploy/netpol.kind.yml` in kind (exit 75 without kind) |

Not yet, by slice: `/v1/exec/batch` (19, answers 404 until then); the key service, vault routes
and the `readyz` key service check (25: until then every managed item is
`X_SECRET_DECRYPT_FAILED` and only secretless calls run); a shared approval store (25: until then
each replica keeps its own spent nonces); the relay role (24); egress addresses and budgets,
`BROKER_EGRESS_ADDRS` (22); watch (21); proxy provisioning (26). `bws` is not in the image until
the owner decides on its license; `op` runs with one region (`my.1password.com`) for every org.
