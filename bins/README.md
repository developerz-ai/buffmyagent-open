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
| `POST /v1/exec` | `ExecResult`. A `v` other than 1 is an `ExecResult` with `X_HELPER_UNSUPPORTED`; so is any request carrying an `approval`, with nothing dialed, until slice 25; a body that is not an `ExecRequest` is 400 |
| `POST /v1/handles/read` | The bytes, at most 128 KiB. 404 `X_BROKER_HANDLE_NOT_FOUND` for an unknown handle or another owner. Send it to the replica the result names |
| `POST /v1/classify/sql` | `{ dialect, sql, mode }`, `mode` `read` or `write` (default `write`). `{ class, statement, objects, unbounded, calls_functions, statements }`: the class `/v1/exec` enforces on a connection of that mode (a call to a function outside the pure list, `calls_functions`, is `unknown` on `write`, keeps its class on `read`). Pure |
| `POST /v1/probe/sql` | An `ExecRequest` whose `request` is exactly `{ "dialect": "postgres" }` or `{ "dialect": "mysql" }` (any other, or none: 400, cause `request`). `{ status, code, cause, result }` |
| `POST /v1/oauth/{exchange,refresh,forget}` | `{ status, code, cause, result }`, references only. `X_HELPER_UNSUPPORTED` until slice 25: no token vault is attached, so no token sits in process memory between calls |
| `POST /v1/exec/batch` | `ExecBatch` in, `BatchResult` out (slice 19): at most 20 steps for this executor, `after`, fills by JSON pointer into each step's `request`, `static` or `resolved` policy, `stop_on_error`, one deadline, `resume`. A batch refused before any step ran has `status` refused and no steps |
| `POST /v1/cancel` | `{ org, actor }` (`user:<uuid>` or `agent:<uuid>`) or `{ org, grant }`: stops that actor's or grant's queued and running calls, nothing else. `{ cancelled }` |
| `POST /v1/drain` | `{ org, connection?, item_ids? }`: closes the scope's pooled connections and sessions on this replica, busy ones on release, calls still running after 5 s stopped with `X_BROKER_DRAINING`. `{ in_use, stopped }` |
| `POST /v1/evict` | `{ org, item_ids }`: drops those cached values and every handle of the org on this replica, and drains the pooled entries opened with those items. 204 once done |
| `GET /metrics` on `METRICS_PORT` | Prometheus text: counts and durations by route, kind and code |

Every `/v1` route needs `Authorization: Bearer` with `BROKER_APP_TOKEN` or
`BROKER_APP_TOKEN_NEXT`, compared as SHA-256 digests in constant time. Transport errors are
`{ code, cause }`: 400, 401, 404, 405, 408 (`X_BROKER_REQUEST_INVALID`, cause `timeout`: the body
did not arrive within 30 s), 413 (over 40 MiB), 503 (`X_BROKER_DRAINING` while draining, or
`X_HELPER_BUSY`, retry later, when `BROKER_MAX_IN_FLIGHT` `/v1` calls, default 256, at most
65536, are already running, or when the call's body would take the bodies in flight past
`BROKER_MAX_BODY_BYTES_IN_FLIGHT`, default 512 MiB, from 40 MiB to 64 GiB). A body reserves its
`Content-Length`, or 40 MiB when it has none (chunked), before a byte is read, until the answer. `/healthz` and `/readyz` are outside that limit.

The sidecar enforces no gate (`AllowAll`): until slice 25's signed gates the app's policy decides
what is allowed, and the sidecar runs every call the app sends. Its own checks still hold: host
binding, the cloud profile's denied addresses, private-vault refusal and the approval refusal
below.

Configuration is the environment, read once in `main.rs`: see `src/config.rs`. It refuses to
start as root, with `DATABASE_URL` or any `PG*` variable, without a 32-byte token, or as
`ROLE=relay`, with either limit out of its range, or, when the image has `op`, without a writable `BROKER_SCRATCH_DIR` (default
`/tmp`, where each `op` call's `HOME` is made) or with an `op` that does not answer as 2.x. With a
read-only root the pod mounts an `emptyDir` at that path (plan 112; `bin/sidecar-smoke` runs with
`--tmpfs /tmp`). On SIGTERM it answers 503, stops accepting, gives calls in flight 25 s, then drops
the executor, which zeroizes its value cache.

`bma-sidecar probe-egress` exits 0 only when every `BROKER_PROBE_TARGETS` address fails to connect
(an unresolved name fails the probe) and, when `BROKER_PROBE_RELAY` is set, the relay connects.

| Command | Proves |
|---|---|
| `cargo test -p bma-sidecar` | The contract, the bearer, private-vault and approval refusals, hardening, two replicas behind a balancer |
| `docker build -f Dockerfile.sidecar . && bin/sidecar-smoke` | The image: non-root, no shell, `op` 2.x, serves, refuses a database variable and a read-only scratch directory |
| `bin/probe-kind` | The probe fails closed behind `deploy/netpol.kind.yml` in kind (exit 75 without kind). The policy admits 8443 from role `web` and `worker` pods and 9090 (`/metrics`) from the `monitoring` namespace only; plan 112 carries both |

Not yet, by slice: the key service, vault routes
and the `readyz` key service check (25: until then every managed item is
`X_SECRET_DECRYPT_FAILED` and only secretless calls run); a shared approval store (25: until then
every `ExecRequest` with an `approval` is refused with `X_HELPER_UNSUPPORTED` before anything is
dialed, since a per-replica store would accept on one replica a proof spent on another;
`tests/stateless.rs` holds the shared-store model that slice wires in); the relay role (24); egress addresses and budgets,
`BROKER_EGRESS_ADDRS` (22); watch (21); proxy provisioning (26). `bws` is not in the image until
the owner decides on its license; `BROKER_APP_TOKEN` is taken out of the configuration map and
zeroized after parsing, but stays in the process environment: removing it needs
`std::env::remove_var`, which is `unsafe` in edition 2024 (security rule 7). The process is not
dumpable, so `/proc/<pid>/environ` is readable by root only; `op` runs with one region (`my.1password.com`) for every org.

### Releasing the image

Push a tag `sidecar-vX.Y.Z` on a commit that is already on `main`:

```sh
git tag -a sidecar-v0.1.0 -m 'sidecar 0.1.0' <commit on main> && git push origin sidecar-v0.1.0
```

Only a repository admin can create a `sidecar-v*` tag, and nobody can move or delete one: the tag
ruleset `sidecar release tags` (Settings, Rules, Rulesets) says so. That ruleset is what keeps a
release on reviewed code. A tag push runs the workflow file of the tagged commit, so the
workflow's own check that the commit is on `main` is a second line, not the first.

[`.github/workflows/release-sidecar.yml`](../.github/workflows/release-sidecar.yml) builds
`Dockerfile.sidecar` for `linux/amd64`, runs `bin/sidecar-smoke` against that image and only
then pushes it to `ghcr.io/developerz-ai/bma-sidecar` with two tags, `X.Y.Z` and the full commit
id. There is no `latest`, and a tag already in the registry is never overwritten: the run stops
instead. It signs the digest with cosign keyless (Sigstore, the workflow's GitHub OIDC identity)
and attaches SLSA build provenance; the run's summary prints
`ghcr.io/developerz-ai/bma-sidecar@sha256:…`. Running the workflow by hand on a branch builds and
smoke-tests only.

After the first release, once: a new GHCR package is private. Make it public at
<https://github.com/orgs/developerz-ai/packages/container/bma-sidecar/settings>, Danger Zone,
Change visibility, Public (the organisation's Settings, Packages must allow public packages), and
check that the package's settings list this repository under Manage Actions access. Until then an
anonymous pull or verify fails.

The push comes before the signature: if signing or the attestation fails, the tags exist
unsigned until the failed jobs are re-run, which signs the same digest. So a consumer pins the
digest, never a tag, and verifies it before rolling it out:

```sh
version=X.Y.Z
image=ghcr.io/developerz-ai/bma-sidecar@sha256:<digest>
cosign verify "$image" \
  --certificate-identity "https://github.com/developerz-ai/buffmyagent-open/.github/workflows/release-sidecar.yml@refs/tags/sidecar-v$version" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
gh attestation verify "oci://$image" --repo developerz-ai/buffmyagent-open \
  --signer-workflow developerz-ai/buffmyagent-open/.github/workflows/release-sidecar.yml
```

Without a known version, `--certificate-identity-regexp
'^https://github\.com/developerz-ai/buffmyagent-open/\.github/workflows/release-sidecar\.yml@refs/tags/sidecar-v'`
accepts any release of this workflow.
