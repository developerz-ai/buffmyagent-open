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
| `GET /healthz` | 200. This one, `/readyz` and `/metrics` are on `METRICS_PORT` too, as plain HTTP, for a prober without a certificate |
| `GET /readyz` | 200, 503 `X_BROKER_DRAINING` while draining, 503 `X_SECRET_SOURCE_UNAVAILABLE` while a configured key service does not answer |
| `POST /v1/exec` | `ExecResult`. A `v` other than 1 is an `ExecResult` with `X_HELPER_UNSUPPORTED`; so is any request carrying an `approval`, with nothing dialed, on a replica without a key service; a body that is not an `ExecRequest` is 400 |
| `POST /v1/handles/read` | The bytes, at most 128 KiB. 404 `X_BROKER_HANDLE_NOT_FOUND` for an unknown handle or another owner. Send it to the replica the result names |
| `POST /v1/classify/sql` | `{ dialect, sql, mode }`, `mode` `read` or `write` (default `write`). `{ class, statement, objects, unbounded, calls_functions, statements, removes, removes_unseen }`: the class `/v1/exec` enforces on a connection of that mode (a call to a function outside the pure list, `calls_functions`, is `unknown` on `write`, keeps its class on `read`), and whether its text takes something away (`removes`). Pure |
| `POST /v1/probe/sql` | An `ExecRequest` whose `request` is exactly `{ "dialect": "postgres" }` or `{ "dialect": "mysql" }` (any other, or none: 400, cause `request`). `{ status, code, cause, result }` |
| `POST /v1/oauth/{exchange,refresh,forget}` | `{ status, code, cause, result }`, references only. Token sets are sealed in the managed vault. `X_HELPER_UNSUPPORTED` without a key service: no token sits in process memory between calls |
| `POST /v1/exec/batch` | `ExecBatch` in, `BatchResult` out (slice 19): at most 20 steps for this executor, `after`, fills by JSON pointer into each step's `request`, `static` or `resolved` policy, `stop_on_error`, one deadline, `resume`. A batch refused before any step ran has `status` refused and no steps |
| `POST /v1/cancel` | `{ org, actor, membership? }` (`user:<uuid>`, or `agent:<uuid>` with no membership) or `{ org, grant }`: stops that actor's or grant's queued and running calls, nothing else. With `membership`, the person's calls that carry another one in `actor.membership` go on, and those that carry none stop. `{ cancelled }` |
| `POST /v1/drain` | `{ org, connection?, item_ids? }`: closes the scope's pooled connections and sessions on this replica, busy ones on release, calls still running after 5 s stopped with `X_BROKER_DRAINING`. `{ in_use, stopped }` |
| `POST /v1/evict` | `{ org, item_ids }`: drops those cached values and every handle of the org on this replica, and drains the pooled entries opened with those items. 204 once done |
| `GET /v1/key` | The entry key's certificate, signed by the offline root: `{ certificate, signature }` |
| `POST /v1/vault/seal` | `{ org, secret, version, key_id, entry, request?, link?, carry? }`: `{ version, envelope, dk_id, aad_sha256, display_sealed }`, a candidate. An entry seals once, and one entry per setup `link` (`X_BROKER_REQUEST_REPLAYED`). The entry is one value, or a sealed credential form (slice 27): fields, the form's field list and inject rules. A form field of a secret type or name left out of the sealed set, or rules no call could use, is `X_SECRET_VALUE_INVALID`; a signed gate class that could never match the secret too, with a cause. `carry: { envelope, statement?, signature? }` adds the entry's raised fields to the active version before (`X_SECRET_BINDING_MISMATCH` when the entry restates another host, rule, tag or gate, `X_SECRET_VALUE_INVALID` when it lists anything but plain fields of that form). When that version has signed gates, an approver of them signs the statement: this secret, the next version, the raised names and the entry's SHA-256, until `exp` (`X_HELPER_GATE_SIGNATURE` otherwise). `display_sealed` is null for a single value |
| `POST /v1/vault/display` | `{ org, secret, version, display_sealed }`: `{ fields: { "<name>": "abcd" \| null } }`, the last 4 characters of each sealed `token` field of 20 characters or more, only while that version is active (`X_SECRET_REVOKED` otherwise). Nothing else of a value is ever answered |
| `POST /v1/vault/test` | `{ call }`, an `ExecRequest` of kind `http` narrowed to one `GET` of a path (no query, headers or body) through exactly one managed item: `{ status, summary }`, the upstream's status and 200 characters of the redacted body. Runs through the normal executor; the item may be the active version or the candidate of the next one |
| `POST /v1/vault/activate` | `{ org, secret, version, dk_id, envelope, expected }`: `{ active: true, pointer }`, or `{ active: false }` when the pointer says the candidate lost or it was abandoned (`X_SECRET_SOURCE_UNAVAILABLE` when the swap only lost to writes that changed nothing: send it again). From the swap every replica refuses the older envelope |
| `GET /v1/vault/active?org=&secret=` | `{ pointer }`: `null`, or `{ version, dk_id, aad_sha256, state }` |
| `POST /v1/vault/abandon` | `{ org, secret, version, dk_id }`: `{ result: "active" }` when the pointer names it, else `{ result: "abandoned" }` and it never activates. Atomic against `activate` |
| `POST /v1/vault/destroy` | `{ org, secrets }` or `{ org, org_deleted: true, after? }`: `{ destroyed, processed, complete, next }`. Works at most 20 seconds per call and says how far it got; `complete: false` means send the rest (for an org: `next` as `after`, which only says where the walk goes on: the org's key is deleted only by a call that itself found every pointer of the org destroyed). Idempotent |
| `POST /v1/vault/rotate-org` | `{ org }`: `{ rewrapped, unreadable, complete }`. Works at most 20 seconds per call; `complete: false` means send it again to go on. One rotation per org at a time and per 5 minutes: `X_HELPER_BUSY` otherwise |
| `POST /v1/vault/regate` | `{ org, secret, version, envelope, statement, signature? }`: a candidate of the next version with the statement's gates. A statement carries an expiry and applies once (`X_SECRET_EXPIRED`, `X_BROKER_REQUEST_REPLAYED`) |
| `POST /v1/vault/release` | `{ org, secret, version, envelope, device_public_key, call_id }`: `{ ciphertext }`, HPKE to a listed extension key, once per call id |
| `POST /v1/vault/sweep` | `{ org }`: `{ data_keys, token_envelopes, markers }` for that org. Every org is swept by the replicas themselves, one at a time under the lease `locks/sweep`, about once a minute |
| `GET /metrics` on `METRICS_PORT` | Prometheus text: counts and durations by route, kind and code, and the vault's counters (`bma_sidecar_vault_*_total`; `unwrap_rate_limited` is the alarm) and gauges (`bma_sidecar_vault_org_keys_in_memory`, `_data_keys_in_memory`) |

The contract's port speaks TLS 1.3 and lets in only a client certificate of the authority in
`BROKER_TLS_CLIENT_CA_FILE`, for every route. The sidecar's own certificate and key are
`BROKER_TLS_CERT_FILE` and `BROKER_TLS_KEY_FILE`; the three go together. The files are read again
every minute: connections made after that get a renewed certificate, with no restart. Files that do
not fit together leave the ones before in use and are named in the log. Without them it is plain
HTTP on `127.0.0.1`, and with a `BROKER_LISTEN` beyond loopback it refuses to start.

Every `/v1` route also needs `Authorization: Bearer` with `BROKER_APP_TOKEN` or
`BROKER_APP_TOKEN_NEXT`, compared as SHA-256 digests in constant time. Transport errors are
`{ code, cause }`: 400, 401, 404, 405, 408 (`X_BROKER_REQUEST_INVALID`, cause `timeout`: the body
did not arrive within 30 s), 413 (over 40 MiB), 503 (`X_BROKER_DRAINING` while draining, or
`X_HELPER_BUSY`, retry later, when `BROKER_MAX_IN_FLIGHT` `/v1` calls, default 256, at most
65536, are already running, or when the call's body would take the bodies in flight past
`BROKER_MAX_BODY_BYTES_IN_FLIGHT`, default 512 MiB, from 40 MiB to 64 GiB). A body reserves its
`Content-Length`, or 40 MiB when it has none (chunked), before a byte is read, until the answer. `/healthz` and `/readyz` are outside that limit.

The vault routes answer HTTP 200 with `{ status, code, cause, result }`, read at most 1 MiB, and
never answer a value. Binary fields are base64url without padding, a `dk_id` is 32 hex
characters. Without `KEY_SERVICE` they answer `X_SECRET_SOURCE_UNAVAILABLE`.

Gates: the app's policy decides what is allowed, and the sidecar runs every call the app sends,
unless the call's managed secret was sealed with `signed_gates`. Then every call through that
secret that is not provably a read (an HTTP `GET`, `HEAD` or `OPTIONS` without a method-override
header, SQL the executor classes `read`; never an `mcp_http` message), whatever class was sealed
and whatever kind the request names, needs `approval`: an `ApprovalProof` (kind
`request`, P-256 signatures) with one more member, `keys`, the approvers' public keys as SPKI DER
in base64url. A key counts only if its SHA-256 is sealed in the envelope; relayed consent is not
enough; the proof's nonce is spent in the key store, so it runs once across replicas. See
`docs/trust.md`, "The managed vault". The sidecar's own checks hold either way: host binding,
the cloud profile's denied addresses, private-vault refusal.

Configuration is the environment, read once in `main.rs`: see `src/config.rs`, and
`src/key_config.rs` for the managed vault (`KEY_SERVICE`, `ENTRY_KEY_IDS`,
`ENTRY_ROOT_PUBLIC_KEY`; all optional, `docs/key-service.md`; `KEY_SERVICE=fake` exists only in a
binary built with the `fake-keys` feature, which the image is not). It refuses to
start as root, beyond loopback without a certificate, with `DATABASE_URL` or any `PG*` variable, without a 32-byte token, or as
`ROLE=relay`, with either limit out of its range, or, when the image has `op`, without a writable `BROKER_SCRATCH_DIR` (default
`/tmp`, where each `op` call's `HOME` is made) or with an `op` that does not answer as 2.x. With a
read-only root the pod mounts an `emptyDir` at that path (plan 112; `bin/sidecar-smoke` runs with
`--tmpfs /tmp`). On SIGTERM it answers 503, stops accepting, gives calls in flight 25 s, then drops
the executor, which zeroizes its value cache.

`bma-sidecar probe-egress` exits 0 only when every `BROKER_PROBE_TARGETS` address fails to connect
(an unresolved name fails the probe) and, when `BROKER_PROBE_RELAY` is set, the relay connects.

| Command | Proves |
|---|---|
| `cargo test -p bma-sidecar` | The contract, the bearer, who the certificate lets in and its renewal, private-vault and approval refusals, hardening, two replicas behind a balancer; the vault routes, a call through a managed secret, signed gates, a proof replayed on the other replica, OAuth custody, on two replicas over one fake key store |
| `docker build -f Dockerfile.sidecar . && bin/sidecar-smoke` | The image: non-root, no shell, `op` 2.x, a program that holds the public authorities and no fake key service, serves a client certificate and nobody without one, refuses plain HTTP beyond loopback, a database variable and a read-only scratch directory |
| `bin/probe-kind` | The probe fails closed behind `deploy/netpol.kind.yml` in kind (exit 75 without kind). The policy admits 8443 from role `web` and `worker` pods and 9090 (`/metrics`) from the `monitoring` namespace only; plan 112 carries both |

Not yet, by slice: the real key service (112/27: the managed vault runs on the fake in development and tests only); a task-scope or passkey proof on a signed gate; the relay role (24); egress addresses and budgets,
`BROKER_EGRESS_ADDRS` (22); watch (21); proxy provisioning (26). `bws` is not in the image until
the owner decides on its license; `BROKER_APP_TOKEN` is taken out of the configuration map and
zeroized after parsing, but stays in the process environment: removing it needs
`std::env::remove_var`, which is `unsafe` in edition 2024 (security rule 7). The process is not
dumpable, so `/proc/<pid>/environ` is readable by root only; `op` runs with one region (`my.1password.com`) for every org.

### Releasing the image

Push a tag `sidecar-vX.Y.Z` on a commit that is already on `main`. `X.Y.Z` is the version in
`Cargo.toml` (`bin/release-version` prints it); a tag that names another stops the run:

```sh
git tag -a sidecar-v0.4.0 -m 'sidecar 0.4.0' <commit on main> && git push origin sidecar-v0.4.0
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

A message with a field the sidecar does not know is refused whole. So when a contract gains a field,
the sidecar that knows it goes out before an app that sends it, and is never rolled back behind it:
an older one would refuse every call that carries the field. `actor.membership` is one of these, and
`entered_by` of `POST /v1/vault/seal`: the app sends it only to a sidecar that knows it.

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
