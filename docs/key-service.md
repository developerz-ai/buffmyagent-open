# Key service: the managed vault's root key and key store

The managed vault keeps no key in the app's database. A root key in a hardware-protected cloud key service wraps org keys and entry keys; a bucket outside the cluster holds every wrapped key and the active pointers. `crates/bma-keysvc` is the seam between the sidecar and both: the `KeyService` trait, a file-backed fake, and the Google Cloud adapter (plan 104 slice 25, "Choice of key service").

## Objects

| Object | Content | Written by |
|---|---|---|
| Root key | Cloud KMS key, HSM protection level, yearly rotation, old versions kept | Provisioned outside this repository (plan 112 slice 27) |
| `orgkeys/<org>` | An org key wrapped by the root, additional data `{ org }` | First secret of an org |
| `dk/<org>/<secret>/<version>/<dk id>` | The Unix second the candidate was sealed (8 bytes, big-endian), then a data key wrapped by the org key. A re-wrap (an org key rotation, an activation) copies the seal time: a candidate's 8 minutes to activate and 10 minutes to the sweep count from it, never from the object's date in the bucket | At seal, as a candidate |
| `active/<org>/<secret>` | The active pointer `{ version, dk_id, aad_sha256, state }` | `activate` and `destroy`, compare-and-swap on the generation |
| `consumed/<org>/<nonce>` | A spent entry nonce | Seal, create-only |
| `requests/<org>/<link id>` | The setup link an entry was sealed for, and that entry's nonce: one entry per link (plan 104 slice 27). The same entry may be sent again until its own nonce is spent | Seal, create-only |
| `entry/<key id>` | An entry key's private half, wrapped by the root | Provisioned |

Names are segments of `[A-Za-z0-9._-]` joined by `/`, at most 512 bytes, ids only. Every object that belongs to an org carries the org as its second segment, so the cloud's own audit log shows access per org for those. Three kinds of name carry no org, because they belong to none: `entry/<key id>` and `entrycert/<key id>` (the entry keys every org seals to) and `locks/sweep` (the sweep's turn). And one request reads across orgs: the timer sweep lists the bare prefixes `active/`, `dk/`, `oauth/`, `consumed/`, `requests/`, `approvals/`, `released/`, `gatechanges/`, `abandoned/` and `locks/` (spec step 8), so its listing calls are not attributable to one org in that log.

Objects are stored as raw bytes (`application/octet-stream`), not base64: the broker's redactor only replaces the bearer it injected, so a binary body passes through unchanged. A read is two requests: the object's metadata (conditional with `ifGenerationNotMatch`, so an unchanged pointer is one 304), then its media pinned with `ifGenerationMatch` to the generation the metadata named, so bytes and generation always belong together.

## The adapter

| Call | API |
|---|---|
| `wrap`, `unwrap` | KMS `cryptoKeys/<key>:encrypt` and `:decrypt` with `additionalAuthenticatedData`. The wrapped bytes keep the version the encrypt answer names: the number after its last `/cryptoKeyVersions/`, under a key name ending in `keyRings/<ring>/cryptoKeys/<key>` (the project may come back as its number). Each request sends the CRC32C of what it carries (`plaintextCrc32c` or `ciphertextCrc32c`, `additionalAuthenticatedDataCrc32c`); an encrypt answer must say `verifiedPlaintextCrc32c` and `verifiedAdditionalAuthenticatedDataCrc32c` and carry the `ciphertextCrc32c` of its ciphertext, a decrypt answer the `plaintextCrc32c` of its plaintext. A checksum that does not hold is `Unavailable` (retry): bytes damaged on the way are never stored |
| `current_root` | The version the last encrypt answer named, reused for 60 seconds; past that, the encrypt of a fixed probe. Every org key load asks (the lazy re-wrap under a newer root), so it must not be a KMS call each time. A new primary version is seen a minute late at most. The broker identity needs no other right on the key |
| `ready` | The encrypt of a fixed probe, every time, then a read of `locks/sweep` from the bucket (missing counts as ready): a replica whose bucket is gone or denied is not ready. The sidecar asks at most once per 5 seconds, one probe at a time |
| `get`, `get_if_changed` | Storage metadata, then media |
| `put` | Media upload: `ifGenerationMatch=0` for create-only, `=<g>` for compare-and-swap. 412 is `Conflict` |
| `delete` | Object delete, `DeleteIf::Any`, or `DeleteIf::Matches(g)` as `ifGenerationMatch=<g>`: 412 is `Conflict` and nothing is deleted. 404 is success either way |
| `list_page` | Object list by `prefix`, `maxResults` (1 to 1000), `pageToken`: one page. A name that is not a valid object name (a console "folder" placeholder, a space) is skipped and counted, never an error |
| `list` | `list_page` to the end, for small prefixes: more than 10,000 objects answer `Unavailable`. The sweep and every walk over an org read page by page instead |

Every request goes through `bma-broker`, bound to `sts.googleapis.com`, `iamcredentials.googleapis.com`, `cloudkms.googleapis.com` and `storage.googleapis.com` on port 443 and nothing else; the broker injects the bearer. `BrokerHttp` also admits only the paths of its own config: `/v1/token`, the impersonated account's `generateAccessToken`, the root key's `:encrypt` and `:decrypt`, and the bucket's listing, uploads and objects. Any other path, another bucket or key the identity could reach, is refused before a dial. The bucket name must follow Cloud Storage's rule (3 to 63 characters, or up to 222 dotted, lowercase letters, digits, `-`, `_`, `.`, a letter or digit at each end, no empty dotted part), so `.` and `..` never reach a path.

Request and answer bodies hold an org key in base64, an unwrapped org key or the projected token: they are wiped on drop, `Debug` prints their length only, and a 401 retry builds the request again instead of keeping a copy. The trait blocks: the sidecar calls it from `spawn_blocking`, never from an async worker thread.

Errors carry no bytes and no names. `Unavailable` (timeouts, 408, 429, 5xx, transport) and `Denied` (401 after one token refresh, 403) report `X_SECRET_SOURCE_UNAVAILABLE`; `Invalid` (400, 404, a wrong additional data) and `Conflict` report `X_SECRET_DECRYPT_FAILED`. A refused identity is never reported as a decrypt failure: callers read that code as "this key is gone or does not open" (`activate` branches on it), and an IAM policy that broke must look like the outage it is.

## Identity

Workload identity federation, no stored key. The adapter reads the projected service account token from its file on every exchange, trades it at `sts.googleapis.com/v1/token` for a federated token, and, when `impersonate` names a service account, trades that at IAM credentials `generateAccessToken`. The access token is cached until two minutes before it expires and never logged; a 401 drops it and the request is retried once with a new one.

IAM the adapter needs, on the key store's project:

| Right | For |
|---|---|
| `cloudkms.cryptoKeyVersions.useToEncrypt`, `useToDecrypt` on the root key (`roles/cloudkms.cryptoKeyEncrypterDecrypter`) | `wrap`, `unwrap`, `current_root`, `ready` |
| `storage.objects.get`, `storage.objects.create` on the bucket | Reads and create-only writes |
| `storage.objects.delete` | Compare-and-swap (an overwrite needs it in Cloud Storage) and `delete` |
| `storage.objects.list` | `list` |
| `iam.serviceAccounts.getAccessToken` on the impersonated account, granted to the pool's principal | Only with `impersonate` |

### What the broker identity needs, by prefix

Every broker replica runs the whole vault: the use path, the vault routes, OAuth custody and the minute sweep (`vault/sweep.rs`, inside every replica). So the broker identity needs all of the rights below. An identity given only encrypt, decrypt, get and create would fail every activation after its pointer swap, every rotation, every destroy and every sweep with `X_SECRET_SOURCE_UNAVAILABLE`.

| Prefix | get | create | overwrite (create and delete) | delete | list | By |
|---|---|---|---|---|---|---|
| `orgkeys/` | yes | yes | yes | yes | no | First seal of an org; `rotate-org` and the lazy root re-wrap overwrite it; org deletion deletes it |
| `dk/` | yes | yes | yes | yes | yes | Seal creates; a rotation, an activation and a seal that follows a rotation overwrite (re-wrap); `activate` step d, `abandon`, `destroy`, a lost token store and the sweep delete; `abandon`, `activate`, `rotate-org`, `destroy` and the sweep list |
| `active/` | yes | yes | yes | no | yes | `activate`, `abandon`, `destroy` and the sweep's fence swap it (an overwrite). Never deleted. Listed by org deletion and by the sweep |
| `consumed/` | yes | yes | no | yes | yes | Seal creates and reads; the sweep lists and deletes |
| `requests/` | yes | yes | no | yes | yes | Seal creates and reads; the sweep lists and deletes, by the rule of `consumed/` |
| `approvals/`, `released/`, `gatechanges/` | yes | yes | no | yes | yes | A gated call, `release`, `regate` create; the sweep and org deletion list and delete |
| `abandoned/` | yes | yes | no | yes | yes | `abandon` and the sweep create; `activate` reads; `abandon`, the sweep and org deletion delete |
| `locks/` | yes | yes | yes | yes | yes | A lease is created, taken over when expired (an overwrite), released (a delete); the sweep and org deletion list and delete |
| `oauth/` | yes | yes | no | yes | yes | A token store creates and deletes; the sweep and org deletion list and delete |
| `entry/`, `entrycert/` | yes | no | no | no | no | Read only. Written by the provisioning ceremony |

On the root key: `useToEncrypt` and `useToDecrypt`, nothing else.

Plan 112 slice 27 planned two identities, the broker and the keeper (get, list, delete, no right on the root key). As the code stands the split saves the broker nothing on the prefixes above: it can only add a keeper that also sweeps one org (`POST /v1/vault/sweep` is still served by a broker replica, under the broker identity). Narrowing the broker (no `delete` outside overwrites, no list) needs the sweep, org deletion and the delete steps of `activate`, `abandon` and `destroy` moved to a process with the keeper identity first. That is an open item for 112, and until it is done the broker identity is provisioned with the table above. The adapter answers `Denied` for any call its identity has no right to.

## Configuration

`GcpConfig` is plain values; the crate reads no environment. The sidecar reads its key service from `KEY_SERVICE` (`bins/bma-sidecar/src/key_config.rs`):

| Variable | Meaning |
|---|---|
| `KEY_SERVICE` | `gcp` or `fake`. Unset: no managed vault. The sidecar then serves secretless calls only: a managed item is refused, the vault routes answer `X_SECRET_SOURCE_UNAVAILABLE`, the OAuth routes and any approval `X_HELPER_UNSUPPORTED` |
| `ENTRY_KEY_IDS` | Required with `KEY_SERVICE`: the ids of the entry keys this sidecar opens, comma-separated, 1 to 8 (the current key and the overlap of a rotation) |
| `ENTRY_ROOT_PUBLIC_KEY` | Required with `KEY_SERVICE`: the offline root's Ed25519 public key, 64 hex characters. A certificate another root signed is not served and its key is not used |
| `KEY_SERVICE_FAKE_DIR` | `fake`: an absolute directory |
| `BROKER_ENV` | `development` or `test` allows `KEY_SERVICE=fake`. Unset or anything else is production, where `fake` refuses to start: its root key is on the same disk |

The fake is behind a cargo feature at both ends: the module `bma_keysvc::fake` exists only with `bma-keysvc`'s feature `fake`, and the sidecar turns that on only with its own feature `fake-keys` (`cargo run -p bma-sidecar --features fake-keys`; the tests, the red-team suite and `bin/keysvc-smoke` enable it). The release image is built with no features (`Dockerfile.sidecar`, held by `tests/workspace_policy.rs`), so it has no fake: `KEY_SERVICE=fake` refuses to start there whatever `BROKER_ENV` says. A build that has it logs a warning on every start with the fake.

None of them is required to start: a deployment that sets none keeps running as before. With `KEY_SERVICE` set, a missing or malformed setting refuses the start and names the variable. `/readyz` then answers 503 `X_SECRET_SOURCE_UNAVAILABLE` while the key service does not answer (one answer is reused for 5 seconds).

`KEY_SERVICE=gcp` (and `bin/keysvc-smoke`) take the adapter's settings from:

| Variable | `GcpConfig` field | Example |
|---|---|---|
| `BROKER_KEYS_PROJECT` | `project` | `keys-staging` |
| `BROKER_KEYS_LOCATION` | `location` | `europe-west1` |
| `BROKER_KEYS_KEY_RING` | `key_ring` | `vault` |
| `BROKER_KEYS_KEY` | `key` | `root` |
| `BROKER_KEYS_BUCKET` | `bucket` | the key store bucket |
| `BROKER_KEYS_AUDIENCE` | `audience` | `//iam.googleapis.com/projects/<number>/locations/global/workloadIdentityPools/<pool>/providers/<provider>` |
| `BROKER_KEYS_TOKEN_FILE` | `token_file` | the projected token, audience the key service only, 600 s |
| `BROKER_KEYS_IMPERSONATE` (optional) | `impersonate` | a service account email |
| `BROKER_KEYS_OBJECT_PREFIX` (optional) | `object_prefix` | empty, or `<env>/` |

## What the sidecar adds to the bucket

| Object | Content | Written by |
|---|---|---|
| `entrycert/<key id>` | The signed certificate of an entry key | Provisioned |
| `approvals/<org>/<nonce>` | A spent approval nonce: the store every replica shares | The executor, create-only, before a gated call is sent |
| `released/<org>/<call id>` | A released call id | `release`, create-only |
| `gatechanges/<org>/<nonce>` | A gate change statement that was applied, kept until the statement's expiry | `regate`, create-only, after its candidate is written |
| `abandoned/<org>/<secret>/<version>/<dk id>` | A candidate that will never activate | `abandon`, and the sweep before it deletes a candidate the pointer could still name; create-only |
| `locks/<org>/oauth-<slot id>` | The refresh lease of one OAuth token set, 90 seconds. `<slot id>` is the set's generation 0 id, so two connections with one reference name hold two leases | A refresh |
| `locks/<org>/rotate` | The lease of an org key rotation: held while one runs, and kept 5 minutes after it finished or failed, so an org's key is rotated at most that often. Released at once when a rotation stopped at its deadline, so the call that goes on need not wait | `rotate-org` |
| `locks/sweep` | The lease of the replica whose turn it is to sweep, 60 seconds, kept to its expiry | The minute tick |
| `oauth/<org>/<secret>/<version>/<dk id>` | The envelope of one sealed token set | `oauth.exchange`, `oauth.refresh` |

An OAuth token set is the managed secret whose id is the first 128 bits of SHA-256 over `bma-managed/v1/oauth-slot`, the org, the connection, the reference name and a generation, one per line, with the UUID version set to 8. The app's own secret ids must be of another UUID version: `seal`, `activate`, `abandon`, `destroy`, `regate` and `release` refuse a version 8 id with `X_SECRET_REFERENCE_INVALID`, so the app, which can compute a slot's id, cannot write over a token set. Forgetting a set destroys that secret for good; authorizing the same connection again uses the next generation.

The sidecar reads `active/<org>/<secret>` conditionally on every call with a managed secret, so that a retired version stops opening on every replica at once: one metadata request per call, a 304 while the pointer has not moved. Every replica ticks once a minute, and the one that takes the lease `locks/sweep` sweeps the bucket; the lease is kept to its expiry, so the bucket is swept about once a minute however many replicas run. `POST /v1/vault/sweep { org }` is the same sweep of one org for the keeper job; `org` is required, so the app cannot start sweeps of every org. A sweep lists `active/` once, reads each other prefix page by page (at most 10 pages of 1000 per prefix per run, the next run goes on from there), and reads a pointer only when its listed generation is not the one the replica remembers: in a store where nothing moved, a run is listings only. Before it deletes a candidate the pointer could still come to name, it fences it as `abandon` does (a tombstone, then a compare-and-swap on the pointer), so no order of a slow activation and a sweep leaves a pointer naming a deleted key. A single-use marker is deleted by the expiry it stores, 5 minutes after it, never by its date in the store. The refresh lease is released only at the generation its holder read, and a lease whose holder crashed is swept 5 minutes after its expiry.

## The fake

`FakeKeyService` keeps root keys (`root/<n>`, mode 0600), objects and a generation counter in a directory, every write a temporary file renamed into place under one lock file. Any number of instances, in one process or several, agree, so it stands in for two sidecar replicas. Its test hooks count calls per method and name prefix (unwraps per org by their additional data) and inject failures (`fail_next`, `fail_after` for a crash between two writes). Never for production: its root key is on the same disk.

## Smoke test

```text
bin/keysvc-smoke --fake                 # the fake, in a temporary directory
bin/keysvc-smoke --project <staging>    # the real service, settings from the variables above
```

Under a fresh `smoke/<random>/` prefix it checks: ready; the current root version; wrap and unwrap with additional data; a wrong additional data refused; create-only twice (the second refused); compare-and-swap with a stale generation (refused) and the current one; conditional reads answering unchanged, changed and missing; a listing of exactly what it wrote, in pages of one; a delete with a stale generation (refused), with the current one, and again. It deletes what it wrote in every case. Exit 0 passed, 1 a check failed, 2 usage or a setting the adapter refuses, 75 when cargo, the real adapter's settings, or this machine's DNS resolver or trust store is missing.

## Owner-blocked

### The bucket must forget what is deleted (a requirement for plan 112)

Deleting an object is how the vault destroys a key: a retired data key, a destroyed secret's keys, an org's key at org deletion. "Gone from the bucket means unreadable" holds only if the bucket keeps nothing of a deleted object. So the key store bucket MUST be created with both of these, and neither is the default to rely on:

- Object versioning off. With it on, every deleted or overwritten object stays as a noncurrent version.
- Soft delete off (`softDeletePolicy.retentionDurationSeconds` = 0). Cloud Storage turns soft delete on for new buckets by default, with 7 days of retention: a deleted data key or org key could then be restored for a week by anyone who may restore objects in the bucket.

Also no bucket lock or retention policy, which would refuse the deletes. The adapter does not read the bucket's configuration (its identity has no `storage.buckets.get`, and should not), so this is a provisioning check, not a runtime one: the 112/27 run of `bin/keysvc-smoke --project <staging>` is to be followed by reading the bucket once with an operator identity and confirming `versioning.enabled` is false or absent and `softDeletePolicy.retentionDurationSeconds` is `0` (`gcloud storage buckets describe gs://<bucket> --format='value(versioning.enabled,soft_delete_policy.retentionDurationSeconds)'`). The same check belongs in the infrastructure repository's policy for that bucket, so a later change cannot turn either on unseen.

The live run needs the staging project, the HSM key ring and key, the bucket (configured as above), the workload identity pool trusting the k3s service account issuer, and the projected token in the broker pod. Plan 112 slice 27 provisions them; until then `bin/keysvc-smoke --project <staging>` exits 75. Also to confirm on that run, because the adapter was built against the documented behaviour only:

- a metadata read with a failing `ifGenerationNotMatch` answers 304, and a missing object answers 404 to it;
- a delete with a failing `ifGenerationMatch` answers 412;
- the encrypt answer's `name` ends in `keyRings/<ring>/cryptoKeys/<key>/cryptoKeyVersions/<n>`, whatever it says for the project (id or number);
- the encrypt answer carries `ciphertextCrc32c` and `verifiedPlaintextCrc32c` and `verifiedAdditionalAuthenticatedDataCrc32c` set to `true`, and the decrypt answer `plaintextCrc32c`, with int64 values as JSON strings (numbers are read too);
- a listing honours `maxResults` and its `nextPageToken` resumes after the last name.
