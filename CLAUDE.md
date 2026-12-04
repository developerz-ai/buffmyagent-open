# buffmyagent-open

The open-source parts of BuffMyAgent: the credential broker core, the cloud sidecar and the desktop helper. One Rust workspace. The broker lets an agent reach an API or a database without ever holding the secret: it resolves the credential, checks that the request goes only to the host the credential is bound to, and makes the call itself.

Status: the broker core, the vault, the resolver, the executor (`bma-exec`), the cloud sidecar and the managed vault (104/25: formats, key service seam, vault service, sidecar routes, signed gates, the `managed_` red-team suite, review round 1 fixed) exist. The managed vault runs on the file-backed fake, in development and tests only (`fake-keys`, never in the release image), until plan 112 provisions the real key service. The helper binary runs its daemon with enrolment, local gates, egress mode, the local database bridge, stdio MCP servers, result handles, process supervision, path containment and the kill switch (plan 105 slices 04 to 11, 13, 14, 18); its sandbox and signed updates are stubs.

This file is the contract for anyone, person or agent, who changes this repository. `AGENTS.md` points here.

## Commands

| Task | Command |
|---|---|
| Set up a fresh clone | `bin/setup` |
| The gate, the same one CI runs | `bin/check` |
| Tests only | `bin/test` (arguments go to `cargo test`) |
| Inner loop | `bin/dev` (type-checks every crate and test, then runs the sidecar with a bearer drawn for the run; `--check` stops after the type-check) |
| Vectors hash | `bin/vectors --check` |
| The browser build of the vault | `bin/wasm` (needs Chrome; CI runs it as the `wasm` job) |
| The extension's core, reproducibly | `bin/build-wasm [--check-repro]` (wasm-bindgen and wasm-opt from `.mise.toml`; prints the SHA-256 the extension pins) |
| Secret scan | `bin/secrets` |
| Key service smoke test | `bin/keysvc-smoke --fake` (the file-backed fake, no network) or `bin/keysvc-smoke --project <id>` (a real key service; `docs/key-service.md`) |
| Fuzz | `bin/fuzz [--target <name>] [--minutes <n>]` (pinned nightly and cargo-fuzz; exit 75 when missing) |

`bin/check` runs `cargo fmt --check`, `cargo clippy` with warnings as errors, `cargo deny check`, `cargo test --workspace --locked` and `bin/vectors --check`. Run it before every commit. Exit code 75 means the environment cannot run the gate: run `bin/setup`.

## Disk and build cache

A Rust target directory is the biggest thing a checkout owns. The dev and test profiles keep line tables only (`[profile.dev]` in `Cargo.toml`), so a backtrace still names file and line and the directory stays a fraction of a full-debuginfo one.

- One target directory per lane: `export CARGO_TARGET_DIR=$HOME/.cache/bma-target/<lane>`, and `rm -rf` it when the lane ends. Never share one between lanes running at once.
- `sccache` is optional: `export RUSTC_WRAPPER=sccache` in your shell, never in a committed file, so a contributor without it still builds.
- Remove a worktree (`git worktree remove`) and its target directory when its PR merges.

## Structure

| Path | Holds |
|---|---|
| `Cargo.toml` | The workspace: members by glob, shared dependency versions, shared lints, the release profile |
| `crates/bma-broker` | `BoundUrl`, `Binding`, `Scope` (104/03); `Broker::fetch`, the only HTTP client: resolve, screen by `Profile`, dial, re-check every redirect (104/04); `SecretBytes`, `Injection`, `Needles`/`Redactor`, header rules, `Limits`, taint `Flag`, `SafeFields` for logs (104/05). `capability.rs`/`need.rs`: `CapabilitySet` for the sidecar, the helper and the extension, `Profile::Extension`, and `CapabilitySet::check` (`X_HELPER_UNSUPPORTED`, `meta.capability`); `transport.rs`: the `Transport` trait and `drive`, the hop loop both the native dialer and the browser's `fetch` run under; `pipe.rs`: a body's caps and redactor. Only the modules the browser needs compile for wasm32: resolve, dial, proxy, pool, tokio and TLS do not (104/23). `tests/support/` holds the hostile TLS servers and the scripted network a broker test copies, and `unbound_hosts.json`, the attacker URL forms every executor (and the browser core) must refuse |
| `crates/*` | Libraries. `bma-types`: identifiers and the refusal code list. `bma-proto`: the helper message protocol v1. `bma-tunnel`: the helper's device socket client (Ultimate's wire). `bma-canon`: the canonical request, its RFC 8785 text and SHA-256 hash, run against `vectors/`. `bma-vault`: the private vault format (sealed items, key wraps, envelopes, attestations), native and wasm32. `bma-resolve`: secret references, the executor keyrings, the resolver and its cache, the 1Password and Bitwarden CLI sources (104/08, `docs/adapters.md`). `bma-exec`: `ExecRequest`/`ExecResult` v1 and the `Executor` both binaries run: the `http` kind (104/09), `sql` (104/10, `docs/sql-roles.md`), `mcp_http`, reference placeholders, upstream OAuth custody and stdio env (104/11) |
| `crates/bma-core-wasm` | The Chrome extension's core (104/23): `Core` (`run(ExecRequest JSON) -> Promise<ExecResult JSON>`), built from the shared crates for wasm32; `fetch_transport.rs` (`fetch` as the `Transport`, redirects refused), `keys.rs` (the device key through the `Decapsulator` seam), `host.rs` (time, ECDH and the consumed-nonce store, passed in). Empty natively; tested with `wasm-pack test --headless --chrome crates/bma-core-wasm`, built by `bin/build-wasm` |
| `crates/bma-shim` | The stdio shim (105/08): `serve` (newline JSON-RPC, 4 MiB lines, protocol lines only on stdout), `Forwarder` (one `POST /mcp` per message through `App`, the broker bound to exactly the app's host; ids byte for byte, `tools/list` cached 60 s, one refresh on a 401), `SignIn`/`login`/`logout` (OAuth 2.1, PKCE, loopback redirect, OS keystore `shim/<origin>`, refresh under a file lock), `RunHandles` and `run_mode` (a run's handle admitted only from its process group; the daemon holds the token). `tests/support/` is a fake hub on TLS a shim test copies |
| `crates/bma-cli` | The command tree, one file per command under `cmd/`: `mcp` (105/08); `run`, `status`, `doctor`, `version`, `self-test`, `enroll`, `fingerprint`, `unenroll`, `approvers`, `gates` (105/06); `stdio` (105/09) |
| `crates/bma-daemon` | The helper daemon (105/06): one `EnrolmentCtx` per org (keys in the OS keystore or `keys.bin`, trust files, two executors sharing one replay record and value cache, capabilities, transfers, pause, 64 in flight, tunnel, `bmh_` token), dispatch of node requests, the local gate over `bma-approval`, messages sealed to the helper, the Unix socket (no TCP or UDP listener), hardening and shutdown. `Host::stop` on `Exit` or a full kill cancels in-flight work, waits for each dropped SQL statement's cancel to be confirmed (else it is a survivor) and empties the executors' value cache |
| `crates/bma-egress` | Helper egress mode (105/18): `local.json` (`LocalMarks`, each connection on the person's own network with the exact hosts it may reach), `grants.json` (the team switch per connection, off by default; a teammate's call is refused `X_SECRET_NOT_GRANTED` with `meta.reason`), `activity.json`, the owner recorded in `enrolment.json` (else the first active pairing pin); `hook::admit_request` before the executor, `hook::local_dial` to pick it, `activity::record` after. Registers no message type |
| `crates/bma-capability` | The capability seam (105/06): `Capability`, `Registration` found at link time (`register!`), `Scope` (one enrolment per instance), `Host` (executor, stop fan-out, pause), `Cancel`, `Shutdown` |
| `crates/bma-dbbridge` | Local database access (105/07): which targets a helper may reach and their TLS, Unix sockets opened after path, owner and inode checks, `db discover` (printed, never sent), `db role` statements, the `db.probe` capability. The SQL engine is `bma-exec`'s |
| `crates/bma-mcphost` | Stdio MCP servers on the helper (105/09): pins per runner (`npx`, `uvx`, `docker`, `binary`) and the integrity ledger, an environment from nothing with secrets through `stdio_env`, newline JSON-RPC (server requests refused through a bounded queue), one pooled server per connection and pin (16 per enrolment, idle stop, backoff, breaker; a project or run kill stops only the servers that served it; a container not confirmed gone is a survivor), the gate before a call is written with the sealed tags of its secrets and the server bound into the canonical request (`digest`), the approval spent once the server is up; `mcp.resolve`, `mcp.list`, `mcp.call`, `mcp.stop`. Machine facts from the binary (`configure`); what may run is the enrolment's `stdio.json` (`local`: runners off by default, `binary` directories (each directory down to the file checked by `probe::trusted`), docker registries besides Docker Hub, pins approved at the machine with every variable (`var`) and the digest of the full lock (`lock`: an npm entry with no integrity or not an https tarball from the package's own registry, a uv entry without hashes or from another index, refused), `require_local_pins`), sealed under the enrolment's MAC key (`bma_approval::file_keys`: unsealed or changed reads as everything off), read on every message, written only by `buffmyagent stdio` under a lock. No build backend, npm script or git runs during a resolve; runner commands end on a cancel and are counted, by project and run, by a kill of their scope |
| `crates/bma-handles` | The result handle store (105/10): results too large to answer inline, AES-256-GCM per chunk under a key held in memory, 24 h and 1 GiB per enrolment; `handle.stat`, `handle.read`, `handle.search`, `handle.drop`. A handle of another project or org answers as unknown |
| `crates/bma-proc` | Process supervision (105/11): `Spawner` (own session and group, stop ladder, output lines redacted on the raw pipes and flushed at each newline, a 256 MiB cap), `probe` (the only way to a `Program`), `ChildEnv`, `Workspaces`/`WorkDir`, `RunTree`, `Slots`, `Records`, and the trampoline the helper binary runs under a hidden command |
| `crates/bma-paths` | Path containment (105/13): `ContainedRoot`, the only writer under `.claude` (skills and agents only), every component opened from its parent's descriptor without following links, `scan()` for hidden text |
| `crates/bma-control` | The kill switch, local logs, doctor and report (105/14): `kill` pauses then runs `Host::stop`, bounded at 5 s and answered with counts per capability, survivors included; the `tracing` layer writing one file set per enrolment (mode 0600) through the field rules; `logs`, `doctor` checks, `report` (a local archive, never uploaded) |
| `crates/bma-redteam` | Red-team cases against the real helper binary, built a second time from `bins/helper/src/main.rs` (`tests/bin_deps.rs` keeps its dependencies equal): 105/18's open proxy, cross user, cloud-marked local and fallback leak. 104/17 adds the broker's cases here |
| `crates/bma-sandbox`, `crates/bma-update` | Stubs answering `X_HELPER_UNSUPPORTED` until 105/12 (per-OS sandboxes) and 105/16 (the signed update client, `update.check`) fill them |
| `bins/helper` | The `buffmyagent` binary: reads the environment (`BMA_ORIGIN`, `BMA_CONFIG_DIR`, `BMA_STATE_DIR`, `BMA_DAEMON_SOCKET`, `BMA_LOG`, `PATH`, `LANG`) into `bma_cli::Env`, `bma_daemon::settings` and `bma_mcphost::configure`, links every capability crate, routes the run trampoline before anything else, logs to stderr through `SafeFields` (the daemon also to its local log files), runs the command: `run`, `status`, `stop-all`, `resume`, `doctor`, `logs`, `report`, `version`, `self-test`, `enroll`, `fingerprint`, `unenroll`, `approvers`, `gates`, `local`, `egress`, `db`, `workspace`, `mcp`, `stdio` (runners on or off, `binary` directories, registries and pins approved at the machine, in the enrolment's `stdio.json`). A command that widens what the helper does (`stdio`, `gates set`, `gates strict off`, `approvers repair`, `local add`, `egress grants on`) shows what it writes and asks on the controlling terminal (`cmd/confirm.rs`): refused with no terminal, inside a helper run (`BMA_RUN_HANDLE`) and when the daemon says the asker is in a run's session (`am-i-in-a-run`), typed-ahead input flushed, no bypass flag; `resume` asks too, and the daemon refuses it from inside a run. What this does not stop (a same-user process with the key, a pseudo-terminal) is in the `confirm.rs` header. `tests/` drive the real binary against a fake cloud (`tests/support/`); a debug build alone reads `BMA_TEST_CA_PEM` and `BMA_TEST_LINK` |
| `crates/bma-approval` | Trust roots on the executor (105/05): the sealed pin store and gate set (`pins.json`, `gates.json`), match language v1, `ApprovalProof` verification (p256 and passkey evidence), `Gate::check`, the single-use ledger `consumed.redb`, gate and approver changes from the tunnel, the local commands. `docs/trust.md` says what it trusts. 108/08 adds device statements here |
| `crates/bma-pairing` | Helper enrolment (105/04), sans I/O: the pairing digest and its four words (`src/wordlist.txt`, 1024 words), the identity key and the `X-BMA-Signature` header of signed calls, the calls to send and the checks of an approved answer before anything is pinned, `enrolment.json`. Run against `vectors/pairing-v1.json` |
| `crates/bma-keysvc` | The managed vault's key service seam (104/25): `KeyService` (root wrap and unwrap, the key store bucket with generation preconditions), `fake::FakeKeyService` (a directory; development, tests, red-team), `gcp::GcpKeyService` (Cloud KMS and Cloud Storage through `bma-broker`, workload identity federation), `smoke` behind `bin/keysvc-smoke`. `docs/key-service.md` |
| `crates/bma-managed` | The managed vault's service logic (104/25), blocking, called from the blocking pool: `ManagedVault` seals an entry (refusing a signed gate class that could never match the secret, `gate_classes.rs`), activates and abandons candidates by a compare-and-swap on the pointer, opens only the active envelope (`impl bma_resolve::ManagedKeys`), destroys (an org a page at a time), rotates an org key, regates, releases to a listed extension key, and holds the stores every replica shares (single-use nonces, leases, OAuth token sets). `sweep.rs` and `sweep_keys.rs`: the sweep, one replica per turn (`sweep_in_turn`, lease `locks/sweep`), `active/` listed once per run, a candidate fenced before it is deleted, markers deleted by the expiry they store. `Limits` is validated by `ManagedVault::new`; its default reads the pointer on every call. Feature `testing`: `World`, two replicas over one fake store, and `Interposed`, a key service that plays a race in a fixed order |
| `bins/bma-sidecar` vault | `src/vault.rs` (`GET /v1/key`, `POST /v1/vault/{seal,activate,abandon,destroy,rotate-org,regate,release,sweep}`, `GET /v1/vault/active`), `vault/destroy.rs` (a destroy answers what it did inside 20 s), `vault/sweep.rs` (the minute tick; the route takes one org), `vault/wire.rs` (bodies as strict as `proto/sidecar.v1.openapi.json`), `key_config.rs` (`KEY_SERVICE`; without it the vault is off), `gate.rs` and `gate_rules.rs` (signed gates: the helper's matcher fed from the envelope, and what each sealed class gates, wider than the helper's where `docs/trust.md` says so), `approvals.rs`, `custody.rs`, `lease.rs` (the executor's seams on the vault), `wiring.rs`. Features: `fake-keys` (`KEY_SERVICE=fake`; off in the release image, which refuses it), `testing` (`testing::TwoReplicas`, two in-process sidecars over one fake key store, for the red-team suite). `docs/trust.md`, "The managed vault" |
| `crates/bma-redteam` | Test support and cases only. Slice 17's suite against the executor (`pool_never_crosses`, the `proxy_` family over `tests/proxy_support/`), and the managed vault's (104/25): 18 `tests/managed_*.rs` files, a compromised app against two sidecar replicas, each case in a module named after its file so `cargo test -p bma-redteam managed_` runs the family. `tests/gate_probe/` puts the helper's gate and the sidecar's side by side |
| `bins/*` | Binaries. `bma-sidecar` (104/12): the cloud executor behind `proto/sidecar.v1.openapi.json` (pinned by its `.sha256`), its image `Dockerfile.sidecar` (published to GHCR on a `sidecar-v*` tag by `.github/workflows/release-sidecar.yml`), `bin/sidecar-smoke` and `bin/probe-kind`; see `bins/README.md` |
| `tests/workspace_policy.rs` | Rules over the whole workspace |
| `tests/wasm_imports.rs` | The built browser core imports nothing outside its allow list (needs `bin/build-wasm`; CI sets `BMA_WASM_REQUIRED`) |
| `proto/` | `helper.v1.schema.json`, generated from `bma-proto` and pinned by its `.sha256`; `examples/` validate against it. Rewrite both with `BMA_PROTO_WRITE=1 cargo test -p bma-proto --test schema_roundtrip`. `exec.v1.schema.json` and `oauth.v1.schema.json` come from `bma-exec` the same way (`--test schema_roundtrip`, `--test oauth_schema`); `sidecar.v1.openapi.json` is the sidecar's contract. `capabilities.v1.json` is the capability table of `bma-broker` (`BMA_PROTO_WRITE=1 cargo test -p bma-broker --test capability_table`), copied by hash into the app's setup |
| `tests/conformance/app/` | A minimal Ultimate app (one `deviceSocket`, `@ultimat3/realtime` pinned exact) that `bma-tunnel`'s conformance test runs on Bun |
| `fuzz/` | cargo-fuzz targets on their own pinned nightly, outside the workspace; run with `bin/fuzz` |
| `vectors/` | The canonical request and pairing vectors, copied by hash, and the vault vectors, pinned by hash |
| `deny.toml` | Licenses, advisories, banned crates, sources |
| `bin/` | The commands above |
| `.githooks/pre-push` | The secret scan, before anything is published |

A new crate goes under `crates/` or `bins/`. It inherits `edition`, `license`, `rust-version` and `[lints]` from the workspace and takes dependencies with `name = { workspace = true }`. It does not edit the root `Cargo.toml`.

## Security rules

These hold in every crate. A change that breaks one is refused in review, whatever else it does.

1. No secret in any `Debug`, `Display`, log field or error. A type that holds a secret prints a placeholder. A refused input is not echoed back.
2. Parse a URL once and use the parsed value. Never check one string and connect with another.
3. No HTTP client other than `bma-broker`'s. `reqwest` is banned.
4. No `std::env` reads outside `bins/`. A library takes its configuration as arguments.
5. Every refusal maps to a `Code` in `bma-types`. No free-text refusal.
6. One TLS stack: rustls with the bundled webpki roots. `openssl`, `native-tls` and the system certificate store are banned.
7. `unsafe` is forbidden. A crate that needs it for memory locking opts out by name in its own manifest, with a comment that says why.

## Conventions

- Rust edition 2024. The toolchain is pinned in `rust-toolchain.toml` and bumped on purpose, in its own pull request.
- No file under `crates/` is longer than 300 lines. Split by topic before it gets there.
- `unwrap`, `expect`, `panic!`, `println!` and `dbg!` are denied outside tests. Return an error.
- Errors are `thiserror` enums. Async is tokio, with named features only. The HTTP server is axum.
- A test comes first and fails first. A rule is proven on a planted case before it is run on the real tree.
- Actions in workflows are pinned by full commit id.
- No field of a tunnel frame may reach a spawned program's path, its first argument or its working directory (105/11). Programs come from a local probe, arguments are arrays, working directories are made by the daemon. Review refuses a change that breaks this.
- `bma-types::Code` holds the full list. A new code is its own small pull request.
- `vectors/canonical-request.json` and `vectors/pairing-v1.json` are never edited here. They are copied with `bin/vectors <checkout>` and pinned by their `.sha256`.

## This repository is public

- History is public from the first push and stays public. Never commit a secret, a real hostname, a customer name or a private document. Test fixtures use `example.com` and plain words.
- `bin/secrets` (gitleaks) runs before every push and in CI. A finding blocks the push. Do not bypass the hook.
- Two status checks are required on `main`: `ci`, from this repository's workflow, and `public-repo-scan`, posted by the maintainers' own scan. The scan can take a few minutes to post after a push. On a pull request from a fork it stays pending until a maintainer approves that exact commit.
- Pull requests merge by squash only. The scan reads the tip of a pull request, so nothing but the tip may reach `main`.
- Text about larger customers says Contact us. Name no company.
