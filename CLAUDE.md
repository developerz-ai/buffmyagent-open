# buffmyagent-open

The open-source parts of BuffMyAgent: the credential broker core, the cloud sidecar and the desktop helper. One Rust workspace. The broker lets an agent reach an API or a database without ever holding the secret: it resolves the credential, checks that the request goes only to the host the credential is bound to, and makes the call itself.

Status: the broker core, the vault, the resolver, the executor (`bma-exec`), the cloud sidecar, the helper daemon and the managed vault (104/25: formats, key service seam, vault service, sidecar routes, signed gates) exist. The managed vault runs on the file-backed fake until plan 112 provisions the real key service.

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
| Secret scan | `bin/secrets` |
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
| `crates/bma-broker` | `BoundUrl`, `Binding`, `Scope` (104/03); `Broker::fetch`, the only HTTP client: resolve, screen by `Profile`, dial, re-check every redirect (104/04); `SecretBytes`, `Injection`, `Needles`/`Redactor`, header rules, `Limits`, taint `Flag`, `SafeFields` for logs (104/05). `tests/support/` holds the hostile TLS servers and the scripted network a broker test copies |
| `crates/*` | Libraries. `bma-types`: identifiers and the refusal code list. `bma-proto`: the helper message protocol v1. `bma-tunnel`: the helper's device socket client (Ultimate's wire). `bma-canon`: the canonical request, its RFC 8785 text and SHA-256 hash, run against `vectors/`. `bma-vault`: the private vault format (sealed items, key wraps, envelopes, attestations), native and wasm32. `bma-resolve`: secret references, the executor keyrings, the resolver and its cache, the 1Password and Bitwarden CLI sources (104/08, `docs/adapters.md`). `bma-exec`: `ExecRequest`/`ExecResult` v1 and the `Executor` both binaries run: the `http` kind (104/09), `sql` (104/10, `docs/sql-roles.md`), `mcp_http`, reference placeholders, upstream OAuth custody and stdio env (104/11) |
| `crates/bma-shim` | The stdio shim (105/08): `serve` (newline JSON-RPC, 4 MiB lines, protocol lines only on stdout), `Forwarder` (one `POST /mcp` per message through `App`, the broker bound to exactly the app's host; ids byte for byte, `tools/list` cached 60 s, one refresh on a 401), `SignIn`/`login`/`logout` (OAuth 2.1, PKCE, loopback redirect, OS keystore `shim/<origin>`, refresh under a file lock), `RunHandles` and `run_mode` (a run's handle admitted only from its process group; the daemon holds the token). `tests/support/` is a fake hub on TLS a shim test copies |
| `crates/bma-cli` | The command tree, one file per command under `cmd/`: `mcp` (105/08); `run`, `status`, `doctor`, `version`, `self-test`, `enroll`, `fingerprint`, `unenroll`, `approvers`, `gates` (105/06) |
| `crates/bma-daemon` | The helper daemon (105/06): one `EnrolmentCtx` per org (keys in the OS keystore or `keys.bin`, trust files, two executors sharing one replay record, capabilities, transfers, pause, 64 in flight, tunnel, `bmh_` token), dispatch of node requests, the local gate over `bma-approval`, messages sealed to the helper, the Unix socket (no TCP or UDP listener), hardening and shutdown |
| `crates/bma-egress` | Helper egress mode (105/18). 105/06 lands only `LocalMarks`, the reader of `local.json` that picks an enrolment's local executor |
| `bins/helper` | The `buffmyagent` binary: reads the environment (`BMA_ORIGIN`, `BMA_CONFIG_DIR`, `BMA_STATE_DIR`, `BMA_DAEMON_SOCKET`, `BMA_LOG`, `PATH`) into `bma_cli::Env` and `bma_daemon::settings`, links every capability crate, logs to stderr through `SafeFields`, runs the command. `tests/` drive the real binary against a fake cloud (`tests/support/`); a debug build alone reads `BMA_TEST_CA_PEM` and `BMA_TEST_LINK` |
| `crates/bma-approval` | Trust roots on the executor (105/05): the sealed pin store and gate set (`pins.json`, `gates.json`), match language v1, `ApprovalProof` verification (p256 and passkey evidence), `Gate::check`, the single-use ledger `consumed.redb`, gate and approver changes from the tunnel, the local commands. `docs/trust.md` says what it trusts. 108/08 adds device statements here |
| `crates/bma-pairing` | Helper enrolment (105/04), sans I/O: the pairing digest and its four words (`src/wordlist.txt`, 1024 words), the identity key and the `X-BMA-Signature` header of signed calls, the calls to send and the checks of an approved answer before anything is pinned, `enrolment.json`. Run against `vectors/pairing-v1.json` |
| `crates/bma-keysvc` | The managed vault's key service seam (104/25): `KeyService` (root wrap and unwrap, the key store bucket with generation preconditions), `fake::FakeKeyService` (a directory; development, tests, red-team), `gcp::GcpKeyService` (Cloud KMS and Cloud Storage through `bma-broker`, workload identity federation), `smoke` behind `bin/keysvc-smoke`. `docs/key-service.md` |
| `crates/bma-managed` | The managed vault's service logic (104/25), blocking, called from the blocking pool: `ManagedVault` seals an entry, activates and abandons candidates by a compare-and-swap on the pointer, opens only the active envelope (`impl bma_resolve::ManagedKeys`), destroys, rotates an org key, regates, releases to a listed extension key, sweeps, and holds the stores every replica shares (single-use nonces, the refresh lease, OAuth token sets). Feature `testing`: `World`, two replicas over one fake store |
| `bins/bma-sidecar` vault | `src/vault.rs` (`GET /v1/key`, `POST /v1/vault/{seal,activate,abandon,destroy,rotate-org,regate,release,sweep}`, `GET /v1/vault/active`), `key_config.rs` (`KEY_SERVICE`; without it the vault is off), `gate.rs` (signed gates: the helper's matcher fed from the envelope), `approvals.rs`, `custody.rs`, `lease.rs` (the executor's seams on the vault), `wiring.rs`. Feature `testing`: `testing::TwoReplicas`, two in-process sidecars over one fake key store, for the red-team suite. `docs/trust.md`, "The managed vault" |
| `bins/*` | Binaries. `bma-sidecar` (104/12): the cloud executor behind `proto/sidecar.v1.openapi.json` (pinned by its `.sha256`), its image `Dockerfile.sidecar` (published to GHCR on a `sidecar-v*` tag by `.github/workflows/release-sidecar.yml`), `bin/sidecar-smoke` and `bin/probe-kind`; see `bins/README.md` |
| `tests/workspace_policy.rs` | Rules over the whole workspace |
| `proto/` | `helper.v1.schema.json`, generated from `bma-proto` and pinned by its `.sha256`; `examples/` validate against it. Rewrite both with `BMA_PROTO_WRITE=1 cargo test -p bma-proto --test schema_roundtrip`. `exec.v1.schema.json` and `oauth.v1.schema.json` come from `bma-exec` the same way (`--test schema_roundtrip`, `--test oauth_schema`); `sidecar.v1.openapi.json` is the sidecar's contract |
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
- `bma-types::Code` holds the full list. A new code is its own small pull request.
- `vectors/canonical-request.json` and `vectors/pairing-v1.json` are never edited here. They are copied with `bin/vectors <checkout>` and pinned by their `.sha256`.

## This repository is public

- History is public from the first push and stays public. Never commit a secret, a real hostname, a customer name or a private document. Test fixtures use `example.com` and plain words.
- `bin/secrets` (gitleaks) runs before every push and in CI. A finding blocks the push. Do not bypass the hook.
- Two status checks are required on `main`: `ci`, from this repository's workflow, and `public-repo-scan`, posted by the maintainers' own scan. The scan can take a few minutes to post after a push. On a pull request from a fork it stays pending until a maintainer approves that exact commit.
- Pull requests merge by squash only. The scan reads the tip of a pull request, so nothing but the tip may reach `main`.
- Text about larger customers says Contact us. Name no company.
