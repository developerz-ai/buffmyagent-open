# buffmyagent-open

The open-source parts of BuffMyAgent: the credential broker core, the cloud sidecar and the desktop helper. One Rust workspace. The broker lets an agent reach an API or a database without ever holding the secret: it resolves the credential, checks that the request goes only to the host the credential is bound to, and makes the call itself.

Status: the broker core, the vault, the resolver, the executor (`bma-exec`), the cloud sidecar and the managed vault (104/25: formats, key service seam, vault service, sidecar routes, signed gates, the `managed_` red-team suite, review rounds 1 to 4 fixed) exist, with sealed credential forms on top (104/27: multi-field secrets, inject rules, the display text, the test call, the `form_` red-team suite). The managed vault runs on the file-backed fake, in development and tests only (`fake-keys`, never in the release image), until plan 112 provisions the real key service. The helper binary runs its daemon with enrolment, local gates, egress mode, the local database bridge, stdio MCP servers, result handles, process supervision, path containment and the kill switch (plan 105 slices 04 to 11, 13, 14, 18); its sandbox holds local servers on Linux and no agent run yet. It installs and updates itself (105/15, 16) once there is a release key.

This file is the contract for anyone, person or agent, who changes this repository. `AGENTS.md` is a link to it, for the agents that load that name.

## Finding code: ulsp

One call instead of a grep and read loop. `bin/ulsp` is a command, so it waits for no MCP server, and it asks the checkout it lies in: in a worktree, `<worktree>/bin/ulsp`.

| Question | Ask |
|---|---|
| where is it, how does it work | `bin/ulsp explore "<question, or names>"` |
| who calls it, what does it use | `bin/ulsp relations <name>` |
| what breaks when I change it | `bin/ulsp impact <name>`, before the edit; then fix the cause its callers share |

The `ulsp` MCP server answers the same, where a session has it. Grep stays right for strings, comments and config.

## Commands

| Task | Command |
|---|---|
| Set up a fresh clone | `bin/setup` |
| The gate, the same one CI runs | `bin/check` |
| Tests only | `bin/test` (arguments go to `cargo nextest run`: `bin/test -p bma-types`, `bin/test --test codes`) |
| Inner loop | `bin/dev` (type-checks every crate and test, then runs the sidecar with a bearer drawn for the run; `--check` stops after the type-check) |
| The attacks, one line each | `bin/redteam` (`--naive`: does the harness see a leak? `docs/redteam.md`) |
| Vectors hash | `bin/vectors --check` |
| The browser build of the vault | `bin/wasm` (needs Chrome; CI runs it as the `wasm` job) |
| The extension's core, reproducibly | `bin/build-wasm [--check-repro]` (wasm-bindgen and wasm-opt from `.mise.toml`; prints the SHA-256 the extension pins) |
| Secret scan | `bin/secrets` |
| The version | `bin/release-version` (one for every crate, in `[workspace.package]`; `bin/release-version <tag>` refuses a release tag that names another) |
| Key service smoke test | `bin/keysvc-smoke --fake` (the file-backed fake, no network) or `bin/keysvc-smoke --project <id>` (a real key service; `docs/key-service.md`) |
| Release | `release/README.md`: `bin/release-*`, `bin/repro-check` |
| Fuzz | `bin/fuzz [--target <name>] [--minutes <n>]` (pinned nightly and cargo-fuzz; exit 75 when missing) |

`bin/check` runs `cargo fmt --check`, `cargo clippy` with warnings as errors, `cargo deny --workspace check`, `bin/test` and `bin/vectors --check`. Run it before every commit. Exit code 75 means the environment cannot run the gate: run `bin/setup`.

## Disk and build cache

A Rust target directory is the biggest thing a checkout owns. The dev and test profiles keep line tables only (`[profile.dev]` in `Cargo.toml`), so a backtrace still names file and line and the directory stays a fraction of a full-debuginfo one. The few dependencies the tests spend their time in (ciphers, curves, brotli, JSON) are optimized there by name.

- One target directory per lane: `export CARGO_TARGET_DIR=$HOME/.cache/bma-target/<lane>`, and `rm -rf` it when the lane ends. Never share one between lanes running at once.
- `sccache` is optional: `export RUSTC_WRAPPER=sccache` in your shell, never in a committed file, so a contributor without it still builds.
- Remove a worktree (`git worktree remove`) and its target directory when its PR merges.

## Structure

A row with a link has a `CLAUDE.md` of its own: read it before the first edit in that folder, and correct it in place. Detail of one crate goes there, not here: `tests/agent_files.rs` holds this file under 16,000 characters.

| Path | Holds |
|---|---|
| `Cargo.toml` | The workspace: members by glob, shared dependency versions, shared lints, the release profile |
| [`crates/bma-broker`](crates/bma-broker/CLAUDE.md) | Binds a credential to its host, makes the call, redacts the answer. The only HTTP client |
| `crates/*`, the small ones | `bma-types`: identifiers and the refusal code list. `bma-proto`: the helper message protocol v1. `bma-tunnel`: the helper's device socket client (Ultimate's wire). `bma-canon`: the canonical request, its RFC 8785 text and SHA-256 hash, run against `vectors/`. `bma-resolve`: secret references, the executor keyrings, the resolver and its cache, the 1Password and Bitwarden CLI sources (104/08, `docs/adapters.md`). |
| [`crates/bma-exec`](crates/bma-exec/CLAUDE.md) | `ExecRequest`, `ExecResult` and the `Executor` both binaries run: HTTP, SQL, `mcp_http`, presigned links, OAuth custody |
| [`crates/bma-core-wasm`](crates/bma-core-wasm/CLAUDE.md) | The Chrome extension's core, the shared crates built for wasm32 |
| [`crates/bma-shim`](crates/bma-shim/CLAUDE.md) | The stdio shim between an AI client and the hub, and its sign-in |
| `crates/bma-cli` | The command tree, one file per command under `cmd/`: `mcp`, `run`, `enroll`, `gates`, `stdio`, `service`, `update`, `uninstall` and the rest |
| [`crates/bma-daemon`](crates/bma-daemon/CLAUDE.md) | The helper daemon: enrolments, dispatch, the local gate, the Unix socket, shutdown |
| [`crates/bma-egress`](crates/bma-egress/CLAUDE.md) | Helper egress mode: which local hosts a connection may reach, and for whom |
| `crates/bma-capability` | The capability seam (105/06): `Capability`, `Registration` found at link time (`register!`), `Scope` (one enrolment per instance), `Host` (executor, stop fan-out, pause), `Cancel`, `Shutdown` |
| `crates/bma-dbbridge` | Local database access (105/07): which targets a helper may reach and their TLS, Unix sockets opened after path, owner and inode checks, `db discover` (printed, never sent), `db role` statements, the `db.probe` capability. The SQL engine is `bma-exec`'s |
| [`crates/bma-mcphost`](crates/bma-mcphost/CLAUDE.md) | Stdio MCP servers on the helper: pins, the lock, the pool, what may run |
| `crates/bma-handles` | The result handle store (105/10): results too large to answer inline, AES-256-GCM per chunk under a key held in memory, 24 h and 1 GiB per enrolment; `handle.stat`, `handle.read`, `handle.search`, `handle.drop`. A handle of another project or org answers as unknown |
| `crates/bma-proc` | Process supervision (105/11): `Spawner` (own session and group, stop ladder, output lines redacted on the raw pipes and flushed at each newline, a 256 MiB cap), `probe` (the only way to a `Program`), `ChildEnv`, `Workspaces`/`WorkDir`, `RunTree`, `Slots`, `Records`, and the trampoline the helper binary runs under a hidden command. The program of a run inherits its standard streams and nothing else of the helper's. Its trampoline holds none either on Linux; elsewhere it can hold a pipe or socket opened during the spawn until the run ends. A run under rules enters them in a second step (`held.rs`), so that it cannot signal its trampoline |
| `crates/bma-paths` | Path containment (105/13): `ContainedRoot`, the only writer under `.claude` (skills and agents only), every component opened from its parent's descriptor without following links, `scan()` for hidden text |
| `crates/bma-control` | The kill switch, local logs, doctor and report (105/14): `kill` pauses then runs `Host::stop`, bounded at 5 s and answered with counts per capability, survivors included; the `tracing` layer writing one file set per enrolment (mode 0600) through the field rules; `logs`, `doctor` checks, `report` (a local archive, never uploaded) |
| [`crates/bma-redteam`](crates/bma-redteam/CLAUDE.md) | Test support and cases only: each attack, judged by what the attacker received |
| [`crates/bma-sandbox`](crates/bma-sandbox/CLAUDE.md) | What a local server may reach, and the modes `fs` and `fs_nonet` (`docs/sandbox.md`); Linux only so far |
| [`crates/bma-update`](crates/bma-update/CLAUDE.md) | The signed update client: the root key, the chain, the trial of a new version |
| [`bins/helper`](bins/helper/CLAUDE.md) | The `buffmyagent` binary: environment, wiring, commands, the question before a wider right |
| [`crates/bma-approval`](crates/bma-approval/CLAUDE.md) | Trust roots on the executor: pins, gates, proofs, the single-use ledger |
| `crates/bma-pairing` | Helper enrolment (105/04), sans I/O: the pairing digest and its four words (`src/wordlist.txt`, 1024 words), the identity key and the `X-BMA-Signature` header of signed calls, the calls to send and the checks of an approved answer before anything is pinned, `enrolment.json`. Run against `vectors/pairing-v1.json` |
| [`crates/bma-vault`](crates/bma-vault/CLAUDE.md) | The private vault format, sealed credential forms on top; native and wasm32 |
| [`crates/bma-keysvc`](crates/bma-keysvc/CLAUDE.md) | The managed vault's key service: the seam, the fake, Google Cloud |
| [`crates/bma-managed`](crates/bma-managed/CLAUDE.md) | The managed vault's service logic: seal, activate, rotate, destroy, sweep |
| [`bins/bma-sidecar`](bins/bma-sidecar/CLAUDE.md) | The cloud executor's routes, the managed vault's among them, signed gates |
| `bins/*` | Binaries. `bma-sidecar` (104/12): the cloud executor behind `proto/sidecar.v1.openapi.json` (pinned by its `.sha256`), its image `Dockerfile.sidecar` (published on a `sidecar-v*` tag); see `bins/README.md` |
| `tests/workspace_policy.rs` | Rules over the whole workspace |
| `tests/agent_files.rs` | Every `CLAUDE.md` has its `AGENTS.md` link beside it, and this file its size |
| `tests/early_readers.rs` | No shell under pipefail pipes into a reader that can go first (`\| grep -q`, `\| head`) |
| `tests/bin_stand_ins.rs`, `tests/bin_redteam.rs` | `bin/sidecar-smoke`, `bin/probe-kind` and `bin/redteam` over stand-ins for the programs they call |
| `tests/version.rs` | One version, in one place, and release tags that name it |
| `tests/wasm_imports.rs` | The built browser core imports nothing outside its allow list (needs `bin/build-wasm`; CI sets `BMA_WASM_REQUIRED`) |
| [`proto`](proto/CLAUDE.md) | Schemas and contracts, generated from the crates and pinned by their `.sha256` |
| `tests/conformance/app/` | A minimal Ultimate app (one `deviceSocket`, `@ultimat3/realtime` pinned exact) that `bma-tunnel`'s conformance test runs on Bun |
| `fuzz/` | cargo-fuzz targets on their own pinned nightly, outside the workspace; run with `bin/fuzz` |
| `vectors/` | The canonical request and pairing vectors, copied by hash, and the vault vectors, pinned by hash. `canonical-secrets.json` (104/02, 104/27) is this repository's: the secrets a canonical request names, with the plain connection values the call uses (`bin/vectors --pin-canonical-secrets`). `vectors/credential-forms/` (104/27): the app's form fixtures copied by hash (`forms/`), and this repository's forced-secret cases and inject rule fixtures, all pinned by `vectors/credential-forms.sha256` |
| `install/`, `packaging/`, [`release/`](release/README.md) | Install scripts with their tests, service definitions; packages; the root key's one place, how a release is signed (`tests/release_tools.rs`: never without it) |
| `deny.toml` | Licenses, advisories, banned crates, sources |
| `.githooks/pre-push` | The secret scan, before anything is published |
| `.claude/` | A hook that formats an edited Rust file, the skills `check`, `red-team-case` and `release-sidecar`, the read-only agent `security-audit` |

A new crate goes under `crates/` or `bins/`. It inherits `version`, `edition`, `license`, `rust-version` and `[lints]` from the workspace and takes dependencies with `name = { workspace = true }`. It does not edit the root `Cargo.toml`.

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
- A panic ends the process, but for the places marked with `bma_types::contain::contained`: work on bytes somebody else wrote, with no lock and no shared state. `tests/panic_policy.rs` lists them.
- Errors are `thiserror` enums. Async is tokio, with named features only. The HTTP server is axum.
- A test comes first and fails first. A rule is proven on a planted case before it is run on the real tree.
- Actions in workflows are pinned by full commit id.
- No field of a tunnel frame may reach a spawned program's path, its first argument or its working directory (105/11). Programs come from a local probe, arguments are arrays, working directories are made by the daemon. Review refuses a change that breaks this.
- `bma-types::Code` holds the full list. A new code is its own small pull request, and brings its attack, as a new connector kind does (`docs/redteam.md`).
- `vectors/canonical-request.json`, `vectors/pairing-v1.json` and `vectors/exec-requests.json` are never edited here. They are copied with `bin/vectors <checkout>` and pinned by their `.sha256`.

## This repository is public

- History is public from the first push and stays public. Never commit a secret, a real hostname, a customer name or a private document. Test fixtures use `example.com` and plain words.
- `bin/secrets` (gitleaks) runs before every push and in CI. A finding blocks the push. Do not bypass the hook.
- Two status checks are required on `main`: `ci`, from this repository's workflow, and `public-repo-scan`, posted by the maintainers' own scan. The scan can take a few minutes to post after a push. On a pull request from a fork it stays pending until a maintainer approves that exact commit.
- `ci` runs `bin/check` on Linux, macOS and Windows for every pull request that is no draft, and on `main`. A draft runs Linux alone: the label `all-os` adds the other two. A test that starts a process or holds a port meets both: an empty environment needs `SystemRoot` on Windows, and macOS lets two processes have one port on different addresses.
- Pull requests merge by squash only. The scan reads the tip of a pull request, so nothing but the tip may reach `main`.
- Text about larger customers says Contact us. Name no company.
