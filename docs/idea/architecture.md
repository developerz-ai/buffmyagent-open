# Architecture

> established by the developerz.ai maintainer agent for the maintainers of this repository from what onboarding read and ran in this repo, then owned by
> its maintainers. Correct it in place; setup never overwrites a page that exists.

The repository is a single Rust workspace with members `crates/*` and `bins/*`. The workspace inherits edition 2024, rust-version 1.100, license MIT and shared lints from the root Cargo.toml. Each crate inherits `[lints]` from the workspace and takes dependencies with `name = { workspace = true }`. No crate edits the root Cargo.toml.

Key crates:
- `crates/bma-types`: identifiers and refusal code list shared by every crate
- `crates/bma-broker`: the broker core with BoundUrl, Binding, Scope, the only HTTP client (resolve, screen by Profile, dial, re-check redirects), secret memory, injection, redaction, limits and taint flags
- `crates/bma-vault`: private vault format (sealed items, key wraps, envelopes, attestations), native and wasm32
- `crates/bma-exec`: Executor both binaries run: http kind (104/09), sql (104/10), mcp_http, reference placeholders, upstream OAuth custody
- `crates/bma-shim`: stdio MCP server desktop clients launch (serve newline JSON-RPC, Forwarder, SignIn/login/logout with OAuth 2.1 PKCE)
- `crates/bma-cli`: command tree (mcp, run, status, doctor, version, self-test, enroll, fingerprint, unenroll, approvers, gates, stdio)
- `crates/bma-daemon`: helper daemon (EnrolmentCtx per org, two executors, capabilities, tunnel, bmh_ token, local gate over bma-approval)
- `crates/bma-approval`: trust roots on executor (pins.json, gates.json, match language v1, ApprovalProof verification p256/passkey, single-use ledger consumed.redb)
- `crates/bma-pairing`: helper enrolment (pairing digest, four words from src/wordlist.txt, identity key, X-BMA-Signature header)
- `crates/bma-keysvc`: managed vault key service seam (KeyService root wrap/unwrap, fake::FakeKeyService, gcp::GcpKeyService)
- `crates/bma-managed`: managed vault service logic (ManagedVault seals/activates/abandons/destroys/rotates/regates/releases)
- `crates/bma-egress`: helper egress mode (local.json grants, grants.json team switch, activity.json, enrolment.json owner)
- `crates/bma-capability`: capability seam (Capability, Registration at link time, Scope one enrolment per instance)
- `crates/bma-dbbridge`: local database access (path/inode TLS checks, db discover/role, db.probe capability)
- `crates/bma-mcphost`: stdio MCP servers on helper (pins per runner, integrity ledger, mcp.resolve/list/call/stop)
- `crates/bma-handles`: result handle store (AES-256-GCM per chunk, 24 h / 1 GiB per enrolment)
- `crates/bma-proc`: process supervision (Spawner with stop ladder, probe the only way to a Program)
- `crates/bma-paths`: path containment (ContainedRoot only writer under .claude)
- `crates/bma-control`: kill switch, local logs, doctor, report
- `crates/bma-redteam`: red-team cases against real helper binary
- `crates/bma-sandbox`, `crates/bma-update`: stubs answering X_HELPER_UNSUPPORTED

Binaries in `bins/*`: bma-sidecar (cloud executor), buffmyagent CLI with run/status/stop-all/resume/doctor/logs/report/version/self-test/enroll/fingerprint/unenroll/approvers/gates/local/egress/db/workspace/mcp/stdio commands.

Dependency flow: workspace Cargo.toml defines members and shared deps → each crate inherits lints and takes deps via `name = { workspace = true }`. New crates under crates/ or bins/ inherit edition, license, rust-version and [lints] from workspace; they take deps with `name = { workspace = true }`.

TLS: rustls with aws-lc-rs and bundled webpki roots. No openssl, native-tls, reqwest, or system cert store.

One TLS stack enforced by deny.toml and tests/workspace_policy.rs.
