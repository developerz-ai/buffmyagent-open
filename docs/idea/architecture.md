# Architecture

> established by the developerz.ai maintainer agent for the maintainers of this repository from what onboarding read and ran in this repo, then owned by
> its maintainers. Correct it in place; setup never overwrites a page that exists.

One Cargo workspace (`Cargo.toml`), members `crates/*` and `bins/*`; root `bma-workspace` holds no code so `tests/` can check the whole graph.
Broker: `crates/bma-broker` (BoundUrl, the only HTTP client, redirect re-check, secret memory, injection, redaction, capability sets), `crates/bma-canon`, `crates/bma-exec`, `crates/bma-resolve`, shared `crates/bma-types`.
Vaults: `crates/bma-vault`, `crates/bma-managed`, `crates/bma-keysvc` (fake and GCP adapters).
Trust: `crates/bma-approval`, `crates/bma-pairing`.
Helper: `crates/bma-capability`, `crates/bma-daemon`, `crates/bma-cli`, `crates/bma-shim`, `crates/bma-dbbridge`, `crates/bma-mcphost`, `crates/bma-egress`, `crates/bma-handles`, `crates/bma-proc`, `crates/bma-paths`, `crates/bma-control`, plus stubs `crates/bma-sandbox` and `crates/bma-update`.
Binaries: `bins/helper` (`buffmyagent`) and `bins/bma-sidecar` (cloud executor). `crates/bma-core-wasm` is the browser subset. `crates/bma-redteam`, `tests/workspace_policy.rs` and `tests/wasm_imports.rs` prove the rules.
