# Stack

> established by the developerz.ai maintainer agent for the maintainers of this repository from what onboarding read and ran in this repo, then owned by
> its maintainers. Correct it in place; setup never overwrites a page that exists.

Stack: Rust 1.100 (pinned in rust-toolchain.toml) + Cargo + Bun 1.5.0 (for tests/conformance/app) + mise (tool version manager). The workspace uses rust-toolchain.toml for the Rust toolchain and .mise.toml for mise-installed tools (cargo-deny 0.22.0, gitleaks 8.30.1, cargo-nextest 0.9.151, bun 1.5.0). sccache is optional via RUSTC_WRAPPER env var, never committed. CARGO_TARGET_DIR should be per-lane: $HOME/.cache/bma-target/<lane>.

No production services run from this repo root. Dev services (databases, stores) are not started by this repo - it's a library/toolchain workspace. The gate `bin/check` runs tests that may exercise conformance app on Bun but does not start long-running services.
