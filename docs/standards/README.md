# Standards

> established by the developerz.ai maintainer agent for the maintainers of this repository from what onboarding read and ran in this repo, then owned by
> its maintainers. Correct it in place; setup never overwrites a page that exists.

# standards

These rules a coding agent must follow, each beside the check that enforces it:

1. `cargo fmt --all -- --check` must pass (format enforced by `bin/check` step 1)
2. `cargo clippy --workspace --all-targets --locked -- -D warnings` must pass (lint enforced by `bin/check` step 2)
3. `cargo deny check` must pass: licenses, advisories, banned crates, sources enforced by `bin/check` step 3
4. `bin/test` must pass: every crate and doc test (enforced by `bin/check` step 4)
5. `bin/vectors --check` must pass: all canonical-request and vault vectors in sync with their .sha256 pins (enforced by `bin/check` step 5)
6. No secret in Debug/Display/log/error (enforced by deny.toml and workspace_policy.rs)
7. No reqwest HTTP client (enforced by deny.toml and workspace_policy.rs)
8. No openssl/native-tls/system cert store (enforced by deny.toml and workspace_policy.rs)
9. One TLS stack: rustls with bundled webpki roots (enforced by deny.toml)
10. Every refusal maps to bma-types::Code (enforced by tests/)
11. `unwrap`, `expect`, `panic!`, `println!`, `dbg!` denied outside tests, return error (enforced by clippy lints)
12. Errors are thiserror enums (enforced by convention)
13. Async is tokio with named features only (enforced by code review)
14. HTTP server is axum (enforced by code review)
15. No field of a tunnel frame reaches spawned program's path/args/working dir (enforced by code review, 105/11)
16. `vectors/canonical-request.json` and `vectors/pairing-v1.json` never edited here (enforced by bin/vectors and .sha256 pins)
17. Pull requests merge by squash only (enforced by repo settings)
18. Two status checks required on main: `ci` and `public-repo-scan` (enforced by repo settings)
19. History public; never commit secret, real hostname, customer name or private doc (enforced by SECURITY.md and bin/secrets / gitleaks)
20. Test fixtures use example.com and plain words (enforced by convention)
