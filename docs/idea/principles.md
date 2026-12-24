# Principles

> established by the developerz.ai maintainer agent for the maintainers of this repository from what onboarding read and ran in this repo, then owned by
> its maintainers. Correct it in place; setup never overwrites a page that exists.

Security-first principles govern every crate. A change that breaks a security rule is refused in review regardless of other changes.

1. No secret in any Debug, Display, log field or error. A type holding a secret prints a placeholder.
2. Parse a URL once and use the parsed value; never check one string and connect with another.
3. No HTTP client other than bma-broker's; reqwest is banned.
4. No std::env reads outside bins/; libraries take configuration as arguments.
5. Every refusal maps to a Code in bma-types; no free-text refusal.
6. One TLS stack: rustls with bundled webpki roots; openssl, native-tls and system cert store banned.
7. unsafe is forbidden; crate needing it opts out by name with comment.

Maintainability principles:
- Rust edition 2024, toolchain pinned deliberately
- No crate under crates/ longer than 300 lines (split by topic)
- Tests come first and fail first; rules proven on planted cases
- Actions in workflows pinned by full commit id
- Vectors and schema hashes pinned by .sha256 files
- One target directory per lane; never shared between concurrent lanes
- sccache optional via env, never committed
- Pull requests merge by squash only; two status checks required on main (ci, public-repo-scan)
