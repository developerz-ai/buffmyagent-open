# Principles

> established by the developerz.ai maintainer agent for the maintainers of this repository from what onboarding read and ran in this repo, then owned by
> its maintainers. Correct it in place; setup never overwrites a page that exists.

Seven security rules in `CLAUDE.md`: no secret in Debug, Display, log fields or errors; parse a URL once; no HTTP client but bma-broker's; no `std::env` in libraries; every refusal maps to a `bma-types::Code`; one TLS stack (rustls with bundled roots, no openssl, native-tls or system store); no `unsafe` except named opt-outs with a reason.
Enforcement: `deny.toml` bans the other clients and TLS stacks, `clippy.toml` disallows URL parses and SecretBytes::expose outside listed files, and `tests/workspace_policy.rs` checks the lockfile, file lengths, workflow pins, `.claude` writers and library env reads with planted cases first.
Public-repo rule: history is public, fixtures use `example.com`, no secret, real hostname or customer name; `bin/secrets` runs pre-push (`.githooks/pre-push`) and in CI.
Trust model in `docs/trust.md`; SQL roles `docs/sql-roles.md`; adapters `docs/adapters.md`; S3 presign results `docs/s3-providers.md`; key service `docs/key-service.md`.
