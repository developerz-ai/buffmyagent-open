# Stack

> established by the developerz.ai maintainer agent for the maintainers of this repository from what onboarding read and ran in this repo, then owned by
> its maintainers. Correct it in place; setup never overwrites a page that exists.

Rust 1.100.0 pinned by `rust-toolchain.toml` with rustfmt and clippy, edition 2024 in `Cargo.toml`; fuzz targets use nightly-2026-11-15 in `fuzz/rust-toolchain.toml`.
Tools pinned by `.mise.toml` and installed by `bin/setup`: cargo-deny 0.22.0, gitleaks 8.30.1, cargo-nextest 0.9.151, bun 1.5.0, wasm-pack 0.15.1, wasm-bindgen 0.2.130, binaryen 130.
`bin/test` runs cargo nextest with `--no-fail-fast`, then cargo test --doc. TLS is rustls with aws-lc-rs and webpki-roots; async is tokio, HTTP server axum, SQL sqlx and sqlparser. `tests/conformance/app/package.json` pins `@ultimat3/core` and `@ultimat3/realtime` 33.2.0 on Bun.
