# bma-core-wasm

The Chrome extension's core, the shared crates built for wasm32. The rules are in the root [CLAUDE.md](../../CLAUDE.md).

- The Chrome extension's core (104/23): `Core` (`run(ExecRequest JSON) -> Promise<ExecResult JSON>`), built from the shared crates for wasm32.
- `fetch_transport.rs` (`fetch` as the `Transport`, redirects refused), `keys.rs` (the device key through the `Decapsulator` seam), `host.rs` (time, ECDH and the consumed-nonce store, passed in).
- Empty natively.
- Tested with `wasm-pack test --headless --chrome crates/bma-core-wasm`, built by `bin/build-wasm`.
