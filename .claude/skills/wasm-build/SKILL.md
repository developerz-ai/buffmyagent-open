---
description: Builds and tests the browser vault and extension core in clean, reproducible wasm builds. Use for wasm, wasm-pack, wasm-bindgen, wasm-opt, Chrome, check-repro, import allow list.
applies: [rust]
---

> House skill — established by the developerz.ai maintainer agent for the maintainers of this repository from this repo's own evidence, then owned by its maintainers. Correct it in place; setup never overwrites a skill that exists.

1. Ensure bin/setup installed the .mise.toml tools and Chrome is present; wasm-pack test needs headless Chrome.
2. Add the target: `rustup target add wasm32-unknown-unknown`.
3. Lint and test both browser builds: `bin/wasm` (wasm32 clippy for bma-vault and bma-core-wasm, then `wasm-pack test --headless --chrome` for each). Fails -> stop.
4. Build the extension core with `bin/build-wasm`; it prints the SHA-256 of `bma_core_bg.wasm` that the extension pins.
5. Prove reproducibility with `bin/build-wasm --check-repro` (two clean target directories must give one hash). Mismatch -> stop, do not ship.
6. Confirm the core imports only the allow list: `BMA_WASM_REQUIRED=1 cargo test --locked -p bma-workspace --test wasm_imports`.
7. No wasm-bindgen snippets may be emitted; the glue may load nothing at run time but the .wasm beside it.
