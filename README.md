# buffmyagent-open

Open-source parts of BuffMyAgent: the credential broker core and the desktop helper.

The broker lets an AI agent call an API or a database without ever holding the secret. It resolves the credential, checks that the request goes only to the host the credential is bound to, and makes the call itself. The code that touches credentials is public so that anyone can read it.

Status: bootstrap. The workspace, the gate and the shared types exist. The broker, the vault and the binaries arrive crate by crate.

## Start

```sh
bin/setup    # pinned Rust toolchain, cargo-deny, gitleaks, bun, dependencies, git hooks
bin/check    # the gate: format, clippy, cargo deny, tests, vectors hash
```

`bin/setup` needs [rustup](https://rustup.rs) and [mise](https://mise.jdx.dev).

## Layout

| Path | Holds |
|---|---|
| `crates/bma-types` | Identifiers and the refusal code list shared by every crate |
| `crates/bma-proto` | The helper message protocol v1: envelope, versioning, sizes, chunked transfers |
| `crates/bma-tunnel` | The helper's client for the control plane's device socket: dial out, beat, answer, pace, redial |
| `crates/bma-broker` | The broker core: host binding and URL rules, the one HTTP client (address screening, redirects), secret memory, injection, redaction, limits and taint flags |
| `bins/` | Binaries, none yet |
| `vectors/` | The canonical request vectors every implementation must reproduce, copied by hash |
| `proto/` | The helper protocol's JSON Schema, generated from `bma-proto`, its hash and examples |
| `tests/workspace_policy.rs` | Rules over the whole workspace |
| `tests/conformance/app` | A minimal Ultimate node on Bun that `bma-tunnel` is tested against |
| `fuzz/` | cargo-fuzz targets, run with `bin/fuzz` |

## Contributing

Read [CLAUDE.md](CLAUDE.md): it is the contract for every change, by a person or an agent. Report a vulnerability privately, as [SECURITY.md](SECURITY.md) describes.

## License

[MIT](LICENSE)
