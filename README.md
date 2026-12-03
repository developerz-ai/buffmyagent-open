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
| `crates/bma-canon` | The canonical request an approval binds to: RFC 8785 text, SHA-256 hash, builders from a prepared HTTP, SQL or MCP call |
| `crates/bma-vault` | The private vault format: items sealed client-side, key wraps to recipients, key envelopes, recipient attestations. Built native and to WebAssembly |
| `crates/bma-resolve` | Turns a `bma://`, `op://` or `bw://` reference into the value and its sealed binding, on the executor |
| `crates/bma-shim` | The stdio MCP server desktop clients launch: forwards to the hub's `/mcp`, signs in with OAuth and the OS keystore, and in a headless run relays to the daemon, which holds the run's token |
| `crates/bma-cli` | The helper's command tree |
| `bins/helper` | The `buffmyagent` command |
| `crates/bma-approval` | Trust roots on the helper: pinned approver keys, the local gate set, approval verification, single use. See [docs/trust.md](docs/trust.md) |
| `crates/bma-pairing` | Enrolment: the pairing phrase a person compares once, signed calls with the helper's identity key, and what is pinned |
| `docs/` | What the helper trusts and why |
| `proto/` | The helper protocol's JSON Schema, generated from `bma-proto`, its hash and examples |
| `vectors/` | The canonical request vectors every implementation must reproduce, copied by hash, and the vault format's known answers |
| `tests/workspace_policy.rs` | Rules over the whole workspace |
| `tests/conformance/app` | A minimal Ultimate node on Bun that `bma-tunnel` is tested against |
| `fuzz/` | cargo-fuzz targets, run with `bin/fuzz` |

## Contributing

Read [CLAUDE.md](CLAUDE.md): it is the contract for every change, by a person or an agent. Report a vulnerability privately, as [SECURITY.md](SECURITY.md) describes.

## License

[MIT](LICENSE)
