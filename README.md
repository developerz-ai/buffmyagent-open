# buffmyagent-open

[![ci](https://github.com/developerz-ai/buffmyagent-open/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/developerz-ai/buffmyagent-open/actions/workflows/ci.yml)
[![Rust 1.100](https://img.shields.io/badge/Rust-1.100-b7410e?logo=rust&logoColor=white)](rust-toolchain.toml)
[![license: MIT](https://img.shields.io/badge/license-MIT-444)](LICENSE)
[![maintained by developerz.ai](https://img.shields.io/badge/maintained_by-developerz.ai-e8590c)](https://developerz.ai)

The parts of [BuffMyAgent](https://buffmyagent.com) that touch a credential, in the open.

An AI agent can call an API, a database or an MCP server through the broker without ever holding the secret. The broker resolves the credential, checks that the request goes only to the host the credential is bound to, makes the call itself, and takes the secret out of the answer. The same code runs in the cloud and on your own machine. It is public so that anyone can check it.

## Status

In development, before the first beta.

| Part | State |
|---|---|
| The broker: HTTP, SQL and MCP calls, host binding, redaction, approvals | Built |
| The private vault, sealed in the browser, and the managed vault | Built |
| The helper for Linux: enrolment, daemon, local databases, stdio MCP servers, kill switch | Built |
| A local MCP server kept away from the person's keys, and on request to its own folders or off the network, on Linux | Built |
| The same on macOS and Windows, and for agent runs | Not built yet |
| Install scripts, the helper as a service, updates from signed releases | Built. There is no release key yet, so no signed release, and nothing updates |

There is no signed release to install yet: [docs/install.md](docs/install.md).

## Start

```sh
bin/setup    # pinned Rust toolchain, cargo-deny, gitleaks, bun, dependencies, git hooks
bin/check    # the gate: format, clippy, cargo deny, tests, vectors hash
```

`bin/setup` needs [rustup](https://rustup.rs) and [mise](https://mise.jdx.dev).

## Where to look first

| To check that | Read |
|---|---|
| a secret goes only to its own host, after a redirect too | `crates/bma-broker` |
| an approval counts for one exact request, once | `crates/bma-canon`, `crates/bma-approval`, [docs/trust.md](docs/trust.md) |
| a private vault opens only for the keys it was sealed to | `crates/bma-vault` |
| an update, or a first install, is taken only from the release key | `crates/bma-update`, `install/`, [docs/install.md](docs/install.md) |
| the helper writes only skills and agents under `.claude` | `crates/bma-paths` |
| hostile servers and proxies are refused | `crates/bma-redteam` |
| a local MCP server is kept from what is yours, and what that does not cover | `crates/bma-sandbox`, [docs/sandbox.md](docs/sandbox.md) |
| these rules hold across the workspace | `tests/workspace_policy.rs` |

## Layout

### The broker

| Path | Holds |
|---|---|
| `crates/bma-broker` | The core: host binding and URL rules, the one HTTP client (address screening, redirects), secret memory, injection, redaction, limits and taint flags |
| `crates/bma-canon` | The canonical request an approval binds to: RFC 8785 text, SHA-256 hash, builders from a prepared HTTP, SQL or MCP call |
| `crates/bma-exec` | The executor the cloud and the helper share: one request in, one result out, for HTTP, SQL and MCP |
| `crates/bma-resolve` | Turns a `bma://`, `op://` or `bw://` reference into the value and its sealed binding, on the executor |
| `crates/bma-approval` | Trust roots: pinned approver keys, the local gate set, approval verification, single use |
| `crates/bma-core-wasm` | The same broker and gate for the browser extension, built to WebAssembly: `fetch` as its transport, and a declared list of what it cannot do |

### The vaults

| Path | Holds |
|---|---|
| `crates/bma-vault` | The private vault format: items sealed client-side, key wraps to recipients, key envelopes, recipient attestations. Built native and to WebAssembly |
| `crates/bma-managed` | The managed vault: seal, activate, open, destroy and rotate over the key service |
| `crates/bma-keysvc` | The key service behind the managed vault. See [docs/key-service.md](docs/key-service.md) |

### The helper

| Path | Holds |
|---|---|
| `crates/bma-cli` | The `buffmyagent` command tree |
| `crates/bma-daemon` | The daemon: one enrolment per org, its tunnel, dispatch, keys and local socket |
| `crates/bma-pairing` | Enrolment: the pairing phrase a person compares once, signed calls with the helper's identity key, and what is pinned |
| `crates/bma-tunnel` | The client for the control plane's device socket: dial out, beat, answer, pace, redial |
| `crates/bma-shim` | The stdio MCP server desktop clients launch: forwards to the hub's `/mcp`, signs in with OAuth and the OS keystore |
| `crates/bma-capability` | What a helper can do, one crate per capability, found at link time |
| `crates/bma-dbbridge` | Databases on the person's machine or network |
| `crates/bma-mcphost` | MCP servers that speak only stdio, pinned to exact versions |
| `crates/bma-egress` | Which calls may leave through this machine, and for whom |
| `crates/bma-handles` | Results too large to answer inline, encrypted, kept on the helper for a day at most |
| `crates/bma-proc` | Process supervision, run trees and workspaces |
| `crates/bma-paths` | Path containment: the only writer under `.claude` |
| `crates/bma-control` | Kill switch, local logs, doctor and report |
| `crates/bma-sandbox` | What a local MCP server may reach: the person's keys, sessions and terminals stay closed to it, and in a mode all but its own folders. Linux so far |
| `crates/bma-update` | The signed update client: from the root key compiled in to the hash of the program, and the trial of a new version |

### Shared, binaries and proof

| Path | Holds |
|---|---|
| `crates/bma-types` | Identifiers and the refusal code list shared by every crate |
| `crates/bma-proto` | The helper message protocol v1: envelope, versioning, sizes, chunked transfers |
| `crates/bma-redteam` | Hostile servers, proxies and control planes, run against the real binaries |
| `bins/` | `helper`, the `buffmyagent` command, and `bma-sidecar`, the cloud executor. See [bins/README.md](bins/README.md) |
| `proto/` | The JSON Schemas and the sidecar's OpenAPI document, each pinned by its hash |
| `vectors/` | The canonical request vectors every implementation must reproduce, and the vault format's known answers |
| `fuzz/` | cargo-fuzz targets, run with `bin/fuzz` |
| `install/`, `packaging/`, `release/` | The install scripts and their tests, the service definitions, the packages, and how a release is signed ([release/README.md](release/README.md)) |
| `docs/` | How to install the helper, what it trusts and why, what a local server can reach, where its daemon listens, the key service, SQL roles, adapters, the red-team suite |

## Contributing

Read [CLAUDE.md](CLAUDE.md): it is the contract for every change, by a person or an agent. Report a vulnerability privately, as [SECURITY.md](SECURITY.md) describes.

## License

[MIT](LICENSE)
