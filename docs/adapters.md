# Vendor adapters: 1Password and Bitwarden

A connection's secret can live in your own password manager instead of in BuffMyAgent. The executor (the desktop helper or the cloud sidecar) reads it at call time with a token you give it, and the value goes only to the injector. Vendor item metadata never leaves the adapter.

| Scheme | Manager | How it is read | Token |
|---|---|---|---|
| `op://<vault>/<item>/<field>`, `op://<vault>/<item>/<section>/<field>` | 1Password | `op read --no-newline <reference>` (`op` 2.x) | Service account token, `OP_SERVICE_ACCOUNT_TOKEN` |
| `bw://<project-id>/<secret-name>/<field>`, `field` is `value` or `note` | Bitwarden Secrets Manager | `bws secret list`, then `bws secret get <id>` (`bws` 1.x) | Machine account access token, `BWS_ACCESS_TOKEN` |

Code: `crates/bma-resolve/src/op.rs`, `bw.rs`, and `subprocess.rs` (the runner both use).

## Rules

- A dedicated agent scope: a vault (1Password) or a project (Bitwarden) holding only what agents may use. Never your personal vault.
- Never through a vendor MCP server, and no master password is stored anywhere.
- The adapter token is itself a `bma://` item (`kind: value`) whose sealed binding is the vendor's hosts. The resolver hands it to the adapter only when that binding admits every host the adapter names. An `external` item names it as its `adapter_item`.

## 1Password setup

1. Create a vault for agents, for example `agents`, and put in it only the items agents may use.
2. Create a service account with read access to that vault only (1Password: Developer, Service accounts). Copy its token.
3. In the secrets UI, add the token as a `bma://` value item (for example `bma://op-agents`) bound to the 1Password hosts: `*.1password.com`, `*.1password.ca`, `*.1password.eu`, port 443. Binding only your region's pattern also works.
4. Add each secret as an external item: `op://agents/<item>/<field>`, adapter `bma://op-agents`.

The adapter names one endpoint, the region's sign-in host: `my.1password.com`, `my.1password.ca` or `my.1password.eu` (`OpRegion`, `Com` by default). The token's binding must admit it.

`op` does not dial a host we pass: it sends the token to the sign-in address written inside the token. So before `op` runs, the adapter reads that address from the token (`op::sign_in_host`): a service account token is `ops_` and base64url of a JSON object whose `signInAddress` is the host. 1Password documents the prefix and the encoding; the field name comes from third-party validators (checked 2026-12-02), not an official schema, so the parse is conservative:

| Token | Answer | `op` runs |
|---|---|---|
| Sign-in host exactly the region's host (also written `https://<host>/`, any case) | the value | yes |
| Another host, another region, a port, a path, or `<team>.1password.com` | `X_SECRET_BINDING_MISMATCH` | no |
| Not `ops_` and base64url JSON with a string `signInAddress` | `X_SECRET_FORMAT_UNSUPPORTED` | no |

A team-specific sign-in host stays refused until one is needed and its token shape verified.

## Bitwarden setup

1. In Secrets Manager, create a project for agents and put in it only the secrets agents may use. Keep it small: a listing over 8 MiB is refused (`X_SECRET_SOURCE_UNAVAILABLE`).
2. Create a machine account with read access to that project only. Create an access token for it and copy it.
3. In the secrets UI, add the token as a `bma://` value item bound to `api.bitwarden.com` and `identity.bitwarden.com` (EU: `api.bitwarden.eu` and `identity.bitwarden.eu`; self-hosted: your server's host), port 443.
4. Add each secret as an external item: `bw://<project-id>/<secret-name>/value` (or `/note`), adapter the token item.

Names map to ids through `bws secret list`, cached 5 minutes per token and project. Two secrets with one name in the project refuse with `X_SECRET_REFERENCE_INVALID`: rename one. An unknown project or name is `X_SECRET_NOT_FOUND`.

`BwRegion` picks the hosts: `Us` (the CLI's default), `Eu` (written as `server_api` and `server_identity` in the child's own `bws` config, under its throwaway `HOME`), or `SelfHosted(host)` (`--server-url https://<host>`).

## Decision: `bw://` is Secrets Manager only

The idea doc says `bw://collection/item/field` through "the Bitwarden CLI or Secrets Manager". The Password Manager CLI needs the master password to unlock, and we store no master passwords. So `bw://` addresses Bitwarden Secrets Manager only, with a machine account access token, as `bw://<project>/<secret>/<field>`. `project` is the project id; `secret` is the secret's name. The idea doc keeps its wording until the owner accepts this.

## Decision: CLIs, not libraries

Checked 2026-12-02.

| Fact | Effect |
|---|---|
| 1Password publishes SDKs for Go, JavaScript and Python. No official Rust SDK; the Rust crates found (`corteq-onepassword`, `connect-1password`) are community crates | The official `op` CLI runs as a subprocess. No community crate in the security core |
| The `bitwarden` crate is 2.1.0 (MSRV 1.88), under the Bitwarden SDK License Agreement: proprietary, no redistribution or derivative works | Not in `deny.toml`'s allow list, and this repository is MIT: `cargo deny check licenses` would refuse it. The `bws` CLI runs as a subprocess instead |

The `bws` binary is built from the same SDK repository. Shipping it in the sidecar image is redistribution under that agreement, separate from this repository's license: the image slice records the owner's decision on it.

## The runner

Every vendor call runs under `subprocess.rs`:

- The binary is an absolute path from a fixed list of install locations the executor passes in, verified once against the pinned major (`op` 2, `bws` 1) with `--version`. A binary others can write is skipped.
- Empty environment but the token variable and `HOME`, a fresh 0700 directory removed after. `PATH` is unset. The token is never in `argv`.
- Arguments are an array. Reference parts were checked by the grammar and are passed as one argument; a Bitwarden project or secret id must be a UUID and follows `--`.
- Stdin is closed, so no prompt can wait. Stdout is capped at 64 KiB (8 MiB for a listing) in a buffer zeroed on drop. Stderr is capped at 4 KiB and only ever becomes a `Code`. `X_SECRET_NOT_FOUND` is for what the CLI itself says does not exist, read at the place where it says so: Bitwarden's own answer to a 404 for `bws`, the cause behind the reference for `op`. Those words or digits anywhere else, auth failure, rate limit, network and anything else is `X_SECRET_SOURCE_UNAVAILABLE`, the one refusal a fallback is tried on.
- Started in a process group of its own. At the deadline (10 seconds at most) the whole group is killed, so nothing the CLI started outlives the call, then the child is reaped.

Residual: the token in the child's environment. `std::process::Command` holds environment values as `OsString`s it does not zeroize, so a heap copy of the token lives from just before `spawn` until the `Command` is dropped right after it; and the kernel copies it into the child's environment, which the same OS user can read through `/proc/<pid>/environ` while the child runs. The vendor CLIs read their token only from the environment, and std offers no zeroizing environment, so this is accepted and kept as short as the code can make it.

A missing CLI or another major version is `X_SECRET_SOURCE_UNAVAILABLE`.

**Not on Windows yet.** A helper there starts no vendor CLI and refuses a reference to one with `X_HELPER_UNSUPPORTED`, `meta.capability` `vendor_adapters`. Ending a CLI together with all that it started needs a job object there, which the helper does not build yet, and the environment above is too empty for a program that opens a connection on Windows (#98).

## The sidecar image and the helper

The sidecar image (104/12) ships pinned `op` and `bws` binaries, checksummed in its Dockerfile. The helper finds the user's installed CLI on Linux and macOS and reports `adapters: { op: "2.x" or null, bw: … }` in its capabilities.

## Tests

| Command | Runs |
|---|---|
| `cargo test -p bma-resolve --test op_fake --test op_sign_in --test bw_fake` | Fake CLIs (`/bin/sh` scripts, unix only): the child's environment and argv, the deadline and the process group, the token's sign-in host, stderr, exit mapping, version pin, name cache, duplicates, unknown project, listing cap, regions |
| `cargo test -p bma-resolve --test live_vendors -- --ignored` | One real read from each vendor, with `BMA_TEST_OP_TOKEN`, `BMA_TEST_OP_REF`, `BMA_TEST_OP_EXPECT`, `BMA_TEST_BWS_TOKEN`, `BMA_TEST_BW_REF`, `BMA_TEST_BW_EXPECT`. Skips with a message when they are absent |

The live tests are owner-blocked: the project has no 1Password or Bitwarden test account yet. Until then they skip, and the fake-CLI tests are the proof.
