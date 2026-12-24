# Overview

> established by the developerz.ai maintainer agent for the maintainers of this repository from what onboarding read and ran in this repo, then owned by
> its maintainers. Correct it in place; setup never overwrites a page that exists.

# buffmyagent-open

The open-source parts of BuffMyAgent: the credential broker core, the cloud sidecar and the desktop helper. One Rust workspace. The broker lets an agent reach an API or a database without ever holding the secret: it resolves the credential, checks that the request goes only to the host the credential is bound to, and makes the call itself.

Status: the broker core, the vault, the resolver, the executor (`bma-exec`), the cloud sidecar and the managed vault (104/25: formats, key service seam, vault service, sidecar routes, signed gates, the `managed_` red-team suite, review rounds 1 to 4 fixed) exist. The managed vault runs on the file-backed fake, in development and tests only (`fake-keys`, never in the release image), until plan 112 provisions the real key service. The helper binary runs its daemon with enrolment, local gates, egress mode, the local database bridge, stdio MCP servers, result handles, process supervision, path containment and the kill switch (plan 105 slices 04 to 11, 13, 14, 18); its sandbox and signed updates are stubs.

This file is the contract for anyone, person or agent, who changes this repository. `AGENTS.md` points here.

## Commands

| Task | Command |
|---|---|
| Set up a fresh clone | `bin/setup` |
| The gate, the same one CI runs | `bin/check` |
| Tests only | `bin/test` (arguments go to `cargo nextest run`: `bin/test -p bma-types`, `bin/test --test codes`) |
| Inner loop | `bin/dev` (type-checks every crate and test, then runs the sidecar with a bearer drawn for the run; `--check` stops after the type-check) |
| Vectors hash | `bin/vectors --check` |
| Secret scan | `bin/secrets` |
| Key service smoke test | `bin/keysvc-smoke --fake` (the file-backed fake, no network) or `bin/keysvc-smoke --project <id>` (a real key service; `docs/key-service.md`) |
| Fuzz | `bin/fuzz [--target <name>] [--minutes <n>]` (pinned nightly and cargo-fuzz; exit 75 when missing) |

`bin/check` runs `cargo fmt --check`, `cargo clippy` with warnings as errors, `cargo deny check`, `bin/test` and `bin/vectors --check`. Run it before every commit. Exit code 75 means the environment cannot run the gate: run `bin/setup`.
