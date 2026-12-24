# Overview

> established by the developerz.ai maintainer agent for the maintainers of this repository from what onboarding read and ran in this repo, then owned by
> its maintainers. Correct it in place; setup never overwrites a page that exists.

BuffMyAgent's open-source credential broker: an agent calls an API, a database or an MCP server without ever holding the secret. The broker resolves the credential, checks the request goes only to the host it is bound to, makes the call and removes the secret from the answer (`README.md`, `CLAUDE.md`). Maintained by developerz.ai, MIT, public from first push. Status: broker core, vault, resolver, executor (`crates/bma-exec`), sidecar and managed vault on the file-backed fake are built; helper command tree, daemon, capabilities, egress, stdio MCP and kill switch are built; sandbox and signed updates are stubs (`CLAUDE.md`, `README.md`). The single contract for changes is `CLAUDE.md`; `AGENTS.md` only points to it. Gate: `bin/check`.
