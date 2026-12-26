# bma-mcphost

Stdio MCP servers on the helper: pins, the lock, the pool, what may run. The rules are in the root [CLAUDE.md](../../CLAUDE.md).

- Stdio MCP servers on the helper (105/09): pins per runner (`npx`, `uvx`, `docker`, `binary`) and the integrity ledger, an environment from nothing with secrets through `stdio_env`, newline JSON-RPC (server requests refused through a bounded queue), one pooled server per connection and pin (16 per enrolment, idle stop, backoff, breaker; a project or run kill stops only the servers that served it; a container not confirmed gone is a survivor), the gate before a call is written with the sealed tags of its secrets and the server bound into the canonical request (`digest`), the approval spent once the server is up.
- `mcp.resolve`, `mcp.list`, `mcp.call`, `mcp.stop`.
- Machine facts from the binary (`configure`).
- What may run is the enrolment's `stdio.json` (`local`: runners off by default, `binary` directories (each directory down to the file checked by `probe::trusted`), docker registries besides Docker Hub, pins approved at the machine with every variable (`var`) and the digest of the full lock (`lock`: an npm entry with no integrity or not an https tarball from the package's own registry, a uv entry without hashes or from another index, refused), `require_local_pins`), sealed under the enrolment's MAC key (`bma_approval::file_keys`: unsealed or changed reads as everything off), read on every message, written only by `buffmyagent stdio` under a lock.
- No build backend, npm script or git runs during a resolve. For `uvx` it answers a wheel that fits this machine, or `no_wheel`.
- The folder of an install belongs to the package's scripts while they run. The helper's own reads and writes in it go through `runners/folder.rs`, which follows no link; a new step in there does too, and a command after a script runs under the same rules.
- Runner commands end on a cancel and are counted, by project and run, by a kill of their scope.
- What a server may reach is `reach.rs`: the facts of a start, for the server and for every command that runs its package's code while it is installed (`Held`). `allowed.rs` is what the person allowed and where it led when they were asked; `browser.rs` is what an agent reads when full Chrome ended at its socket. The rules are [bma-sandbox](../bma-sandbox/CLAUDE.md)'s.
