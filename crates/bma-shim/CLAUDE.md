# bma-shim

The stdio shim between an AI client and the hub, and its sign-in. The rules are in the root [CLAUDE.md](../../CLAUDE.md).

- The stdio shim (105/08): `serve` (newline JSON-RPC, 4 MiB lines, protocol lines only on stdout), `Forwarder` (one `POST /mcp` per message through `App`, the broker bound to exactly the app's host; ids byte for byte, `tools/list` cached 60 s, one refresh on a 401), `SignIn`/`login`/`logout` (OAuth 2.1, PKCE, loopback redirect, OS keystore `shim/<origin>`, refresh under a file lock), `RunHandles` and `run_mode` (a run's handle admitted only from its process group; the daemon holds the token).
- `tests/support/` is a fake hub on TLS a shim test copies.
