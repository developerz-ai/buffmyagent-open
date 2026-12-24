# API

> established by the developerz.ai maintainer agent for the maintainers of this repository from what onboarding read and ran in this repo, then owned by
> its maintainers. Correct it in place; setup never overwrites a page that exists.

The public API surface is the `buffmyagent` binary in `bins/helper` and the stdio MCP protocol via `bma-shim`. The binary accepts commands over stdin/stdout: `run`, `status`, `stop-all`, `resume`, `doctor`, `logs`, `report`, `version`, `self-test`, `enroll`, `fingerprint`, `unenroll`, `approvers`, `gates`, `local`, `egress`, `db`, `workspace`, `mcp`, `stdio`.

The shim forwards to the hub's `/mcp` endpoint, signs in with OAuth 2.1 PKCE and the OS keystore, and in headless relays to the daemon which holds the run's token.

The broker's HTTP client (`bma-broker`'s `Broker::fetch`) is the only allowed HTTP client; reqwest is banned.

TLS: rustls with bundled webpki roots only.

All URL parsing and host binding validation is done via `bma-broker`'s `BoundUrl` and `Profile` types.
