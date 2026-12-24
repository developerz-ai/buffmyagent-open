# Data model

> established by the developerz.ai maintainer agent for the maintainers of this repository from what onboarding read and ran in this repo, then owned by
> its maintainers. Correct it in place; setup never overwrites a page that exists.

The data model spans multiple crates. Core types:
- `bma-types::Code`: full list of refusal codes, each code is an x-string
- `bma-types::Identifier`: project reference (two slugs), project reference round-trips through text bits and JSON
- `bma-broker::BoundUrl`: URL with binding and profile, host patterns screened by PSL
- `bma-broker::SecretBytes`: secret type that never prints; refuses Debug/DISPLAY/panic
- `bma-broker::Injection`, `Needles`, `Redactor`: compact matcher for secret forms
- `bma-vault::Sealed` / `Envelope`: client-side sealed items, key wraps to recipients, key envelopes
- `bma-resolve::ManagedKeys`: resolved keys per org, active envelope only
- `bma-exec::ExecRequest`/`ExecResult` v1: http, sql, mcp_http kinds
- `bma-approval::Pin` / `Gate`: sealed pin store (pins.json), gate set (gates.json), match language v1
- `bma-pairing::PairingDigest`: four words from 1024-word wordlist, identity key, signature header
- `bma-mcphost::stdio_env`: environment from nothing with secrets through stdio

All secrets are sealed client-side. No secret reaches Debug/Display/log. URL parsing is done once and the parsed value is reused.
