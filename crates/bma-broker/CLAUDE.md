# bma-broker

Binds a credential to its host, makes the call, redacts the answer. The only HTTP client. The rules are in the root [CLAUDE.md](../../CLAUDE.md).

## Modules

- `BoundUrl`, `Binding`, `Scope` (104/03).
- `Broker::fetch`, the only HTTP client: resolve, screen by `Profile`, dial, re-check every redirect (104/04).
- `SecretBytes`, `Injection`, `Needles`/`Redactor` (the compact matcher; `forms.rs` and `escape_forms.rs` list every form scanned, each in a buffer that wipes itself; a stream is scanned in work proportional to its length), `PreparedScrub` (a credential's needles built once and used only for that exact secret and injection, `Broker::fetch_prepared`, native only), header rules, `Limits`, taint `Flag`, `SafeFields` for logs (104/05).
- `capability.rs`/`need.rs`: `CapabilitySet` for the sidecar, the helper and the extension, `Profile::Extension`, and `CapabilitySet::check` (`X_HELPER_UNSUPPORTED`, `meta.capability`).
- `transport.rs`: the `Transport` trait and `drive`, the hop loop both the native dialer and the browser's `fetch` run under.
- `sent.rs`: what a call did that a retry has to know. Mark right before a request is written, note its status line right after.
- `pipe.rs`: a body's caps and redactor, and `decode_whole`, a caller's body decoded under a cap for the gate to read.
- Only the modules the browser needs compile for wasm32: resolve, dial, proxy, pool, tokio and TLS do not (104/23).
- `tests/support/` holds the hostile TLS servers and the scripted network a broker test copies, and `unbound_hosts.json`, the attacker URL forms every executor (and the browser core) must refuse.

## A sealed form at call time: `src/inject_plan`, `placeholder.rs`, `totp.rs`, `shown_host.rs`

- A sealed form at call time (104/27): `InjectPlan` resolves the rules against the fields and writes them into every hop after the binding admitted it (`Call::plan`, `inject_plan/hop.rs`), `check_placeholders` and `fill_agent_placeholders` judge what an agent wrote, `check_shown_host` is the setup page's host check (exported to the page by `bma-core-wasm` as `check_host`).
