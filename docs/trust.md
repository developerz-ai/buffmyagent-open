# Trust on the helper

What the helper trusts, what it refuses, and what it cannot protect against. The code is `crates/bma-approval`.

## The rule

A gated call runs on the helper only with an approval the helper can check itself. The cloud relays approvals; it cannot make one.

| Trust root | Where it lives | Who can change it |
|---|---|---|
| Approver keys (pins) | `pins.json` in the enrolment's state directory, sealed with an HMAC under a key in the OS keystore, mode 0600 | Pairing, a signature by a key already pinned, or a person at the machine (`buffmyagent approvers`) |
| The gate set | `gates.json`, sealed the same way | A `bma.gate-change.v1` signed by a pinned `high` key, a person at the machine (`buffmyagent gates`), or an unsigned config that only adds rules |
| Single use | `consumed.redb` | Written before a released request is sent; survives a restart |

A key the cloud names that the pin file does not hold counts as nothing. A cloud config that drops, narrows or lowers a rule is refused whole, and may only add rules one revision at a time. Every change is saved only if the set on disk is still the one it was computed from.

## What a rule can rely on

The helper reads some facts itself: the method, host and path it is about to send (host lowercased without a trailing dot; the path with escaped letters and digits decoded, dot segments removed and no trailing slash, and tested also with `%2F` read as a slash and with `;` parameters cut, since servers route those differently: a rule that matches any spelling gates). An SQL call the classifier said nothing about counts as class `unknown`, the SQL class from its own classifier, the MCP tool name, and the tags sealed into the secret item. The cloud relays the rest: a connection's tags and environment, the token kind, the project, values extracted from the body, taint, the OAuth client.

A relayed fact can add a match and never remove one. But a rule that matches only on relayed facts holds only while the cloud relays them honestly: a compromised cloud can leave a `payments` tag off a connection. So each built-in rule keyed on a relayed fact has a sibling keyed on the sealed item's own tags (`payments`, `production`), which the cloud cannot change. Tag the secret, not only the connection, for a gate that holds against a compromised cloud.

A task scope bound to a client trusts the cloud's relay of which client made the call; one bound to a run is checked against the run in the signed request.

## Pairing

At enrolment the helper pins the passkey that approved it, and stores the default gate set. The browser and the terminal each show four words computed from the helper's identity and vault keys, the approver keys to be pinned, the gate set and the app origin. A person checks once that they match. If the control plane swapped a key during pairing, the words differ and the helper pins nothing. The helper pins only the app origin it was pointed at, and only keys of the person who approved.

A helper enrolled with `--code-file` has no one at the terminal, and its code was approved before its keys existed, so no approval can cover them. It pins nothing: ungated calls run, gated calls refuse until a phone is paired or a person pairs at the machine. It records that nobody compared the words, and vault sharing stays off until a person confirms them in the app.

The words cover the helper's keys, the approver keys, the gate set, the org and the origin. They do not cover the helper id the server assigns. A cloud compromised at pairing could give this helper another helper's id, so a gate change signed for that other helper would also apply here. This is inside the limit above (web pairing trusts the page served at that moment); naming helpers by their identity key in gate-change statements closes it, and is a change to those statements' bytes.

Pairing from the web trusts the page served at that moment. It protects against a cloud compromised later, because the keys are pinned. Pairing a phone from the app also protects against a cloud compromised at pairing time, because the phone's key never comes from the cloud.

## When a matching call may run

| Rule level | Call | Enough |
|---|---|---|
| none matched | any | Runs at once, no prompt, no delay |
| `consent` | A client token, attended, `confirmed_by_user`, and the local set honours relayed consent | The relayed claim |
| `consent` | Anything else, and every agent token | A valid approval |
| `signed` | Any | A valid approval |

A valid approval is signed by enough distinct people (two devices of one person are one approver), each by a pinned key of a high enough tier, over the exact request the helper is about to send, before its expiry plus 120 seconds, never used before. Anything less is refused at once with `X_HELPER_APPROVAL_REFUSED` and a reason. The helper never waits: silence never approves.

## The limit of a `consent` rule

A `consent` rule trusts the cloud's relay of the `confirmed_by_user` flag. Against a compromised cloud, only `signed` rules and calls that need a proof hold: a compromised cloud could claim a person confirmed a call they never saw.

`buffmyagent gates strict on` makes the helper refuse relayed consent, so every matching call needs a signed approval. Whether this is the default for teams is an open product decision.

## A damaged trust file

A pin file that fails its MAC makes every gated call refuse, consent rows included, until a person runs `buffmyagent pair` or `buffmyagent approvers repair`. Ungated calls keep running. A gate file that fails its MAC makes every call need a `high` approval until a person sets the gates again.

The ledger anchors both files: it keeps the SHA-256 of the last copy the helper wrote. A deleted file, or an older copy sealed under the same key and put back, no longer matches and is treated as damaged. Deleting the ledger itself loses the anchors and the single-use records; the MAC key in the OS keystore is the root of all three.

## The extension

The Chrome extension runs the same broker and approval crates, built to WebAssembly (`crates/bma-core-wasm`, plan 104 slice 23). Its reduced capability set is declared by the core in `bma_broker::capability::EXTENSION` and published in `proto/capabilities.v1.json`; a call that needs anything outside it is refused with `X_HELPER_UNSUPPORTED` and `meta.capability`. The approval check is `bma_approval::Gate::check`, over trust roots the extension passes in, with its consumed-nonce store as the ledger. A task-scope proof is refused there until that store can count uses.

**Honest limit.** Without address pinning and redirect inspection, the extension's host binding rests on the core's exact-host check plus the browser's own optional host permission. That is two independent checks for the host, and none for the address behind it. The browser resolves the name; the core cannot see or screen the address it reaches. It refuses IP literal targets and internal names (`localhost`, `*.local`, `*.internal`, single labels, metadata names) before `fetch` is called, and refuses every redirect, which it cannot inspect.

**The service worker is inside the credential boundary.** The device key is a non-extractable WebCrypto key; item keys and secret values live in WebAssembly memory and are zeroed after the call, and the module exports no function that returns a key or a secret. One place is unavoidable: the browser's `fetch` takes its headers from JavaScript, so the core builds the `Headers` object inside the worker and the injected value exists there as a JavaScript string for the length of that call (in the URL, for a `query` injection). A JavaScript string cannot be wiped. So the worker holds secrets, briefly; pages, the popup, storage, logs and messages are outside the boundary and never see one.

## What waits on other work

| Piece | Waits on |
|---|---|
| Statement and match vectors run by hash | The application publishing `approval-statements.json` and `policy-match.json` |
| Adding phones, approver add and revoke statements, pause and resume | The device statements and QR pairing |
| Approving a list of requests at once | A published statement format. Until then a list proof is refused |
