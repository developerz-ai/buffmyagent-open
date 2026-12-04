# Trust on the helper

What the helper trusts, what it refuses, and what it cannot protect against. The code is `crates/bma-approval`. The cloud sidecar's side is [The managed vault](#the-managed-vault).

## The rule

A gated call runs on the helper only with an approval the helper can check itself. The cloud relays approvals; it cannot make one.

| Trust root | Where it lives | Who can change it |
|---|---|---|
| Approver keys (pins) | `pins.json` in the enrolment's state directory, sealed with an HMAC under a key in the OS keystore, mode 0600 | Pairing, a signature by a key already pinned, or a person at the machine (`buffmyagent approvers`) |
| The gate set | `gates.json`, sealed the same way | A `bma.gate-change.v1` signed by a pinned `high` key, a person at the machine (`buffmyagent gates`), or an unsigned config that only adds rules |
| Single use | `consumed.redb` | Written before a released request is sent; survives a restart |
| Local marks, team switch | `local.json`, `grants.json`, sealed and anchored the same way | A person at the machine, with the daemon stopped (`buffmyagent local`, `buffmyagent egress grants`) |

A key the cloud names that the pin file does not hold counts as nothing. A cloud config that drops, narrows or lowers a rule is refused whole, and may only add rules one revision at a time. Every change is saved only if the set on disk is still the one it was computed from.

## What a rule can rely on

The helper reads some facts itself: the method, host and path it is about to send (host lowercased without a trailing dot; the path with escaped letters and digits decoded, dot segments removed and no trailing slash, and tested also with `%2F` read as a slash and with `;` parameters cut, since servers route those differently: a rule that matches any spelling gates). An SQL call the classifier said nothing about counts as class `unknown`, the SQL class from its own classifier, the MCP tool name, and the tags sealed into the secret item. The cloud relays the rest: a connection's tags and environment, the token kind, the project, values extracted from the body, taint, the OAuth client.

A relayed fact can add a match and never remove one. But a rule that matches only on relayed facts holds only while the cloud relays them honestly: a compromised cloud can leave a `payments` tag off a connection. So each built-in rule keyed on a relayed fact has a sibling keyed on the sealed item's own tags (`payments`, `production`), which the cloud cannot change. Tag the secret, not only the connection, for a gate that holds against a compromised cloud.

A task scope bound to a client trusts the cloud's relay of which client made the call; one bound to a run is checked against the run in the signed request.

## Pairing

At enrolment the helper pins the passkey that approved it, and stores the default gate set. The browser and the terminal each show four words computed from the helper's identity and vault keys, the approver keys to be pinned, the gate set and the app origin. A person checks once that they match. If the control plane swapped a key during pairing, the words differ and the helper pins nothing. The helper pins only the app origin it was pointed at, and only keys of the person who approved.

A helper enrolled with `--code-file` has no one at the terminal, and its code was approved before its keys existed, so no approval can cover them. It pins nothing: ungated calls run, gated calls refuse until a phone is paired or a person pairs at the machine. It records that nobody compared the words, and vault sharing stays off until a person confirms them in the app.

The enrolment record (`enrolment.json`, sealed) also names the person who approved it: the helper's owner, whose calls it serves (`bma-egress`). A `--code-file` enrolment names nobody, so only the connections a person turned on at the machine (`buffmyagent egress grants on`) run until someone pairs here. A record written before the owner was kept still reads, and its owner is the first pairing pin that is not revoked. The record refuses fields it does not know, on purpose: a helper older than this change cannot read a record that names its owner, so going back to such a version needs `buffmyagent unenroll` and a new enrolment.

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

## Local marks and the team switch

`local.json` (the connections a person marked as on their own network, with the exact hosts each may reach) and `grants.json` (the connections teammates may run on this PC) widen what the helper does, so they are kept like the pins: sealed with the enrolment's MAC key and anchored in the ledger. A file that is not sealed, fails its MAC, or is not the copy the helper last wrote (an older, wider copy put back) marks and grants nothing, and `doctor` says `unreadable`. Plain files written before this change are not migrated: they read as damaged, and the person runs `buffmyagent local add` and `buffmyagent egress grants on` again. The ledger has one writer, so these commands change the files only while the daemon is stopped.

`local add` and `egress grants on` also ask the person on the controlling terminal (`bma-cli`'s `cmd::confirm`); `local remove` and `egress grants off` only narrow and do not ask.

What these stop: an accident, a piped `yes`, an agent that follows the rules, the cloud (no message writes either file), and a process that writes the file instead of asking but cannot read the MAC key. What they do not stop: a process of this user that can read the MAC key. Kept in the OS keystore, the keystore's own rules decide whether another program of the same user can read it; kept in `keys.bin`, the fallback when no keystore answers, any process of this user can read it and seal its own file. Nor do they stop a helper run until `105/12`'s sandbox denies runs the config directory and the keystore, or a program that answers the terminal question through a pseudo-terminal. The owner the team switch compares with is read from `enrolment.json` and `pins.json` without their MAC: a process that can write those files can name another owner.

## The managed vault

The managed vault is the default: we store the keys, and calls work at any hour with no unlock. Its wording, here and in every interface: "Encrypted, opened only to make your call, never shown to agents." The code is `crates/bma-vault/src/managed`, `crates/bma-keysvc`, `crates/bma-managed` and the routes of `bins/bma-sidecar`.

The threat-model row, as the contract writes it:

| | |
|---|---|
| What an attacker gets | Database or backup theft: nothing usable. App compromise: calls to already bound hosts until stopped, no stored values, but values typed into a page it serves while it lasts. Sidecar compromise: values used while it lasts. |

Why a stolen database is nothing usable: it holds envelopes, and the keys that open them are in the key store, wrapped by an org key, wrapped by a root key in a hardware-backed cloud key service outside our cluster.

Who can open a value: the sidecar only, in memory, for one call. The app, staff, the admin console, backups and the database role cannot. No route returns a value, there is no debug build, no shell in the image and no break-glass path. A person with root on the sidecar node could read values in use: that access is separate, two-person and logged outside the cluster.

| Rule | How it holds |
|---|---|
| A secret goes only to its bound hosts | Org, secret, version, hosts, ports and the injection are authenticated data of the envelope, and the executor enforces the copy inside the ciphertext. No route changes them: a new binding is the value entered again |
| A retired version opens nowhere | The key store, which only the sidecar and the keeper job write, holds one pointer per secret. Every replica reads it, conditionally, on every call (the sidecar reuses a pointer for 0 seconds), so from the pointer's swap every replica refuses the older envelope with `X_SECRET_REVOKED`, whatever the app says is current. The cost is one conditional read of the key store per call |
| No rollback | The pointer moves forward one version at a time and its retired keys are deleted. An older envelope, a restored database backup or a replayed candidate opens nothing |
| An entry seals once | Its nonce is a create-only object: a captured entry cannot be sealed again, for another version, or with other outer fields |
| A candidate the app gave up on never activates | `abandon` and `activate` are decided by one compare-and-swap on the pointer, on any replica |
| A value does not come back in a response | Responses are scanned for the value and its common encodings before they leave the sidecar: raw, base64 and base64url, hex, percent-encoded (the reserved bytes or every byte) and every byte as a JSON `\u00XX` escape. A host that escapes only some bytes beyond the reserved ones, or mixes the case of hex digits inside one value, is not covered |
| A value leaves only as ciphertext to a listed extension | `release` wraps it to a device key the person listed at entry. Never for a secret tagged `prod`, `production`, `payments` or `deploy`, and never for one under signed gates: the two switches do not seal together, so a release is not a way around a gate |
| OAuth tokens | Sealed and refreshed inside the sidecar the same way. The app holds a reference |
| Deleting an org | Destroys its key, which makes every backup of its envelopes unreadable |

### Entry

The browser or the phone seals the value to the sidecar's entry key, whose certificate is signed by an offline root. Every native client (the phone, the companion, the helper) has that root compiled in and refuses to seal to a key whose certificate does not verify or is outside its dates, so a compromised app cannot hand them its own key.

A browser is different: the page runs code our app serves, so its check of the signature is only as good as that code, and a control plane compromised at the moment of entry could capture a value typed into the web page. It is never claimed away. People who want the stronger path enter secrets from the phone.

### Gates

By default consent and policy are decided by the app, so a compromised app could skip a gate toward an already bound host.

The opt-in is one switch per connection, "require my phone for dangerous calls, even from BuffMyAgent itself". The entry then carries the person's approver key fingerprints and the gate classes to enforce, and they become authenticated data of the envelope. With them set, the sidecar runs the same matcher and proof verifier as the helper, fed from the envelope instead of local files:

| | |
|---|---|
| Rules | The rules below, by sealed class. A sealed class this build does not know gates every call |
| Signers | Only the sealed fingerprints. A public key arrives with the proof and counts only if its SHA-256 is sealed. A key the app names counts as nothing |
| Consent | The app's relayed consent is never enough for these classes |
| Refusal | `X_HELPER_APPROVAL_REFUSED` with the helper's reasons |
| Single use | A proof's nonce is a create-only object in the key store: spent on one replica, it is refused on every other. Its marker is kept until the proof's `exp` and 5 minutes more (the 120 seconds a proof is given past its expiry, and a margin for replicas whose clocks differ), and deleted by that stored `exp`, never by the object's date in the store |
| The request cannot lower it | The set is read from the opened envelope only. The message has no field for it |

What each sealed class gates on the sidecar. The person sealed the class into this one secret, so nothing about the connection is asked:

| Sealed class | A call with this secret needs a proof when |
|---|---|
| `payment` | It is not a read: HTTP other than `GET`, `HEAD` or `OPTIONS`, SQL not classed `read`, every `mcp_http` call |
| `production_deploy` | It is not a read and its path has a segment `deploy`, `deploys`, `deployment`, `deployments`, `release`, `releases`, `rollback` or `promote` |
| `destroy_data` | It is SQL classed `destructive` or `unknown`, or an HTTP `DELETE` |

This is wider than the helper's reading of the same classes. The helper's built-in rules keep their preconditions (a `payments` tag or a `production` environment on the connection, or the tag on the secret) and have no HTTP `DELETE` rule; the helper is told about the connection, the sidecar is not. So the two give the same decision wherever the helper gates, and the sidecar also gates a write through a `payment` secret that carries no `payments` tag, and an HTTP `DELETE` through a `destroy_data` secret. `managed_signed_gate_parity` in the red-team suite holds both halves.

A class that could never match is refused at seal and at regate with `X_SECRET_VALUE_INVALID` and a cause: `payment` needs the tag `payments` on the secret, `production_deploy` the tag `production`; `destroy_data` needs none. A switch that looks on and gates nothing is never sealed.

Changing the set needs a statement signed by a key already in it; the sidecar seals again under a new data key, and the change takes effect only through the pointer's swap, from which no replica opens the older envelope. Turning it on for an existing secret needs no signature, since the old set is empty, and takes effect the same way.

The limit of turning it on by regate: the statement of a first turn-on is signed by nothing, so the app that relays it chooses the approver keys in it. An app compromised at the moment gates are first turned on by regate can put in its own approver key, sign its own proofs from then on, and be the only one who can change the set. Turning it on by entering the value again from a native client (the phone, the companion, the helper) does not have that limit: the fingerprints are sealed with the value on the device, to an entry key checked against the offline root, and the app carries only ciphertext. A browser entry has the limit named under Entry. Once a set is sealed, the app cannot change it.

Limits of this build: a signed gate on the sidecar takes a request proof signed by a phone's P-256 key. A passkey assertion is refused (the envelope names no origin to check it against), and so is a task scope (its use counter needs a store this build does not have). The sidecar cannot read what an `mcp_http` call does, only that it is not a read: `destroy_data` gates no MCP call, and `production_deploy` only one whose URL path has a deploy segment. Seal `payment` to ask a proof for every MCP call of a secret.

### Owner-blocked

| Piece | Waits on |
|---|---|
| The real key service: the project, the HSM key, the bucket, workload identity from our cluster, the alert on unwrap volume per org | Plan 112 slice 27. Until then the vault runs on the file-backed fake in development and tests only (`docs/key-service.md`) |
| Isolation: own nodes and namespace for the broker role, a signed image verified at admission, two replicas, a dedicated database and nodes before real user data | Plan 112 |
| The security review and pen test before any real user key | Phase 8 |

## What waits on other work

| Piece | Waits on |
|---|---|
| Statement and match vectors run by hash | The application publishing `approval-statements.json` and `policy-match.json` |
| Adding phones, approver add and revoke statements, pause and resume | The device statements and QR pairing |
| Approving a list of requests at once | A published statement format. Until then a list proof is refused |
