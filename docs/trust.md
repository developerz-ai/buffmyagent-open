# Trust on the helper

What the helper trusts, what it refuses, and what it cannot protect against. The code is `crates/bma-approval`. The cloud sidecar's side is [The managed vault](#the-managed-vault).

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

## The managed vault

The managed vault is the default: we store the keys, and calls work at any hour with no unlock. Its wording, here and in every interface: "Encrypted, opened only to make your call, never shown to agents." The code is `crates/bma-vault/src/managed`, `crates/bma-keysvc`, `crates/bma-managed` and the routes of `bins/bma-sidecar`.

| What an attacker has | What they get |
|---|---|
| The database or a backup | Nothing usable. It holds envelopes; the keys that open them are in the key store, wrapped by an org key, wrapped by a root key in a hardware-backed cloud key service outside our cluster |
| The app | Calls to already bound hosts until stopped, no stored values, but values typed into a page it serves while it lasts |
| The sidecar | Values used while it lasts |

Who can open a value: the sidecar only, in memory, for one call. The app, staff, the admin console, backups and the database role cannot. No route returns a value, there is no debug build, no shell in the image and no break-glass path. A person with root on the sidecar node could read values in use: that access is separate, two-person and logged outside the cluster.

| Rule | How it holds |
|---|---|
| A secret goes only to its bound hosts | Org, secret, version, hosts, ports and the injection are authenticated data of the envelope, and the executor enforces the copy inside the ciphertext. No route changes them: a new binding is the value entered again |
| A retired version opens nowhere | The key store, which only the sidecar and the keeper job write, holds one pointer per secret. Every replica reads it, conditionally, on every call (the sidecar reuses a pointer for 0 seconds), so from the pointer's swap every replica refuses the older envelope with `X_SECRET_REVOKED`, whatever the app says is current. The cost is one conditional read of the key store per call |
| No rollback | The pointer moves forward one version at a time and its retired keys are deleted. An older envelope, a restored database backup or a replayed candidate opens nothing |
| An entry seals once | Its nonce is a create-only object: a captured entry cannot be sealed again, for another version, or with other outer fields |
| A candidate the app gave up on never activates | `abandon` and `activate` are decided by one compare-and-swap on the pointer, on any replica |
| A value does not come back in a response | Responses are scanned for the value and its common encodings before they leave the sidecar |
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
| Rules | The built-in human-required rules of the sealed classes (`payment`, `production_deploy`, `destroy_data`). A sealed class this build does not know gates every call |
| Signers | Only the sealed fingerprints. A public key arrives with the proof and counts only if its SHA-256 is sealed. A key the app names counts as nothing |
| Consent | The app's relayed consent is never enough for these classes |
| Refusal | `X_HELPER_APPROVAL_REFUSED` with the helper's reasons |
| Single use | A proof's nonce is a create-only object in the key store: spent on one replica, it is refused on every other |
| The request cannot lower it | The set is read from the opened envelope only. The message has no field for it |

Changing the set needs a statement signed by a key already in it; the sidecar seals again under a new data key, and the change takes effect only through the pointer's swap, from which no replica opens the older envelope. Turning it on for an existing secret needs no signature, since the old set is empty, and takes effect the same way.

Limits of this build: a signed gate on the sidecar takes a request proof signed by a phone's P-256 key. A passkey assertion is refused (the envelope names no origin to check it against), and so is a task scope (its use counter needs a store this build does not have). The rules that match on a relayed connection tag or environment cannot match here, as on the helper: tag the secret.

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
