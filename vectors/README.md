# Canonical request vectors

`canonical-request.json` is the contract between every implementation of the canonical request: each one must produce the same bytes and the same hash for every case in it.

The file is generated elsewhere and copied here unchanged. `canonical-request.sha256` pins the copy.

| Rule | Why |
|---|---|
| The copy is never edited here | An edit would make this implementation agree with itself and with nothing else |
| `bin/vectors --check` runs in the gate | A hand edit or a stale hash fails `bin/check` |
| A new copy comes through `bin/vectors <checkout>` | It writes the file and the hash together |

## The secrets of a request

`canonical-secrets.json` is this repository's own: the `secrets` member of a canonical request (plan 104 slices 02 and 27), which names each secret a call uses by item, version and use, and through a sealed form the plain connection values the call uses. An approver reads them there, and the approval covers them. A call without a secret has no such member: `canonical-request.json` holds as it is.

| Rule | Why |
|---|---|
| `secrets` is the one key that may be absent. A call that uses a secret always has it, any other call never | Every request in `canonical-request.json` keeps its text and its hash |
| It is an array of 1 to 66 entries, sorted by `use` (code points), each `use` once | One spelling of one set |
| An entry has `item` (the sealed item's UUID, lower case), `use` and `version` (an integer from 1 to 2^53 - 1), and may have `adapter`, `fields` and `token_set`, no other key | An approval holds for the secret and the version it names |
| `use` is `connection`, `proxy` (the login of the connection's own proxy) or `env:<NAME>`, a variable of a local server, `[A-Z_][A-Z0-9_]{0,63}` | One secret may have two uses, and they are told apart |
| `adapter` is exactly `item` and `version`: the token a password manager's reference was read with | The reference's own item names where the value is, the token who read it |
| `token_set` is `oauth-` and 40 lower case hex digits, only on `connection`: the name of the upstream sign-in's token set, its `secret_ref` without `bma://`. `item` and `version` are then the connector's binding item's | A refresh keeps the name, another sign-in has another |
| `fields` is there when the connection's secret is a sealed form, only on `connection`: 0 to 20 names, each `[a-z][a-z0-9_]{0,31}`, each value text of at most 4096 bytes of UTF-8 in which every character shows. Not allowed: a lone surrogate; general category Cc, Cf, Co, Cn, Zl or Zp; Zs but U+0020, U+00A0 and U+202F; a default-ignorable character; U+2800 | One spelling, the names of a form's fields, and nothing an approver would not see |
| Checked after `exp` and before `url`, and the refusal names `secrets` | Every implementation refuses a request for the same reason |
| `rejects` gives each request as text (`request_json`) | A JSON reader would drop a repeated name or repair a lone surrogate |
| Written by `cargo test -p bma-canon --test secret_vectors -- --ignored`, pinned with `bin/vectors --pin-canonical-secrets`, copied by hash into the application repository. A published vector never changes: a new rule adds names | The application's implementation runs the same file |

## Vault vectors

`vault-v1.json` is this repository's own: the known answers of the private vault format, version 1 (`crates/bma-vault`). It is written by `cargo test -p bma-vault --test vectors -- --ignored`, pinned by `vault-v1.sha256` with `bin/vectors --pin-vault vault-v1`, and copied by hash into the application repository, where the browser and the server run it.

| Rule | Why |
|---|---|
| A vector changes only with a new format or suite byte | A reader of format 1 must open every format 1 value ever written |
| Every value in it is made up | The file is public |
| Each output is also checked against the AAD, `info` or statement written out as text | The bytes are checked against the format's words, not only against this implementation |
| `managed-vault-v1.json` follows the same rules | The managed vault (slice 104/25, format byte `0x02`): entry, envelope, data key wrap, pointer, entry-key certificate, gate change and the reject cases. Written by `cargo test -p bma-vault --test managed_vectors -- --ignored` |

## Pairing vectors

`pairing-v1.json` is the application's (`packages/domain/vectors/`, slice 105/04): the pairing digest and its four words, the approver key list hash, the bytes a signed helper call covers and the `X-BMA-Signature` header shapes. It is copied with `bin/vectors <checkout>` beside the canonical request vectors, pinned by `pairing-v1.sha256`, and run by `crates/bma-pairing/tests/phrase_vectors.rs`, which also checks that `wordlist_sha256` is the hash of this repository's word list.

## The application's requests

`exec-requests.json` is the application's (`packages/domain/vectors/`): every shape of `ExecRequest` it can build, written by the functions that build its calls, with made-up ids and ciphertext. `exec-answers.json` is this repository's: what the executor says to each, up to the first address it would dial, with the hash of the file it answers. The application copies it back.

| Rule | Why |
|---|---|
| `bin/vectors <checkout>` copies `exec-requests.json` and pins it | The application builds the requests, nobody writes them here |
| `cargo test -p bma-exec --test app_requests -- --ignored` writes the answers, then `bin/vectors --pin-exec-answers` | A check that becomes stricter shows in the diff as a request it refuses |
| An answer has `looked_up` (the request passed every check) or `refused` with its `cause` | The application's own test decides which refusals it expects |
| An entry whose secret holds a credential form names it in `form`: the fields, the sealed ones, the rules | The test seals that form, so the vault's own checks of an entry run on the application's rules. Plain values beside a single token are refused |
| A new file on one side stays red on the other until it was copied | `requests_sha256` names the file that was answered |

## Credential form fixtures

`credential-forms/` holds the fixtures of a sealed credential form (plan 104 slice 27), pinned together by `credential-forms.sha256`: one line per file, `<sha256>  <path>`, sorted. `bin/vectors --check` fails on a changed, added or missing file.

| Path | Whose | Run by |
|---|---|---|
| `forms/*.json` | The application's (`packages/domain/src/forms/fixtures`, `form_version: 1`), copied unchanged by `bin/vectors <checkout>` | `crates/bma-vault/tests/form_fixtures.rs`: every field's forced-secret verdict, and each form sealed with its `inject/` rules |
| `forced-secret.json` | Written here, and it is the rule: the types, the words, endings and phrases, the letters read as others, how a name or label splits into words, which labels a form may have, what a form is refused for when it is made (`made`), which names carry a credential, and cases of each. The verdicts are written by `cargo test -p bma-vault --test form_fixtures -- --ignored`, then `bin/vectors --pin-forms`. The application copies it by hash and runs the same cases against `forms/visibility.ts` | The same test, against `bma_vault::managed::forced` |
| `inject/<form>.json` | Written here: the rule list of each form fixture, which fields it seals and which stay plain | The same test, and the broker's reader (`bma-resolve`, `tests/form_rules.rs`) |
| `inject/rejects.json` | Written here: rule lists and entries a page must not build, each with the check that refuses it | `crates/bma-managed/tests/forms_rejects.rs` |

A file written here changes only on purpose, then `bin/vectors --pin-forms`. The application adds the `inject` rule type to its form schema from these files, so a change here is a change there.
