# bma-vault

The private vault format, sealed credential forms on top; native and wasm32. The rules are in the root [CLAUDE.md](../../CLAUDE.md).

## The format

- The private vault format (sealed items, key wraps, envelopes, attestations), native and wasm32.

## Sealed forms: `src/managed/{fields,field_type,forced,form_check,inject_rules,mask,carry}.rs`

- Sealed credential forms (104/27): the multi-field plaintext (`ManagedContent::Fields`: sealed values, the form's field list, the rule list, the setup request), the forced-secret rule (types, words, lookalike letters, plain labels and credential names: `vectors/credential-forms/forced-secret.json` is the rule the app mirrors), asked when a form is made (`check_form`) and when its entry is sealed (`check_sealing`), never of a version that is opened, the inject rules as strict JSON mirrored by `bma_broker::InjectRule` (read through `bma_resolve::convert::rules`, never a dependency), the display envelope (the last 4 characters of a `token` of 20 or more) and step 18's `carry`.
- `forced/key_id.rs`: which sealed field a person read as the ID of a key, the one sealed value a presigned link may show. Not a rule of the page: it is asked at call time.
- `wasm_form.rs` is the page's binding (`FormEntry`, `checkForm`).
